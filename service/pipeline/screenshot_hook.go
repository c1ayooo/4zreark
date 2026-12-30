package pipeline

// ScreenshotHookModule 站点截图钩子：指纹/探活产物的可选旁路模块。
//
// 开关 assets.screenshot.enabled（app_settings，默认关）：关闭时本模块
// 不参与装配（buildModuleChain 里直接跳过），链路零开销——不多建一个
// channel、不多起一个 goroutine。
//
// 预算纪律：截图要跑 JS、等渲染（单张秒级、内存百 MB 级），与探活差两个
// 量级。单任务硬顶 50 张（internal/screenshot.BudgetPerTask），同主机只截
// 一次，进程级并发槽由能力包封顶，超出预算的站点静默跳过。
//
// 数据边界：本模块对链上数据只透传（截图在旁路并发完成，不阻塞下游）；
// 结果按内容寻址落 data/screenshots/，引用按 (project_id, host) 回写
// sites.screenshot_sha256——资产按 (project, host) 归并（assets_repo.siteKey
// 同一口径），钩子拿不到站点 id，也不改链上的 AssetHttp。
//
// worker 侧：远程节点没有数据库（repo.Default() 为 nil），截图文件落在
// worker 磁盘上平台也读不到——钩子直接不装配，而不是截完白截。

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/screenshot"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/scope"
)

// screenshotCapTimeout 单张截图的任务侧硬超时：能力包内部页面超时 30s，
// 这里留 5s 余量给落盘与引用回写。
const screenshotCapTimeout = 35 * time.Second

// screenshotHookConcurrency 钩子内并发截图页数（进程级总闸在能力包里，
// 这里约束单任务占用）。
const screenshotHookConcurrency = 2

// ScreenshotHookModule 站点截图钩子模块。
type ScreenshotHookModule struct {
	BaseModule
	projectID int64
	budget    int
	scope     *scope.Scope

	mu   sync.Mutex
	used int
	// hosts 同任务内同主机去重：资产按 host 归并，多入口的重复渲染没有增量价值。
	hosts sync.Map
}

// NewScreenshotHookModule 构造截图钩子；开关关闭 / 无项目归属 / 无数据库
// （worker 侧）时返回 nil，装配方跳过即零开销。
func NewScreenshotHookModule(ctx context.Context, nextModule ModuleRunner, task *models.Task) *ScreenshotHookModule {
	if task == nil || task.ProjectID <= 0 {
		return nil
	}
	if repo.Default() == nil {
		return nil
	}
	if !screenshotEnabledNow(ctx) {
		return nil
	}
	return &ScreenshotHookModule{
		BaseModule: BaseModule{
			name:       "ScreenshotHook",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		projectID: task.ProjectID,
		budget:    screenshot.BudgetPerTask,
	}
}

// screenshotEnabledNow 读 app_settings 截图开关（与 service.ScreenshotEnabled
// 同键同默认值；pipeline 不反依赖 service，这里直读仓储）。
func screenshotEnabledNow(ctx context.Context) bool {
	r := repo.Default()
	if r == nil {
		return false
	}
	var on bool
	found, err := r.Settings().Get(ctx, screenshot.SettingKeyEnabled, &on)
	if err != nil || !found {
		return false
	}
	return on
}

// SetScope 接授权边界（上游模块已过滤，这里是纵深防御）。
func (m *ScreenshotHookModule) SetScope(s *scope.Scope) { m.scope = s }

// ModuleRun 运行模块：透传全部数据保持下游不断流，AssetHttp 在预算内
// 旁路并发截图。
func (m *ScreenshotHookModule) ModuleRun() error {
	var allWg sync.WaitGroup
	var resultWg sync.WaitGroup
	var nextModuleRun sync.WaitGroup

	sem := make(chan struct{}, screenshotHookConcurrency)
	resultChan := make(chan interface{}, 500)

	if m.nextModule != nil {
		nextModuleRun.Add(1)
		go func() {
			defer nextModuleRun.Done()
			if err := m.nextModule.ModuleRun(); err != nil {
				m.reportNextFailure(err)
				log.Printf("[%s] Next module error: %v", m.name, err)
			}
		}()
	}

	// 转发协程：链上数据原样交给下游；输入排空后关下游输入。
	resultWg.Add(1)
	go func() {
		defer resultWg.Done()
		for data := range resultChan {
			if m.nextModule == nil {
				continue
			}
			select {
			case <-m.ctx.Done():
				return
			case m.nextModule.GetInput() <- data:
			}
		}
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	finish := func() error {
		allWg.Wait()
		close(resultChan)
		resultWg.Wait()
		nextModuleRun.Wait()
		return nil
	}

	for {
		select {
		case <-m.ctx.Done():
			return finish()
		case data, ok := <-m.input:
			if !ok {
				return finish()
			}
			m.ReportProgress(1, 0)
			// 链上数据一律透传（FileLeak 同型：模块级「跳过」是透传不是终止）。
			select {
			case <-m.ctx.Done():
				return finish()
			case resultChan <- data:
			}

			asset, isAsset := data.(AssetHttp)
			if !isAsset || asset.URL == "" {
				continue
			}
			if m.scope != nil && !m.scope.AllowsURL(asset.URL) {
				continue
			}
			host := strings.ToLower(asset.Host)
			if _, loaded := m.hosts.LoadOrStore(host, struct{}{}); loaded {
				continue
			}
			if !m.takeBudget() {
				continue
			}
			allWg.Add(1)
			go func(a AssetHttp) {
				defer allWg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				m.captureOne(a)
			}(asset)
		}
	}
}

// takeBudget 占用一张截图预算；耗尽返回 false（调用方跳过）。
func (m *ScreenshotHookModule) takeBudget() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.used >= m.budget {
		return false
	}
	m.used++
	return true
}

// captureOne 截一张图并回写站点引用。失败只落日志不中断任务：截图是
// 增益产物，它坏了不能连累信息收集主流程。
func (m *ScreenshotHookModule) captureOne(asset AssetHttp) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[%s] 截图协程 panic 已恢复: %v", m.name, r)
		}
	}()
	if m.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, screenshotCapTimeout)
	defer cancel()

	res, err := screenshot.Capture(ctx, asset.URL)
	if err != nil {
		m.Logf("warn", "站点截图失败 %s: %v", asset.URL, err)
		return
	}
	if _, err := repo.NewAssetRepo().SetScreenshotByHost(ctx, m.projectID, strings.ToLower(asset.Host), res.SHA256); err != nil {
		m.Logf("warn", "站点截图引用回写失败 %s: %v", asset.Host, err)
		return
	}
	m.Logf("info", "站点截图完成 %s → %s…（%d 字节）", asset.URL, res.SHA256[:12], res.Size)
}
