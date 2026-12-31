package pipeline

import (
	"context"
	"fmt"
	"log"
	neturl "net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zreark/internal/browser"
	"github.com/c1ayooo/4zreark/internal/httpprobe"
	"github.com/c1ayooo/4zreark/internal/recon/webrecon"
	"github.com/c1ayooo/4zreark/scanner/scope"
	"github.com/c1ayooo/4zreark/scanner/webscan"
)

// CrawlerModule URL爬虫模块
// 接收HTTP资产，执行URL爬虫，输出发现的URL
// 支持批量模式：收集所有URL后批量调用Katana
type CrawlerModule struct {
	BaseModule
	katanaScanner  *webscan.KatanaScanner
	resultChan     chan interface{}
	concurrency    int
	useKatana      bool
	crawlDepth     int
	maxPages       int   // 单目标爬取结果上限；0=不限
	budgetMaxPages int64 // 项目级总页数预算；0=不限
	budgetDeadline time.Time
	emittedTotal   int64 // 已产出 URL 总数（项目级）
	scope          *scope.Scope
}

// katana 并发钳制边界：模块并发会被任务模板压到 1（moduleConcurrency(8)
// 对 rate_per_sec=10 算出 1），原样透传就是 -c 1 单目标全串行。
const (
	katanaMinConcurrency = 3
	katanaMaxConcurrency = 10
)

// SetScope 设置任务授权边界。
// SetRate 收紧 katana 的并发与速率，跟随任务级节奏。
// katana 的并发与扫描模块并发解耦：钳制在 3..10，总速率仍由 -rl 兜底，
// 不会突破任务级上限。hostRate>0 时把每主机每秒也钳住——多目标并发下
// 全局速率对单业务站仍然过快，这是「不影响业务」的关键一道闸。
func (m *CrawlerModule) SetRate(ratePerSec, concurrency int) {
	m.SetRatePerHost(ratePerSec, 0, concurrency)
}

// SetRatePerHost 在 SetRate 基础上额外设定每主机速率与每域页数。
func (m *CrawlerModule) SetRatePerHost(ratePerSec, hostRate, concurrency int) {
	if m.katanaScanner == nil {
		return
	}
	if concurrency > 0 {
		m.concurrency = concurrency
		kc := concurrency
		if kc < katanaMinConcurrency {
			kc = katanaMinConcurrency
		}
		if kc > katanaMaxConcurrency {
			kc = katanaMaxConcurrency
		}
		m.katanaScanner.Concurrency = kc
	}
	if ratePerSec > 0 {
		m.katanaScanner.RateLimit = ratePerSec
	}
	// 每主机速率：未显式配置时取全局速率的一半（多目标并发下单站压力减半），
	// 但不低于 5 req/s——再低爬虫会因超时大量空转，反而拉长对站点的观察窗口。
	if hostRate > 0 {
		m.katanaScanner.HostRateLimit = hostRate
	} else if ratePerSec > 0 {
		h := ratePerSec / 2
		if h < 5 {
			h = 5
		}
		m.katanaScanner.HostRateLimit = h
	}
	// 每域页数：未配置时给保守默认（100 页/域），防单站深钻；
	// 扫描器出厂值 500 也压回 100；任务显式 MaxPages 在装配阶段另行覆盖。
	if m.katanaScanner.MaxDomainPages <= 0 || m.katanaScanner.MaxDomainPages > 100 {
		m.katanaScanner.MaxDomainPages = 100
	}
}

func (m *CrawlerModule) SetScope(s *scope.Scope) { m.scope = s }

// SetUASeed 把任务级 UA seed 透传给 katana，按目标 host 派生同站 UA。
func (m *CrawlerModule) SetUASeed(seed string) {
	if m.katanaScanner != nil {
		m.katanaScanner.SetUASeed(seed)
	}
}

func (m *CrawlerModule) allowsURL(raw string) bool {
	return m.scope == nil || m.scope.AllowsURL(raw)
}

// NewCrawlerModule 创建爬虫模块
func NewCrawlerModule(ctx context.Context, nextModule ModuleRunner, concurrency int, useKatana bool) *CrawlerModule {
	if concurrency <= 0 {
		concurrency = 5
	}

	m := &CrawlerModule{
		BaseModule: BaseModule{
			name:       "Crawler",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		katanaScanner: webscan.NewKatanaScanner(),
		resultChan:    make(chan interface{}, 1000),
		concurrency:   concurrency,
		useKatana:     useKatana,
		crawlDepth:    3,
	}
	return m
}

// SetCrawlDepth 设置爬取深度
func (m *CrawlerModule) SetCrawlDepth(depth int) {
	if depth > 0 {
		m.crawlDepth = depth
		m.katanaScanner.Depth = depth
	}
}

// SetMaxPages 设置单目标爬取结果上限（0=不限）。
func (m *CrawlerModule) SetMaxPages(n int) {
	if n > 0 {
		m.maxPages = n
	}
}

// SetCrawlBudget 设置项目级总页数/截止时间预算。
// 预算只防止异常站点无限膨胀，不按站点数砍覆盖；0 表示不限制。
func (m *CrawlerModule) SetCrawlBudget(maxPages int, deadline time.Time) {
	if maxPages > 0 {
		m.budgetMaxPages = int64(maxPages)
	}
	m.budgetDeadline = deadline
}

func (m *CrawlerModule) budgetExhausted() bool {
	if !m.budgetDeadline.IsZero() && time.Now().After(m.budgetDeadline) {
		return true
	}
	return m.budgetMaxPages > 0 && atomic.LoadInt64(&m.emittedTotal) >= m.budgetMaxPages
}

// ModuleRun 运行模块：流式模式，拿到一个可爬 URL 就开爬，结果边产出边落库。
// （旧的批量模式已删：流水线唯一接线恒走流式，批量路径十年未开无测试，
// 留着只会让读者误以为存在第二种执行语义。）
func (m *CrawlerModule) ModuleRun() error {
	// 检查爬虫工具是否可用
	katanaAvailable := m.useKatana && m.katanaScanner.IsAvailable()

	if !katanaAvailable {
		log.Printf("[%s] No crawler available, passing through", m.name)
		return m.RunPassThrough()
	}

	log.Printf("[%s] Starting with Katana=%v", m.name, katanaAvailable)
	return m.runStreamMode()
}

// runStreamMode 流式模式：逐个URL爬取（原有逻辑）
func (m *CrawlerModule) runStreamMode() error {
	var allWg sync.WaitGroup
	var resultWg sync.WaitGroup
	var nextModuleRun sync.WaitGroup

	// 并发控制：运行中可调；无运行旋钮时退回任务初始并发。
	sem := m.workSemaphore(m.concurrency)

	// 启动下一个模块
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

	// 结果处理协程
	resultWg.Add(1)
	go func() {
		defer resultWg.Done()
		for result := range m.resultChan {
			if urlResult, ok := result.(UrlResult); ok {
				// URL去重
				if m.dupChecker.IsURLDuplicate(urlResult.Output) {
					continue
				}
			}

			// 发送到下一个模块
			if m.nextModule != nil {
				select {
				case <-m.ctx.Done():
					return
				case m.nextModule.GetInput() <- result:
				}
			}
		}
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	// 处理输入
	for {
		select {
		case <-m.ctx.Done():
			allWg.Wait()
			close(m.resultChan)
			resultWg.Wait()
			nextModuleRun.Wait()
			return nil

		case data, ok := <-m.input:
			if !ok {
				allWg.Wait()
				close(m.resultChan)
				resultWg.Wait()
				log.Printf("[%s] Input closed, waiting for next module", m.name)
				nextModuleRun.Wait()
				return nil
			}

			// 处理 AssetHttp 类型；纯爬流水线（无端口/指纹阶段，如站点巡检
			// 慢爬）的入口目标是裸字符串，按 URL 处理，否则任务空转零结果。
			var asset AssetHttp
			switch v := data.(type) {
			case AssetHttp:
				asset = v
			case string:
				converted, ok := assetHttpFromTarget(v)
				if !ok {
					m.resultChan <- data
					continue
				}
				asset = converted
			default:
				// 非预期类型，直接传递
				m.resultChan <- data
				continue
			}

			// 先传递 AssetHttp 结果（确保 Web 服务数据被收集）
			m.resultChan <- asset

			// 只处理有效的HTTP资产
			if asset.URL == "" {
				continue
			}

			allWg.Add(1)
			go func(a AssetHttp) {
				defer allWg.Done()
				if !sem.Acquire(m.ctx) {
					return
				}
				defer sem.Release()
				m.crawlTarget(a)
			}(asset)
		}
	}
}

// SPA 特征：前端框架挂载点 / 框架运行时全局变量
var spaMarkers = []string{
	`<div id="app">`, `<div id="root">`,
	`__NEXT_DATA__`, `__NUXT__`, `ng-version=`, `data-reactroot`, `v-app`,
}

// hashedJSRe 指向带内容哈希的 JS 构建产物。Vite 的 hash 是 base64 字母表
// （如 index-Bq3Ft1Wn.js），Webpack 默认 hex（main.a1b2c3d4.js），统一放宽为
// 「分隔符 + 8 位以上字母数字」；配合 <2KB 的体量门槛，误判面足够小。
var hashedJSRe = regexp.MustCompile(`(?i)<script[^>]+src="[^"]*[.-][0-9a-zA-Z_-]{8,}\.js`)

var (
	headlessBrowserOnce sync.Once
	headlessBrowserOK   bool
	// 无头浏览器是爬虫内存大头（单目标 Chrome+渲染进程可达数百 MB），
	// 全进程串行；普通 katana 仍按任务并发执行。
	headlessToolSem = NewDynamicSemaphore(1)
)

// headlessBrowserAvailable 环境里是否找得到可用 Chrome/Chromium。
// katana -headless 没有浏览器就直接失败（比普通爬取更糟），没有就降级普通爬取。
// 统一走 internal/browser 检测入口（--version 探活淘汰 snap 坏 stub，
// 覆盖 rod/playwright 缓存与 ZRE_CHROME 环境变量，结果进程级缓存）。
func headlessBrowserAvailable() bool {
	headlessBrowserOnce.Do(func() {
		headlessBrowserOK = browser.FindChrome() != ""
		if !headlessBrowserOK {
			log.Printf("[Crawler] 未检测到系统 Chrome/Chromium，SPA 分流降级为普通爬取")
		}
	})
	return headlessBrowserOK
}

// looksLikeSPA 只读 GET 探测目标是否 SPA：命中框架挂载点/运行时特征，
// 或「极小首页 + 带 hash 的 JS 产物」。探测失败按非 SPA 处理，不阻断流程。
func looksLikeSPA(ctx context.Context, target string) bool {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	snap, err := httpprobe.DoRequest(pctx, httpprobe.Request{URL: target, TimeoutSeconds: 8})
	if err != nil || snap == nil || snap.StatusCode >= 400 {
		return false
	}
	body := snap.RespBody
	for _, marker := range spaMarkers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	if len(body) < 2*1024 && hashedJSRe.MatchString(body) {
		return true
	}
	return false
}

// crawlTarget 爬取目标
func (m *CrawlerModule) crawlTarget(asset AssetHttp) {
	if !m.allowsURL(asset.URL) {
		return
	}
	target := asset.URL

	if m.budgetExhausted() {
		m.Logf("warn", "爬虫总页数预算已用尽，停止新增目标")
		return
	}
	log.Printf("[%s] Crawling %s", m.name, target)

	// 使用 Katana 爬取
	if m.useKatana {
		// SPA 分流：只有确认是 SPA（且环境里有浏览器）才付出 headless 的
		// 渲染开销（慢 5-10 倍、每目标约 200MB 内存）。始终用浅拷贝携带
		// per-target 开关与运行期节奏——共享 scanner 上直接改字段会与并发爬取互相污染。
		cp := *m.katanaScanner
		scanner := &cp
		if m.headlessAllowed() && looksLikeSPA(m.ctx, target) && headlessBrowserAvailable() {
			scanner.Headless = true
			log.Printf("[%s] SPA detected, headless crawl: %s", m.name, target)
		}
		m.crawlWithKatana(scanner, asset)
	}
}

// crawlWithKatana 使用Katana爬取
func (m *CrawlerModule) crawlWithKatana(scanner *webscan.KatanaScanner, asset AssetHttp) {
	target := asset.URL
	ctx, cancel := context.WithTimeout(m.ctx, 10*time.Minute)
	defer cancel()

	if scanner.Headless {
		if !headlessToolSem.Acquire(ctx) {
			return
		}
		defer headlessToolSem.Release()
		if scanner.MaxDomainPages <= 0 || scanner.MaxDomainPages > 30 {
			scanner.MaxDomainPages = 30
		}
	}

	release, threads, ok := m.acquireTool(scanner.Concurrency)
	if !ok {
		return
	}
	defer release()
	if threads < katanaMinConcurrency {
		threads = katanaMinConcurrency
	}
	if threads > katanaMaxConcurrency {
		threads = katanaMaxConcurrency
	}
	scanner.Concurrency = threads
	scanner.RateLimit = m.currentRate(scanner.RateLimit)
	scanner.HostRateLimit = scanner.RateLimit / 2
	if scanner.HostRateLimit < 5 {
		scanner.HostRateLimit = 5
	}

	result, err := scanner.Crawl(ctx, target)
	if err != nil {
		// 超时/取消时保留已解析出的部分结果。
		if result == nil || len(result.URLs) == 0 {
			log.Printf("[%s] Katana error for %s: %v", m.name, target, err)
			return
		}
		log.Printf("[%s] Katana error for %s: %v（采用部分结果 %d 条）", m.name, target, err, len(result.URLs))
	}

	if result == nil {
		return
	}

	log.Printf("[%s] Katana found %d URLs for %s", m.name, len(result.URLs), target)

	skipped := 0
	emitted := 0
	for _, url := range result.URLs {
		if m.budgetExhausted() {
			m.Logf("warn", "爬虫总页数预算已用尽，停止截取当前目标")
			break
		}
		// 单目标页数上限：到量即停（站点巡检慢爬的「30 页」口径在这里生效）
		if m.maxPages > 0 && emitted >= m.maxPages {
			break
		}
		// 非 JS 静态资源不进结果；JS 保留，里面的接口/路由需要继续分析。
		if scope.IsStaticAsset(url.URL) || scope.IsNoisyCrawlerURL(url.URL) {
			skipped++
			continue
		}
		// katana 的边界是注册域（-fs rdn），任务目标是子域时会爬出授权范围；
		// 产出侧按任务 scope 再拦一道，不让越界 URL 流向下游模块。
		if !m.allowsURL(url.URL) {
			skipped++
			continue
		}
		urlResult := UrlResult{
			Input:       target,
			Output:      url.URL,
			Source:      "katana",
			Method:      url.Method,
			StatusCode:  url.StatusCode,
			ContentType: url.ContentType,
			Length:      url.Length,
			Tag:         url.Tag,
			Attribute:   url.Attribute,
			Referrer:    url.Source,
		}
		emitted++
		atomic.AddInt64(&m.emittedTotal, 1)

		select {
		case <-m.ctx.Done():
			return
		case m.resultChan <- urlResult:
		}
	}
}

// assetHttpFromTarget 把裸目标字符串转成爬虫入口的 AssetHttp。
// 只接受带 http/https scheme 的 URL；解析失败返回 false 由调用方透传。
func assetHttpFromTarget(raw string) (AssetHttp, bool) {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return AssetHttp{}, false
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return AssetHttp{URL: raw, Host: u.Hostname(), Port: port}, true
}

// DirScanModule 目录扫描模块
// 接收HTTP资产，使用 Spray 执行目录爆破，输出发现的URL
type DirScanModule struct {
	BaseModule
	sprayScanner *webscan.SprayScanner
	resultChan   chan interface{}
	concurrency  int
	wordlist     []string
	// verdicts 按 origin 缓存站点抗扫形态判定（随机路径探针分类 + 是否可扫），
	// 同一 origin 只探测一次并作为 SiteVerdictResult 事件向下游/执行器发一次；
	// 统一 403/401 的站点跳过爆破，改用 webrecon 的 bypass 变体探测。
	soft404Mu      sync.Mutex
	verdicts       map[string]webscan.Soft404Verdict
	verdictEmitted map[string]bool
	// learnedPaths 是字典自学习晋升的热词；执行时写成附加词表文件，
	// 连同基础词表（或 spray 默认字典）一起传给 spray，绝不替代原词表。
	learnedPaths []string
	learnedFile  string
	learnedOnce  sync.Once
	batchMode    bool          // 批量模式
	batchSize    int           // 批量大小
	batchTimeout time.Duration // 批量收集超时
	enableBackup bool          // 扫描备份文件
	enableCommon bool          // 扫描通用文件
	scope        *scope.Scope
	outputCount  int64
}

// SetLearnedPaths 注入学习热词（任务 config 随单下发）。
func (m *DirScanModule) SetLearnedPaths(paths []string) {
	if len(paths) > 0 {
		m.learnedPaths = paths
	}
}

// resolveWordlists 计算本次 spray 使用的词表文件列表，学习热词懒写临时文件。
func (m *DirScanModule) resolveWordlists() []string {
	if len(m.learnedPaths) == 0 {
		return m.wordlist
	}
	m.learnedOnce.Do(func() {
		f, err := os.CreateTemp("", "zre-learned-paths-*.txt")
		if err != nil {
			log.Printf("[DirScan] 学习热词写临时词表失败，本次不追加: %v", err)
			m.learnedPaths = nil
			return
		}
		for _, p := range m.learnedPaths {
			fmt.Fprintln(f, p)
		}
		f.Close()
		m.learnedFile = f.Name()
		// 模块 ctx 随流水线结束而取消，届时清掉临时文件。
		go func(path string) {
			<-m.ctx.Done()
			os.Remove(path)
		}(m.learnedFile)
		log.Printf("[DirScan] 学习热词 %d 条已写入附加词表 %s", len(m.learnedPaths), m.learnedFile)
	})
	if m.learnedFile == "" {
		return m.wordlist
	}
	// 基础词表为空时带上 spray 默认字典：热词是追加，不能变成「只有热词」。
	if len(m.wordlist) == 0 {
		if base := m.sprayScanner.GetDefaultWordlistPath(); base != "" {
			return []string{base, m.learnedFile}
		}
		return []string{m.learnedFile}
	}
	return append(append([]string{}, m.wordlist...), m.learnedFile)
}

// SetRate 收紧 spray 的并发与速率，让它跟随任务级节奏。
// spray 自带 50 并发且默认不限速，不跟着任务走就等于绕过整条限速链。
func (m *DirScanModule) SetRate(ratePerSec, concurrency int) {
	if m.sprayScanner == nil {
		return
	}
	if concurrency > 0 {
		m.concurrency = concurrency
		m.sprayScanner.Concurrency = concurrency
	}
	if ratePerSec > 0 {
		m.sprayScanner.RateLimit = ratePerSec
	}
}

// SetScope 设置任务授权边界。
func (m *DirScanModule) SetScope(s *scope.Scope) { m.scope = s }

func (m *DirScanModule) allowsURL(raw string) bool {
	return m.scope == nil || m.scope.AllowsURL(raw)
}

// dirScanBypassProbePaths 统一 403/401 站点上尝试 bypass 变体的高价值探针路径。
// 只用少量路径控制请求量（webrecon 自身封顶 64 次 bypass 请求），不是爆破字典。
var dirScanBypassProbePaths = []string{"/actuator", "/.git/config", "/swagger-ui.html", "/v2/api-docs"}

// NewDirScanModule 创建目录扫描模块
// classifyOrigin 扫描前判定：对 origin 探测随机路径得出抗扫形态
// （native_404 可扫；soft_200/uniform_403/uniform_auth/错误页整站跳过），
// 结果按 origin 缓存，并把判定作为 SiteVerdictResult 事件透传给下游/执行器。
func (m *DirScanModule) classifyOrigin(ctx context.Context, rawURL string) webscan.Soft404Verdict {
	v := webscan.Soft404Verdict{Class: webscan.ClassUnknown, Scannable: true}
	u, err := neturl.Parse(rawURL)
	if err == nil && u.Host != "" {
		origin := u.Scheme + "://" + u.Host
		m.soft404Mu.Lock()
		if m.verdicts == nil {
			m.verdicts = map[string]webscan.Soft404Verdict{}
		}
		if cached, ok := m.verdicts[origin]; ok {
			m.soft404Mu.Unlock()
			return cached
		}
		m.soft404Mu.Unlock()
		v = webscan.ClassifyOrigin(ctx, origin, nil)
		// 统一 403/401：整站跳过爆破，改用 bypass 变体探测少数高价值路径。
		// 命中（bypass 生效）的路径照常作为 URL 结果产出，不让绕过线索丢失。
		if v.Class == webscan.ClassUniform403 || v.Class == webscan.ClassUniformAuth {
			hits, truncated := webrecon.UnauthSweep(ctx, origin, dirScanBypassProbePaths, nil, true)
			if len(hits) > 0 {
				suffix := ""
				if truncated {
					suffix = "（bypass 预算耗尽）"
				}
				v.Reason = fmt.Sprintf("%s；bypass 探测命中 %d 条%s", v.Reason, len(hits), suffix)
				for _, h := range hits {
					_ = m.emitEvent(UrlResult{
						Input:      origin,
						Output:     strings.TrimRight(origin, "/") + h.Path,
						Source:     "dirscan_bypass",
						Method:     "GET",
						StatusCode: h.Status,
					})
				}
			}
		}
		m.soft404Mu.Lock()
		m.verdicts[origin] = v
		if m.verdictEmitted == nil {
			m.verdictEmitted = map[string]bool{}
		}
		emit := !m.verdictEmitted[origin]
		if emit {
			m.verdictEmitted[origin] = true
		}
		m.soft404Mu.Unlock()
		if !v.Scannable {
			m.Logf("warn", "%s %s，跳过路径扫描", origin, v.Reason)
			log.Printf("[%s] Skip dir scan for %s: class=%s status=%d reason=%s", m.name, origin, v.Class, v.Status, v.Reason)
		} else if v.Class == webscan.ClassNative404 {
			m.Logf("info", "%s %s", origin, v.Reason)
			log.Printf("[%s] Dir scan allowed for %s: native_404（统一404可扫，失败路径由软404基线过滤）", m.name, origin)
		}
		if emit {
			_ = m.emitEvent(SiteVerdictResult{
				Origin:      v.Origin,
				Host:        u.Hostname(),
				Class:       string(v.Class),
				Status:      v.Status,
				Title:       v.Title,
				ContentType: v.ContentType,
				BodyLen:     v.BodyLen,
				Reason:      v.Reason,
				Scannable:   v.Scannable,
				Probes:      v.Probes,
				Owner:       v.Owner,
				Layer:       v.Layer,
				Server:      v.Server,
			})
		}
		return v
	}
	return v
}

// emitEvent 把模块产生的事件发往下游：批量模式直接写 nextModule 输入，
// 流式模式写 resultChan（由结果协程转发）。
func (m *DirScanModule) emitEvent(evt interface{}) bool {
	if m.batchMode {
		if m.nextModule == nil {
			return true
		}
		select {
		case <-m.ctx.Done():
			return false
		case m.nextModule.GetInput() <- evt:
			return true
		}
	}
	select {
	case <-m.ctx.Done():
		return false
	case m.resultChan <- evt:
		return true
	}
}

func NewDirScanModule(ctx context.Context, nextModule ModuleRunner, concurrency int, wordlist []string) *DirScanModule {
	if concurrency <= 0 {
		concurrency = 20
	}

	m := &DirScanModule{
		BaseModule: BaseModule{
			name:       "DirScan",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		sprayScanner: webscan.NewSprayScanner(),
		resultChan:   make(chan interface{}, 500),
		concurrency:  concurrency,
		wordlist:     wordlist,
		batchMode:    true,             // 默认启用批量模式
		batchSize:    50,               // 每批50个URL
		batchTimeout: 30 * time.Second, // 批量收集等待30秒
		enableBackup: false,            // --bak 会把每个路径放大成多种备份变体，信息收集阶段默认关掉
		enableCommon: false,            // --common 同理，先拿到主路径再谈扩展探测
	}

	// 配置 Spray 扫描器
	if m.sprayScanner != nil {
		m.sprayScanner.Concurrency = concurrency
		m.sprayScanner.EnableBackup = m.enableBackup
		m.sprayScanner.EnableCommon = m.enableCommon
		// 设计口径：单目标字典扫描不超过 200 req/s；spray 的 --rate-limit 落地
		m.sprayScanner.RateLimit = 200
	}

	return m
}

// SetBatchMode 设置批量模式
func (m *DirScanModule) SetBatchMode(enabled bool, batchSize int) {
	m.batchMode = enabled
	if batchSize > 0 {
		m.batchSize = batchSize
	}
}

// SetScanOptions 设置扫描选项
func (m *DirScanModule) SetScanOptions(enableBackup, enableCommon bool) {
	m.enableBackup = enableBackup
	m.enableCommon = enableCommon
	if m.sprayScanner != nil {
		m.sprayScanner.EnableBackup = enableBackup
		m.sprayScanner.EnableCommon = enableCommon
	}
}

// ModuleRun 运行模块
func (m *DirScanModule) ModuleRun() error {
	// 检查 Spray 是否可用；不可用则透传，否则下游（结果收集器）永远收不到数据
	if m.sprayScanner == nil || !m.sprayScanner.IsAvailable() {
		m.Logf("warn", "Spray 不可用，目录扫描已跳过")
		log.Printf("[%s] Spray not available, passing through", m.name)
		return m.RunPassThrough()
	}

	// 报告模块开始
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()
	// 0 产出不能静默 running：spray 可用但全部请求失败/未命中时也要留事件。
	defer func() {
		if atomic.LoadInt64(&m.outputCount) == 0 {
			m.Logf("warn", "目录扫描 0 产出（spray 可用但未命中或请求失败）")
		}
	}()

	log.Printf("[%s] Using Spray for directory scanning (batch=%v)", m.name, m.batchMode)

	// 如果启用批量模式，使用批量处理
	if m.batchMode {
		return m.runBatchMode()
	}

	// 否则使用流式处理
	return m.runStreamMode()
}

// runBatchMode 批量模式：收集所有URL后批量调用Spray
func (m *DirScanModule) runBatchMode() error {
	var nextModuleRun sync.WaitGroup

	// 启动下一个模块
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

	// 收集所有URL
	var urlsToScan []string
	urlSet := make(map[string]bool)

	log.Printf("[%s] Collecting URLs for batch directory scanning...", m.name)

	// 收集阶段
	for {
		select {
		case <-m.ctx.Done():
			log.Printf("[%s] Context cancelled during collection", m.name)
			if m.nextModule != nil {
				m.nextModule.CloseInput()
			}
			nextModuleRun.Wait()
			return nil

		case data, ok := <-m.input:
			if !ok {
				log.Printf("[%s] Input closed, collected %d URLs to scan", m.name, len(urlsToScan))
				goto processBatch
			}

			// 报告进度
			m.ReportProgress(1, 0)

			// 处理 AssetHttp 类型
			asset, ok := data.(AssetHttp)
			if !ok {
				// 非预期类型，直接传递给下一个模块
				if m.nextModule != nil {
					select {
					case <-m.ctx.Done():
					case m.nextModule.GetInput() <- data:
					}
				}
				continue
			}

			// 先传递 AssetHttp 结果
			if m.nextModule != nil {
				select {
				case <-m.ctx.Done():
				case m.nextModule.GetInput() <- asset:
				}
			}

			// 收集有效的HTTP URL
			if asset.URL != "" && m.allowsURL(asset.URL) && !urlSet[asset.URL] {
				urlSet[asset.URL] = true
				urlsToScan = append(urlsToScan, asset.URL)
			}
		}
	}

processBatch:
	if len(urlsToScan) == 0 {
		log.Printf("[%s] No URLs to scan", m.name)
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
		nextModuleRun.Wait()
		return nil
	}

	// 批量扫描：先按 origin 做抗扫形态判定——软404/统一403/401/错误页整站剔除，
	// 原生404（可扫）保留；判定同时作为 SiteVerdictResult 发往下游/执行器。
	filtered := urlsToScan[:0]
	for _, u := range urlsToScan {
		if m.classifyOrigin(m.ctx, u).SkipDirScan() {
			continue
		}
		filtered = append(filtered, u)
	}
	urlsToScan = filtered
	if len(urlsToScan) == 0 {
		log.Printf("[%s] All origins classified unscannable, dir scan skipped", m.name)
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
		nextModuleRun.Wait()
		return nil
	}

	log.Printf("[%s] Starting batch directory scan for %d URLs with Spray", m.name, len(urlsToScan))

	ctx, cancel := context.WithTimeout(m.ctx, 60*time.Minute)
	defer cancel()

	scanner := *m.sprayScanner
	release, threads, ok := m.acquireTool(scanner.Concurrency)
	if !ok {
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
		nextModuleRun.Wait()
		return nil
	}
	defer release()
	scanner.Concurrency = threads
	scanner.RateLimit = m.currentRate(scanner.RateLimit)
	result, err := scanner.ScanBatchWithWordlist(ctx, urlsToScan, m.resolveWordlists())
	if err != nil {
		log.Printf("[%s] Spray batch scan error: %v", m.name, err)
	}

	if result != nil {
		entries := webscan.FilterSoft404Entries(ctx, result.Results, nil)
		log.Printf("[%s] Spray found %d results (%d after soft-404 filter)", m.name, len(result.Results), len(entries))

		for _, entry := range entries {
			// 输出有效的结果（排除根路径和无效状态码）
			// 保留: 2xx(成功), 3xx(重定向), 401(未授权), 403(禁止)
			validStatus := (entry.StatusCode >= 200 && entry.StatusCode < 400) ||
				entry.StatusCode == 401 || entry.StatusCode == 403

			// 跳过根路径（只有域名没有具体路径）
			isRootPath := entry.Path == "" || entry.Path == "/"

			if validStatus && !isRootPath {
				urlResult := UrlResult{
					Input:       entry.Host,
					Output:      entry.URL,
					Source:      "dirscan",
					Method:      "GET",
					StatusCode:  entry.StatusCode,
					ContentType: entry.ContentType,
					Length:      entry.BodyLength,
				}

				// 报告输出
				m.ReportOutput(1)

				if m.nextModule != nil {
					select {
					case <-m.ctx.Done():
						goto cleanup
					case m.nextModule.GetInput() <- urlResult:
					}
				}
			}
		}
	}

cleanup:
	if m.nextModule != nil {
		m.nextModule.CloseInput()
	}
	nextModuleRun.Wait()
	return nil
}

// runStreamMode 流式模式：逐个URL扫描
func (m *DirScanModule) runStreamMode() error {
	var allWg sync.WaitGroup
	var resultWg sync.WaitGroup
	var nextModuleRun sync.WaitGroup

	// 并发控制：运行中可调；无运行旋钮时退回任务初始并发。
	sem := m.workSemaphore(m.concurrency)

	// 启动下一个模块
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

	// 结果处理协程
	resultWg.Add(1)
	go func() {
		defer resultWg.Done()
		for result := range m.resultChan {
			// 报告输出：站点判定是透传元数据，不计入目录扫描产出
			if _, isVerdict := result.(SiteVerdictResult); !isVerdict {
				m.ReportOutput(1)
				atomic.AddInt64(&m.outputCount, 1)
			}

			if m.nextModule != nil {
				select {
				case <-m.ctx.Done():
					return
				case m.nextModule.GetInput() <- result:
				}
			}
		}
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	// 处理输入
	for {
		select {
		case <-m.ctx.Done():
			allWg.Wait()
			close(m.resultChan)
			resultWg.Wait()
			nextModuleRun.Wait()
			return nil

		case data, ok := <-m.input:
			if !ok {
				allWg.Wait()
				close(m.resultChan)
				resultWg.Wait()
				log.Printf("[%s] Input closed, waiting for next module", m.name)
				nextModuleRun.Wait()
				return nil
			}

			// 报告进度
			m.ReportProgress(1, 0)

			// 处理 AssetHttp 类型
			asset, ok := data.(AssetHttp)
			if !ok {
				m.resultChan <- data
				continue
			}

			// 先将 AssetHttp 传递给下一个模块
			m.resultChan <- asset

			if asset.URL == "" {
				continue
			}

			allWg.Add(1)
			go func(a AssetHttp) {
				defer allWg.Done()
				if !sem.Acquire(m.ctx) {
					return
				}
				defer sem.Release()
				m.scanWithSpray(a)
			}(asset)
		}
	}
}

// scanWithSpray 使用 Spray 扫描单个目标
func (m *DirScanModule) scanWithSpray(asset AssetHttp) {
	if !m.allowsURL(asset.URL) {
		return
	}
	target := asset.URL

	// 扫前判定：软404/统一403/401/错误页整站跳过；原生404可扫，失败路径由
	// 软 404 基线过滤兜底。判定结果按 origin 缓存并透传给执行器落库。
	if m.classifyOrigin(m.ctx, target).SkipDirScan() {
		return
	}

	log.Printf("[%s] Scanning with Spray: %s", m.name, target)

	ctx, cancel := context.WithTimeout(m.ctx, 15*time.Minute)
	defer cancel()

	scanner := *m.sprayScanner
	release, threads, ok := m.acquireTool(scanner.Concurrency)
	if !ok {
		return
	}
	defer release()
	scanner.Concurrency = threads
	scanner.RateLimit = m.currentRate(scanner.RateLimit)
	result, err := scanner.ScanWithWordlist(ctx, target, m.resolveWordlists())
	if err != nil {
		log.Printf("[%s] Spray error for %s: %v", m.name, target, err)
		return
	}

	if result == nil {
		return
	}

	entries := webscan.FilterSoft404(m.ctx, target, result.Results, nil)
	log.Printf("[%s] Spray found %d paths for %s (%d after soft-404 filter)", m.name, len(result.Results), target, len(entries))

	for _, entry := range entries {
		// 输出有效的结果（排除根路径和无效状态码）
		validStatus := (entry.StatusCode >= 200 && entry.StatusCode < 400) ||
			entry.StatusCode == 401 || entry.StatusCode == 403
		isRootPath := entry.Path == "" || entry.Path == "/"

		if validStatus && !isRootPath {
			urlResult := UrlResult{
				Input:       target,
				Output:      entry.URL,
				Source:      "dirscan",
				Method:      "GET",
				StatusCode:  entry.StatusCode,
				ContentType: entry.ContentType,
				Length:      entry.BodyLength,
			}

			select {
			case <-m.ctx.Done():
				return
			case m.resultChan <- urlResult:
			}
		}
	}
}
