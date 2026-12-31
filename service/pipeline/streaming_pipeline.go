package pipeline

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/infrafp"
	reconpipeline "github.com/c1ayooo/4zreark/internal/recon/pipeline"
	"github.com/c1ayooo/4zreark/internal/recon/vhostdedup"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/scanner/scope"
)

// PipelineConfig 流水线配置
type PipelineConfig struct {
	// ModuleLogSink 模块运行明细出口（executor 装配时注入，落 task_logs 供任务日志页展示）
	ModuleLogSink func(module, level, message string)
	// 子域名扫描
	SubdomainScan          bool `json:"subdomain_scan"`
	SubdomainMaxEnumTime   int  `json:"subdomain_max_enum_time"` // 分钟
	SubdomainResolveIP     bool `json:"subdomain_resolve_ip"`
	SubdomainCheckTakeover bool `json:"subdomain_check_takeover"`
	SubdomainHTTPProbe     bool `json:"subdomain_http_probe"` // 是否对子域名进行 HTTP 探测获取标题、状态码等
	// SubdomainWordlist 任务级子域字典；为空时用内置词表。
	SubdomainWordlist []string `json:"subdomain_wordlist,omitempty"`

	// 子域名枚举的第三方测绘引擎（fofa/hunter/quake/zoomeye/shodan/securitytrails）。
	// SubdomainEnableAPI 仅在存在已配置引擎时置 true；SubdomainEngineKeys 是任务级
	// key，缺失的引擎由 activeScanner 的 KeyResolver 回落到 sources 表/全局配置。
	SubdomainEnableAPI  bool              `json:"subdomain_enable_api,omitempty"`
	SubdomainAPISources []string          `json:"subdomain_api_sources,omitempty"`
	SubdomainEngineKeys map[string]string `json:"subdomain_engine_keys,omitempty"`
	// SubdomainEngineQueryMax 单任务内每引擎查询上限（0=默认）；
	// master 按当日引擎余额收紧后随任务下发。
	SubdomainEngineQueryMax int `json:"subdomain_engine_query_max,omitempty"`

	// 端口扫描
	PortScan     bool   `json:"port_scan"`
	PortScanMode string `json:"port_scan_mode"` // quick, full, top1000, custom
	PortRange    string `json:"port_range"`     // 自定义端口范围
	SkipCDN      bool   `json:"skip_cdn"`       // 是否跳过 CDN

	// 指纹识别
	Fingerprint bool `json:"fingerprint"`

	// 漏洞扫描
	VulnScan bool `json:"vuln_scan"`
	// VulnDenyTemplateIDs 是 nuclei 误报黑名单（template-id），
	// master 创建任务时从平台设置盖章到 task.Config，这里随任务进来。
	VulnDenyTemplateIDs []string `json:"vuln_deny_template_ids,omitempty"`

	// GogoPOC 控制端口扫描是否把 gogo 内置 poc 命中写成漏洞结果。
	// 默认 false：信息收集任务不应通过端口模块旁路产出漏洞条目。
	GogoPOC bool `json:"gogo_poc"`

	// WeakCred 弱口令验证（SSH/MySQL/Redis，吃端口扫描产出的服务端口）。
	// 硬规则 4 危险能力默认关：仅 scan_types 显式勾选 weak_pwd/bruteforce
	// 的任务启用；「信息收集」预设与 DefaultPipelineConfig 均不含它。
	WeakCred bool `json:"weak_cred"`
	// WeakUserDict/WeakPassDict 任务物化的凭据词表（master 派单前从字典库
	// 展开随任务下发，worker 无库只消费下发内容）；为空时回落全局默认小字典。
	WeakUserDict []string `json:"weak_user_dict,omitempty"`
	WeakPassDict []string `json:"weak_pass_dict,omitempty"`

	// HTTPProbeScan 启用独立探活模块（S2）。与 SubdomainHTTPProbe 不同：
	// 前者是链上独立入口，专门吃上一阶段落库的域名/URL；后者是子域枚举内嵌富化。
	HTTPProbeScan bool `json:"http_probe_scan"`

	// 爬虫
	WebCrawler bool `json:"web_crawler"`
	// 爬取深度与单目标结果上限；0 = 用模块默认（深度 3、不限页）。
	MaxDepth int `json:"max_depth,omitempty"`
	MaxPages int `json:"max_pages,omitempty"`

	// 目录扫描
	DirScan bool `json:"dir_scan"`
	// DirWordlist 目录字典文件路径（spray -d）；为空时用 spray 默认字典。
	DirWordlist []string `json:"dir_wordlist,omitempty"`

	// 字典自学习热词（派单时从 dict_learning 物化，随任务下发）。
	// 只做追加：子域热词拼在内置/任务级词表之后，路径热词写成附加词表文件
	// 连同 spray 默认字典一起下发，绝不替代原词表。
	LearnedSubdomainWords []string `json:"learned_subdomain_words,omitempty"`
	LearnedPaths          []string `json:"learned_paths,omitempty"`

	// 敏感信息检测
	SensitiveScan bool `json:"sensitive_scan"`
	// FileLeak 备份/敏感文件泄露检测（强特征 + 软 404 基线，路径固定预算小）。
	FileLeak bool `json:"file_leak"`
	// Vhost 虚拟主机绑定发现（主动探测，默认关，scan_types 显式开）。
	Vhost bool `json:"vhost"`

	// WIH 接口候选探测：从页面/JS 词法提取接口候选，同源受控探测后落档
	ApiProbe bool `json:"api_probe"`

	// JS 产物审计：爬虫拿到的 JS 下载落盘后，用进程内规则检测器查密钥泄露。
	JsAudit bool `json:"js_audit"`

	// 节奏控制：除漏洞扫描外，所有会主动发请求的模块都受这两个参数约束。
	// 默认值刻意保守，宁可慢，也不要因为高频请求把出口 IP 打进黑名单。
	RatePerSec    int `json:"rate_per_sec"`    // 每秒请求上限；0=用默认 10
	TargetDelayMs int `json:"target_delay_ms"` // 单目标之间的间隔毫秒；0=用默认 300

	// FixedModuleConcurrency 任务配置的「并发」（models.TaskConfig.Threads）
	// 直接映射到这里：>0 时覆盖各模块并发的速率推导值（用户显式设置优先），
	// 0 走 moduleConcurrency 的 rate/divisor 推导。仅约束模块内工作协程数，
	// 不触碰两层防护性外层并行度（端口主机间 hostSem、子域域名级并发——
	// 它们防的是多目标速率乘法放大，与「干活的线程数」不是一个量纲）；
	// rate 令牌桶仍照常限 QPS，并发槽拉大不会放大对目标的实际请求速率。
	FixedModuleConcurrency int `json:"fixed_module_concurrency,omitempty"`

	// Throttle 运行期共享旋钮；不进 JSON、不随派单物化，由执行器在本地/节点各自维护。
	Throttle *RuntimeThrottle `json:"-"`
	// NodeProfile 是平台按执行节点资源推导的力度基线；由执行器在 prepare 阶段注入，
	// 不随任务 JSON 物化（任务侧以 TaskConfig.NodeProfile 下发）。
	NodeProfile *models.ScanProfile `json:"-"`

	// UASeed 是 UA 会话的站点级种子。由 master 按项目派生后随任务下发，
	// worker 不持库也能复现同一站点在跨阶段/跨任务使用同一 UA。
	UASeed string `json:"ua_seed,omitempty"`

	// PortBackend 选择端口发现后端：gogo（默认）/native（强制纯 Go）。
	// naabu 已移除；gogo 缺失时 port_module 自动回退纯 Go TCP。
	PortBackend string `json:"port_backend,omitempty"`

	// MaxPortsPerHost 单站开放端口阈值；0 表示不做二次复核。
	MaxPortsPerHost int `json:"max_ports_per_host,omitempty"`

	// 项目级爬虫预算：防止「100 页 × N 站」无限膨胀。
	// CrawlTotalPages=0 表示不限制总页数；CrawlDeadlineMinutes=0 表示不设时间上限。
	CrawlTotalPages      int `json:"crawl_total_pages,omitempty"`
	CrawlDeadlineMinutes int `json:"crawl_deadline_minutes,omitempty"`
}

// rate 返回生效的每秒请求上限。默认 10：目标面大的项目（集团子公司批量
// 展开）下 20/s 的默认值偏激进，容易被 WAF 计入限流；要快在任务里显式调。
func (c *PipelineConfig) rate() int {
	if c != nil && c.Throttle != nil {
		return c.Throttle.Rate()
	}
	if c != nil && c.RatePerSec > 0 {
		return c.RatePerSec
	}
	return 10
}

// Rate 是对外暴露的生效速率，用于日志与任务详情展示。
func (c *PipelineConfig) Rate() int { return c.rate() }

// targetDelay 返回生效的单目标间隔。
func (c *PipelineConfig) targetDelay() time.Duration {
	if c != nil && c.Throttle != nil {
		return c.Throttle.TargetDelay()
	}
	ms := 200
	if c != nil && c.TargetDelayMs > 0 {
		ms = c.TargetDelayMs
	}
	return time.Duration(ms) * time.Millisecond
}

// moduleConcurrency 按速率推导模块并发：每秒 N 个请求，并发不超过 N/divisor，最小 1。
// 任务配置了「并发」（FixedModuleConcurrency）时直接覆盖推导值——用户在
// 页面显式设置的线程数优先，不随除数缩放。
func (c *PipelineConfig) moduleConcurrency(divisor int) int {
	if c != nil && c.Throttle != nil {
		return c.Throttle.ModuleConcurrency(divisor)
	}
	if c != nil && c.FixedModuleConcurrency > 0 {
		return c.FixedModuleConcurrency
	}
	if divisor <= 0 {
		divisor = 4
	}
	n := c.rate() / divisor
	if n < 1 {
		n = 1
	}
	return n
}

func (c *PipelineConfig) moduleSemaphore(name string, divisor int) *DynamicSemaphore {
	if c == nil || c.Throttle == nil {
		return nil
	}
	return c.Throttle.ModuleSemaphore(name, divisor)
}

func (c *PipelineConfig) hostSemaphore() *DynamicSemaphore {
	if c == nil || c.Throttle == nil {
		return nil
	}
	return c.Throttle.HostSemaphore()
}

func (c *PipelineConfig) fingerprintSemaphore() *DynamicSemaphore {
	if c == nil || c.Throttle == nil {
		return nil
	}
	return c.Throttle.FingerprintSemaphore()
}

// DefaultPipelineConfig 默认流水线配置
func DefaultPipelineConfig() *PipelineConfig {
	return &PipelineConfig{
		SubdomainScan:          true,
		SubdomainMaxEnumTime:   10,
		SubdomainResolveIP:     true,
		SubdomainCheckTakeover: false,
		PortScan:               true,
		PortScanMode:           "quick",
		PortRange:              "1-1000",
		SkipCDN:                true,
		Fingerprint:            true,
		VulnScan:               false,
		GogoPOC:                false,
		WeakCred:               false, // 弱口令验证：默认关（硬规则 4）
		WebCrawler:             false,
		DirScan:                false,
		SensitiveScan:          false,
		RatePerSec:             10,
		TargetDelayMs:          300,
	}
}

// StreamingPipeline 流式扫描流水线
type StreamingPipeline struct {
	ctx        context.Context
	cancel     context.CancelFunc
	config     *PipelineConfig
	task       *models.Task
	scope      *scope.Scope
	resultChan chan interface{} // 最终结果通道

	// 模块
	subdomainModule   *SubdomainScanModule
	securityModule    *DomainVerifyModule
	portPrepModule    *PortScanPreparationModule
	portScanModule    *PortScanModule
	fingerprintModule *FingerprintModule
	vulnScanModule    *VulnScanModule
	crawlerModule     *CrawlerModule
	jsAuditModule     *JSAuditModule
	dirScanModule     *DirScanModule
	sensitiveModule   *SensitiveModule
	fileLeakModule    *FileLeakModule
	vhostModule       *VhostModule
	weakCredModule    *WeakCredModule
	wihModule         *WihProbeModule
	httpProbeModule   *HttpProbeModule
	screenshotHook    *ScreenshotHookModule
	siteDenoiseModule *SiteDenoiseModule

	// 进度追踪
	progressTracker *ProgressTracker

	// 状态
	running bool
	started bool
	mu      sync.Mutex
}

// NewStreamingPipeline 创建新的扫描流水线
func NewStreamingPipeline(ctx context.Context, task *models.Task, config *PipelineConfig) *StreamingPipeline {
	if config == nil {
		config = DefaultPipelineConfig()
	}

	pipeCtx, cancel := context.WithCancel(ctx)

	return &StreamingPipeline{
		ctx:             pipeCtx,
		cancel:          cancel,
		config:          config,
		task:            task,
		scope:           scope.New(task.Targets),
		resultChan:      make(chan interface{}, 1000),
		progressTracker: nil, // 默认无进度追踪，需要通过 SetProgressCallback 设置
	}
}

// NewStreamingPipelineWithProgress 创建带进度追踪的扫描流水线
func NewStreamingPipelineWithProgress(ctx context.Context, task *models.Task, config *PipelineConfig, totalTargets int, callback ProgressCallback) *StreamingPipeline {
	p := NewStreamingPipeline(ctx, task, config)
	p.progressTracker = NewProgressTracker(totalTargets, callback)
	// 注意：wireModuleLogSink 不能在这里调——模块链要到 Start() 里的
	// buildModuleChain 才实例化，构造期全是 nil。已移到 buildModuleChain 之后。

	// 根据配置设置启用的模块权重
	enabledModules := p.getEnabledModules()
	p.progressTracker.SetModuleWeights(enabledModules)

	return p
}

// wireModuleLogSink 把运行明细出口接到已构造的模块上（executor 注入 ModuleLogSink）。
// 链上每个会写 Logf 的模块都要在这里列出来：漏一个，那个模块的运行明细就静默丢弃
// （HTTPProbe / JSAudit / FileLeak / Vhost / WIH 此前就漏着）。
func (p *StreamingPipeline) wireModuleLogSink() {
	if p.config == nil || p.config.ModuleLogSink == nil {
		return
	}
	sinkFor := func(name string) func(module, level, message string) {
		return func(module, level, message string) {
			p.config.ModuleLogSink(name, level, message)
		}
	}
	if p.subdomainModule != nil {
		p.subdomainModule.SetLogSink(sinkFor("SubdomainScan"))
	}
	if p.securityModule != nil {
		p.securityModule.SetLogSink(sinkFor("DomainVerify"))
	}
	if p.portPrepModule != nil {
		p.portPrepModule.SetLogSink(sinkFor("PortPreparation"))
	}
	if p.portScanModule != nil {
		p.portScanModule.SetLogSink(sinkFor("PortScan"))
	}
	if p.fingerprintModule != nil {
		p.fingerprintModule.SetLogSink(sinkFor("Fingerprint"))
	}
	if p.httpProbeModule != nil {
		p.httpProbeModule.SetLogSink(sinkFor("HTTPProbe"))
	}
	if p.crawlerModule != nil {
		p.crawlerModule.SetLogSink(sinkFor("Crawler"))
	}
	if p.jsAuditModule != nil {
		p.jsAuditModule.SetLogSink(sinkFor("JSAudit"))
	}
	if p.dirScanModule != nil {
		p.dirScanModule.SetLogSink(sinkFor("DirScan"))
	}
	if p.sensitiveModule != nil {
		p.sensitiveModule.SetLogSink(sinkFor("Sensitive"))
	}
	if p.fileLeakModule != nil {
		p.fileLeakModule.SetLogSink(sinkFor("FileLeak"))
	}
	if p.weakCredModule != nil {
		p.weakCredModule.SetLogSink(sinkFor("WeakCred"))
	}
	if p.vulnScanModule != nil {
		p.vulnScanModule.SetLogSink(sinkFor("VulnScan"))
	}
	if p.vhostModule != nil {
		p.vhostModule.SetLogSink(sinkFor("Vhost"))
	}
	if p.wihModule != nil {
		p.wihModule.SetLogSink(sinkFor("WihProbe"))
	}
	if p.screenshotHook != nil {
		p.screenshotHook.SetLogSink(sinkFor("ScreenshotHook"))
	}
	if p.siteDenoiseModule != nil {
		p.siteDenoiseModule.SetLogSink(sinkFor("SiteDenoise"))
	}
}

// SetProgressCallback 设置进度回调
func (p *StreamingPipeline) SetProgressCallback(totalTargets int, callback ProgressCallback) {
	p.progressTracker = NewProgressTracker(totalTargets, callback)
	enabledModules := p.getEnabledModules()
	p.progressTracker.SetModuleWeights(enabledModules)
}

// getEnabledModules 获取启用的模块列表
func (p *StreamingPipeline) getEnabledModules() []string {
	var modules []string
	if p.config.SubdomainScan {
		modules = append(modules, "SubdomainScan", "DomainVerify")
	}
	if p.config.PortScan {
		if p.config.SkipCDN {
			modules = append(modules, "PortPreparation")
		}
		modules = append(modules, "PortScan")
	}
	if p.config.Fingerprint {
		modules = append(modules, "Fingerprint")
	}
	if p.config.WeakCred {
		modules = append(modules, "WeakCred")
	}
	if p.config.VulnScan {
		modules = append(modules, "VulnScan")
	}
	if p.config.WebCrawler {
		modules = append(modules, "Crawler")
	}
	if p.config.DirScan {
		modules = append(modules, "DirScan")
	}
	if p.config.SensitiveScan {
		modules = append(modules, "Sensitive")
	}
	if p.config.ApiProbe {
		modules = append(modules, "WihProbe")
	}
	return modules
}

// GetProgressTracker 获取进度追踪器
func (p *StreamingPipeline) GetProgressTracker() *ProgressTracker {
	return p.progressTracker
}

// GetProgress 获取当前进度 (0-100)
func (p *StreamingPipeline) GetProgress() int {
	if p.progressTracker == nil {
		return 0
	}
	return p.progressTracker.GetOverallProgress()
}

// GetProgressReport 获取详细进度报告
func (p *StreamingPipeline) GetProgressReport() *ProgressReport {
	if p.progressTracker == nil {
		return nil
	}
	return p.progressTracker.GetReport()
}

// Start 启动流水线
func (p *StreamingPipeline) Start(targets []string) error {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return fmt.Errorf("pipeline already running")
	}
	if p.started {
		// resultChan 在首轮结束时已关闭，复用实例会向已关闭通道写入。
		p.mu.Unlock()
		return fmt.Errorf("pipeline 已启动过，请为新任务创建实例")
	}
	p.running = true
	p.mu.Unlock()

	log.Printf("[Pipeline] Starting with %d targets, config: %+v", len(targets), p.config)

	// 构建模块链
	if err := p.buildModuleChain(); err != nil {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
		return fmt.Errorf("failed to build module chain: %v", err)
	}

	// 运行明细出口必须等模块链构建完成再接：模块在 buildModuleChain 里
	// 才实例化，构造期调用 wireModuleLogSink 全部落在 nil 上，一条都接不到
	//（task_logs 里模块明细恒缺就是这个原因）。
	p.wireModuleLogSink()

	// 获取入口模块
	entryModule := p.getEntryModule()
	if entryModule == nil {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
		return fmt.Errorf("no entry module available")
	}

	// 只有真正要起 goroutine 时才标记为已启动，避免配置错误导致实例被误判不可复用。
	p.mu.Lock()
	p.started = true
	p.mu.Unlock()

	// 子域模块的进度分母：目标总数在注入前已知，模块启动即持有，
	// 避免 total=0 的流式软进度误导任务页。
	if p.subdomainModule != nil {
		p.subdomainModule.expectedTotal = len(targets)
	}

	// 启动流水线处理。
	// resultChan 由 ResultCollectorModule 退出时关闭（全链唯一的发送方），
	// 不在这里关：链上模块的收尾顺序若有一点缝隙（如下游模块未等收拢），
	// 收集器带着尾部缓冲转发时就会 send on closed channel 直接崩掉进程。
	go func() {
		defer func() {
			p.mu.Lock()
			p.running = false
			p.mu.Unlock()
		}()

		// 启动入口模块（模块会自动链式启动下一个模块）
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := entryModule.ModuleRun(); err != nil {
				// 入口模块自身的失败在 Start 这一层浮出（链上其余模块的失败由
				// 各上游的 reportNextFailure 标记）。
				if p.progressTracker != nil {
					p.progressTracker.FailModule(entryModule.GetName(), err.Error())
				}
				log.Printf("[Pipeline] Entry module error: %v", err)
			}
		}()

		// 注入目标到入口模块
		for _, target := range targets {
			select {
			case <-p.ctx.Done():
				log.Printf("[Pipeline] Context cancelled, stopping target injection")
				entryModule.CloseInput()
				wg.Wait()
				return
			case entryModule.GetInput() <- target:
				log.Printf("[Pipeline] Injected target: %s", target)
			}
		}

		// 关闭入口模块输入
		entryModule.CloseInput()
		log.Printf("[Pipeline] All targets injected, waiting for completion")

		// 等待所有模块完成
		wg.Wait()
		log.Printf("[Pipeline] All modules completed")
	}()

	return nil
}

// buildModuleChain 构建模块链
// 链式结构: SubdomainScan -> SubdomainSecurity -> PortScanPreparation -> PortScan -> Fingerprint -> VulnScan -> Crawler -> DirScan -> Sensitive -> ResultCollector
func (p *StreamingPipeline) buildModuleChain() error {
	var lastModule ModuleRunner

	// 从后向前构建模块链

	// 结果收集模块（最后一个模块）
	resultCollector := NewResultCollectorModule(p.ctx, p.resultChan)
	resultCollector.SetInput(make(chan interface{}, 500))
	lastModule = resultCollector

	// 敏感信息检测模块
	if p.config.SensitiveScan {
		p.sensitiveModule = NewSensitiveModule(p.ctx, lastModule, p.config.moduleConcurrency(8))
		p.sensitiveModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("Sensitive", 8))
		p.sensitiveModule.SetScope(p.scope)
		p.sensitiveModule.SetInput(make(chan interface{}, 500))
		p.sensitiveModule.SetProgressTracker(p.progressTracker)
		lastModule = p.sensitiveModule
	}

	// 文件泄露检测模块：与敏感信息同层，消费 HTTP 资产做专项探测。
	if p.config.FileLeak {
		p.fileLeakModule = NewFileLeakModule(p.ctx, lastModule, p.config.moduleConcurrency(4))
		p.fileLeakModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("FileLeak", 4))
		p.fileLeakModule.SetScope(p.scope)
		p.fileLeakModule.SetInput(make(chan interface{}, 500))
		p.fileLeakModule.SetProgressTracker(p.progressTracker)
		lastModule = p.fileLeakModule
	}

	// 目录扫描模块
	if p.config.DirScan {
		p.dirScanModule = NewDirScanModule(p.ctx, lastModule, p.config.moduleConcurrency(4), p.config.DirWordlist)
		p.dirScanModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("DirScan", 4))
		p.dirScanModule.SetLearnedPaths(p.config.LearnedPaths)
		p.dirScanModule.SetRate(p.config.rate(), p.config.moduleConcurrency(4))
		p.dirScanModule.SetScope(p.scope)
		p.dirScanModule.SetInput(make(chan interface{}, 500))
		p.dirScanModule.SetProgressTracker(p.progressTracker)
		lastModule = p.dirScanModule
	}

	// WIH 接口候选探测模块：链位置在目录扫描与爬虫之间——爬虫发现的
	// 页面/JS URL 顺路完成接口面刻画，结论随链流到收集器。
	// out 直接指向下游输入；nextModule 仅用于链式拉起下游 ModuleRun。
	if p.config.ApiProbe {
		wihCfg := DefaultWihConfig()
		// 链上游有 JS 审计（同一次下载已在它那边完成）时，JS 正文的接口
		// 候选走 JSEndpoints 事件送达，瀑布展开关闭，同一文件不抓第二遍。
		// JS 审计降级（worker 无签名密钥透传）时接口面只剩 HTML 候选，
		// 属可接受的降级；不为此在两模块间做运行期协商。
		wihCfg.FetchChunks = !p.config.JsAudit
		p.wihModule = NewWihProbeModule(p.ctx, make(chan interface{}, 500), lastModule.GetInput(), wihCfg)
		p.wihModule.SetProgressTracker(p.progressTracker)
		p.wihModule.nextModule = lastModule
		lastModule = p.wihModule
	}

	// JS 产物审计：接在爬虫下游，爬虫产出的 JS URL 直接落盘做密钥检查。
	// 放在接口探测之前——密钥是静态内容，不必等接口面刻画完再动手。
	// 检测后端是进程内规则引擎（githubleak 检测器），不依赖外部工具。
	if p.config.JsAudit {
		p.jsAuditModule = NewJSAuditModule(p.ctx, lastModule, p.config.moduleConcurrency(4))
		p.jsAuditModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("JSAudit", 4))
		if p.config.ApiProbe {
			// 下游 WIH 在等候选：JS 正文词法提取的接口候选随事件送达
			p.jsAuditModule.SetEmitEndpointCandidates(true)
		}
		p.jsAuditModule.SetScope(p.scope)
		p.jsAuditModule.SetInput(make(chan interface{}, 500))
		p.jsAuditModule.SetProgressTracker(p.progressTracker)
		lastModule = p.jsAuditModule
	}

	// 爬虫模块
	if p.config.WebCrawler {
		p.crawlerModule = NewCrawlerModule(p.ctx, lastModule, p.config.moduleConcurrency(8), true) // 默认使用Katana
		p.crawlerModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("Crawler", 8))
		// 流式模式：拿到一个可爬 URL 就开爬，结果边产出边落库
		// 每主机速率默认取全局一半（SetRatePerHost 内钳制），保护单业务站
		p.crawlerModule.SetRatePerHost(p.config.rate(), 0, p.config.moduleConcurrency(8))
		// 深度/页数上限此前从未接线，任务配置的值一直是摆设
		if p.config.MaxDepth > 0 {
			p.crawlerModule.SetCrawlDepth(p.config.MaxDepth)
		}
		if p.config.MaxPages > 0 {
			p.crawlerModule.SetMaxPages(p.config.MaxPages)
			// 任务给了页数口径就同时落到 katana 引擎层（-mdp），
			// 让工具自身少发请求，而不是爬完再截产出
			if p.crawlerModule.katanaScanner != nil {
				p.crawlerModule.katanaScanner.MaxDomainPages = p.config.MaxPages
			}
		}
		if p.config.CrawlTotalPages > 0 || p.config.CrawlDeadlineMinutes > 0 {
			var deadline time.Time
			if p.config.CrawlDeadlineMinutes > 0 {
				deadline = time.Now().Add(time.Duration(p.config.CrawlDeadlineMinutes) * time.Minute)
			}
			p.crawlerModule.SetCrawlBudget(p.config.CrawlTotalPages, deadline)
		}
		p.crawlerModule.SetScope(p.scope)
		p.crawlerModule.SetUASeed(p.config.UASeed)
		p.crawlerModule.SetInput(make(chan interface{}, 500))
		p.crawlerModule.SetProgressTracker(p.progressTracker)
		lastModule = p.crawlerModule
	}

	// 漏洞扫描模块
	if p.config.VulnScan {
		// 并发走 moduleConcurrency 统一口径（任务「并发」配置可覆盖），此前硬编码 4。
		p.vulnScanModule = NewVulnScanModule(p.ctx, lastModule, p.config.moduleConcurrency(4))
		p.vulnScanModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("VulnScan", 4))
		p.vulnScanModule.SetDenyTemplateIDs(p.config.VulnDenyTemplateIDs)
		p.vulnScanModule.SetInput(make(chan interface{}, 500))
		p.vulnScanModule.SetProgressTracker(p.progressTracker)
		lastModule = p.vulnScanModule
	}

	// 站点截图钩子：指纹/探活产物的可选旁路（assets.screenshot.enabled，默认关）。
	// 链位置在指纹与下游之间：fingerprint 与 httpProbe 产出的 AssetHttp 全部
	// 流经这里（链是线性的，探活产物也会穿过指纹段往下走）。开关关闭、任务
	// 无项目归属或 worker 侧（无库）时构造返回 nil，链路零开销。
	if hook := NewScreenshotHookModule(p.ctx, lastModule, p.task); hook != nil {
		hook.SetInput(make(chan interface{}, 500))
		// 纵深防御必须真的接上：截图是浏览器导航（主动发包），ModuleRun 以
		// m.scope != nil 为前提做 URL 授权检查；漏接这行检查就是空操作，
		// 红线 1 的范围守卫在新出站路径上只剩上游单层（评审 2026-12-27）。
		hook.SetScope(p.scope)
		p.screenshotHook = hook
		lastModule = hook
	}

	// 站点去噪模块（catch-all 默认页收口，§3.3）：链位置在所有 AssetHttp
	// 生产者（独立探活 S2 / 指纹）与截图钩子之间——两者产出的站点在写库
	// 前全部流经这里，按 IP 做默认后端基线去噪并按跨 IP 桶打标（只打标
	// 不剔除，业务指纹站点特赦）。开关关闭时链路零开销。
	if p.config.Fingerprint || p.config.HTTPProbeScan {
		p.siteDenoiseModule = NewSiteDenoiseModule(p.ctx, lastModule, nil)
		p.siteDenoiseModule.SetInput(make(chan interface{}, 500))
		lastModule = p.siteDenoiseModule
	}

	// 指纹识别模块
	if p.config.Fingerprint {
		p.fingerprintModule = NewFingerprintModule(p.ctx, lastModule, p.config.moduleConcurrency(4))
		p.fingerprintModule.setThrottle(p.config.Throttle, p.config.fingerprintSemaphore())
		p.fingerprintModule.SetTargetDelay(p.config.targetDelay())
		p.fingerprintModule.SetScope(p.scope)
		p.fingerprintModule.SetInput(make(chan interface{}, 500))
		p.fingerprintModule.SetProgressTracker(p.progressTracker)
		lastModule = p.fingerprintModule
	}

	// vhost 绑定发现模块：链位置在端口扫描与指纹之间，吃 PortAlive。
	if p.config.Vhost {
		p.vhostModule = NewVhostModule(p.ctx, lastModule)
		p.vhostModule.SetScope(p.scope)
		p.vhostModule.SetInput(make(chan interface{}, 500))
		p.vhostModule.SetProgressTracker(p.progressTracker)
		lastModule = p.vhostModule
	}

	// 弱口令验证模块：与 vhost 同层吃 PortAlive，只碰 SSH/MySQL/Redis 端口。
	// 硬规则 4：仅 scan_types 显式勾选 weak_pwd/bruteforce 才装配；
	// 凭据词表来自任务物化（master 派单前展开），空则用全局默认小字典。
	if p.config.WeakCred {
		p.weakCredModule = NewWeakCredModule(p.ctx, lastModule, p.config.moduleConcurrency(2))
		p.weakCredModule.SetScope(p.scope)
		p.weakCredModule.SetCredDicts(p.config.WeakUserDict, p.config.WeakPassDict)
		p.weakCredModule.SetInput(make(chan interface{}, 500))
		p.weakCredModule.SetProgressTracker(p.progressTracker)
		lastModule = p.weakCredModule
	}

	// 端口扫描模块
	if p.config.PortScan {
		p.portScanModule = NewPortScanModule(p.ctx, lastModule, p.config.PortRange, p.config.PortScanMode)
		p.portScanModule.setThrottle(p.config.Throttle, p.config.hostSemaphore())
		p.portScanModule.SetGogoPOC(p.config.GogoPOC)
		p.portScanModule.SetPortBackend(p.config.PortBackend)
		p.portScanModule.SetMaxPortsPerHost(p.config.MaxPortsPerHost)
		p.portScanModule.SetRate(p.config.rate(), p.config.moduleConcurrency(2), p.config.targetDelay())
		p.portScanModule.SetScope(p.scope)
		p.portScanModule.SetInput(make(chan interface{}, 500))
		p.portScanModule.SetProgressTracker(p.progressTracker)
		lastModule = p.portScanModule
	}

	// CDN检测/端口扫描预处理模块
	if p.config.PortScan && p.config.SkipCDN {
		p.portPrepModule = NewPortScanPreparationModule(p.ctx, lastModule)
		p.portPrepModule.SetInput(make(chan interface{}, 500))
		p.portPrepModule.SetProgressTracker(p.progressTracker)
		lastModule = p.portPrepModule
	}

	// 独立探活模块（S2）：吃上一阶段的域名/URL，输出存活 AssetHttp。
	// 放在子域模块之前构建，使其成为仅有探活需求时的入口。
	if p.config.HTTPProbeScan {
		p.httpProbeModule = NewHttpProbeModule(p.ctx, lastModule, p.config.moduleConcurrency(4), p.config.UASeed)
		p.httpProbeModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("HTTPProbe", 4))
		p.httpProbeModule.SetInput(make(chan interface{}, 500))
		p.httpProbeModule.SetProgressTracker(p.progressTracker)
		lastModule = p.httpProbeModule
	}

	// 子域名安全检测模块
	if p.config.SubdomainScan {
		p.securityModule = NewDomainVerifyModule(p.ctx, lastModule, p.config.moduleConcurrency(2))
		p.securityModule.setThrottle(p.config.Throttle, p.config.moduleSemaphore("DomainVerify", 2))
		p.securityModule.SetCheckTakeover(p.config.SubdomainCheckTakeover)
		p.securityModule.SetTargetDelay(p.config.targetDelay())
		p.securityModule.SetInput(make(chan interface{}, 500))
		p.securityModule.SetProgressTracker(p.progressTracker)
		lastModule = p.securityModule
	}

	// 子域名扫描模块（入口模块）
	if p.config.SubdomainScan {
		scanCfg := DefaultSubdomainScanConfig()
		scanCfg.ResolveIP = p.config.SubdomainResolveIP
		scanCfg.EnableHTTPProbe = p.config.SubdomainHTTPProbe
		scanCfg.Wordlist = p.config.SubdomainWordlist
		// 字典自学习热词：追加在内置/任务级词表之后（active_scanner 内合并）。
		scanCfg.LearnedWords = p.config.LearnedSubdomainWords
		// 任务配置的第三方测绘引擎：此前 EnableAPI 恒为 false，引擎接线形同虚设。
		scanCfg.EnableAPI = p.config.SubdomainEnableAPI
		scanCfg.APISources = p.config.SubdomainAPISources
		scanCfg.FofaKey = p.config.SubdomainEngineKeys["fofa"]
		scanCfg.HunterKey = p.config.SubdomainEngineKeys["hunter"]
		scanCfg.QuakeKey = p.config.SubdomainEngineKeys["quake"]
		scanCfg.ZoomeyeKey = p.config.SubdomainEngineKeys["zoomeye"]
		scanCfg.ShodanKey = p.config.SubdomainEngineKeys["shodan"]
		scanCfg.SecurityTrailsKey = p.config.SubdomainEngineKeys["securitytrails"]
		if p.config.SubdomainEngineQueryMax > 0 {
			scanCfg.EngineQueryMaxPerEngine = p.config.SubdomainEngineQueryMax
		}
		// 爆破并发跟随任务级速率，默认 20，避免 500 并发把权威 DNS 和出口 IP 一起打爆。
		scanCfg.BruteConcurrency = p.config.rate()
		p.subdomainModule = NewSubdomainScanModuleWithConfig(p.ctx, lastModule, scanCfg)
		p.subdomainModule.setThrottle(p.config.Throttle, p.config.hostSemaphore())
		p.subdomainModule.SetScope(p.scope)
		p.subdomainModule.SetInput(make(chan interface{}, 500))
		p.subdomainModule.SetProgressTracker(p.progressTracker)
		lastModule = p.subdomainModule
	}

	// 证书 SAN 回灌接线（§3.3）：指纹阶段采集的证书 SAN 交子域模块做
	// scope/DenyList 过滤与一轮解析（source=ssl_cert），产物由指纹模块经
	// 自己的结果通道下发进既有 domain 落点。回灌侧再过一遍 scope（硬规则 1）。
	if p.subdomainModule != nil && p.fingerprintModule != nil {
		p.fingerprintModule.SetCertSANFeed(p.subdomainModule.CollectCertSANs)
	}

	return nil
}

// getEntryModule 获取入口模块
func (p *StreamingPipeline) getEntryModule() ModuleRunner {
	if p.config.SubdomainScan && p.subdomainModule != nil {
		return p.subdomainModule
	}
	if p.config.PortScan && p.portPrepModule != nil {
		return p.portPrepModule
	}
	if p.config.PortScan && p.portScanModule != nil {
		return p.portScanModule
	}
	if p.config.Fingerprint && p.fingerprintModule != nil {
		return p.fingerprintModule
	}
	if p.config.WebCrawler && p.crawlerModule != nil {
		return p.crawlerModule
	}
	if p.config.HTTPProbeScan && p.httpProbeModule != nil {
		return p.httpProbeModule
	}
	return nil
}

// Results 获取结果通道
func (p *StreamingPipeline) Results() <-chan interface{} {
	return p.resultChan
}

// Stop 停止流水线
func (p *StreamingPipeline) Stop() {
	p.cancel()
}

// ResultCollectorModule 结果收集模块
// 作为流水线的最后一个模块，收集所有结果
type ResultCollectorModule struct {
	BaseModule
	outputChan chan interface{}
}

// NewResultCollectorModule 创建结果收集模块
func NewResultCollectorModule(ctx context.Context, outputChan chan interface{}) *ResultCollectorModule {
	return &ResultCollectorModule{
		BaseModule: BaseModule{
			name:       "ResultCollector",
			ctx:        ctx,
			dupChecker: NewDuplicateChecker(),
		},
		outputChan: outputChan,
	}
}

// ModuleRun 运行模块
func (m *ResultCollectorModule) ModuleRun() error {
	// 收集器是 resultChan 的唯一发送方，由它在退出（输入关且排空 / ctx 取消）
	// 时关闭——消费方 range 到关才退出，且任何时刻都不会撞上已关通道。
	defer close(m.outputChan)
	for {
		select {
		case <-m.ctx.Done():
			return nil
		case data, ok := <-m.input:
			if !ok {
				log.Printf("[%s] Input closed, collection complete", m.name)
				return nil
			}

			// 转发到输出通道
			select {
			case <-m.ctx.Done():
				return nil
			case m.outputChan <- data:
			}
		}
	}
}

// 站点去噪（catch-all 默认页收口）的批参数：
//   - denoiseBatchSize 攒够即清的批大小。批越大跨 IP 桶越准（阈值 10），
//     但单批基线探针越多；100 个站点按 2 探针/IP 折算约数十个请求，可控。
//   - denoiseFlushInterval 流式批间最长等待：探活/指纹产流稀疏时靠它保持
//     站点及时下发，不把资产憋到任务尾。
//   - denoiseFlushTimeout 单批基线探测的墙钟预算：超时后剩余 IP 放弃探测
//     全部放行（跨 IP 桶不受影响，它不发探针）——去噪是筛不是闸，任何
//     情况下都不给下游添显著延迟。
const (
	denoiseBatchSize     = 100
	denoiseFlushInterval = 3 * time.Second
	denoiseFlushTimeout  = 15 * time.Second
)

// SiteDenoiseModule 站点去噪模块：流水线写库前最后一道筛。
//
// 复用 internal/recon/pipeline.DenoiseSites（同 IP 随机 Host 基线剔除 +
// 同 IP 同形态聚类兜底），并补跨 IP 桶：(状态码, 长度桶, 标题, Server) 完全
// 相同的站点在批内聚到 vhostdedup.ClusterMinGroup 以上时整组打
// CatchAllSuspect 标（只打标不剔除）。命中业务指纹（infra 特赦，
// internal/infrafp）的站点不参与任何剔除与打标。
//
// 判定哲学与蜜罐护栏一致：宁可漏杀不可误杀。探针失败/超时/取消一律放行；
// 非站点数据（端口结果等）原样透传，不影响链路。
type SiteDenoiseModule struct {
	BaseModule
	client        *http.Client
	maxBuffer     int
	flushInterval time.Duration
	buffer        []AssetHttp
	// 累计动作量，任务日志汇总用。
	filtered, clusterMarked, crossIPMarked, baselineFailed int
}

// NewSiteDenoiseModule 创建站点去噪模块。client 为 nil 时用与 recon stage 4
// 同款的安全客户端（scan 档拨号 + 不跟随重定向）；测试经参数注入 httptest
// 客户端。
func NewSiteDenoiseModule(ctx context.Context, nextModule ModuleRunner, client *http.Client) *SiteDenoiseModule {
	if client == nil {
		client = safehttp.Client(safehttp.ModeScan, 10*time.Second)
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &SiteDenoiseModule{
		BaseModule: BaseModule{
			name:       "SiteDenoise",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		client:        client,
		maxBuffer:     denoiseBatchSize,
		flushInterval: denoiseFlushInterval,
	}
}

// SetFlushParams 覆盖批参数（测试用：调小批大小、关掉定时器）。
func (m *SiteDenoiseModule) SetFlushParams(maxBuffer int, flushInterval time.Duration) {
	if maxBuffer > 0 {
		m.maxBuffer = maxBuffer
	}
	m.flushInterval = flushInterval
}

// ModuleRun 运行模块：站点攒批去噪，其余数据透传。
func (m *SiteDenoiseModule) ModuleRun() error {
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	var nextWg sync.WaitGroup
	if m.nextModule != nil {
		nextWg.Add(1)
		go func() {
			defer nextWg.Done()
			if err := m.nextModule.ModuleRun(); err != nil {
				m.reportNextFailure(err)
				log.Printf("[%s] Next module error: %v", m.name, err)
			}
		}()
	}

	// 转发通道：去噪后的幸存站点与非站点数据都从这里交给下游。
	fwd := make(chan interface{}, 500)
	var fwdWg sync.WaitGroup
	fwdWg.Add(1)
	go func() {
		defer fwdWg.Done()
		for data := range fwd {
			if m.nextModule == nil {
				continue
			}
			select {
			case <-m.ctx.Done():
				return
			case m.nextModule.GetInput() <- data:
			}
		}
	}()

	var tickerC <-chan time.Time
	if m.flushInterval > 0 {
		ticker := time.NewTicker(m.flushInterval)
		defer ticker.Stop()
		tickerC = ticker.C
	}

	for {
		select {
		case <-m.ctx.Done():
			m.flush(fwd) // 取消后 DenoiseSites 不再发探针，整批放行
			close(fwd)
			fwdWg.Wait()
			if m.nextModule != nil {
				m.nextModule.CloseInput()
			}
			nextWg.Wait()
			return nil
		case data, ok := <-m.input:
			if !ok {
				m.flush(fwd)
				close(fwd)
				fwdWg.Wait()
				if m.nextModule != nil {
					m.nextModule.CloseInput()
				}
				nextWg.Wait()
				return nil
			}
			switch v := data.(type) {
			case AssetHttp:
				m.buffer = append(m.buffer, v)
				if len(m.buffer) >= m.maxBuffer {
					m.flush(fwd)
				}
			default:
				// 端口结果等非站点数据原样透传，不参与去噪。
				select {
				case <-m.ctx.Done():
				case fwd <- v:
				}
			}
		case <-tickerC:
			m.flush(fwd)
		}
	}
}

// flush 对攒批做一轮去噪并把幸存站点（含打标）交给转发通道。
func (m *SiteDenoiseModule) flush(fwd chan<- interface{}) {
	if len(m.buffer) == 0 {
		return
	}
	batch := m.buffer
	m.buffer = nil

	obs := make([]reconpipeline.SiteObservation, len(batch))
	for i := range batch {
		a := &batch[i]
		scheme, port := denoiseTarget(a)
		mmh3 := ""
		if a.IconMMH3 != 0 {
			mmh3 = strconv.FormatInt(a.IconMMH3, 10)
		}
		names := make([]string, 0, len(a.Fingerprints)+len(a.Technologies))
		names = append(names, a.Fingerprints...)
		names = append(names, a.Technologies...)
		obs[i] = reconpipeline.SiteObservation{
			URL:    a.URL,
			Scheme: scheme,
			IP:     a.IP,
			Port:   port,
			Response: vhostdedup.Response{
				StatusCode:  a.StatusCode,
				BodyLen:     int(a.BodyLength),
				Title:       a.Title,
				FaviconMMH3: mmh3,
			},
			Server:   a.Server,
			Business: infrafp.HasBusinessFingerprint(names),
		}
	}

	// 单批探测预算：超时后 DenoiseSites 对剩余 IP 放弃探测、候选照常放行。
	fctx, cancel := context.WithTimeout(m.ctx, denoiseFlushTimeout)
	drop, mark, st := reconpipeline.DenoiseSites(fctx, m.client, obs)
	cancel()
	m.filtered += st.Filtered
	m.clusterMarked += st.ClusterMarked
	m.crossIPMarked += st.CrossIPMarked
	m.baselineFailed += st.BaselineFailed
	if dropped := st.Filtered; dropped > 0 || st.CrossIPMarked > 0 || st.ClusterMarked > 0 {
		m.Logf("info", "catch-all 去噪：基线剔除 %d，同 IP 打标 %d，跨 IP 打标 %d（基线失败 IP %d 个）",
			st.Filtered, st.ClusterMarked, st.CrossIPMarked, st.BaselineFailed)
	}

	for i := range batch {
		if drop[i] {
			continue // 基线同形的 catch-all 默认页：写库前剔除
		}
		a := batch[i]
		if mark[i] {
			a.CatchAllSuspect = true // 只打标不剔除，交下游与人工复核
		}
		select {
		case <-m.ctx.Done():
			return
		case fwd <- a:
		}
	}
}

// denoiseTarget 从资产里拆去噪基线探测所需的 scheme 与端口：URL 优先，
// 兜底 AssetHttp.Port。scheme 缺省按 http（AssetHttp.Port 为 443/8443 时
// 由端口模块保证 https 语义缺失可容忍——基线探测失败即放行，不误杀）。
func denoiseTarget(a *AssetHttp) (scheme string, port int) {
	if u, err := url.Parse(a.URL); err == nil && u.Host != "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			scheme = "https"
		case "http":
			scheme = "http"
		}
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
	}
	if port == 0 {
		port, _ = strconv.Atoi(strings.TrimSpace(a.Port))
	}
	if port == 0 {
		switch scheme {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}
	return scheme, port
}
