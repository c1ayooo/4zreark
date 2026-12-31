package pipeline

import (
	"context"
	"log"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/wih"
)

// WihResult WIH 接口候选探测结果
// 由 WihProbe 模块产出：从目标页面/JS 词法提取接口候选，
// 并在同源范围内受控探测后得到的结论列表。
type WihResult struct {
	Target    string              `json:"target"`              // 被提取分析的页面 URL
	Endpoints []wih.ProbeEndpoint `json:"endpoints"`           // 探测结论列表
	EnvHosts  []string            `json:"env_hosts,omitempty"` // JS 中残留的测试/预发/灰度等环境 origin（只登记不探测）
}

// WihConfig WihProbe 模块配置
type WihConfig struct {
	// Enabled 是否启用；关闭时模块对输入纯透传
	Enabled bool
	// Concurrency 单页处理并发数
	Concurrency int
	// MaxPageBytes 页面抓取大小上限（字节），默认 512KiB
	MaxPageBytes int64
	// FetchChunks 是否自己做 chunk 瀑布展开。链上游有 JS 审计模块时关掉：
	// JS 正文的接口候选由 JSEndpoints 事件送达（那批 JS 审计已抓过一遍），
	// 瀑布再抓就是同一文件第二遍。默认开（单开 WIH 时的独立形态）。
	FetchChunks bool
	// Probe 同源受控探测配置，零值字段自动补默认值
	Probe wih.Config
}

// DefaultWihConfig 返回默认模块配置。
func DefaultWihConfig() WihConfig {
	return WihConfig{
		Enabled:      true,
		Concurrency:  4,
		MaxPageBytes: 512 << 10,
		FetchChunks:  true,
		Probe:        wih.DefaultConfig(),
	}
}

// WihProbeModule WIH 接口候选探测模块
// 接收 AssetHttp（有 URL）与 UrlResult（有 URL），抓取页面文本
// （text/html 或 javascript，大小上限 MaxPageBytes），做词法级接口
// 提取后同源受控探测，产出 WihResult 写入 out。
// 与 sensitive/crawler 模块的 nextModule 链式写法不同，本模块显式接收
// in/out 通道；输入原样透传到 out（crawler_module 的惯例），out 由本模块
// 在退出时负责关闭——调用方需保证 out 只由本模块写入和关闭。
type WihProbeModule struct {
	BaseModule
	out        chan interface{}
	cfg        WihConfig
	prober     *wih.Prober
	sem        chan struct{}
	resultChan chan interface{}
	workerWg   sync.WaitGroup
	done       chan struct{}
	enabled    atomic.Bool
	// probed 模块级探测去重（host|path → struct{}）。页面流程与 JS 事件
	// 可能把同一路径带进来，探测有真实请求，只做一次。
	probed sync.Map
}

// NewWihProbeModule 创建 WIH 探测模块。
// in 为上游输入通道，out 为下游输出通道；cfg.Enabled 为 false 时模块纯透传。
func NewWihProbeModule(ctx context.Context, in chan any, out chan any, cfg WihConfig) *WihProbeModule {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.MaxPageBytes <= 0 {
		cfg.MaxPageBytes = 512 << 10
	}
	// NormalizeConfig 保证后续直接读取 PerSiteBudget 等字段时非零
	cfg.Probe = wih.NormalizeConfig(cfg.Probe)

	m := &WihProbeModule{
		BaseModule: BaseModule{
			name:       "WihProbe",
			ctx:        ctx,
			dupChecker: NewDuplicateChecker(),
		},
		out:        out,
		cfg:        cfg,
		prober:     wih.NewProber(cfg.Probe),
		sem:        make(chan struct{}, cfg.Concurrency),
		resultChan: make(chan interface{}, 500),
		done:       make(chan struct{}),
	}
	m.SetInput(in)
	m.enabled.Store(cfg.Enabled)
	return m
}

// SetEnabled 动态开关；Start 之后修改对后续处理的 URL 生效。
func (m *WihProbeModule) SetEnabled(v bool) { m.enabled.Store(v) }

// Start 启动模块 goroutine，立即返回。退出时自动关闭 out。
func (m *WihProbeModule) Start() {
	go func() {
		if err := m.run(); err != nil {
			log.Printf("[%s] Module error: %v", m.name, err)
		}
	}()
}

// Wait 等待模块完全退出（含结果写出与 out 关闭）。
func (m *WihProbeModule) Wait() { <-m.done }

// ModuleRun 同步运行模块，兼容 ModuleRunner 链式用法（与 Start 二选一）。
func (m *WihProbeModule) ModuleRun() error { return m.run() }

// run 主循环：读 in → 透传 → 按类型派发处理；退出时收拢 worker 并关闭 out。
func (m *WihProbeModule) run() error {
	defer close(m.done)
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	// 链式接入：链上每个模块负责拉起自己的下游。本模块的 nextModule
	// 不参与数据转发（数据走显式 out），仅用于启动下游 ModuleRun。
	// 退出前必须等下游跑完：下游（收集器）还挂着本模块关掉的输入缓冲
	// 在排空转发，不等就返回会让整条链提前收尾、resultChan 被提前关闭，
	// 尾部结果 send on closed channel 直接崩掉 worker。
	nextDone := make(chan struct{})
	var nextStarted bool
	if m.nextModule != nil {
		nextStarted = true
		go func() {
			defer close(nextDone)
			if err := m.nextModule.ModuleRun(); err != nil {
				m.reportNextFailure(err)
				log.Printf("[%s] Next module error: %v", m.name, err)
			}
		}()
	}

	// 结果转发协程：resultChan -> out
	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		for r := range m.resultChan {
			select {
			case <-m.ctx.Done():
				return
			case m.out <- r:
			}
		}
	}()

	defer func() {
		m.workerWg.Wait()
		close(m.resultChan)
		<-fwdDone
		if m.out != nil {
			close(m.out)
		}
		if nextStarted {
			<-nextDone
		}
	}()

	for {
		select {
		case <-m.ctx.Done():
			return nil

		case data, ok := <-m.input:
			if !ok {
				log.Printf("[%s] Input closed, waiting for workers", m.name)
				return nil
			}

			// 先透传原始数据（crawler_module 惯例），再按类型决定是否处理
			if !m.forward(data) {
				return nil
			}
			m.dispatch(data)
		}
	}
}

// forward 把数据写到 out，ctx 取消时返回 false。
func (m *WihProbeModule) forward(data interface{}) bool {
	if m.out == nil {
		return true
	}
	select {
	case <-m.ctx.Done():
		return false
	case m.out <- data:
		return true
	}
}

// dispatch 按类型提取目标 URL 并派发 worker；不认识的类型只透传不处理。
func (m *WihProbeModule) dispatch(data interface{}) {
	var target string
	switch v := data.(type) {
	case JSEndpoints:
		m.dispatchJSEndpoints(v)
		return
	case AssetHttp:
		target = v.URL
	case UrlResult:
		target = v.Output
	default:
		return
	}
	if target == "" || !m.enabled.Load() {
		return
	}
	// 同一 URL 只处理一次
	if m.dupChecker.IsURLDuplicate(target) {
		return
	}

	m.workerWg.Add(1)
	go func(url string) {
		defer m.workerWg.Done()
		m.sem <- struct{}{}
		defer func() { <-m.sem }()
		// 单 URL 处理互相隔离，panic 不拖垮主流
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[%s] Recovered from panic while processing %s: %v", m.name, url, r)
			}
		}()
		m.process(url)
	}(target)
}

// dispatchJSEndpoints 处理 JS 审计模块送来的候选：只探测，不重新抓 JS。
func (m *WihProbeModule) dispatchJSEndpoints(evt JSEndpoints) {
	if len(evt.Endpoints) == 0 || !m.enabled.Load() {
		return
	}
	cands := make([]wih.EndpointCandidate, 0, len(evt.Endpoints))
	for _, p := range evt.Endpoints {
		cands = append(cands, wih.EndpointCandidate{Path: p, Source: "js"})
	}
	cands = mergeSemanticDerived(cands, wih.DeriveSemanticCandidates(cands))
	m.workerWg.Add(1)
	go func() {
		defer m.workerWg.Done()
		m.sem <- struct{}{}
		defer func() { <-m.sem }()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[%s] Recovered from panic while probing JS candidates: %v", m.name, r)
			}
		}()
		m.probeCandidates(evt.Target, cands, evt.EnvHosts)
	}()
}

// process 抓取页面文本 → 词法提取候选 → 同源受控探测 → 产出 WihResult。
func (m *WihProbeModule) process(target string) {
	// 抓页面的超时独立于探测预算
	ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
	defer cancel()

	body, contentType, ok := m.prober.FetchPage(ctx, target, m.cfg.MaxPageBytes)
	if !ok {
		return
	}
	// 只处理 HTML 页面与 JS 文本，其它类型没有提取价值
	lowerCT := strings.ToLower(contentType)
	if !strings.Contains(lowerCT, "html") && !strings.Contains(lowerCT, "javascript") {
		return
	}

	candidates := wih.ExtractEndpoints(target, body)
	// API 文档/契约常用端点：探测命中后解析其 paths，继续走同一受控预算。
	candidates = append(candidates, wih.APIDocProbeCandidates()...)
	// chunk 瀑布展开（§3.3）：同源 JS 正文喂给同一套提取器，HTML → chunk
	// → chunk 四级展开 Webpack/Vite/Next 按需加载产物，把藏在深层 chunk 里
	// 的接口候选捞出来。入口页候选优先、瀑布候选按路径去重追加；预算在
	// wih.Waterfall 内封顶（每站 50 个 chunk、单文件 1MiB、4 级深度）。
	// FetchChunks=false：链上游 JS 审计已抓过这批 JS，候选走 JSEndpoints
	// 事件，这里不再抓第二遍。
	if m.cfg.FetchChunks {
		fetcher := wih.ChunkFetcher(func(ctx context.Context, u string, maxBytes int64) (string, string, bool) {
			return m.prober.FetchPage(ctx, u, maxBytes)
		})
		seen := make(map[string]struct{}, len(candidates))
		for _, c := range candidates {
			seen[c.Path] = struct{}{}
		}
		for _, c := range wih.Waterfall(ctx, target, body, fetcher) {
			if _, dup := seen[c.Path]; dup {
				continue
			}
			seen[c.Path] = struct{}{}
			candidates = append(candidates, c)
		}
	}
	// 业务语义推导（文章 §3.4）：从已提取的实体路径推导 list/detail/create/update…
	// 动作路径与数字 ID 邻居，按 3:1 穿插进候选顺序，让推导候选能进入单站探测预算。
	candidates = mergeSemanticDerived(candidates, wih.DeriveSemanticCandidates(candidates))
	m.probeCandidates(target, candidates, nil)
}

// mergeSemanticDerived 把语义推导候选按「每 3 个基础候选后插 1 个推导候选」的比例
// 穿插进基础候选，既保持基础候选（页面/JS 直接提取）的优先级，又保证推导候选在
// ProbeSite 的 MaxCandidatesPerSite 截断前有机会被探测。
func mergeSemanticDerived(base, derived []wih.EndpointCandidate) []wih.EndpointCandidate {
	if len(derived) == 0 {
		return base
	}
	out := make([]wih.EndpointCandidate, 0, len(base)+len(derived))
	di := 0
	for i, c := range base {
		out = append(out, c)
		if (i+1)%3 == 0 && di < len(derived) {
			out = append(out, derived[di])
			di++
		}
	}
	// 基础候选不足 3 个时也把剩余推导候选补在后面。
	out = append(out, derived[di:]...)
	return out
}

// probeCandidates 受控探测一组候选并把结论推给下游。页面流程与 JS 事件
// 共用；模块级 probed 去重保证同站同路径只探测一次。
func (m *WihProbeModule) probeCandidates(target string, candidates []wih.EndpointCandidate, envHosts []string) {
	if len(candidates) == 0 && len(envHosts) == 0 {
		return
	}
	host := hostOfURL(target)
	if host == "" {
		return
	}
	filtered := make([]wih.EndpointCandidate, 0, len(candidates))
	for _, c := range candidates {
		k := host + "|" + c.Path
		if _, loaded := m.probed.LoadOrStore(k, struct{}{}); loaded {
			continue
		}
		filtered = append(filtered, c)
	}
	if len(filtered) == 0 {
		return
	}

	result := m.prober.ProbeSite(m.ctx, target, filtered)
	if result == nil || len(result.Endpoints) == 0 {
		// 没有可验证接口时，环境域名仍值得登记（只登记不探测）。
		if len(envHosts) > 0 && host != "" {
			select {
			case <-m.ctx.Done():
			case m.resultChan <- WihResult{Target: target, EnvHosts: envHosts}:
			}
		}
		return
	}
	// API 文档解析：首轮验证过的 swagger/openapi 端点再抓取一次正文，
	// 解析 paths 生成候选，经同一 probed 去重后走第二轮预算探测。
	if extra := m.discoverAPIDocEndpoints(target, result.Endpoints); len(extra) > 0 {
		second := make([]wih.EndpointCandidate, 0, len(extra))
		for _, c := range extra {
			k := host + "|" + c.Path
			if _, loaded := m.probed.LoadOrStore(k, struct{}{}); loaded {
				continue
			}
			second = append(second, c)
		}
		if len(second) > 0 {
			second = mergeSemanticDerived(second, wih.DeriveSemanticCandidates(second))
			if res2 := m.prober.ProbeSite(m.ctx, target, second); res2 != nil && len(res2.Endpoints) > 0 {
				result.Endpoints = append(result.Endpoints, res2.Endpoints...)
				result.Probed += res2.Probed
			}
		}
	}
	// 报错 sibling（文章 §3.5）：仅当 4xx/5xx 响应正文回显了被测路径时才推导 sibling
	// 候选，再走一轮同一受控预算探测；没有回显不推导，不盲扫。
	if echo := m.errorEchoCandidates(target, host, result.Endpoints); len(echo) > 0 {
		third := make([]wih.EndpointCandidate, 0, len(echo))
		for _, c := range echo {
			k := host + "|" + c.Path
			if _, loaded := m.probed.LoadOrStore(k, struct{}{}); loaded {
				continue
			}
			third = append(third, c)
		}
		if len(third) > 0 {
			if res3 := m.prober.ProbeSite(m.ctx, target, third); res3 != nil && len(res3.Endpoints) > 0 {
				result.Endpoints = append(result.Endpoints, res3.Endpoints...)
				result.Probed += res3.Probed
			}
		}
	}

	log.Printf("[%s] %s: %d candidates, %d probed, %d verified",
		m.name, target, len(filtered), result.Probed, countVerified(result.Endpoints))

	m.ReportOutput(1)
	select {
	case <-m.ctx.Done():
	case m.resultChan <- WihResult{Target: target, Endpoints: result.Endpoints, EnvHosts: envHosts}:
	}
}

// discoverAPIDocEndpoints 对首轮验证通过且属于 API 文档探测路径的端点抓取正文，
// 解析 OpenAPI/Swagger paths 作为第二轮探测候选。只读 GET，受同源与响应体上限约束。
func (m *WihProbeModule) discoverAPIDocEndpoints(target string, endpoints []wih.ProbeEndpoint) []wih.EndpointCandidate {
	docPaths := make(map[string]struct{}, len(wih.APIDocProbePaths))
	for _, p := range wih.APIDocProbePaths {
		docPaths[p] = struct{}{}
	}
	var out []wih.EndpointCandidate
	base, err := url.Parse(strings.TrimSpace(target))
	if err != nil || base.Host == "" {
		return nil
	}
	limit := m.cfg.MaxPageBytes * 4
	if limit <= 0 {
		limit = 2 << 20
	}
	for _, ep := range endpoints {
		if !ep.Verified {
			continue
		}
		u, perr := url.Parse(ep.URL)
		if perr != nil || !strings.EqualFold(u.Host, base.Host) {
			continue
		}
		if _, ok := docPaths[u.Path]; !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(m.ctx, 12*time.Second)
		body, _, ok := m.prober.FetchPage(ctx, ep.URL, limit)
		cancel()
		if !ok || body == "" {
			continue
		}
		parsed := wih.ParseOpenAPIDoc([]byte(body))
		if len(parsed) == 0 {
			continue
		}
		out = append(out, parsed...)
	}
	return out
}

// errorEchoCandidates 对首轮探测里 4xx/5xx 的端点抓取少量正文（GET），检查是否回显
// 了被测路径；最多检查 wih.MaxErrorEchoChecks 个端点、最多推导
// wih.MaxErrorEchoSiblings 个 sibling 候选。正文只用于回显判断，不落库。
func (m *WihProbeModule) errorEchoCandidates(target, host string, endpoints []wih.ProbeEndpoint) []wih.EndpointCandidate {
	base, err := url.Parse(strings.TrimSpace(target))
	if err != nil || base.Host == "" {
		return nil
	}
	var out []wih.EndpointCandidate
	checked := 0
	for _, ep := range endpoints {
		if checked >= wih.MaxErrorEchoChecks || len(out) >= wih.MaxErrorEchoSiblings {
			break
		}
		if ep.StatusCode < 400 || ep.StatusCode > 599 || ep.OffSite || strings.TrimSpace(ep.URL) == "" {
			continue
		}
		u, perr := url.Parse(ep.URL)
		if perr != nil || !strings.EqualFold(u.Host, base.Host) {
			continue
		}
		checked++
		ctx, cancel := context.WithTimeout(m.ctx, 8*time.Second)
		body, _, ok := m.prober.FetchPage(ctx, ep.URL, 16<<10)
		cancel()
		if !ok || body == "" {
			continue
		}
		for _, c := range wih.ErrorEchoSiblings(ep.URL, ep.StatusCode, body) {
			if len(out) >= wih.MaxErrorEchoSiblings {
				break
			}
			out = append(out, c)
		}
	}
	return out
}

// hostOfURL 取 URL 的小写 host（解析失败返回空串）。
func hostOfURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil {
		return strings.ToLower(u.Host)
	}
	return ""
}

// countVerified 统计可验证的端点数，仅用于日志。
func countVerified(eps []wih.ProbeEndpoint) int {
	n := 0
	for _, ep := range eps {
		if ep.Verified {
			n++
		}
	}
	return n
}
