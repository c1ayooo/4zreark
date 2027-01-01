package vulnscan

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/pocengine"
)

// NucleiCLIScanner 名字保留（调用方与历史语义对齐），实现已从「exec nuclei
// 二进制」切换为「进程内 neutron 引擎（internal/pocengine）」：构造时把模板
// 目录加载进引擎，Scan 直接在进程内执行，不再有二进制与命令行。
type NucleiCLIScanner struct {
	templatesDir   string
	engine         *pocengine.Engine
	concurrency    int
	rateLimit      int
	timeout        time.Duration
	resultCallback func(*NucleiResult)
	mu             sync.Mutex
	lastMeta       NucleiScanMeta
}

// NucleiScanMeta 是一次 Scan 的执行覆盖信息（来自进程内 neutron 引擎）。
// Complete 仅在每一对「目标×模板」都明确执行（命中或干净未命中）时为 true；
// 模板执行报错/超时/panic、墙钟截断、上下文取消都会让 Complete=false。
type NucleiScanMeta struct {
	Targets       int           `json:"targets"`
	Templates     int           `json:"templates"`
	TemplateIDs   []string      `json:"template_ids,omitempty"`
	PairsTotal    int           `json:"pairs_total"`
	PairsMatched  int           `json:"pairs_matched"`
	PairsClean    int           `json:"pairs_clean"`
	PairsExecuted int           `json:"pairs_executed"`
	PairsFailed   int           `json:"pairs_failed"`
	Complete      bool          `json:"complete"`
	Warnings      []string      `json:"warnings,omitempty"`
	Failures      []string      `json:"failure_samples,omitempty"`
	Duration      time.Duration `json:"duration"`
}

// LastRunMeta 返回最近一次 Scan 的覆盖信息。Scan 内部串行执行（s.mu），
// 调用方在 Scan 返回后、下一次 Scan 前读取即可得到本轮结果。
func (s *NucleiCLIScanner) LastRunMeta() NucleiScanMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta := s.lastMeta
	meta.TemplateIDs = append([]string(nil), meta.TemplateIDs...)
	meta.Warnings = append([]string(nil), meta.Warnings...)
	meta.Failures = append([]string(nil), meta.Failures...)
	return meta
}

func (s *NucleiCLIScanner) recordIncompleteMeta(targets int, warnings []string, reason string) {
	meta := NucleiScanMeta{Targets: targets, Complete: false}
	if reason != "" {
		warnings = append(warnings, reason)
	}
	meta.Warnings = warnings
	s.lastMeta = meta
}

// NucleiResult 扫描结果。JSON 字段名与旧 nuclei CLI 输出对齐（调用方/前端
// 不感知引擎切换）；Description/Reference/Tags/CVEID 来自模板 info，
// 引擎结果不带这些元数据，现留空（由模板库侧展示补齐）。
type NucleiResult struct {
	TemplateID       string    `json:"template-id"`
	TemplateName     string    `json:"info,omitempty"`
	Severity         string    `json:"severity"`
	Host             string    `json:"host"`
	URL              string    `json:"matched-at"`
	Matched          string    `json:"matched"`
	ExtractedResults []string  `json:"extracted-results,omitempty"`
	Request          string    `json:"request,omitempty"`
	Response         string    `json:"response,omitempty"`
	CVEID            string    `json:"cve-id,omitempty"`
	Description      string    `json:"description,omitempty"`
	Reference        []string  `json:"reference,omitempty"`
	Tags             string    `json:"tags,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
}

// NucleiScanConfig 扫描配置（字段与旧 CLI 参数语义同名；不再支持的项在
// Scan 里按引擎 Warnings 语义透传并记录日志）。
type NucleiScanConfig struct {
	Templates   []string // 模板路径或 ID
	Tags        []string // 标签过滤
	ExcludeTags []string // 排除标签
	// ExcludeIDs 是误报黑名单：按 template-id 排除（旧 nuclei -eid）。
	ExcludeIDs      []string
	Severity        string        // 严重程度过滤: critical,high,medium,low,info
	ExcludeSeverity string        // 排除严重程度（引擎不支持，忽略并记警告）
	Concurrency     int           // 并发数
	RateLimit       int           // 速率限制
	Timeout         time.Duration // 整轮扫描墙钟上限
	// UserAgent 由调用方按站点会话注入；neutron 无全局头注入点，设置时
	// 记入引擎 Warnings 并忽略（不再能隐匿工具指纹——迁移代价，见交接说明）。
	UserAgent string
}

// NewNucleiCLIScanner 创建引擎扫描器：把 templatesDir 递归加载进独立引擎
// 实例（坏文件记录在 LoadErrors，不阻断其余模板）。
func NewNucleiCLIScanner(templatesDir string) *NucleiCLIScanner {
	scanner := &NucleiCLIScanner{
		templatesDir: templatesDir,
		engine:       &pocengine.Engine{},
		concurrency:  25,
		rateLimit:    150,
		timeout:      5 * time.Minute,
	}
	if templatesDir != "" {
		// 加载期不带 severity/tags 过滤：选择器在 Run 期按每次扫描的配置收窄，
		// 同一引擎实例才能服务不同过滤条件的扫描。单请求超时取引擎默认 10s。
		if err := scanner.engine.LoadTemplateDir(templatesDir, pocengine.FilterOptions{}); err != nil {
			log.Printf("[vulnscan] 模板目录 %s 加载失败: %v", templatesDir, err)
		}
	}
	return scanner
}

// SetResultCallback 设置结果回调函数
func (s *NucleiCLIScanner) SetResultCallback(callback func(*NucleiResult)) {
	s.resultCallback = callback
}

// SetConcurrency 设置并发数
func (s *NucleiCLIScanner) SetConcurrency(c int) {
	if c > 0 {
		s.concurrency = c
	}
}

// SetRateLimit 设置速率限制
func (s *NucleiCLIScanner) SetRateLimit(r int) {
	if r > 0 {
		s.rateLimit = r
	}
}

// buildRunOptions 把扫描配置映射成引擎 RunOptions。引擎不支持的选择
// （ExcludeSeverity / ExcludeTags / UserAgent 全局头）记录日志后忽略；
// 无任何选择器时默认全跑已加载集合——物化目录语义（调用方物化前已做过
// severity/tags/id 筛选，目录本身就是本轮的选定范围），同时满足引擎
// 「选择器至少一个」的防全量扫描守卫。
func (s *NucleiCLIScanner) buildRunOptions(targets []string, config *NucleiScanConfig) (pocengine.RunOptions, error) {
	opts := pocengine.RunOptions{
		Targets:        targets,
		ExcludeIDs:     config.ExcludeIDs,
		ExcludeTags:    config.ExcludeTags,
		Tags:           config.Tags,
		Templates:      config.Templates,
		Concurrency:    config.Concurrency,
		RateLimit:      config.RateLimit,
		IncludeRequest: true, // 命中附带请求/响应原文（对齐旧 JSONL 证据链）
	}
	if config.Severity != "" {
		for _, sev := range strings.Split(config.Severity, ",") {
			if sev = strings.TrimSpace(sev); sev != "" {
				opts.Severity = append(opts.Severity, sev)
			}
		}
	}
	if config.ExcludeSeverity != "" {
		log.Printf("[vulnscan] 引擎不支持 ExcludeSeverity，已忽略: %s", config.ExcludeSeverity)
	}
	if len(config.ExcludeTags) > 0 {
		log.Printf("[vulnscan] 引擎不支持 ExcludeTags，已忽略: %s", strings.Join(config.ExcludeTags, ","))
	}
	if ua := strings.TrimSpace(config.UserAgent); ua != "" {
		opts.Headers = map[string]string{"User-Agent": ua} // 引擎无注入点：记 Warnings 并忽略
	}
	if len(opts.Templates) == 0 && len(opts.Tags) == 0 && len(opts.Severity) == 0 && opts.TemplateType == "" {
		ids := s.engine.TemplateIDs()
		if len(ids) == 0 {
			return opts, fmt.Errorf("无可用模板：模板目录 %s 为空或全部加载失败（loadErrors=%d）",
				s.templatesDir, len(s.engine.LoadErrors()))
		}
		opts.Templates = ids
	}
	return opts, nil
}

// nucleiSiteKey 从目标 URL 取站点键；裸域名/IP 原样返回。
func nucleiSiteKey(target string) string {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		return u.Host
	}
	return target
}

// Scan 执行漏洞扫描
func (s *NucleiCLIScanner) Scan(ctx context.Context, targets []string, config *NucleiScanConfig) ([]*NucleiResult, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("目标列表为空")
	}
	if config == nil {
		config = &NucleiScanConfig{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// 设置超时
	timeout := s.timeout
	if config.Timeout > 0 {
		timeout = config.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	opts, err := s.buildRunOptions(targets, config)
	if err != nil {
		s.recordIncompleteMeta(len(targets), nil, "构建扫描配置失败: "+err.Error())
		return nil, err
	}
	opts.MaxDuration = timeout

	res, err := s.engine.Run(ctx, opts)
	if err != nil {
		s.recordIncompleteMeta(len(targets), nil, "引擎执行失败: "+err.Error())
		return nil, fmt.Errorf("引擎执行失败: %w", err)
	}
	for _, w := range res.Warnings {
		log.Printf("[vulnscan] 引擎警告: %s", w)
	}

	results := make([]*NucleiResult, 0, len(res.Results))
	for i := range res.Results {
		r := res.Results[i]
		result := mapEngineResult(&r)
		results = append(results, result)
		if s.resultCallback != nil {
			s.resultCallback(result)
		}
	}
	s.lastMeta = NucleiScanMeta{
		Targets:       res.Targets,
		Templates:     res.Templates,
		TemplateIDs:   append([]string(nil), res.TemplateIDs...),
		PairsTotal:    res.PairsTotal,
		PairsMatched:  res.PairsMatched,
		PairsClean:    res.PairsClean,
		PairsExecuted: res.PairsExecuted,
		PairsFailed:   res.PairsFailed,
		Complete:      res.Complete,
		Warnings:      append([]string(nil), res.Warnings...),
		Failures:      append([]string(nil), res.FailureSamples...),
		Duration:      res.Duration,
	}
	return results, nil
}

// mapEngineResult 把引擎命中映射成对外结果结构（JSON 字段名不变）。
func mapEngineResult(r *pocengine.Result) *NucleiResult {
	out := &NucleiResult{
		TemplateID:       r.TemplateID,
		TemplateName:     r.Name,
		Severity:         r.Severity,
		Host:             r.Host,
		URL:              r.MatchedAt,
		Matched:          r.MatchedAt,
		ExtractedResults: r.Extracted,
		Request:          r.Request,
		Response:         r.Response,
		Timestamp:        time.Now(),
	}
	if out.URL == "" {
		out.URL = r.URL
	}
	if ts, err := time.Parse(time.RFC3339, r.Timestamp); err == nil {
		out.Timestamp = ts
	}
	return out
}

// ScanSingle 扫描单个目标
func (s *NucleiCLIScanner) ScanSingle(ctx context.Context, target string, config *NucleiScanConfig) ([]*NucleiResult, error) {
	return s.Scan(ctx, []string{target}, config)
}

// ScanWithTemplateID 使用指定模板扫描。entry 为绝对路径或 .yaml 文件时按路径
// 选择；否则按模板 ID 在已加载集合中匹配（物化文件名是净化后的 ID，不再拼
// id+".yaml" 猜路径）。
func (s *NucleiCLIScanner) ScanWithTemplateID(ctx context.Context, targets []string, templateIDs []string) ([]*NucleiResult, error) {
	config := &NucleiScanConfig{
		Templates: templateIDs,
	}
	return s.Scan(ctx, targets, config)
}

// ScanBySeverity 按严重程度扫描
func (s *NucleiCLIScanner) ScanBySeverity(ctx context.Context, targets []string, severity string) ([]*NucleiResult, error) {
	config := &NucleiScanConfig{
		Severity: severity,
	}
	return s.Scan(ctx, targets, config)
}

// ScanByTags 按标签扫描
func (s *NucleiCLIScanner) ScanByTags(ctx context.Context, targets []string, tags []string) ([]*NucleiResult, error) {
	config := &NucleiScanConfig{
		Tags: tags,
	}
	return s.Scan(ctx, targets, config)
}

// VerifyVulnerability 验证漏洞（重新扫描确认）
func (s *NucleiCLIScanner) VerifyVulnerability(ctx context.Context, target string, templateID string) (*NucleiResult, error) {
	results, err := s.ScanWithTemplateID(ctx, []string{target}, []string{templateID})
	if err != nil {
		return nil, err
	}

	if len(results) > 0 {
		return results[0], nil
	}

	return nil, nil // 未验证到漏洞
}

// IsAvailable 检查引擎是否可用：有编译成功的模板，且失败的不是全部
// （全失败说明模板目录不可用，而不是个别模板语法问题）。
// 此前的表达式 `len(LoadErrors()) < count+len(LoadErrors())` 恒等于 count>0，
// 「失败的不是全部」那一半从未生效——按明确的形式重写。
func (s *NucleiCLIScanner) IsAvailable() bool {
	if s == nil || s.engine == nil {
		return false
	}
	loaded := s.engine.Count()
	if loaded <= 0 {
		return false
	}
	loadErrors := len(s.engine.LoadErrors())
	total := loaded + loadErrors
	return loadErrors < total
}

// GetVersion 返回引擎标识（无二进制版本概念）。
func (s *NucleiCLIScanner) GetVersion() string {
	return "neutron in-process engine (pocengine)"
}

// Close 关闭扫描器（进程内引擎无需清理）
func (s *NucleiCLIScanner) Close() {
	// 进程内引擎不需要清理
}

// 全局实例
var GlobalNucleiScanner *NucleiCLIScanner

// InitGlobalNucleiScanner 初始化全局 Nuclei 扫描器
func InitGlobalNucleiScanner(templatesDir string) {
	GlobalNucleiScanner = NewNucleiCLIScanner(templatesDir)
}
