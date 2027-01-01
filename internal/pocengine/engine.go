// Package pocengine 是 PoC 执行引擎适配器：以 neutron（chainreactors 的
// nuclei 兼容引擎，c1ayooo/neutron fork，本地 replace third_party/neutron）
// 进程内执行 nuclei 兼容 YAML 模板，**取代 nuclei 二进制**。
//
// neutron 缺的三件事在这里补齐（调研结论，见 2026-12-24 交接）：
//   - panic 隔离：引擎执行路径无 recover，坏模板会崩进程——每个模板执行
//     包一层 goroutine + defer recover；
//   - 墙钟超时：neutron 的 ctx 不会传入在途请求——每对「目标×模板」用
//     goroutine + select 做硬超时；
//   - 速率近似：neutron 无速率限制器——按「目标×模板对」的全局节流近似
//     nuclei -rate-limit 语义（模板内部的多次 mutation 请求不受控，如实
//     记录为近似）。
//
// 另有连接级加固：编译选项注入 safehttp 安全拨号器（safedial.go），全部实际
// 出站连接（http/network/ssl，含 redirects: true 的每一跳）在 connect 前逐 IP
// 复检 SSRF——请求前预检（safehttp.CheckHost）与它两层叠加，关掉预检的
// DNS 重绑定与重定向窗口。
//
// 兼容性边界（neutron 不支持，含这些块的模板在编译期被剔除并记数）：
// unsafe / race / headless / workflow / dns / file / code / interactsh。
package pocengine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	neutprotocols "github.com/chainreactors/neutron/protocols"
	neuttemplates "github.com/chainreactors/neutron/templates"
)

// RunOptions 是一次 PoC 扫描的参数。选择器（Templates/Tags/Severity/Type）
// 至少给一个，避免无意中全量扫描。字段与被取代的 nuclei 运行时契约同名，
// 调用方迁移零成本；不再支持的字段保留但行为变化处有注释。
type RunOptions struct {
	Targets   []string
	Templates []string // 模板 ID（对已加载集合）或磁盘上的模板文件/目录路径
	Tags      []string
	Severity  []string
	// ExcludeTags/ExcludeIDs 是误报黑名单（对齐原 nuclei -exclude-tags/-eid）。
	ExcludeTags []string
	ExcludeIDs  []string
	// TemplateType 过滤协议类型：http / network。
	TemplateType string

	// Headers 原 nuclei -H 全局头：neutron 无全局头注入点，设置时记入
	// Warnings 并忽略（不再静默）。
	Headers        map[string]string
	Proxy          string
	RateLimit      int // 目标×模板 对/秒的全局节流近似；<=0 取 50
	BulkSize       int // 已无对应语义，忽略
	Concurrency    int // 目标级并发；<=0 取 10
	RequestTimeout int // 单请求超时（秒）；<=0 取 10
	Retries        int // neutron 无重试语义，忽略
	// Interactsh neutron 不支持（无 OOB 实现）：设置时记入 Warnings 并忽略。
	Interactsh     bool
	MaxDuration    time.Duration // 整次扫描的墙钟上限；0 取默认 30 分钟
	IncludeRequest bool          // 命中结果附带请求/响应原文（对齐 -irr）
}

// Result 是一条结构化的命中。字段与被取代的 nuclei 运行时契约同名。
type Result struct {
	TemplateID  string   `json:"template_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Type        string   `json:"type"`
	Host        string   `json:"host,omitempty"`
	MatchedAt   string   `json:"matched_at,omitempty"`
	URL         string   `json:"url,omitempty"`
	MatcherName string   `json:"matcher_name,omitempty"`
	Extracted   []string `json:"extracted,omitempty"`
	Timestamp   string   `json:"timestamp,omitempty"`
	Request     string   `json:"request,omitempty"`
	Response    string   `json:"response,omitempty"`
}

// RunResult 是一次扫描的汇总。
type RunResult struct {
	Results     []Result `json:"results"`
	Total       int      `json:"total"`
	Targets     int      `json:"targets"`
	Templates   int      `json:"templates"`
	TemplateIDs []string `json:"template_ids,omitempty"`
	// 覆盖信息：PairsTotal = 目标数 × 选中模板数；只有每一对都明确执行
	// （命中或干净未命中）且没有失败/超时/panic，Complete 才为 true。
	// 执行出错/超时不能再被当成「未命中」，否则会误导上层关闭旧漏洞。
	PairsTotal     int           `json:"pairs_total"`
	PairsMatched   int           `json:"pairs_matched"`
	PairsClean     int           `json:"pairs_clean"`
	PairsExecuted  int           `json:"pairs_executed"`
	PairsFailed    int           `json:"pairs_failed"`
	Complete       bool          `json:"complete"`
	FailureSamples []string      `json:"failure_samples,omitempty"`
	Duration       time.Duration `json:"duration"`
	Warnings       []string      `json:"warnings,omitempty"`
}

// Engine 持有已编译的模板集合。Load 后并发读安全（模板切片只读）。
type Engine struct {
	mu         sync.RWMutex
	tpls       []*neuttemplates.Template
	loadErrors []string // 每文件加载/编译失败原因（不支持协议、语法、坏 YAML）

	timeoutSec int
	proxy      string
}

// LoadError 单条加载失败记录。
type LoadError struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// LoadTemplateDir 递归加载目录下的 .yaml/.yml 模板：逐文件解析（坏文件单独
// 记录而不是整目录失败），按过滤条件筛选后逐个编译（neutron 不支持的协议
// 与语法在编译期暴露）。重复调用是整体替换：每次调用重置引擎模板集。
func (e *Engine) LoadTemplateDir(dir string, filter FilterOptions) error {
	paths, walkErr := collectYAML(dir)
	tpls := make([]*neuttemplates.Template, 0, len(paths))
	loadErrors := make([]string, 0, 8)
	record := func(path, reason string) {
		if len(loadErrors) < 200 {
			loadErrors = append(loadErrors, filepath.Base(path)+": "+reason)
		}
	}
	if walkErr != nil {
		return fmt.Errorf("遍历模板目录失败: %w", walkErr)
	}
	for _, p := range paths {
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			record(p, "读取失败: "+rerr.Error())
			continue
		}
		tpl, lerr := neuttemplates.Load(data)
		if lerr != nil {
			record(p, "解析失败: "+lerr.Error())
			continue
		}
		if !filter.allows(tpl) {
			continue
		}
		tpls = append(tpls, tpl)
	}

	timeout := filter.TimeoutSeconds
	if timeout <= 0 {
		timeout = 10
	}
	e.mu.Lock()
	e.timeoutSec = timeout
	e.proxy = filter.Proxy
	e.loadErrors = loadErrors
	e.mu.Unlock()

	// 连接级 SSRF 校验随编译选项注入（safedial.go）：所有实际出站连接
	// （含 redirects: true 的每一跳）在 connect 前逐 IP 复检，关掉预检的
	// DNS 重绑定窗口。
	dial := safeDialContext(filter.Proxy, timeout)
	compiled := make([]*neuttemplates.Template, 0, len(tpls))
	for _, tpl := range tpls {
		opts := &neutprotocols.ExecuterOptions{
			Options: &neutprotocols.Options{
				Timeout:     timeout,
				ProxyURL:    filter.Proxy,
				DialContext: dial,
			},
		}
		if cerr := tpl.Compile(opts); cerr != nil {
			// neutron 不支持的块（unsafe/workflow/无 executor 等）在此暴露。
			record(tpl.Id, "编译失败: "+cerr.Error())
			continue
		}
		compiled = append(compiled, tpl)
	}
	e.mu.Lock()
	e.tpls = compiled
	e.mu.Unlock()
	return nil
}

// LoadTemplateFile 加载单个模板文件（neutron-runner 用：靶场验证每次只带一个
// 模板进沙箱）。语义与 LoadTemplateDir 一致：解析/编译失败原样返回错误（neutron
// 不支持的块在此暴露），成功后引擎模板集就是这一个模板，返回其 ID 供 Run 的
// Templates 选择器使用。
func (e *Engine) LoadTemplateFile(path string, filter FilterOptions) (string, error) {
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return "", fmt.Errorf("读取模板失败: %w", rerr)
	}
	tpl, lerr := neuttemplates.Load(data)
	if lerr != nil {
		return "", fmt.Errorf("模板解析失败: %w", lerr)
	}
	if !filter.allows(tpl) {
		return "", fmt.Errorf("模板被过滤条件排除（severity/tags/type）")
	}
	timeout := filter.TimeoutSeconds
	if timeout <= 0 {
		timeout = 10
	}
	opts := &neutprotocols.ExecuterOptions{
		Options: &neutprotocols.Options{
			Timeout:     timeout,
			ProxyURL:    filter.Proxy,
			DialContext: safeDialContext(filter.Proxy, timeout),
		},
	}
	if cerr := tpl.Compile(opts); cerr != nil {
		return "", fmt.Errorf("模板编译失败（neutron 不支持的块或语法）: %w", cerr)
	}
	e.mu.Lock()
	e.timeoutSec = timeout
	e.proxy = filter.Proxy
	e.loadErrors = nil
	e.tpls = []*neuttemplates.Template{tpl}
	e.mu.Unlock()
	return tpl.Id, nil
}

// FilterOptions 加载期过滤与编译参数。
type FilterOptions struct {
	Severity       []string // 小写精确匹配 Info.Severity；空 = 不过滤
	Tags           []string // 任一命中即保留；空 = 不过滤
	ExcludeIDs     []string
	TemplateType   string // http / network；空 = 不过滤
	TimeoutSeconds int    // <=0 取 10
	Proxy          string
}

func (f FilterOptions) allows(t *neuttemplates.Template) bool {
	if t == nil {
		return false
	}
	if len(f.ExcludeIDs) > 0 && containsFold(f.ExcludeIDs, t.Id) {
		return false
	}
	sev := strings.ToLower(strings.TrimSpace(t.Info.Severity))
	if len(f.Severity) > 0 && !containsFold(f.Severity, sev) {
		return false
	}
	if len(f.Tags) > 0 && !anyTagMatches(t, f.Tags) {
		return false
	}
	if f.TemplateType != "" {
		switch strings.ToLower(f.TemplateType) {
		case "http":
			if len(t.RequestsHTTP) == 0 {
				return false
			}
		case "network":
			if len(t.RequestsNetwork) == 0 {
				return false
			}
		}
	}
	return true
}

func anyTagMatches(t *neuttemplates.Template, want []string) bool {
	tags := templateTags(t)
	for _, w := range want {
		if containsFold(tags, w) {
			return true
		}
	}
	return false
}

// templateTags Info.Tags 是逗号分隔字符串；另并入模板级 Fingers（neutron
// 自有的指纹字段常被当 tag 用）。
func templateTags(t *neuttemplates.Template) []string {
	out := []string{}
	for _, s := range strings.Split(t.Info.Tags, ",") {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			out = append(out, s)
		}
	}
	for _, f := range t.Fingers {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func containsFold(list []string, v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	for _, s := range list {
		if strings.ToLower(strings.TrimSpace(s)) == v {
			return true
		}
	}
	return false
}

func collectYAML(dir string) ([]string, error) {
	var out []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil // 单个不可达路径不阻断
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// Count 返回已编译模板数。
func (e *Engine) Count() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.tpls)
}

// LoadErrors 返回加载/编译失败记录（截断到 200 条）。
func (e *Engine) LoadErrors() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, len(e.loadErrors))
	copy(out, e.loadErrors)
	return out
}

// TemplateIDs 返回已编译模板的 ID 列表（排查/展示用）。
func (e *Engine) TemplateIDs() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.tpls))
	for _, t := range e.tpls {
		out = append(out, t.Id)
	}
	sort.Strings(out)
	return out
}
