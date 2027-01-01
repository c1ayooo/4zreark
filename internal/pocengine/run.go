package pocengine

// run.go：一次扫描的编排——目标×模板对的全局节流、目标级并发、每对执行的
// panic 隔离与墙钟硬超时、命中结果映射（对齐被取代的 nuclei 运行时契约）。

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	neutprotocols "github.com/chainreactors/neutron/protocols"
	neuttemplates "github.com/chainreactors/neutron/templates"
)

const (
	defaultRateLimit      = 50 // 对/秒（nuclei -rate-limit 默认同值）
	defaultConcurrency    = 10 // 目标级并发
	defaultRequestTimeout = 10 // 秒
	maxTargets            = 500
	pairTimeoutMin        = 30 * time.Second
	pairTimeoutMax        = 5 * time.Minute
	defaultMaxDuration    = 30 * time.Minute
)

// Run 执行一次扫描：对每个目标跑选中模板，收集命中。
// 选择器（Templates/Tags/Severity/TemplateType）至少给一个。
func (e *Engine) Run(ctx context.Context, opts RunOptions) (*RunResult, error) {
	if e == nil {
		return nil, fmt.Errorf("引擎未初始化")
	}
	targets, err := normalizeTargets(opts.Targets)
	if err != nil {
		return nil, err
	}
	if len(opts.Templates) == 0 && len(opts.Tags) == 0 && len(opts.Severity) == 0 &&
		strings.TrimSpace(opts.TemplateType) == "" {
		return nil, fmt.Errorf("必须指定 templates、tags、severity 或 type 之一；避免无选择器全量扫描")
	}

	e.mu.RLock()
	all := append([]*neuttemplates.Template(nil), e.tpls...)
	timeoutSec := e.timeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultRequestTimeout
	}
	e.mu.RUnlock()
	if len(all) == 0 {
		return nil, fmt.Errorf("引擎无已加载模板：先 LoadTemplateDir")
	}

	var warnings []string
	if opts.Interactsh {
		warnings = append(warnings, "neutron 不支持 interactsh/OOB，该选项已忽略（含 OOB 的模板不会命中）")
	}
	if len(opts.Headers) > 0 {
		warnings = append(warnings, "neutron 无全局头注入点，Headers 已忽略")
	}
	if opts.Retries > 0 {
		warnings = append(warnings, "neutron 无重试语义，Retries 已忽略")
	}

	selected, err := e.selectTemplates(all, opts)
	if err != nil {
		return nil, err
	}

	conc := opts.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	if conc > 64 {
		conc = 64
	}
	rate := opts.RateLimit
	if rate <= 0 {
		rate = defaultRateLimit
	}
	maxDur := opts.MaxDuration
	if maxDur <= 0 {
		maxDur = defaultMaxDuration
	}
	runCtx, cancel := context.WithTimeout(ctx, maxDur)
	defer cancel()

	start := time.Now()
	templateIDs := make([]string, 0, len(selected))
	for _, tpl := range selected {
		templateIDs = append(templateIDs, tpl.Id)
	}
	res := &RunResult{
		Targets:     len(targets),
		Templates:   len(selected),
		TemplateIDs: templateIDs,
		PairsTotal:  len(targets) * len(selected),
	}

	throttle := newThrottle(rate) // 目标×模板对的全局节流（近似 -rate-limit）

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		targetCh = make(chan string)
	)
	workers := conc
	if workers > len(targets) {
		workers = len(targets)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range targetCh {
				if runCtx.Err() != nil {
					return
				}
				for _, tpl := range selected {
					if runCtx.Err() != nil {
						return
					}
					if !throttle.wait(runCtx) {
						return
					}
					outcome := executePair(runCtx, tpl, target, timeoutSec, opts.IncludeRequest)
					mu.Lock()
					switch outcome.status {
					case pairMatched:
						res.PairsMatched++
						res.PairsExecuted++
						if outcome.hit != nil {
							res.Results = append(res.Results, *outcome.hit)
						}
					case pairClean:
						res.PairsClean++
						res.PairsExecuted++
					default:
						res.PairsFailed++
						if len(res.FailureSamples) < 5 {
							res.FailureSamples = append(res.FailureSamples,
								fmt.Sprintf("%s @ %s: %s", tpl.Id, target, outcome.reason))
						}
					}
					mu.Unlock()
				}
			}
		}()
	}
	go func() {
		defer close(targetCh)
		for _, t := range targets {
			select {
			case <-runCtx.Done():
				return
			case targetCh <- t:
			}
		}
	}()
	wg.Wait()
	res.Duration = time.Since(start)
	res.Total = len(res.Results)
	res.Complete = res.PairsTotal > 0 &&
		res.PairsExecuted == res.PairsTotal &&
		res.PairsFailed == 0 &&
		ctx.Err() == nil &&
		runCtx.Err() == nil
	SortResults(res.Results)
	if runCtx.Err() != nil && ctx.Err() == nil {
		warnings = append(warnings, fmt.Sprintf("扫描达到 %s 墙钟上限，返回部分结果", maxDur))
	}
	if res.PairsFailed > 0 {
		warnings = append(warnings, fmt.Sprintf("%d 对目标/模板执行失败、超时或 panic，本轮覆盖不完整（不能据此关闭漏洞）", res.PairsFailed))
	}
	res.Warnings = warnings
	return res, nil
}

// selectTemplates 运行期模板选择：Templates 条目是模板 ID（对已加载集合）
// 或磁盘路径（文件/目录，现场解析编译）；Tags/Severity/Type 再做一轮收窄。
// 选择器结果为空且给了选择器时报错，避免全量扫描。
func (e *Engine) selectTemplates(all []*neuttemplates.Template, opts RunOptions) ([]*neuttemplates.Template, error) {
	filter := FilterOptions{
		Severity:     opts.Severity,
		Tags:         opts.Tags,
		ExcludeIDs:   opts.ExcludeIDs,
		TemplateType: opts.TemplateType,
		TimeoutSeconds: func() int {
			if opts.RequestTimeout > 0 {
				return opts.RequestTimeout
			}
			return defaultRequestTimeout
		}(),
		Proxy: opts.Proxy,
	}
	if len(opts.Templates) == 0 {
		out := make([]*neuttemplates.Template, 0, len(all))
		for _, t := range all {
			if filter.allows(t) {
				out = append(out, t)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("选择器没有命中任何模板")
		}
		return out, nil
	}

	byID := make(map[string]*neuttemplates.Template, len(all))
	for _, t := range all {
		byID[strings.ToLower(t.Id)] = t
	}
	var out []*neuttemplates.Template
	seen := map[*neuttemplates.Template]bool{}
	for _, entry := range opts.Templates {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if st, serr := os.Stat(entry); serr == nil && !st.IsDir() {
			data, rerr := os.ReadFile(entry)
			if rerr != nil {
				return nil, fmt.Errorf("读取模板 %s 失败: %w", entry, rerr)
			}
			tpl, lerr := neuttemplates.Load(data)
			if lerr != nil {
				return nil, fmt.Errorf("解析模板 %s 失败: %w", entry, lerr)
			}
			if filter.allows(tpl) {
				if cerr := tpl.Compile(&neutprotocols.ExecuterOptions{
					Options: &neutprotocols.Options{
						Timeout:     filter.TimeoutSeconds,
						ProxyURL:    filter.Proxy,
						DialContext: safeDialContext(filter.Proxy, filter.TimeoutSeconds),
					},
				}); cerr == nil {
					if !seen[tpl] {
						out = append(out, tpl)
						seen[tpl] = true
					}
				}
			}
			continue
		}
		if tpl, ok := byID[strings.ToLower(entry)]; ok && filter.allows(tpl) && !seen[tpl] {
			out = append(out, tpl)
			seen[tpl] = true
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Templates 选择器没有命中任何已加载模板")
	}
	return out, nil
}

type pairStatus int

const (
	pairClean pairStatus = iota
	pairMatched
	pairFailed
)

type pairOutcome struct {
	hit    *Result
	status pairStatus
	reason string
}

// executePair 单对「目标×模板」执行：独立 goroutine + recover + 墙钟硬超时
// （neutron 的外层 ctx 不会传入在途请求，引擎也无 panic 隔离）。
// 明确区分「干净未命中」「命中」「失败/超时/panic」：后者计入 PairsFailed，
// 让上层知道该对覆盖不完整，不能因为没返回结果就当成已排除。
func executePair(ctx context.Context, tpl *neuttemplates.Template, target string, timeoutSec int, includeRequest bool) pairOutcome {
	done := make(chan pairOutcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- pairOutcome{status: pairFailed, reason: fmt.Sprintf("template panic: %v", r)}
			}
		}()
		result, events, err := tpl.ExecuteWithEvents(target, nil)
		if err != nil {
			done <- pairOutcome{status: pairFailed, reason: "execute error: " + err.Error()}
			return
		}
		if result == nil {
			// neutron 对「所有 matcher 均未命中」返回 (nil, nil)；
			// 这是明确执行完成的干净未命中，不是执行失败。
			done <- pairOutcome{status: pairClean}
			return
		}
		if !result.Matched {
			done <- pairOutcome{status: pairClean}
			return
		}
		hit := &Result{
			TemplateID: tpl.Id,
			Name:       tpl.Info.Name,
			Severity:   strings.ToLower(orDefault(tpl.Info.Severity, "unknown")),
			Type:       protocolTypeOf(tpl),
			URL:        target,
			MatchedAt:  target,
			Host:       hostOf(target),
			Timestamp:  time.Now().Format(time.RFC3339),
		}
		for i := range events {
			ev := events[i]
			if ev.MatcherName != "" && hit.MatcherName == "" {
				hit.MatcherName = ev.MatcherName
			}
			if len(ev.ExtractedResults) > 0 {
				hit.Extracted = append(hit.Extracted, ev.ExtractedResults...)
			}
			if includeRequest {
				if hit.Request == "" && ev.Request != "" {
					hit.Request = truncate(ev.Request, 8000)
				}
				if hit.Response == "" && ev.Response != "" {
					hit.Response = truncate(ev.Response, 8000)
				}
			}
		}
		done <- pairOutcome{hit: hit, status: pairMatched}
	}()

	timer := time.NewTimer(pairTimeoutFor(timeoutSec))
	defer timer.Stop()
	select {
	case o := <-done:
		return o
	case <-ctx.Done():
		return pairOutcome{status: pairFailed, reason: "scan context canceled or deadline exceeded"}
	case <-timer.C:
		return pairOutcome{status: pairFailed, reason: "template pair timed out"}
	}
}

func pairTimeoutFor(timeoutSec int) time.Duration {
	p := time.Duration(timeoutSec) * time.Second * 4
	if p < pairTimeoutMin {
		p = pairTimeoutMin
	}
	if p > pairTimeoutMax {
		p = pairTimeoutMax
	}
	return p
}

func protocolTypeOf(t *neuttemplates.Template) string {
	if len(t.RequestsHTTP) > 0 {
		return "http"
	}
	if len(t.RequestsNetwork) > 0 {
		return "network"
	}
	return "http"
}

func hostOf(target string) string {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		return u.Host
	}
	if i := strings.Index(target, "://"); i >= 0 {
		target = target[i+3:]
	}
	if i := strings.IndexAny(target, "/"); i >= 0 {
		target = target[:i]
	}
	return target
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func truncate(s string, n int) string {
	if n > 0 && len(s) > n {
		return s[:n] + "…(截断)"
	}
	return s
}

func normalizeTargets(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if len(t) > 2048 || strings.ContainsAny(t, "\r\n\t") {
			return nil, fmt.Errorf("目标格式不合法: %q", raw)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
		if len(out) > maxTargets {
			return nil, fmt.Errorf("单次扫描目标最多 %d 个", maxTargets)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("targets 不能为空")
	}
	return out, nil
}

// SortResults 按严重等级排序，供调用方稳定展示。
func SortResults(in []Result) {
	rank := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
	sort.SliceStable(in, func(a, b int) bool {
		ra, rb := rank[strings.ToLower(in[a].Severity)], rank[strings.ToLower(in[b].Severity)]
		if ra != rb {
			return ra > rb
		}
		return in[a].TemplateID < in[b].TemplateID
	})
}

// throttle 按「对/秒」做全局匀速发车（近似 nuclei -rate-limit 语义）。
type throttle struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newThrottle(perSecond int) *throttle {
	if perSecond <= 0 {
		perSecond = defaultRateLimit
	}
	if perSecond > 1000 {
		perSecond = 1000
	}
	return &throttle{interval: time.Second / time.Duration(perSecond)}
}

// wait 阻塞到本对的发车时刻；ctx 取消返回 false。
func (t *throttle) wait(ctx context.Context) bool {
	t.mu.Lock()
	now := time.Now()
	if t.next.Before(now) {
		t.next = now
	}
	wait := t.next.Sub(now)
	t.next = t.next.Add(t.interval)
	t.mu.Unlock()
	if wait <= 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
