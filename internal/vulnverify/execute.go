package vulnverify

// 任务执行：召回 → scope 校验 → 引擎最小验证（限流/超时）→ 命中映射 →
// 命中回调。单任务全链路失败只标 failed，不拖垮 worker。
// 执行载体是进程内 neutron 引擎（internal/pocengine）：只挂召回的具体模板
// 文件（拒绝目录——目录会跑全库），severity 复核一遍，资源参数硬上限。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/pocengine"
)

// 默认资源上限（配置只能调小，不能放大——见 RunOptions 的 rate 硬顶）。
const (
	jobTimeoutBase   = 8 * time.Minute // 单任务硬超时（引擎 MaxDuration）
	probeTimeoutSecs = 8               // 单请求超时（秒）
	maxRateLimit     = 50              // 速率硬上限：自动链路不允许高打
)

// process 单任务全流程。
func (s *Service) process(ctx context.Context, task Task) {
	finish := func(status, vulnID, errMsg string, templateIDs []string) {
		if s.opts.Store != nil {
			_ = s.opts.Store.FinishJob(task, status, vulnID, errMsg, templateIDs)
		}
		if s.opts.OnJobDone != nil {
			s.opts.OnJobDone(taskKey(task), status)
		}
		log.Printf("[vulnverify] 任务完结 target=%s product=%s status=%s vuln=%s err=%s", task.Target, task.Product, status, vulnID, errMsg)
	}

	cfg := s.config()
	if !cfg.EnabledOrDefault() {
		finish("skipped_disabled", "", "", nil)
		return
	}
	// scope 硬校验：fail-closed（nil 校验器 = 无 scope 能力，不自动打）。
	if s.opts.ScopeCheck == nil {
		finish("skipped_out_of_scope", "", "scope 校验器未注入", nil)
		return
	}
	if err := s.opts.ScopeCheck(ctx, task.ProjectID, task.Target); err != nil {
		log.Printf("[vulnverify] 目标出界，跳过 target=%s: %v", task.Target, err)
		finish("skipped_out_of_scope", "", err.Error(), nil)
		return
	}
	refs, err := s.recall(ctx, task)
	if err != nil {
		finish("failed", "", err.Error(), nil)
		return
	}
	// 误报黑名单：召回出的模板先按 template-id 过滤，被拉黑的不再验证。
	if n := len(refs); n > 0 && len(cfg.DenyTemplateIDs) > 0 {
		kept := refs[:0:0]
		for _, ref := range refs {
			if !cfg.Denied(ref.ID) {
				kept = append(kept, ref)
			}
		}
		refs = kept
	}
	if len(refs) == 0 {
		finish("miss", "", "", nil) // 无召回：无已知模板可验证
		return
	}
	// 模板根：Recall 侧物化产物目录（调用方注入；可多根，官方在前自定义在后）。
	roots := []string{}
	if s.opts.TemplatesRoot != nil {
		if root := strings.TrimSpace(s.opts.TemplatesRoot()); root != "" {
			roots = append(roots, root)
		}
	}
	// 只允许 http 类模板（双保险：Recall 侧已过滤），文件按序在根下解析，
	// 首个命中者生效；全部缺失视为 miss（模板目录未物化？）。
	templatePaths := resolveTemplatePaths(roots, refs)
	if len(templatePaths) == 0 {
		finish("miss", "", "", nil)
		return
	}
	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		ids = append(ids, r.ID)
	}

	// 独立引擎实例：自动验证与手动扫描的模板目录不同，各自加载互不冲模板。
	// 引擎加载失败/零模板时 Run 会报错，任务标 failed，不影响其余任务。
	engine := &pocengine.Engine{}
	proxy := ""
	if s.opts.ProxyURLFunc != nil {
		// 出口按「本次任务的目标」解析：引擎的代理是整次运行一个串（neutron 的
		// ProxyURL），旁路只能按目标 host 判定；目标页内跨 host 的跳转不逐跳重判。
		proxy = strings.TrimSpace(s.opts.ProxyURLFunc(task.Target))
	}
	for _, root := range roots {
		if lerr := engine.LoadTemplateDir(root, pocengine.FilterOptions{
			TimeoutSeconds: probeTimeoutSecs,
			Proxy:          proxy,
		}); lerr != nil {
			log.Printf("[vulnverify] 模板根 %s 加载失败: %v", root, lerr)
		}
	}

	// severity 复核：只保留合法值（召回侧漏网兜底），引擎在运行期再按它收窄。
	opts := pocengine.RunOptions{
		Targets:        []string{task.Target},
		Templates:      templatePaths,
		Severity:       normalizeSeverities(s.severities()),
		ExcludeIDs:     cfg.DenyTemplateIDs,
		RateLimit:      cfg.RateLimitEffective(),
		RequestTimeout: probeTimeoutSecs,
		MaxDuration:    jobTimeoutBase,
		IncludeRequest: true, // 命中附带请求/响应原文（提取链原料）
	}
	res, runErr := engine.Run(ctx, opts)
	if runErr != nil {
		finish("failed", "", fmt.Sprintf("引擎执行失败: %v", runErr), ids)
		return
	}
	if res.Total == 0 {
		finish("miss", "", "", ids)
		return
	}

	// 命中：逐模板回调，任一落库失败不影响其余
	hitVulnID := ""
	var hitErrs []string
	for i := range res.Results {
		m := &res.Results[i]
		if s.opts.RecordHit == nil {
			break
		}
		hit := s.buildHit(task, cfg, m, refs, ids, res)
		if vID, rerr := s.recordHit(ctx, hit); rerr != nil {
			hitErrs = append(hitErrs, rerr.Error())
			log.Printf("[vulnverify] 命中落库失败 template=%s: %v", m.TemplateID, rerr)
		} else if hitVulnID == "" {
			hitVulnID = vID
		}
	}
	if hitVulnID != "" {
		finish("hit", hitVulnID, strings.Join(hitErrs, "; "), ids)
		return
	}
	if len(hitErrs) > 0 {
		finish("failed", "", strings.Join(hitErrs, "; "), ids)
		return
	}
	finish("miss", "", "", ids)
}

// buildHit 把引擎命中映射成 HitResult（落库/证据/提取链消费的结构）。
// 同模板多命中只取首条（单目标单模板天然至多一条，防御性去重）。
func (s *Service) buildHit(task Task, cfg Config, m *pocengine.Result, refs []TemplateRef, ids []string, res *pocengine.RunResult) HitResult {
	hit := HitResult{
		Severity:         m.Severity,
		ProjectID:        task.ProjectID,
		Target:           task.Target,
		Product:          task.Product,
		TemplateID:       m.TemplateID,
		TemplateName:     m.Name,
		MatchedAt:        m.MatchedAt,
		Host:             m.Host,
		ExtractedResults: m.Extracted,
		Request:          m.Request,
		Response:         m.Response,
		// CurlCommand：引擎无 curl 复现语义，留空（备份文件复现链按需降级）。
		RawOutput: clipText(engineRawOutput(res), 256<<10),
		Command: fmt.Sprintf("pocengine run --target %s --templates %s --severity %s",
			task.Target, strings.Join(ids, ","), strings.Join(normalizeSeverities(s.severities()), ",")),
	}
	// 模板库侧元数据回填：描述/召回 severity（引擎结果不带这些 info）。
	for _, r := range refs {
		if r.ID == m.TemplateID {
			hit.TemplateDescription = r.Description
			hit.TemplateSeverity = r.Severity
			break
		}
	}
	// 标题带组件/漏洞名（模板 info.name），比裸模板 id 可检索（F9：与人工记录链标题规范对齐）
	if name := strings.TrimSpace(m.Name); name != "" {
		hit.VulnTitle = fmt.Sprintf("nuclei 自动验证命中：%s（%s）", name, m.TemplateID)
	} else {
		hit.VulnTitle = "nuclei 自动验证命中：" + m.TemplateID
	}
	return hit
}

// engineRawOutput 把整次引擎结果序列化成证据正文（对齐旧「完整 stdout」口径）。
func engineRawOutput(res *pocengine.RunResult) string {
	raw, err := json.Marshal(res)
	if err != nil {
		return ""
	}
	return string(raw)
}

// resolveTemplatePaths 把召回的模板相对路径按序在根下解析成绝对路径。
// 首根优先（官方在前、自定义在后），缺失跳过；非 http/ 前缀拒绝。
func resolveTemplatePaths(roots []string, refs []TemplateRef) []string {
	if len(roots) == 0 {
		roots = []string{""} // 无根配置：按相对路径直查（保留旧行为）
	}
	var paths []string
	for _, r := range refs {
		if !strings.HasPrefix(r.Path, "http/") {
			continue // 只允许 http 类模板（双保险：Recall 侧已过滤）
		}
		p := ""
		for _, root := range roots {
			candidate := r.Path
			if root != "" {
				candidate = filepath.Join(root, filepath.FromSlash(r.Path))
			}
			if _, err := os.Stat(candidate); err != nil {
				continue // 该根下缺失，尝试下一个根
			}
			p = candidate
			break
		}
		if p == "" {
			continue // 所有根下都缺失：跳过
		}
		paths = append(paths, p)
	}
	return paths
}

// normalizeSeverities severity 复核：只保留合法值（召回侧漏网兜底）。
func normalizeSeverities(severities []string) []string {
	sevSet := map[string]bool{}
	for _, sv := range severities {
		sevSet[strings.ToLower(strings.TrimSpace(sv))] = true
	}
	var sevs []string
	for _, sv := range []string{"critical", "high", "medium", "low", "info"} {
		if sevSet[sv] {
			sevs = append(sevs, sv)
		}
	}
	return sevs
}

func (s *Service) config() Config {
	if s.opts.Cfg != nil {
		return s.opts.Cfg()
	}
	return Config{}
}

// severities 参与验证的严重级集合（动态读取，空回落 critical/high/medium）。
func (s *Service) severities() []string {
	if s.opts.Severities != nil {
		if out := s.opts.Severities(); len(out) > 0 {
			return out
		}
	}
	return []string{"critical", "high", "medium"}
}

func (s *Service) recall(ctx context.Context, task Task) ([]TemplateRef, error) {
	if s.opts.Recall == nil {
		return nil, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.opts.Recall(rctx, task.ProjectID, task.Product)
}

func (s *Service) recordHit(ctx context.Context, hit HitResult) (string, error) {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return s.opts.RecordHit(rctx, hit)
}

func taskKey(t Task) string { return t.Target + "|" + t.Product }

func clipText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
