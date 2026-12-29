package service

// PoC 防投毒审计 L2：AI 代码审计（intel-module 契约 §C.3 的 L2 半边）。
//
// L1（静态规则，intel_poc_service.go）恒跑、零成本；L2 复用 internal/llm
// 的统一模型接入，对单载体源码给出结构化裁决：投毒风险 0–100、质量分、
// 可疑代码位置（文件+行号+规则+依据）。硬约束：
//   - 开关 intel.audit.l2_enabled 默认 false（硬规则 4「危险能力默认关闭」）；
//   - 模型输出按严格 JSON 解析，引用的代码摘录必须能在原文「逐字」找到
//    （硬规则 5「AI 产出必带 AI 标识、引用证据逐字可查」），找不到的命中
//     剔除并降置信度；
//   - 每次调用记 llm_usage（purpose=poc_audit_l2），计用量与成本；
//   - 裁决只追加 vuln_intel_poc_audits（repo 层只写不更新），载体
//     audit_state 取 L1/L2 两档中更严的一档，实体 poison_risk 走
//     RefreshPoisonRisk 的全载体最大值口径（AGENTS §4.6）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/repo"
)

// L2 输入规模上限：单文件 16 KiB、每载体最多 3 个文件——L2 是抽审不是
// 全量复读，长文件截断后模型仍能判断结构完整性与投毒特征。
const (
	l2MaxFileBytes = 16 << 10
	l2MaxFiles     = 3
	l2CallTimeout  = 120 * time.Second
	l2UsagePurpose = "poc_audit_l2"
)

// IntelAuditResult 是一次审计裁决的对外形态（契约 §C.3）。
type IntelAuditResult struct {
	PocID        int64                `json:"poc_id"`
	Level        string               `json:"level"` // L1 / L2
	RiskLevel    string               `json:"risk_level"`
	PoisonRisk   int                  `json:"poison_risk"`
	QualityScore int                  `json:"quality_score"`
	QualityGrade string               `json:"quality_grade"`
	Hits         []repo.IntelAuditHit `json:"hits"`
	Model        string               `json:"model,omitempty"` // L2 记模型名；L1 留空
	Reason       string               `json:"reason"`
}

// PocAuditService 是防投毒审计的编排入口（L1 恒跑 + L2 按开关）。
type PocAuditService struct{ generate l2GenerateFunc }

func NewPocAuditService() *PocAuditService {
	return &PocAuditService{generate: generateL2Container}
}

func (s *PocAuditService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	return r, nil
}

// AuditArtifact 对单载体跑审计：L1 恒跑；withL2=true 且 intel.audit.l2_enabled
// 时追加 L2。结果追加 vuln_intel_poc_audits，回写载体 audit_state 与实体
// poison_risk（最大值口径）。返回两条裁决里更晚（更严合并）的 L2 结果；
// 未跑 L2 时返回 L1 结果。
func (s *PocAuditService) AuditArtifact(ctx context.Context, pocID int64, withL2 bool) (*IntelAuditResult, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	poc, err := r.IntelPocs().GetPoc(ctx, pocID)
	if err != nil {
		return nil, err
	}

	// 读最新快照的内容（未归档的载体只能跑有限审计——无内容时 L1 按
	// 「无内容」safe 处理，L2 跳过）。
	files, err := snapshotFiles(ctx, r, pocID)
	if err != nil {
		return nil, err
	}

	l1 := l1InspectFiles(files)
	if _, err := r.IntelAudits().InsertAudit(ctx, repo.IntelAuditInsert{
		PocID: pocID, Level: "L1",
		RiskLevel: l1.RiskLevel, PoisonRisk: l1.PoisonRisk,
		QualityScore: l1.QualityScore, QualityGrade: qualityGrade(l1.QualityScore),
		Hits: l1.Hits, Reason: strings.Join(l1.Reasons, "；"),
	}); err != nil {
		return nil, fmt.Errorf("L1 审计落库失败: %w", err)
	}
	out := &IntelAuditResult{
		PocID: pocID, Level: "L1", RiskLevel: l1.RiskLevel,
		PoisonRisk: l1.PoisonRisk, QualityScore: l1.QualityScore,
		QualityGrade: qualityGrade(l1.QualityScore), Hits: l1.Hits,
		Reason: strings.Join(l1.Reasons, "；"),
	}

	// L2：开关默认关（硬规则 4）；无内容时无从审计。
	if !withL2 || !s.l2Enabled(ctx) || len(files) == 0 {
		if err := s.conclude(ctx, r, poc.IntelID, pocID, out); err != nil {
			return nil, err
		}
		return out, nil
	}

	l2Res, model, err := s.runL2(WithAuditIntelID(ctx, poc.IntelID), pocID, files, l1)
	if err != nil {
		// L2 失败不掩盖 L1 结论：记日志、按 L1 收尾，错误回传给调用方决定重试。
		log.Printf("[PocAudit] L2 审计失败 poc=%d: %v", pocID, err)
		if err := s.conclude(ctx, r, poc.IntelID, pocID, out); err != nil {
			return nil, err
		}
		return out, err
	}
	merged := mergeL1L2(*out, l2Res, model)
	if err := s.conclude(ctx, r, poc.IntelID, pocID, merged); err != nil {
		return nil, err
	}
	return merged, nil
}

// AuditEntity 对实体全部载体审计并刷新实体投毒风险。
func (s *PocAuditService) AuditEntity(ctx context.Context, vpID string, withL2 bool) ([]IntelAuditResult, error) {
	if strings.TrimSpace(vpID) == "" {
		return nil, errors.New("缺少 VP 编号")
	}
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		return nil, fmt.Errorf("情报实体不存在: %w", err)
	}
	pocs, total, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Page: 1, PageSize: intelPocPageSize})
	if err != nil {
		return nil, err
	}
	out := make([]IntelAuditResult, 0, len(pocs))
	for _, p := range pocs {
		res, err := s.AuditArtifact(ctx, p.ID, withL2)
		if err != nil {
			log.Printf("[PocAudit] 载体 %d 审计失败: %v", p.ID, err)
			continue
		}
		out = append(out, *res)
	}
	_ = total // total 只是分页信息，审计以实际返回的行为准
	if _, err := r.IntelAudits().RefreshPoisonRisk(ctx, row.ID); err != nil {
		log.Printf("[PocAudit] 实体投毒风险刷新失败（intel=%d）: %v", row.ID, err)
	}
	return out, nil
}

// InterceptCount 是总览「投毒预警 & 噪音拦截」的口径：最新裁决为 dangerous
// 的载体数 / 已审计载体数。repo 层没有跨实体聚合方法（契约 §B.5 只有按
// poc 查询），这里按实体分页有界扫描：实体上限 2000、每实体载体上限 100，
// 超出部分不计入（口径即「按前 2000 个实体统计」，不掺假也不冒充全量）。
func (s *PocAuditService) InterceptCount(ctx context.Context) (intercepted, total int, err error) {
	r, err := s.store()
	if err != nil {
		return 0, 0, err
	}
	const maxIntelPages, maxPocsPerIntel = 4, 100
	for page := 1; page <= maxIntelPages; page++ {
		// 显式按紧迫度取「前 2000 个实体」：IntelFilter.Sort 的空值默认是 CVE 编号序
		// （面向列表页），这里的统计口径一直是紧迫度序。
		rows, _, err := r.Intels().List(ctx, repo.IntelFilter{Sort: "urgency", Page: page, PageSize: intelPocPageSize})
		if err != nil {
			return intercepted, total, err
		}
		if len(rows) == 0 {
			return intercepted, total, nil
		}
		for _, row := range rows {
			pocs, _, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Page: 1, PageSize: maxPocsPerIntel})
			if err != nil {
				continue
			}
			pocIDList := make([]int64, 0, len(pocs))
			for _, p := range pocs {
				pocIDList = append(pocIDList, p.ID)
			}
			latest, err := r.IntelAudits().LatestByPoc(ctx, pocIDList)
			if err != nil {
				return intercepted, total, err
			}
			for _, p := range pocs {
				a, ok := latest[p.ID]
				if !ok || a == nil {
					continue // 未审计的载体不计入分母
				}
				total++
				if a.RiskLevel == "dangerous" || p.AuditState == "dangerous" {
					intercepted++
				}
			}
		}
		if len(rows) < intelPocPageSize {
			break
		}
	}
	return intercepted, total, nil
}

// conclude 收尾：L2 先追加裁决证据，再回写载体 audit_state 并刷新实体投毒风险。
func (s *PocAuditService) conclude(ctx context.Context, r *repo.Repo, intelID, pocID int64, res *IntelAuditResult) error {
	if res.Level == "L2" {
		if _, err := r.IntelAudits().InsertAudit(ctx, repo.IntelAuditInsert{
			PocID: pocID, Level: "L2", RiskLevel: res.RiskLevel,
			PoisonRisk: res.PoisonRisk, QualityScore: res.QualityScore,
			QualityGrade: res.QualityGrade, Hits: res.Hits,
			Model: res.Model, Reason: res.Reason,
		}); err != nil {
			return fmt.Errorf("L2 审计落库失败: %w", err)
		}
	}
	if err := r.IntelPocs().SetAuditState(ctx, pocID, auditStateFromRisk(res.RiskLevel)); err != nil {
		return fmt.Errorf("回写审计状态失败: %w", err)
	}
	if _, err := r.IntelAudits().RefreshPoisonRisk(ctx, intelID); err != nil {
		log.Printf("[PocAudit] 投毒风险刷新失败（intel=%d）: %v", intelID, err)
	}
	return nil
}

func (s *PocAuditService) l2Enabled(ctx context.Context) bool {
	r, err := s.store()
	if err != nil {
		return false
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return false
	}
	return kv["intel.audit.l2_enabled"] == "true"
}

// snapshotFiles 读载体最新快照的文件（已 Sanitize 的内容）。
func snapshotFiles(ctx context.Context, r *repo.Repo, pocID int64) ([]archivedFile, error) {
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return []archivedFile{}, nil
	}
	dir := filepath.FromSlash(snaps[0].StoragePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("读快照目录失败: %w", err)
	}
	out := make([]archivedFile, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		out = append(out, archivedFile{Name: e.Name(), Content: content})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ---------------------------------------------------------------- L2 AI 审计

type l2Input struct {
	Filename  string
	Content   string
	L1Summary string
}

type l2Result struct {
	RiskLevel    string
	PoisonRisk   int
	QualityScore int
	Hits         []repo.IntelAuditHit
	Reason       string
	Degraded     bool // 证据逐字校验未过 → 置信度降级（硬规则 5）
}

// l2SystemPrompt 是 L2 的系统提示词。输出严格 JSON；证据摘录必须逐字来自
// 源码——这是 applyEvidenceCheck 式「引用必须能在原文找到」的同款纪律。
const l2SystemPrompt = `你是代码安全审计员，任务：判断这份漏洞 PoC 载体是否对使用者构成投毒/恶意风险。

只输出一个 JSON 对象，不要 markdown 围栏、不要解释，字段：
{"risk_level":"safe|suspicious|dangerous","poison_risk":0到100整数,"quality_score":0到100整数,"hits":[{"file":"文件名","line":行号,"rule":"规则名(中文)","snippet":"从源码逐字摘录的代码片段"}],"reason":"中文理由"}

判定要点（按危害从高到低）：
1. dangerous：反弹 shell、下载后执行、凭据/env 外发、混淆解码执行、mimikatz 等凭据窃取、破坏性命令、webhook/带外回传；
2. suspicious：长 base64、eval/exec 拼接、零宽或双向控制字符、与漏洞无关的额外网络行为；
3. safe：纯粹的漏洞利用/验证逻辑。
注意：这是 PoC 审计不是漏洞利用审计——payload 打目标系统的部分不算风险，只有「背着使用者做额外动作」的部分才算。
硬性要求：hits[].snippet 必须从输入源码逐字复制（保持原文，不改写不缩写）；找不到证据就不要编造，宁可 hits 为空。poison_risk 与 quality_score 都用整数。`

// runL2 对载体源码跑 L2 审计：取风险最高的至多 l2MaxFiles 份文件，
// 严格 JSON 解析 + 证据逐字校验，记用量。返回合并裁决与模型名。
func (s *PocAuditService) runL2(ctx context.Context, pocID int64, files []archivedFile, l1 L1Result) (l2Result, string, error) {
	var fallback config.LLMConfig
	if cfg := config.GetConfig(); cfg != nil {
		fallback = cfg.LLM
	}
	usageCtx, cancelUsage := dbCtx()
	// L2 审计属流水线用途：压 pipeline 覆盖层（EffectiveLLMConfigFor）。
	live := effectivePipelineLLMConfig(usageCtx, fallback)
	cancelUsage()

	generate := s.generate
	if generate == nil {
		generate = generateL2Direct
	}

	// 抽审文件排序：L1 命中多的优先，让模型先看最可疑的内容。
	priority := append([]archivedFile(nil), files...)
	sort.Slice(priority, func(i, j int) bool {
		return countHits(l1.Hits, priority[i].Name) > countHits(l1.Hits, priority[j].Name)
	})
	if len(priority) > l2MaxFiles {
		priority = priority[:l2MaxFiles]
	}

	callCtx, cancel := context.WithTimeout(ctx, l2CallTimeout)
	defer cancel()

	merged := l2Result{RiskLevel: "safe", Hits: []repo.IntelAuditHit{}}
	prompt, completion := 0, 0
	for _, f := range priority {
		in := l2Input{
			Filename:  f.Name,
			Content:   clipBytes(f.Content, l2MaxFileBytes),
			L1Summary: strings.Join(l1.Reasons, "；"),
		}
		content, usage, err := generate(callCtx, live, in)
		if err != nil {
			if errors.Is(err, llm.ErrNoKey) {
				return merged, live.Model, errors.New("未配置模型密钥，L2 审计不可用（先在 设置 → 模型接入 配置）")
			}
			return merged, live.Model, fmt.Errorf("模型调用失败: %w", llm.Classify(err))
		}
		if usage != nil {
			prompt += usage.PromptTokens
			completion += usage.CompletionTokens
		}
		res := decodeL2Verdict(content, in)
		mergedRisk(res, &merged)
	}
	s.recordUsage(ctx, live, prompt, completion)
	return merged, live.Model, nil
}

// l2UserPrompt 拼用户消息：文件名 + 截断源码 + L1 摘要。
func l2UserPrompt(in l2Input) string {
	var b strings.Builder
	b.WriteString("文件: " + in.Filename + "\n")
	if in.L1Summary != "" {
		b.WriteString("静态审计（L1）已命中标签: " + in.L1Summary + "\n")
	}
	b.WriteString("\n源码（超长已截断）:\n```" + in.Content + "\n```\n")
	return b.String()
}

// decodeL2Verdict 解析模型回包为严格 JSON 裁决，并做证据逐字校验：
// hit.snippet 必须能在源码原文里逐字找到，找不到的剔除；全部证据被剔除后
// 仍判 dangerous 的降为 suspicious、投毒风险封顶 59（硬规则 5 的降置信度）。
func decodeL2Verdict(raw string, in l2Input) l2Result {
	res := l2Result{RiskLevel: "safe", Hits: []repo.IntelAuditHit{}}
	var parsed struct {
		RiskLevel    string `json:"risk_level"`
		PoisonRisk   *int   `json:"poison_risk"`
		QualityScore *int   `json:"quality_score"`
		Hits         []struct {
			File    string `json:"file"`
			Line    int    `json:"line"`
			Rule    string `json:"rule"`
			Snippet string `json:"snippet"`
		} `json:"hits"`
		Reason string `json:"reason"`
	}
	content := strings.TrimSpace(stripJSONFence(strings.TrimSpace(raw)))
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return l2Result{
			RiskLevel: "suspicious", PoisonRisk: 30, QualityScore: 0,
			Hits:   []repo.IntelAuditHit{},
			Reason: "模型输出不是合法 JSON，按可疑处理待人工复核（原输出已丢弃）",
		}
	}

	res.RiskLevel = normalizeRisk(parsed.RiskLevel)
	if parsed.PoisonRisk != nil {
		res.PoisonRisk = clampInt(*parsed.PoisonRisk, 0, 100)
	}
	if parsed.QualityScore != nil {
		res.QualityScore = clampInt(*parsed.QualityScore, 0, 100)
	}
	res.Reason = strings.TrimSpace(parsed.Reason)

	// 证据逐字校验：原文里找不到的摘录直接剔除（AI 编造证据即降置信）。
	for _, h := range parsed.Hits {
		snippet := strings.TrimSpace(h.Snippet)
		if snippet == "" || !strings.Contains(in.Content, snippet) {
			res.Degraded = true
			continue
		}
		res.Hits = append(res.Hits, repo.IntelAuditHit{
			File:    firstNonEmptyString(h.File, in.Filename),
			Line:    h.Line,
			Rule:    firstNonEmptyString(h.Rule, "AI 可疑代码"),
			Snippet: clipSnippet(snippet),
		})
	}
	if res.Degraded {
		res.Reason = strings.TrimSpace(res.Reason + "；部分证据未能在原文逐字命中，已剔除并降置信度")
		if len(res.Hits) == 0 {
			if res.RiskLevel == "dangerous" {
				res.RiskLevel = "suspicious"
			}
			res.PoisonRisk = minInt(res.PoisonRisk, 59)
		}
	}
	return res
}

// mergeL1L2 把 L2 合并进 L1 结果：风险与分数取更严/更高者，理由拼接，
// level 落 L2（更晚阶段的裁决）。
func mergeL1L2(l1 IntelAuditResult, l2 l2Result, model string) *IntelAuditResult {
	risk := l1.RiskLevel
	if riskRank(l2.RiskLevel) > riskRank(risk) {
		risk = l2.RiskLevel
	}
	poison := maxInt(l1.PoisonRisk, l2.PoisonRisk)
	quality := maxInt(l1.QualityScore, l2.QualityScore)
	hits := append(append([]repo.IntelAuditHit{}, l1.Hits...), l2.Hits...)
	reason := strings.TrimSpace(l1.Reason)
	if l2.Reason != "" {
		if reason != "" {
			reason += "；"
		}
		reason += "AI: " + l2.Reason
	}
	return &IntelAuditResult{
		PocID: l1.PocID, Level: "L2", RiskLevel: risk,
		PoisonRisk: poison, QualityScore: quality,
		QualityGrade: qualityGrade(quality), Hits: hits,
		Model: model, Reason: reason,
	}
}

// mergedRisk 把单文件 L2 裁决折进聚合结果（风险取严、分数取高）。
func mergedRisk(res l2Result, agg *l2Result) {
	if riskRank(res.RiskLevel) > riskRank(agg.RiskLevel) {
		agg.RiskLevel = res.RiskLevel
	}
	agg.PoisonRisk = maxInt(agg.PoisonRisk, res.PoisonRisk)
	agg.QualityScore = maxInt(agg.QualityScore, res.QualityScore)
	agg.Degraded = agg.Degraded || res.Degraded
	agg.Hits = append(agg.Hits, res.Hits...)
	if res.Reason != "" {
		agg.Reason = strings.TrimSpace(agg.Reason + "；" + res.Reason)
	}
}

func countHits(hits []repo.IntelAuditHit, file string) int {
	n := 0
	for _, h := range hits {
		if h.File == file {
			n++
		}
	}
	return n
}

// normalizeRisk 白名单化风险档位（认不出的按 suspicious 处理，不猜 safe）。
func normalizeRisk(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "safe":
		return "safe"
	case "dangerous":
		return "dangerous"
	default:
		return "suspicious"
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clipBytes(b []byte, max int) string {
	if len(b) <= max {
		return string(b)
	}
	return string(b[:max]) + "\n…（超长截断）"
}

// recordUsage 记一次 L2 调用量；失败只打日志，不影响审计主流程。
// intelID 归属由调用方的载体行带回（用法见 AuditArtifact 的调用链）。
func (s *PocAuditService) recordUsage(ctx context.Context, cfg config.LLMConfig, prompt, completion int) {
	if prompt == 0 && completion == 0 {
		return
	}
	cost := float64(prompt)/1000*cfg.PromptCostPer1K +
		float64(completion)/1000*cfg.CompletionCostPer1K
	r, err := s.store()
	if err != nil {
		log.Printf("[PocAudit] 记录 LLM 用量失败: %v", err)
		return
	}
	intelID := intelIDForUsage(ctx, r)
	usage := &repo.LLMUsage{
		Model: cfg.Model, Purpose: l2UsagePurpose,
		PromptTokens: prompt, CompletionTokens: completion, CostUSD: cost,
	}
	if intelID > 0 {
		id := intelID
		usage.IntelID = &id
	}
	if err := r.LLMUsage().Insert(ctx, usage); err != nil {
		log.Printf("[PocAudit] 记录 LLM 用量失败: %v", err)
	}
}

// intelIDForUsage 用量归属的 intel id：从 ctx 取（键由本包定义），取不到
// 记全局（0 = 不挂 intel 维度）。
type ctxKeyIntelID struct{}

func intelIDForUsage(ctx context.Context, r *repo.Repo) int64 {
	if v, ok := ctx.Value(ctxKeyIntelID{}).(int64); ok {
		return v
	}
	return 0
}

// WithAuditIntelID 给审计调用挂 intel 归属（供队列 worker 用）。
func WithAuditIntelID(ctx context.Context, intelID int64) context.Context {
	return context.WithValue(ctx, ctxKeyIntelID{}, intelID)
}

// SweepMissingL2Audits 兜底 sweep（每 30 分钟由 intel 定时器调用）：把「有 L1
// 结论但没有 L2 行」的载体限量补排进 poc_audit 队列。归档时的 EnqueuePocAudit
// 与业务写入不同事务，进程在中间崩溃会丢一次入队——此前没有任何自愈路径，
// 丢失的 L2 审计直到内容变更重新归档前都不会补上。返回补排条数。
// intel.audit.l2_enabled 关闭时直接返回 0（L2 从未开启就没有"丢失"可言）。
func SweepMissingL2Audits(ctx context.Context, limit int) int {
	if !NewPocAuditService().l2Enabled(ctx) {
		return 0
	}
	r := repo.Default()
	if r == nil {
		return 0
	}
	ids, err := r.IntelPocs().ListPocsMissingL2(ctx, limit)
	if err != nil {
		log.Printf("[PocAudit] 查询缺失 L2 的载体失败: %v", err)
		return 0
	}
	n := 0
	for _, id := range ids {
		if err := EnqueuePocAudit(ctx, id, true); err != nil {
			log.Printf("[PocAudit] 补排 L2 审计失败 poc=%d: %v", id, err)
			continue
		}
		n++
	}
	return n
}
