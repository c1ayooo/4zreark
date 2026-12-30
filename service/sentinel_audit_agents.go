package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

// 仓级审计的四个 LLM 阶段（契约 sentinel-audit.md）：
//
//	计划 → 语言×风险类别（可编辑、人工批准）
//	Sink → 语义安全关键点候选（只发现位置，不做数据流分析）
//	链路 → source→sink 追踪，verdict 三态（不确定=inconclusive，绝不硬凑）
//	质疑者 → 独立上下文复核五类假设，confirmation 四态
//
// 全部阶段跑 eino adk 工具循环（只读工具，见 sentinel_audit_tools.go），
// 输出必须是严格 JSON：解码失败带错误回灌重试一次，两轮仍失败按阶段失败处理
// ——不降级、不猜结论（硬规则 5：证据先于结论）。

// auditMaxPlanUnits 是单会话计划的单元上限：风险类别预算失控的第一道闸。
const auditMaxPlanUnits = 24

// auditStageMaxAttempts 是单阶段的解码重试次数（1 原始 + 1 回灌）。
const auditStageMaxAttempts = 2

var auditCategoryRe = regexp.MustCompile(`^[a-z0-9_]{2,64}$`)

// ---------------------------------------------------------------- 结构契约

// AuditPlan 是计划阶段的输出（也是人工编辑的载体）。
type AuditPlan struct {
	Languages []AuditPlanLanguage `json:"languages"`
}

type AuditPlanLanguage struct {
	Language       string              `json:"language"`
	Level          int                 `json:"level"`
	RiskCategories []AuditPlanCategory `json:"risk_categories"`
}

type AuditPlanCategory struct {
	Category        string   `json:"category"`
	Level           int      `json:"level"`
	RiskDescription string   `json:"risk_description"`
	ReasoningBasis  string   `json:"reasoning_basis"`
	PathScope       []string `json:"path_scope"`
}

// AuditSink 是 sink 阶段的一个候选位置。
type AuditSink struct {
	Path        string `json:"path"`
	LineStart   int    `json:"line_start"`
	LineEnd     int    `json:"line_end"`
	Symbol      string `json:"symbol"`
	Reason      string `json:"reason"`
	RelatedExec string `json:"related_exec"`
}

// AuditNode 是链路上的一个节点（存储形态与前端画布共用）。
type AuditNode struct {
	Kind      string `json:"kind"` // source / flow / guard / sink / entry
	Path      string `json:"path"`
	SHA       string `json:"sha"`
	LineStart int    `json:"line_start"`
	LineEnd   int    `json:"line_end"`
	Symbol    string `json:"symbol,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// AuditChainOut 是链路分析阶段的输出。
type AuditChainOut struct {
	Verdict    string      `json:"verdict"` // vulnerable / not_vulnerable / inconclusive
	Confidence float64     `json:"confidence"`
	VulnTitle  string      `json:"vuln_title"`
	VulnDetail string      `json:"vuln_detail"`
	Nodes      []AuditNode `json:"nodes"`
}

// AuditReview 是质疑者阶段的输出。
type AuditReview struct {
	Confirmation   string      `json:"confirmation"` // ai_confirmed / ai_refuted / inconclusive / needs_review
	Severity       string      `json:"severity"`
	Confidence     float64     `json:"confidence"`
	Reason         string      `json:"reason"`
	GlobalDefenses []AuditNode `json:"global_defenses"`
	VulnTitle      string      `json:"vuln_title"`
	VulnDetail     string      `json:"vuln_detail"`
}

// ---------------------------------------------------------------- agent 循环

// auditAgentRun 是一次工具循环的产物：最终回复与 token 用量。
type auditAgentRun struct {
	Content          string
	PromptTokens     int
	CompletionTokens int
}

// runAuditAgent 驱动一次 adk ChatModelAgent 循环（非流式）：
// 最终 assistant 消息即阶段输出；用量跨代次累计；迭代超限按永久错误处理
// （阶段作业会落 chain/unit error，不会被误判为完成）。
func runAuditAgent(ctx context.Context, cm llmChatModel, instruction string, msgs []*schema.Message, tools []tool.BaseTool, maxIter int) (*auditAgentRun, error) {
	if maxIter <= 0 {
		maxIter = 12
	}
	agent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:        "sentinel-audit",
		Instruction: instruction,
		Model:       cm,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{Tools: tools},
		},
		MaxIterations: maxIter,
	})
	if err != nil {
		return nil, fmt.Errorf("构建审计工具循环失败: %w", err)
	}
	out := &auditAgentRun{}
	it := agent.Run(ctx, &adk.AgentInput{Messages: msgs})
	for {
		ev, ok := it.Next()
		if !ok {
			break
		}
		if ev.Err != nil {
			if errors.Is(ev.Err, adk.ErrExceedMaxIterations) {
				return out, fmt.Errorf("%w: 工具迭代上限（%d 轮）仍未得出结论", llm.ErrPermanent, maxIter)
			}
			return out, llm.Classify(ev.Err)
		}
		if ev.Output == nil || ev.Output.MessageOutput == nil {
			continue
		}
		mo := ev.Output.MessageOutput
		if mo.Role != schema.Assistant {
			continue
		}
		if mo.IsStreaming && mo.MessageStream != nil {
			drainChatStream(mo.MessageStream)
			continue
		}
		if mo.Message == nil {
			continue
		}
		if mo.Message.Content != "" {
			out.Content = mo.Message.Content
		}
		if mo.Message.ResponseMeta != nil && mo.Message.ResponseMeta.Usage != nil {
			out.PromptTokens += mo.Message.ResponseMeta.Usage.PromptTokens
			out.CompletionTokens += mo.Message.ResponseMeta.Usage.CompletionTokens
		}
	}
	return out, nil
}

// chargeRun 把一次循环的用量计入会话预算；返回 errAuditBudgetExhausted 时调用方
// 必须终止当前阶段（会话已被置 budget_exhausted）。
func (s *SentinelAuditService) chargeRun(ctx context.Context, sess *repo.AuditSession, run *auditAgentRun) error {
	if run == nil || sess == nil {
		return nil
	}
	return s.chargeTokens(ctx, sess, run.PromptTokens, run.CompletionTokens)
}

// callAuditStage 跑一次「严格 JSON」阶段：输出经 decode 校验，失败把错误回灌重试；
// 每轮用量都即时计费。返回最终内容与用量；两轮都校验失败按阶段失败处理。
func (s *SentinelAuditService) callAuditStage(ctx context.Context, sess *repo.AuditSession, cm llmChatModel,
	instruction string, msgs []*schema.Message, tools []tool.BaseTool, maxIter int,
	decode func(content string) error) (*auditAgentRun, string, error) {
	var lastErr error
	for attempt := 1; attempt <= auditStageMaxAttempts; attempt++ {
		run, err := runAuditAgent(ctx, cm, instruction, msgs, tools, maxIter)
		if cerr := s.chargeRun(ctx, sess, run); cerr != nil {
			return run, "", cerr
		}
		if err != nil {
			return run, "", err
		}
		content := stripJSONFence(run.Content)
		if derr := decode(content); derr != nil {
			lastErr = derr
			msgs = append(msgs,
				schema.AssistantMessage(run.Content, nil),
				schema.UserMessage("上一次输出不合法："+derr.Error()+"\n请严格只输出符合契约的 JSON 对象，不要解释，不要 markdown 代码块。"))
			continue
		}
		return run, content, nil
	}
	return nil, "", fmt.Errorf("阶段输出 %d 轮校验未通过: %w", auditStageMaxAttempts, lastErr)
}

// ---------------------------------------------------------------- 项目画像

// buildProjectProfile 汇总仓库画像：语言分布（按扩展名聚合文件数与字节量）、
// README 头部采样、增量变更面与路径范围说明。它是计划阶段的输入，
// 也是 Sink/链路阶段的轻量上下文（compact 版）。
func (s *SentinelAuditService) buildProjectProfile(ctx context.Context, sess *repo.AuditSession) (string, error) {
	entries, truncated, err := s.source.ListTree(ctx, sess.RepoID, sess.SHA, "", 20000)
	if err != nil {
		return "", fmt.Errorf("读取文件树失败: %w", err)
	}
	type langStat struct {
		files int
		bytes int64
	}
	stats := map[string]*langStat{}
	for _, e := range entries {
		ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(e.Path), "."))
		if ext == "" {
			continue
		}
		st, ok := stats[ext]
		if !ok {
			st = &langStat{}
			stats[ext] = st
		}
		st.files++
		st.bytes += e.Size
	}
	type langRow struct {
		name  string
		files int
		bytes int64
	}
	rows := make([]langRow, 0, len(stats))
	for name, st := range stats {
		rows = append(rows, langRow{name, st.files, st.bytes})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].bytes > rows[j].bytes })
	if len(rows) > 12 {
		rows = rows[:12]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "仓库分支: %s\n目标提交: %s\n", sess.Branch, shortSHA(sess.SHA))
	b.WriteString("语言分布（按代码字节量）:\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  .%s: %d 个文件, %d 字节\n", r.name, r.files, r.bytes)
	}
	if truncated {
		b.WriteString("  …（文件树超出枚举上限，超大部分未统计）\n")
	}
	// README 头部采样：项目自述往往一句顶十次 grep。
	for _, e := range entries {
		base := strings.ToLower(filepath.Base(e.Path))
		if base == "readme.md" || base == "readme" || base == "readme.txt" || base == "readme.rst" {
			if content, err := s.source.ReadCommitFile(ctx, sess.RepoID, sess.SHA, e.Path, 4<<10); err == nil {
				b.WriteString("README 头部摘录:\n  " + strings.ReplaceAll(strings.TrimSpace(content), "\n", "\n  ") + "\n")
			}
			break
		}
	}
	if sess.Mode == "incremental" {
		changed, err := s.source.ChangedFiles(ctx, sess.RepoID, sess.BaseSHA, sess.SHA, 500)
		if err == nil && len(changed) > 0 {
			b.WriteString(fmt.Sprintf("增量变更面（%s..%s，%d 个文件）:\n", shortSHA(sess.BaseSHA), shortSHA(sess.SHA), len(changed)))
			for _, p := range changed {
				b.WriteString("  " + p + "\n")
			}
		}
	}
	if len(sess.Scope) > 0 {
		var scope struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		}
		if err := json.Unmarshal(sess.Scope, &scope); err == nil && (len(scope.Include) > 0 || len(scope.Exclude) > 0) {
			b.WriteString(fmt.Sprintf("路径范围约束: include=%v exclude=%v\n", scope.Include, scope.Exclude))
		}
	}
	return b.String(), nil
}

// compactProfile 是 Sink/链路阶段的轻量画像（只保留语言分布首行信息，省预算）。
func compactProfile(profile string) string {
	lines := strings.Split(profile, "\n")
	keep := make([]string, 0, 8)
	for _, l := range lines {
		if strings.HasPrefix(l, "语言分布") || strings.HasPrefix(l, "  .") {
			keep = append(keep, l)
		}
		if len(keep) >= 14 {
			break
		}
	}
	return strings.Join(keep, "\n")
}

// ---------------------------------------------------------------- 阶段提示词

const auditPlanSystemPrompt = `你是资深代码安全审计规划专家。基于项目画像判断主要编程语言与值得审计的风险类别，产出一份按优先级排序的审计计划。

只输出一个 JSON 对象（不要解释、不要 markdown 代码块）：
{"languages":[{"language":"Go","level":1,"risk_categories":[{"category":"sql_injection","level":1,"risk_description":"该语言/项目里此类风险的具体形态","reasoning_basis":"为什么这个项目要审这一类","path_scope":["internal/db/"]}]}]}

规则：
1. category 用小写下划线命名（如 sql_injection、command_injection、path_traversal、ssrf、deserialization、auth_bypass、idor、rce、ssti、xss、race_condition），必须与项目实际技术栈相关，不要罗列用不到的类型。
2. level 取 1~100，1 最高：易出问题且影响大的排前；语言优先级：后端业务代码 > 边缘工具；同级时代码量小的语言优先。
3. path_scope 是该类别最可能相关的目录前缀（仓库根相对路径，可为空数组表示全仓）。
4. 所有语言的风险类别合计不超过 24 条；宁缺毋滥，聚焦真正值得审的。
5. 允许先用工具浏览项目结构再下结论。`

const auditSinkSystemPrompt = `你是代码安全审计的 Sink 发现专家。目标：找出项目中与本次漏洞类型语义相关的安全关键行为位置（sink 候选）。

只做：发现「做了什么危险操作」的位置；禁止：数据流分析、source→sink 追踪、参数来源推断。

只输出一个 JSON 对象：
{"sinks":[{"path":"仓库根相对路径","line_start":32,"line_end":40,"symbol":"函数名或空","reason":"为什么这是该漏洞类型下的关键位置"}]}

规则：
1. path 必须是仓库根相对路径且真实存在（用 list_tree/read_file 确认），禁止绝对路径、反斜杠与 ..。
2. line_start/line_end 是该位置的最小必要代码范围（end-start ≤ 80）。
3. 只输出与本次漏洞类型语义相关的位置；最多 30 条，按风险从高到低排序；不确定的位置不要输出。
4. reason 一句话说清该位置承载的危险语义（执行命令/拼接 SQL/反序列化/路径处理/发起网络请求等）。`

const auditChainSystemPrompt = `你是代码安全审计的链路分析专家。从给定的 sink 候选出发，用工具（read_file/grep）追踪调用路径，判定是否存在从外部可控输入到该 sink 的可达路径。

只输出一个 JSON 对象：
{"verdict":"vulnerable|not_vulnerable|inconclusive","confidence":0.0,"vuln_title":"漏洞标题（vulnerable 时必填）","vuln_detail":"Markdown：从入口到 sink 的路径、防御缺失点与利用要点","nodes":[{"kind":"source|flow|guard|sink|entry","path":"仓库根相对路径","line_start":1,"line_end":1,"symbol":"函数名","reason":"该节点在链路中的作用"}]}

判定纪律：
1. verdict=vulnerable：参数可控、路径可达、无生效防护——三者都要有读到的代码证据。
2. verdict=not_vulnerable：读到了确切代码证明不可达或已被防护（在 vuln_detail 写明在哪）。
3. verdict=inconclusive：证据不足（轮次不够、动态注册、配置未知）——这是正常结论，不要硬凑，也不许写成 not_vulnerable。
4. nodes 按调用顺序给出主路径（入口→…→sink），每步必须真实存在；猜测不要写成事实。
5. 工具轮次有限：优先读关键分支与防护代码（参数校验/权限检查/ORM 参数化），不要全文通读。`

const auditReviewSystemPrompt = `你是独立漏洞复核专家（质疑者）。你的唯一目标：用挑刺的眼光验证一条初步漏洞结论是否成立。初始结论与已给代码只是待验证的假设，不是事实——「防御缺失」的判断必须亲自读码确认。

五个必查假设：
1. 参数可控性：入口真的接受外部输入吗？有没有前置认证、类型转换把它挡住？
2. 防御绕过：声称缺失/可绕过的防护，逐行读代码确认了吗？
3. 路径可达性：调用链在真实运行条件下成立吗（状态机、配置开关、提前返回）？
4. 权限与状态：有没有遗漏的权限检查、ORM 自动附加的归属条件、统一鉴权中间件？
5. 全局防御：WAF/全局过滤/框架自动转义/参数化/AOP——必须主动排查并给出确定性结论。

只输出一个 JSON 对象：
{"confirmation":"ai_confirmed|ai_refuted|inconclusive|needs_review","severity":"critical|high|medium|low","confidence":0.0,"reason":"每个假设的结论与证据（引用 文件:行号）","global_defenses":[{"path":"仓库根相对路径","line_start":1,"line_end":1,"reason":"该防御做什么"}],"vuln_title":"（ai_confirmed 必填）","vuln_detail":"Markdown 报告（ai_confirmed 必填，含执行摘要/攻击路径/影响/修复建议）"}

判定纪律：
1. ai_confirmed：可控、可达、无有效防护三个环节全部有读到的确定性代码证据。
2. ai_refuted：有确切代码证据证明至少一个核心环节不成立（写明在哪）；不得因「感觉安全」而驳回。
3. inconclusive：关键环节无法以事实确证——宁可存疑也不臆测。
4. needs_review：需要人工或动态验证才能定（如必须运行才能确认的逻辑）。
5. reason 里的每条论据必须落到 文件:行号；「可能/也许/大概」不得作为依据。`

// ---------------------------------------------------------------- 计划阶段

// runPlanStage 生成审计计划。返回计划与用量（已计费）。
func (s *SentinelAuditService) runPlanStage(ctx context.Context, sess *repo.AuditSession) (*AuditPlan, error) {
	cm, err := s.chatModelFor(ctx, sess)
	if err != nil {
		return nil, err
	}
	profile, err := s.buildProjectProfile(ctx, sess)
	if err != nil {
		return nil, err
	}
	budgets := s.budgetsOf(sess)
	env := &auditToolEnv{source: s.source, repoID: sess.RepoID, sha: sess.SHA}
	tools := buildAuditTools(env)
	msgs := []*schema.Message{
		schema.UserMessage("项目画像：\n" + profile + "\n\n请产出审计计划。所有语言的风险类别合计不超过 " +
			strconv.Itoa(auditMaxPlanUnits) + " 条。"),
	}
	var plan AuditPlan
	_, _, err = s.callAuditStage(ctx, sess, cm, auditPlanSystemPrompt, msgs, tools, budgets.ToolIterations,
		func(content string) error { return decodeAuditPlan(content, &plan) })
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

// decodeAuditPlan 解析并校验计划 JSON：category 命名、路径、level 夹取、总量截断。
func decodeAuditPlan(content string, plan *AuditPlan) error {
	if err := json.Unmarshal([]byte(content), plan); err != nil {
		return fmt.Errorf("顶层必须是 {\"languages\":[...]} JSON 对象: %v", err)
	}
	if len(plan.Languages) == 0 {
		return errors.New("languages 不能为空")
	}
	units := 0
	for li := range plan.Languages {
		lang := &plan.Languages[li]
		lang.Language = strings.TrimSpace(lang.Language)
		if lang.Language == "" {
			return fmt.Errorf("languages[%d].language 不能为空", li)
		}
		if lang.Level < 1 || lang.Level > 100 {
			lang.Level = clampInt(lang.Level, 1, 100)
		}
		if len(lang.RiskCategories) == 0 {
			return fmt.Errorf("语言 %s 的 risk_categories 不能为空", lang.Language)
		}
		for ci := range lang.RiskCategories {
			cat := &lang.RiskCategories[ci]
			cat.Category = strings.ToLower(strings.TrimSpace(cat.Category))
			if !auditCategoryRe.MatchString(cat.Category) {
				return fmt.Errorf("语言 %s 的 category %q 必须是小写下划线命名（2~64 字符）", lang.Language, cat.Category)
			}
			cat.Level = clampInt(cat.Level, 1, 100)
			scopes := make([]string, 0, len(cat.PathScope))
			for _, p := range cat.PathScope {
				// 空串按「全仓」处理（模型常以 "" 表达无范围约束），过滤而非报错
				if strings.TrimSpace(p) == "" {
					continue
				}
				if err := validateAuditRelPath(p); err != nil {
					return fmt.Errorf("语言 %s 类别 %s path_scope %q: %v", lang.Language, cat.Category, p, err)
				}
				scopes = append(scopes, strings.TrimSuffix(strings.TrimSpace(p), "/"))
			}
			cat.PathScope = scopes
			units++
		}
	}
	if units == 0 {
		return errors.New("计划展开后没有任何审计单元")
	}
	if units > auditMaxPlanUnits {
		// 按类别 level 升序保留前 auditMaxPlanUnits 条（level 小 = 优先级高）。
		type catRef struct {
			lang *AuditPlanLanguage
			idx  int
		}
		var refs []catRef
		for li := range plan.Languages {
			for ci := range plan.Languages[li].RiskCategories {
				refs = append(refs, catRef{&plan.Languages[li], ci})
			}
		}
		sort.SliceStable(refs, func(i, j int) bool {
			return refs[i].lang.RiskCategories[refs[i].idx].Level < refs[j].lang.RiskCategories[refs[j].idx].Level
		})
		keep := map[*AuditPlanLanguage]map[int]bool{}
		for _, r := range refs[:auditMaxPlanUnits] {
			if keep[r.lang] == nil {
				keep[r.lang] = map[int]bool{}
			}
			keep[r.lang][r.idx] = true
		}
		for li := range plan.Languages {
			var kept []AuditPlanCategory
			for ci, cat := range plan.Languages[li].RiskCategories {
				if keep[&plan.Languages[li]][ci] {
					kept = append(kept, cat)
				}
			}
			plan.Languages[li].RiskCategories = kept
		}
		// 语言一个类别都不剩的剔除掉。
		var langs []AuditPlanLanguage
		for _, l := range plan.Languages {
			if len(l.RiskCategories) > 0 {
				langs = append(langs, l)
			}
		}
		plan.Languages = langs
	}
	return nil
}

// expandAuditPlan 把（生成或人工编辑后的）计划展开为审计单元行。
func expandAuditPlan(s *SentinelAuditService, sess *repo.AuditSession, planRaw json.RawMessage) ([]*repo.AuditUnit, error) {
	var plan AuditPlan
	content := stripJSONFence(string(planRaw))
	if err := decodeAuditPlan(content, &plan); err != nil {
		return nil, fmt.Errorf("计划格式不合法: %w", err)
	}
	units := make([]*repo.AuditUnit, 0, auditMaxPlanUnits)
	for _, lang := range plan.Languages {
		for _, cat := range lang.RiskCategories {
			units = append(units, &repo.AuditUnit{
				Language:        lang.Language,
				Category:        cat.Category,
				RiskDescription: cat.RiskDescription,
				ReasoningBasis:  cat.ReasoningBasis,
				Priority:        cat.Level,
				PathScope:       cat.PathScope,
				Status:          "pending",
			})
		}
	}
	if len(units) == 0 {
		return nil, errors.New("计划展开后没有任何审计单元")
	}
	return units, nil
}

// ---------------------------------------------------------------- Sink 阶段

// runSinkStage 对单个审计单元做 sink 发现。返回候选（已按 MaxChainsPerUnit 截断）。
func (s *SentinelAuditService) runSinkStage(ctx context.Context, sess *repo.AuditSession, unit *repo.AuditUnit) ([]AuditSink, error) {
	cm, err := s.chatModelFor(ctx, sess)
	if err != nil {
		return nil, err
	}
	profile, err := s.buildProjectProfile(ctx, sess)
	if err != nil {
		return nil, err
	}
	budgets := s.budgetsOf(sess)
	env := &auditToolEnv{source: s.source, repoID: sess.RepoID, sha: sess.SHA}
	tools := buildAuditTools(env)
	msgs := []*schema.Message{
		schema.UserMessage(fmt.Sprintf(
			"项目概况：\n%s\n\n本次审计目标：\n语言：%s\n漏洞类型：%s\n描述：%s\n依据：%s\n路径范围：%s\n\n请找出该语言下与「%s」语义相关的 sink 候选。",
			compactProfile(profile), unit.Language, unit.Category,
			orDash(unit.RiskDescription), orDash(unit.ReasoningBasis), pathScopeLabel(unit.PathScope), unit.Category)),
	}
	var sinks struct {
		Sinks []AuditSink `json:"sinks"`
	}
	_, _, err = s.callAuditStage(ctx, sess, cm, auditSinkSystemPrompt, msgs, tools, budgets.ToolIterations,
		func(content string) error { return decodeAuditSinks(ctx, s, sess, content, &sinks) })
	if err != nil {
		return nil, err
	}
	if len(sinks.Sinks) > budgets.MaxChainsPerUnit {
		sinks.Sinks = sinks.Sinks[:budgets.MaxChainsPerUnit]
	}
	return sinks.Sinks, nil
}

// decodeAuditSinks 解析并校验 sink 候选：路径真实存在（FileExistsAt 硬校验，
// 防幻觉路径进证据链）、行范围合法。
func decodeAuditSinks(ctx context.Context, s *SentinelAuditService, sess *repo.AuditSession, content string, out *struct {
	Sinks []AuditSink `json:"sinks"`
}) error {
	if err := json.Unmarshal([]byte(content), out); err != nil {
		return fmt.Errorf("顶层必须是 {\"sinks\":[...]} JSON 对象: %v", err)
	}
	if len(out.Sinks) == 0 {
		// 空结果是合法结论（该类型在该项目里没有明显 sink），不是错误。
		out.Sinks = []AuditSink{}
		return nil
	}
	for i := range out.Sinks {
		sk := &out.Sinks[i]
		if err := validateAuditRelPath(sk.Path); err != nil {
			return fmt.Errorf("sinks[%d].path: %v", i, err)
		}
		if sk.LineStart < 1 || sk.LineEnd < sk.LineStart || sk.LineEnd-sk.LineStart > 80 {
			return fmt.Errorf("sinks[%d] 行范围非法: %d-%d", i, sk.LineStart, sk.LineEnd)
		}
		if err := s.source.FileExistsAt(ctx, sess.RepoID, sess.SHA, sk.Path); err != nil {
			return fmt.Errorf("sinks[%d].path 在目标提交中不存在: %s", i, sk.Path)
		}
	}
	return nil
}

// ---------------------------------------------------------------- 链路阶段

// runChainStage 分析单条链路。target 是本链路聚焦的 sink 候选（来自链路行的
// nodes[0]）。返回结论（verdict 三态）。
func (s *SentinelAuditService) runChainStage(ctx context.Context, sess *repo.AuditSession, unit *repo.AuditUnit, target AuditSink) (*AuditChainOut, *auditAgentRun, error) {
	cm, err := s.chatModelFor(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	profile, err := s.buildProjectProfile(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	budgets := s.budgetsOf(sess)
	env := &auditToolEnv{source: s.source, repoID: sess.RepoID, sha: sess.SHA}
	tools := buildAuditTools(env)

	msgs := []*schema.Message{
		schema.UserMessage(fmt.Sprintf(
			"项目概况：\n%s\n\n漏洞类型：%s（%s）\n%s\n\n待追踪的 sink：\n%s:%d-%d %s — %s\n\n请追踪该 sink 的调用路径并给出判定。",
			compactProfile(profile), unit.Category, unit.Language,
			orDash(unit.RiskDescription),
			target.Path, target.LineStart, target.LineEnd, target.Symbol, target.Reason)),
	}
	var out AuditChainOut
	run, _, err := s.callAuditStage(ctx, sess, cm, auditChainSystemPrompt, msgs, tools, budgets.ToolIterations,
		func(content string) error {
			return decodeAuditChain(ctx, s, sess, content, &out, budgets.MaxChainDepth)
		})
	if err != nil {
		return nil, run, err
	}
	return &out, run, nil
}

// decodeAuditChain 解析并校验链路结论：verdict 枚举、节点真实存在、深度受限。
func decodeAuditChain(ctx context.Context, s *SentinelAuditService, sess *repo.AuditSession, content string, out *AuditChainOut, maxDepth int) error {
	if err := json.Unmarshal([]byte(content), out); err != nil {
		return fmt.Errorf("顶层必须是链路结论 JSON 对象: %v", err)
	}
	switch out.Verdict {
	case "vulnerable", "not_vulnerable", "inconclusive":
	default:
		return fmt.Errorf("verdict 只能是 vulnerable/not_vulnerable/inconclusive，当前 %q", out.Verdict)
	}
	out.Confidence = clampFloat(out.Confidence)
	if out.Verdict == "vulnerable" {
		if strings.TrimSpace(out.VulnTitle) == "" || strings.TrimSpace(out.VulnDetail) == "" {
			return errors.New("verdict=vulnerable 时 vuln_title 与 vuln_detail 必填")
		}
	}
	if len(out.Nodes) > maxDepth {
		out.Nodes = out.Nodes[:maxDepth]
	}
	for i := range out.Nodes {
		n := &out.Nodes[i]
		if err := validateAuditRelPath(n.Path); err != nil {
			return fmt.Errorf("nodes[%d].path: %v", i, err)
		}
		if n.LineStart < 1 || n.LineEnd < n.LineStart {
			return fmt.Errorf("nodes[%d] 行范围非法: %d-%d", i, n.LineStart, n.LineEnd)
		}
		if err := s.source.FileExistsAt(ctx, sess.RepoID, sess.SHA, n.Path); err != nil {
			return fmt.Errorf("nodes[%d].path 在目标提交中不存在: %s", i, n.Path)
		}
		n.SHA = sess.SHA
	}
	return nil
}

// ---------------------------------------------------------------- 质疑者阶段

// runReviewStage 独立复核链路结论（全新上下文）。modelOverride 非空时用指定模型
// （第二意见）。
func (s *SentinelAuditService) runReviewStage(ctx context.Context, sess *repo.AuditSession, unit *repo.AuditUnit, chain *repo.AuditChain, modelOverride string) (*AuditReview, error) {
	prev := sess.Model
	if modelOverride != "" {
		sess.Model = modelOverride
	}
	cm, err := s.chatModelFor(ctx, sess)
	sess.Model = prev
	if err != nil {
		return nil, err
	}
	profile, err := s.buildProjectProfile(ctx, sess)
	if err != nil {
		return nil, err
	}
	budgets := s.budgetsOf(sess)
	env := &auditToolEnv{source: s.source, repoID: sess.RepoID, sha: sess.SHA}
	tools := buildAuditTools(env)

	chainJSON, _ := json.Marshal(map[string]interface{}{
		"verdict": chain.Verdict, "confidence": chain.Confidence,
		"vuln_title": chain.VulnTitle, "vuln_detail": chain.VulnDetail,
		"nodes": json.RawMessage(chain.Nodes),
	})
	msgs := []*schema.Message{
		schema.UserMessage(fmt.Sprintf(
			"项目概况：\n%s\n\n漏洞类型：%s（%s）\n%s\n\n待复核的初步结论：\n%s\n\n请逐项验证五个假设并给出复核结论。",
			compactProfile(profile), unit.Category, unit.Language,
			orDash(unit.RiskDescription), string(chainJSON))),
	}
	var review AuditReview
	_, _, err = s.callAuditStage(ctx, sess, cm, auditReviewSystemPrompt, msgs, tools, budgets.ToolIterations,
		func(content string) error { return decodeAuditReview(ctx, s, sess, content, &review) })
	if err != nil {
		return nil, err
	}
	return &review, nil
}

// decodeAuditReview 解析并校验质疑者结论。
func decodeAuditReview(ctx context.Context, s *SentinelAuditService, sess *repo.AuditSession, content string, out *AuditReview) error {
	if err := json.Unmarshal([]byte(content), out); err != nil {
		return fmt.Errorf("顶层必须是复核结论 JSON 对象: %v", err)
	}
	switch out.Confirmation {
	case "ai_confirmed", "ai_refuted", "inconclusive", "needs_review":
	default:
		return fmt.Errorf("confirmation 只能是 ai_confirmed/ai_refuted/inconclusive/needs_review，当前 %q", out.Confirmation)
	}
	if !sentinelSeveritySet[out.Severity] {
		out.Severity = "medium"
	}
	out.Confidence = clampFloat(out.Confidence)
	if out.Confirmation == "ai_confirmed" {
		if strings.TrimSpace(out.VulnTitle) == "" || strings.TrimSpace(out.VulnDetail) == "" {
			return errors.New("confirmation=ai_confirmed 时 vuln_title 与 vuln_detail 必填")
		}
		if strings.TrimSpace(out.Reason) == "" {
			return errors.New("confirmation=ai_confirmed 时 reason 必填（须引用 文件:行号）")
		}
	}
	for i := range out.GlobalDefenses {
		n := &out.GlobalDefenses[i]
		if err := validateAuditRelPath(n.Path); err != nil {
			return fmt.Errorf("global_defenses[%d].path: %v", i, err)
		}
		if n.LineStart < 1 {
			n.LineStart = 1
		}
		if n.LineEnd < n.LineStart {
			n.LineEnd = n.LineStart
		}
	}
	return nil
}

// ---------------------------------------------------------------- 小件

// validateAuditRelPath 校验仓库根相对路径（工具输出/模型输出的统一闸）。
func validateAuditRelPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") || strings.Contains(p, "..") || strings.Contains(p, "\\") {
		return fmt.Errorf("path 必须是仓库根相对路径（不得含 .. 或反斜杠）: %q", p)
	}
	return nil
}

func clampFloat(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "（未提供）"
	}
	return s
}

func pathScopeLabel(scope []string) string {
	if len(scope) == 0 {
		return "全仓"
	}
	return strings.Join(scope, ", ")
}

// auditCategoryToVulnClass 把计划里的风险类别映射到发现表 vuln_class 枚举。
// 未命中映射的类别回 OTHER：finding 枚举不扩新值，类别语义保留在
// unit.category 与链路明细里。
func auditCategoryToVulnClass(category string) string {
	m := map[string]string{
		"sql_injection": "SQLI", "sqli": "SQLI",
		"command_injection": "CMDI", "cmdi": "CMDI",
		"rce": "RCE", "remote_code_execution": "RCE", "code_execution": "RCE",
		"ssti": "INJECTION", "expression_injection": "INJECTION", "ldap_injection": "INJECTION", "template_injection": "INJECTION",
		"deserialization": "DESERIALIZATION", "insecure_deserialization": "DESERIALIZATION",
		"ssrf": "SSRF", "xxe": "XXE",
		"path_traversal": "PATH_TRAVERSAL", "directory_traversal": "PATH_TRAVERSAL",
		"auth_bypass": "AUTH_BYPASS", "authentication_bypass": "AUTH_BYPASS",
		"idor": "AUTH_BYPASS", "broken_access_control": "AUTH_BYPASS", "access_control": "AUTH_BYPASS",
		"privilege_escalation": "PRIV_ESC",
		"info_leak":            "INFO_LEAK", "information_disclosure": "INFO_LEAK",
		"dos": "DOS", "race_condition": "RACE",
		"buffer_overflow": "BUFFER_OVERFLOW", "oob_read": "OOB_READ", "oob_write": "OOB_WRITE",
		"use_after_free": "UAF", "uaf": "UAF", "null_deref": "NULL_DEREF",
		"integer_overflow": "INTEGER_OVERFLOW", "type_confusion": "TYPE_CONFUSION",
	}
	if v, ok := m[category]; ok {
		return v
	}
	return "OTHER"
}

// logAuditStageError 统一的阶段失败日志。
func logAuditStageError(sessionID int64, stage string, err error) {
	log.Printf("[SentinelAudit] 阶段失败 session=%d stage=%s: %v", sessionID, stage, err)
}
