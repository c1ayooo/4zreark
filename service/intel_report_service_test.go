package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// 研判流水线离线单测：LLM 走可注入 fake（AGENTS §6.4），不真发请求、不碰库。

const (
	testVerbatimQuote   = "在未认证情况下执行任意命令"
	testFabricatedQuote = "这句话在材料里完全不存在"
)

// testIntelRow 是研判单测共用的实体材料。
func testIntelRow() *repo.IntelRow {
	return &repo.IntelRow{
		ID:          42,
		VPID:        "VP-2026-000001",
		UniqueKey:   "oscs-2026-1",
		Title:       "Acme Gate 远程命令执行漏洞",
		Description: "Acme Gate 某接口存在缺陷，攻击者可利用该漏洞" + testVerbatimQuote + "。官方已在 3.2.1 修复。",
		Solutions:   "升级到 3.2.1 及以上版本。",
		SourceURL:   "https://example.com/advisory",
		Severity:    "critical",
		CVE:         "CVE-2026-12345",
		References:  []string{"https://example.com/ref"},
		Maturity:    "T1",
	}
}

// testReportJSON 组装一份合法的模型研判输出。五段正文按「充实档」垫底（≥80 rune）。
func testReportJSON(principle string) string {
	// pad 每段垫 12 rune × 6 = 72 rune，保证任何基础段落都过充实档（≥80 rune）。
	pad := strings.Repeat("。该判断有公告原文支撑，", 6)
	return `{
		"principle":   "` + principle + `该缺陷源于对外接口把用户可控参数未经过滤直接拼入执行上下文，攻击路径从入口到汇聚点全程无校验` + pad + `。",
		"scope":       "受影响范围为 Acme Gate 3.2.1 以下全部版本，含默认配置部署实例` + pad + `。",
		"trigger":     "接口未认证可达即可触发，无需凭据与用户交互` + pad + `。",
		"priority":    "在野利用风险高，建议按 P1 处置并 24 小时内排查受影响资产` + pad + `。",
		"remediation": "升级到 3.2.1 及以上版本，无法立即升级时按公告缓解措施收敛暴露面` + pad + `。",
		"evidence": [
			{"quote": "` + testVerbatimQuote + `", "source_url": "https://example.com/advisory"},
			{"quote": "` + testFabricatedQuote + `", "source_url": ""}
		],
		"quality_score": 90,
		"poison_risk": 0,
		"summary_zh": "Acme Gate 未认证 RCE，建议立即升级"
	}`
}

// fakeReportModel 是研判服务的替身模型：固定返回 resp，并记录调用次数与消息。
type fakeReportModel struct {
	resp  string
	calls int
	msgs  [][]*schema.Message
}

func (f *fakeReportModel) Generate(_ context.Context, input []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	f.calls++
	f.msgs = append(f.msgs, input)
	msg := schema.AssistantMessage(f.resp, nil)
	msg.ResponseMeta = &schema.ResponseMeta{Usage: &schema.TokenUsage{PromptTokens: 11, CompletionTokens: 22}}
	return msg, nil
}

func (f *fakeReportModel) Stream(_ context.Context, _ []*schema.Message, _ ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("研判不使用流式接口")
}

// fakeAnalysisStore 捕获研判落库载荷。
type fakeAnalysisStore struct {
	upserts []IntelAnalysisUpsert
	ids     []int64
}

func (f *fakeAnalysisStore) UpsertAnalysis(_ context.Context, intelID int64, in IntelAnalysisUpsert) error {
	f.ids = append(f.ids, intelID)
	f.upserts = append(f.upserts, in)
	return nil
}

// newTestReportService 组装全接缝注入的研判服务。
func newTestReportService(t *testing.T, fm *fakeReportModel, st *fakeAnalysisStore, kv map[string]string) *IntelReportService {
	t.Helper()
	s := NewIntelReportService()
	s.effective = func(context.Context, config.LLMConfig) config.LLMConfig {
		return config.LLMConfig{BaseURL: "http://fake", Model: "fake-model", APIKey: "k", TimeoutSeconds: 5, MaxTokens: 64}
	}
	s.buildModel = func(context.Context, config.LLMConfig) (model.BaseChatModel, error) { return fm, nil }
	s.loadSettings = func(context.Context) (map[string]string, error) { return kv, nil }
	s.getIntel = func(context.Context, string) (*repo.IntelRow, error) { return testIntelRow(), nil }
	s.store = func(context.Context) (IntelAnalysisStore, error) { return st, nil }
	return s
}

func TestDecodeIntelReportOutput(t *testing.T) {
	out, err := decodeIntelReportOutput("```json\n" + testReportJSON("缺陷源于未过滤的参数拼接。") + "\n```")
	if err != nil {
		t.Fatalf("合法 JSON 应解析成功: %v", err)
	}
	if !strings.HasPrefix(out.Principle, "缺陷源于未过滤的参数拼接。") {
		t.Fatalf("第一段解析不符: %q", out.Principle)
	}
	if out.PoisonRisk == nil || *out.PoisonRisk != 0 || out.QualityScore == nil || *out.QualityScore != 90 {
		t.Fatalf("分数解析不符: quality=%v poison=%v", out.QualityScore, out.PoisonRisk)
	}
	if len(out.Evidence) != 2 {
		t.Fatalf("应解析出 2 条引用，实际 %d", len(out.Evidence))
	}

	// 分数越界截断。
	over := strings.Replace(testReportJSON("x"), `"quality_score": 90`, `"quality_score": 150`, 1)
	over = strings.Replace(over, `"poison_risk": 0`, `"poison_risk": -5`, 1)
	out2, err := decodeIntelReportOutput(over)
	if err != nil {
		t.Fatalf("越界分数应截断而非报错: %v", err)
	}
	if *out2.QualityScore != 100 || *out2.PoisonRisk != 0 {
		t.Fatalf("越界分数应截到 0-100: quality=%d poison=%d", *out2.QualityScore, *out2.PoisonRisk)
	}

	// 缺段报错（回灌重试的依据），错误要指名缺的段。
	broken := `{"principle":"a","scope":"b","trigger":"c","priority":"d","remediation":""}`
	if _, err := decodeIntelReportOutput(broken); err == nil || !strings.Contains(err.Error(), "修复与缓解") {
		t.Fatalf("缺段应报错并指名段落，实际 %v", err)
	}

	if _, err := decodeIntelReportOutput("不是 JSON"); err == nil {
		t.Fatal("非 JSON 应报错")
	}
}

func TestDecodeIntelReportMarkdownFallback(t *testing.T) {
	md := "开场白\n" +
		intelReportHeading(0) + "\n缺陷源于参数拼接。\n\n" +
		intelReportHeading(1) + "\nAcme Gate 3.2.1 以下。\n\n" +
		intelReportHeading(2) + "\n未认证可达即可触发。\n\n" +
		intelReportHeading(3) + "\n建议 P1。\n\n" +
		intelReportHeading(4) + "\n升级到 3.2.1。\n"
	out, err := decodeIntelReportMarkdown(md)
	if err != nil {
		t.Fatalf("五段 Markdown 应兜底解析成功: %v", err)
	}
	if out.Trigger != "未认证可达即可触发。" || out.Remediation != "升级到 3.2.1。" {
		t.Fatalf("段落切分不符: %+v", out)
	}
	if len(out.Evidence) != 0 {
		t.Fatalf("Markdown 兜底路径不应有证据")
	}
	if _, err := decodeIntelReportMarkdown("只有一段没有标题"); err == nil {
		t.Fatal("缺标题应报错")
	}
}

func TestCheckIntelEvidence(t *testing.T) {
	blocks := intelMaterialBlocks(testIntelRow())
	cited := []intelEvidenceCite{
		{Quote: testVerbatimQuote, SourceURL: "https://example.com/advisory"},
		// 连续空白折叠后应命中（evidenceguard 口径：归一空白而非删除空白）。
		{Quote: "官方已在  3.2.1  修复", SourceURL: ""},
		{Quote: testFabricatedQuote},
		{Quote: "   "},
	}
	refs := checkIntelEvidence(cited, blocks)
	if len(refs) != 3 {
		t.Fatalf("空引用应被丢弃、重复应去重，期望 3 条实际 %d: %+v", len(refs), refs)
	}
	if !refs[0].Found || refs[0].SourceURL != "https://example.com/advisory" {
		t.Fatalf("逐字引用应命中且保留给定出处: %+v", refs[0])
	}
	if !refs[1].Found {
		t.Fatalf("空白归一后应命中: %+v", refs[1])
	}
	if refs[1].SourceURL != "https://example.com/advisory" {
		t.Fatalf("未给出出处时应按命中块归属: %+v", refs[1])
	}
	if refs[2].Found {
		t.Fatalf("编造的引用必须 Found=false: %+v", refs[2])
	}
}

func TestScoreIntelReport(t *testing.T) {
	full := func() *intelReportOutput {
		return &intelReportOutput{
			Principle:   strings.Repeat("长", 100),
			Scope:       strings.Repeat("长", 100),
			Trigger:     strings.Repeat("长", 100),
			Priority:    strings.Repeat("长", 100),
			Remediation: strings.Repeat("长", 100),
		}
	}
	ninety := 90
	hundred := 100

	// 满结构 + 全命中证据 + 自评 100 = 60 + 25 + 15 = 100。
	sat := full()
	sat.QualityScore = &hundred
	if got := scoreIntelReport(sat, []EvidenceRef{{Quote: "q", Found: true}}); got != 100 {
		t.Fatalf("结构 60 + 证据 25 + 自评 15 应为 100，实际 %d", got)
	}
	// 满结构 + 全命中证据 + 无自评（中性 7 分）= 92。
	if got := scoreIntelReport(full(), []EvidenceRef{{Quote: "q", Found: true}}); got != 92 {
		t.Fatalf("无自评应为 92，实际 %d", got)
	}

	// 空段落 + 无引用 + 无自评 = 0 + 10 + 7。
	if got := scoreIntelReport(&intelReportOutput{}, nil); got != 17 {
		t.Fatalf("空报告应为 17（证据 10 + 自评 7），实际 %d", got)
	}

	// 一半证据未命中：证据 25*1/2=12，无自评 7，未命中再扣 5 → 60+12+7−5=74。
	refs := []EvidenceRef{{Quote: "q", Found: true}, {Quote: "f", Found: false}}
	if got := scoreIntelReport(full(), refs); got != 74 {
		t.Fatalf("半数证据未命中应为 74，实际 %d", got)
	}

	// 空结构 + 无引用 + 自评 90 折算 13 分（15*90/100，整除）。
	if got := scoreIntelReport(&intelReportOutput{QualityScore: &ninety}, nil); got != 10+13 {
		t.Fatalf("自评折算不符，实际 %d", got)
	}
}

func TestQualityGrade(t *testing.T) {
	cases := map[int]string{
		100: "S", 90: "S", 89: "A", 80: "A", 79: "B", 70: "B", 69: "C", 0: "C",
	}
	for score, want := range cases {
		if got := intelQualityGrade(score); got != want {
			t.Fatalf("intelQualityGrade(%d)=%s，期望 %s", score, got, want)
		}
	}
}

func TestAssembleIntelReportMD(t *testing.T) {
	out := &intelReportOutput{
		Principle: "第一段", Scope: "第二段", Trigger: "第三段", Priority: "第四段", Remediation: "第五段",
	}
	refs := []EvidenceRef{{Quote: "命中", Found: true}, {Quote: "未命中", Found: false}}
	md := assembleIntelReportMD("fake-model", out, refs)

	if !strings.Contains(md, "AI 生成") || !strings.Contains(md, "fake-model") {
		t.Fatal("报告必须带 AI 标识与模型名（AGENTS 硬规则 5）")
	}
	for i := 0; i < 5; i++ {
		if !strings.Contains(md, intelReportHeading(i)) {
			t.Fatalf("缺少固定标题 %q", intelReportHeading(i))
		}
	}
	if strings.Index(md, intelReportHeading(0)) > strings.Index(md, intelReportHeading(4)) {
		t.Fatal("五段标题必须按序出现")
	}
	if !strings.Contains(md, "1 条引用未能在材料原文逐字定位") {
		t.Fatal("未命中证据必须在校验注记中说明")
	}
	if !strings.Contains(md, "第五段") || strings.Contains(md, testFabricatedQuote) {
		t.Fatal("正文应保留，未命中引用不应作为正文出现")
	}
}

func TestAnalyzeEndToEndWithFakes(t *testing.T) {
	fm := &fakeReportModel{resp: testReportJSON("缺陷源于未过滤的参数拼接。")}
	st := &fakeAnalysisStore{}
	var usageRows []*repo.LLMUsage
	s := newTestReportService(t, fm, st, map[string]string{
		"intel.analysis.enabled": "true",
		"intel.analysis.scope":   "manual",
	})
	s.insertUsage = func(_ context.Context, u *repo.LLMUsage) error {
		usageRows = append(usageRows, u)
		return nil
	}

	res, err := s.Analyze(context.Background(), "VP-2026-000001")
	if err != nil {
		t.Fatalf("Analyze 失败: %v", err)
	}
	// 结构 60（五段全充实档）+ 证据 25*1/2=12 + 自评 15*90/100=13 − 未命中惩罚 5 = 80。
	if res.QualityScore != 80 || intelQualityGrade(res.QualityScore) != "A" {
		t.Fatalf("质量分应为 80/A，实际 %d/%s", res.QualityScore, intelQualityGrade(res.QualityScore))
	}
	if res.PoisonRisk != 0 || res.SummaryZh == "" || res.VPID != "VP-2026-000001" {
		t.Fatalf("结果字段不符: %+v", res)
	}
	if res.Usage.CompletionTokens != 22 || res.Usage.PromptTokens != 11 || res.Usage.Calls != 1 {
		t.Fatalf("用量应取模型 usage 元数据: %+v", res.Usage)
	}

	// 落库：一份载荷、实体 ID 正确、模型名与报告齐备。
	if len(st.upserts) != 1 || st.ids[0] != 42 {
		t.Fatalf("应按实体 ID upsert 一份载荷: ids=%v", st.ids)
	}
	up := st.upserts[0]
	if up.Model != "fake-model" || up.QualityScore != res.QualityScore || up.ReportMD != res.ReportMD {
		t.Fatalf("落库载荷与结果不一致: %+v", up)
	}
	if len(up.Evidence) != 2 || up.Evidence[1].Found {
		t.Fatalf("未命中引用应随载荷留痕（Found=false 供审计）: %+v", up.Evidence)
	}

	// 记账：purpose=intel_report 且挂实体 ID。
	if len(usageRows) != 1 || usageRows[0].Purpose != intelReportUsagePurpose || *usageRows[0].IntelID != 42 {
		t.Fatalf("llm_usage 记账不符: %+v", usageRows)
	}

	// 模型确实收到了材料与逐字引用约束。
	if fm.calls != 1 || len(fm.msgs[0]) != 2 {
		t.Fatalf("应恰好调用一次模型（两消息），实际 %d 次", fm.calls)
	}
	if !strings.Contains(fm.msgs[0][0].Content, "漏洞研判分析师") {
		t.Fatal("系统消息缺失")
	}
}

func TestAnalyzeGuards(t *testing.T) {
	fm := &fakeReportModel{resp: testReportJSON("x")}
	st := &fakeAnalysisStore{}

	// 总闸关闭：明确中文错误，不碰模型。
	s := newTestReportService(t, fm, st, map[string]string{"intel.analysis.enabled": "false"})
	if _, err := s.Analyze(context.Background(), "VP-1"); err == nil || !strings.Contains(err.Error(), "未开启") {
		t.Fatalf("总闸关闭应报明确错误，实际 %v", err)
	}
	if fm.calls != 0 {
		t.Fatalf("总闸关闭不应调用模型，实际 %d 次", fm.calls)
	}

	// 落库仓储未接线（数据层 repo 未落地）：报告生成后报错，不假装保存成功。
	s2 := newTestReportService(t, fm, st, map[string]string{"intel.analysis.enabled": "true"})
	s2.store = func(context.Context) (IntelAnalysisStore, error) { return nil, nil }
	if _, err := s2.Analyze(context.Background(), "VP-1"); err == nil || !strings.Contains(err.Error(), "落库") {
		t.Fatalf("落库未接线应报明确错误，实际 %v", err)
	}

	// 实体不存在：包装中文错误透传 repo.ErrNotFound。
	s3 := newTestReportService(t, fm, st, map[string]string{"intel.analysis.enabled": "true"})
	s3.getIntel = func(context.Context, string) (*repo.IntelRow, error) { return nil, repo.ErrNotFound }
	if _, err := s3.Analyze(context.Background(), "VP-404"); err == nil || !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("实体不存在应透传 ErrNotFound，实际 %v", err)
	}
}

func TestAnalyzePendingScopeGating(t *testing.T) {
	fm := &fakeReportModel{resp: testReportJSON("x")}
	st := &fakeAnalysisStore{}
	pending := []*repo.IntelRow{
		{VPID: "VP-2026-000001", AiQualityScore: -1, Urgency: 80},
		{VPID: "VP-2026-000002", AiQualityScore: 75, Urgency: 90}, // 已研判，应跳过
		{VPID: "VP-2026-000003", AiQualityScore: -1, Urgency: 60},
	}

	// manual（默认档）：定时/批量 no-op，模型零调用。
	s := newTestReportService(t, fm, st, map[string]string{
		"intel.analysis.enabled": "true",
		"intel.analysis.scope":   "manual",
	})
	s.listScoped = func(context.Context, string, int) ([]*repo.IntelRow, error) {
		t.Fatal("manual 档不应扫描列表")
		return nil, nil
	}
	res, err := s.AnalyzePending(context.Background(), 10)
	if err != nil || len(res) != 0 {
		t.Fatalf("manual 档应空转: res=%v err=%v", res, err)
	}
	if fm.calls != 0 {
		t.Fatalf("manual 档不应调用模型，实际 %d 次", fm.calls)
	}

	// new_high：跳过已研判行，逐条研判。
	s2 := newTestReportService(t, fm, st, map[string]string{
		"intel.analysis.enabled": "true",
		"intel.analysis.scope":   "new_high",
	})
	s2.listScoped = func(_ context.Context, scope string, limit int) ([]*repo.IntelRow, error) {
		if scope != "new_high" {
			t.Fatalf("scope 应为 new_high，实际 %q", scope)
		}
		return pending, nil
	}
	s2.insertUsage = func(context.Context, *repo.LLMUsage) error { return nil }
	res2, err := s2.AnalyzePending(context.Background(), 10)
	if err != nil {
		t.Fatalf("AnalyzePending 失败: %v", err)
	}
	if len(res2) != 2 {
		t.Fatalf("已研判行应跳过，期望 2 条实际 %d", len(res2))
	}
	if len(st.upserts) != 2 {
		t.Fatalf("应落库 2 份研判，实际 %d", len(st.upserts))
	}
}

func TestListIntelForScopeNoDB(t *testing.T) {
	// 显式置换成「无数据层」状态再验证：同包其他用例（dict/task 等）可能已
	// repo.Open 打开默认仓储——本用例的前提是进程内没有可用数据层。
	prev := repo.Default()
	repo.SetDefaultForTest(nil)
	t.Cleanup(func() { repo.SetDefaultForTest(prev) })
	if _, err := listIntelForScope(context.Background(), "new_high", 10); err == nil ||
		!strings.Contains(err.Error(), "数据库未就绪") {
		t.Fatalf("无库应报「数据库未就绪」，实际 %v", err)
	}
}

func TestIntelCallUsageFallback(t *testing.T) {
	// 有模型 usage：按元数据。
	u := intelCallUsage(&schema.TokenUsage{PromptTokens: 100, CompletionTokens: 50}, "raw", 999, config.LLMConfig{})
	if u.PromptTokens != 100 || u.CompletionTokens != 50 || u.Calls != 1 {
		t.Fatalf("应优先模型 usage: %+v", u)
	}
	// 无 usage：按字符估算兜底。
	u2 := intelCallUsage(nil, strings.Repeat("a", 400), 0, config.LLMConfig{})
	if u2.PromptTokens != 0 || u2.CompletionTokens <= 0 {
		t.Fatalf("无 usage 应按估算兜底: %+v", u2)
	}
	// 单价折算：1000 prompt / 1000 * 1.0 + 1000 completion / 1000 * 2.0 = 3.0。
	u3 := intelCallUsage(&schema.TokenUsage{PromptTokens: 1000, CompletionTokens: 1000}, "", 0,
		config.LLMConfig{PromptCostPer1K: 1.0, CompletionCostPer1K: 2.0})
	if u3.CostUSD < 2.999 || u3.CostUSD > 3.001 {
		t.Fatalf("成本折算不符: %v", u3.CostUSD)
	}
}
