package service

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/riverqueue/river/rivershared/structtag"
)

// 判定链接入技能选择器的单测（AGENTS.md §10.12「代码审计技能按需调用」）。
// 技能来源替换成不查库的固定清单、模型换成记录系统提示的假模型：不连数据库、不调模型，
// 但走的是真实的 SelectJudgeSkills → SentinelEvaluator.Evaluate → 判定图 → decodeJudgeVerdict →
// applyEvidenceCheck 全链路。落库（judgment.skills_used / skill_usage）与队列透传由
// test/sentinel_judge_skills_test.go 打真实 PG 验证。
// 这些用例共用包级技能来源，不要加 t.Parallel()。

// 两个样本 diff：一个命中 Java 反序列化的信号，一个什么信号都不命中。
const (
	javaDeserDiff = `diff --git a/src/main/java/com/x/App.java b/src/main/java/com/x/App.java
--- a/src/main/java/com/x/App.java
+++ b/src/main/java/com/x/App.java
@@ -10,4 +10,5 @@ public class App {
 	InputStream in = request.getInputStream();
-	Object o = in.readObject();
+	Object o = new ObjectInputStream(in).readObject(); // gadget
+	// TODO fastjson
 }
`
	plainGoDiff = `diff --git a/internal/util/strings.go b/internal/util/strings.go
--- a/internal/util/strings.go
+++ b/internal/util/strings.go
@@ -1,4 +1,4 @@
-func Trim(s string) string {
+func TrimSpace(s string) string {
 	return strings.TrimSpace(s)
 }
`
	// docsOnlyDiff 只有文档，ShouldSkip 判为 non-code。
	docsOnlyDiff = `diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 # demo
+## 用法
`
)

// judgeSkillCatalog 是带内置信号形态的固定技能库。
func judgeSkillCatalog() []SentinelSkill {
	return []SentinelSkill{
		skillFixture("java-deser-audit", 0, 40,
			[]string{"java", "readobject", "objectinputstream", "gadget", "fastjson"}, []string{"*.java", "pom.xml"}),
		skillFixture("supply-chain", 1, 40, []string{"供应链", "postinstall"}, []string{"go.mod", "package.json"}),
		skillFixture("web-auth-audit", 2, 40, []string{"越权", "鉴权"}, []string{"*.go", "*.java"}),
		skillFixture("iot-firmware", 3, 40, []string{"固件", "busybox"}, []string{"/firmware/", "*.sh", "makefile"}),
	}
}

// fileDiff 造一个单文件提交的 unified diff：路径 + 一行新增。
func fileDiff(path, added string) string {
	return "diff --git a/" + path + " b/" + path + "\n--- a/" + path + "\n+++ b/" + path +
		"\n@@ -1 +1 @@\n+" + added + "\n"
}

// TestSelectJudgeSkills_SignalMatch：带信号的提交选中技能，带出分数、命中信号与选中方式。
func TestSelectJudgeSkills_SignalMatch(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)

	got := SelectJudgeSkills(context.Background(), ParseDiff(javaDeserDiff), nil)
	if want := []string{"java-deser-audit"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("Java 反序列化提交应只选中 java-deser-audit:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	// readobject / objectinputstream / gadget / fastjson 四条词信号 + *.java 路径信号 = 50 分；
	// web-auth-audit 只命中 *.java（10 分）不过线。
	if got[0].Score != 50 || got[0].Source != SkillSourceSignal {
		t.Errorf("应为信号匹配、50 分，得到 source=%q score=%d", got[0].Source, got[0].Score)
	}
	wantMatched := []string{"readobject", "objectinputstream", "gadget", "fastjson", "*.java"}
	if !reflect.DeepEqual(got[0].Matched, wantMatched) {
		t.Errorf("Matched 应词信号在前、路径信号在后:\n 得到 %v\n 期望 %v", got[0].Matched, wantMatched)
	}
	if got[0].Skill.Prompt == "" {
		t.Error("选中的技能应带完整 Prompt（注入系统提示用）")
	}
}

// TestSelectJudgeSkills_NoSignal：没有信号过线就不注入，返回空切片；这就是「没有默认技能」。
func TestSelectJudgeSkills_NoSignal(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)

	for name, explicit := range map[string][]string{
		"不显式指定":    nil,
		"显式指定全是空白": {"", "   "},
	} {
		got := SelectJudgeSkills(context.Background(), ParseDiff(plainGoDiff), explicit)
		if got == nil || len(got) != 0 {
			t.Errorf("%s：无信号提交不应选中任何技能，得到 %#v", name, got)
		}
	}
	// 显式指定一个不存在的 id：选择器按约定忽略，同样不注入（调用方负责把「没生效」说清楚）。
	if got := SelectJudgeSkills(context.Background(), ParseDiff(javaDeserDiff), []string{"ghost"}); len(got) != 0 {
		t.Errorf("不存在的显式 id 不应选中技能，得到 %v", selectionIDs(got))
	}
}

// TestSelectJudgeSkills_ExplicitOverridesAuto：显式指定为准——跳过自动匹配，点名的技能无条件注入。
func TestSelectJudgeSkills_ExplicitOverridesAuto(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	files := ParseDiff(javaDeserDiff)

	// 带空白与重复的显式指定被整理成一项；diff 本身命中的 java-deser-audit 不再自动入选。
	got := SelectJudgeSkills(context.Background(), files, []string{" supply-chain ", "supply-chain", ""})
	if want := []string{"supply-chain"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("显式指定应覆盖自动匹配:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if got[0].Source != SkillSourceExplicit || got[0].Score != 0 || len(got[0].Matched) != 0 || got[0].Matched == nil {
		t.Errorf("显式指定应为 explicit、0 分、空 matched 数组，得到 %+v", got[0])
	}

	// 没有信号的提交同样可以被显式指定：点名不要求过线。
	got = SelectJudgeSkills(context.Background(), ParseDiff(plainGoDiff), []string{"iot-firmware"})
	if want := []string{"iot-firmware"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("无信号提交应可被显式指定:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestSelectJudgeSkills_CountCap：一次判定最多注入 judgeSkillMax 个技能，自动与显式都受限。
func TestSelectJudgeSkills_CountCap(t *testing.T) {
	catalog := []SentinelSkill{
		skillFixture("s5", 0, 10, []string{"k1", "k2", "k3", "k4", "k5"}, nil), // 50
		skillFixture("s4", 1, 10, []string{"k1", "k2", "k3", "k4"}, nil),       // 40
		skillFixture("s3", 2, 10, []string{"k1", "k2", "k3"}, nil),             // 30
		skillFixture("s2", 3, 10, []string{"k1", "k2"}, nil),                   // 20
		skillFixture("s1", 4, 10, []string{"k1", "k2"}, nil),                   // 20，sort 靠后
	}
	stubSkillCatalog(t, catalog...)
	files := ParseDiff(fileDiff("a/b.txt", "k1 k2 k3 k4 k5"))

	got := SelectJudgeSkills(context.Background(), files, nil)
	if want := []string{"s5", "s4", "s3"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("自动匹配应截到分数最高的 %d 个:\n 得到 %v\n 期望 %v", judgeSkillMax, selectionIDs(got), want)
	}
	if judgeSkillMax != 3 {
		t.Errorf("判定技能上限变了（%d），同步改用例与 MCP 描述", judgeSkillMax)
	}
	// 显式指定超过上限：上限是硬约束，按给定顺序截断。
	got = SelectJudgeSkills(context.Background(), nil, []string{"s1", "s2", "s3", "s4", "s5"})
	if want := []string{"s1", "s2", "s3"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("显式指定超过上限应截断:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestSelectJudgeSkills_BudgetCap：注入正文受选择器 6 KB 预算约束，渲染后的后缀不超预算。
func TestSelectJudgeSkills_BudgetCap(t *testing.T) {
	// 四份各约 2500 字节的清单都过线：7500+ 字节超出 6144，从分数最低的丢起。
	catalog := []SentinelSkill{
		skillFixture("hi", 0, 2500, []string{"k1", "k2", "k3", "k4"}, nil),
		skillFixture("mid", 1, 2500, []string{"k1", "k2", "k3"}, nil),
		skillFixture("lo", 2, 2500, []string{"k1", "k2"}, nil),
		skillFixture("lo2", 3, 2500, []string{"k1", "k3"}, nil),
	}
	stubSkillCatalog(t, catalog...)
	files := ParseDiff(fileDiff("a/b.txt", "k1 k2 k3 k4"))

	got := SelectJudgeSkills(context.Background(), files, nil)
	if len(got) == 0 || len(got) >= len(catalog) {
		t.Fatalf("超预算应丢掉一部分而不是全丢或不丢，得到 %v", selectionIDs(got))
	}
	if want := []string{"hi", "mid"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Errorf("超预算应保留分数最高的:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if n := len(skillPromptSuffix(got)); n > skillPromptBudgetBytes {
		t.Errorf("渲染后的技能后缀应 ≤%d 字节，得到 %d", skillPromptBudgetBytes, n)
	}
	// 显式指定同样受预算约束：三份各约 2500 字节的点名技能超预算，丢后指定的；两个放得下就都留。
	got = SelectJudgeSkills(context.Background(), nil, []string{"hi", "mid", "lo"})
	if want := []string{"hi", "mid"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Errorf("显式指定超预算应丢后指定的:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if n := len(skillPromptSuffix(got)); n > skillPromptBudgetBytes {
		t.Errorf("渲染后的技能后缀应 ≤%d 字节，得到 %d", skillPromptBudgetBytes, n)
	}
	if got = SelectJudgeSkills(context.Background(), nil, []string{"hi", "mid"}); len(got) != 2 {
		t.Errorf("预算放得下的显式技能应都保留，得到 %v", selectionIDs(got))
	}
}

// TestJudgeSkillInputs_Truncation：单文件文本截到 20 KB、最多看 200 个文件（按路径敏感度排序）。
func TestJudgeSkillInputs_Truncation(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)

	// 文本截断不切断多字节字符。
	if got := truncateUTF8("世界", 4); got != "世" {
		t.Errorf("截到 4 字节应落在字符边界得到「世」，得到 %q", got)
	}
	if got := truncateUTF8("abc", 10); got != "abc" {
		t.Errorf("不超长应原样返回，得到 %q", got)
	}
	if got := truncateUTF8("abc", 0); got != "" {
		t.Errorf("上限为 0 应返回空串，得到 %q", got)
	}

	// 信号在前 20 KB 内：命中；落在 20 KB 之外：选择器看不到，不命中（路径信号 *.java 只有 10 分）。
	inWindow := fileDiff("a/Foo.java", strings.Repeat("x", 100)+" readObject gadget")
	outOfWindow := fileDiff("a/Foo.java", strings.Repeat("x", judgeSkillFileTextMax)+" readObject gadget")
	if got := SelectJudgeSkills(context.Background(), ParseDiff(inWindow), nil); len(got) != 1 {
		t.Fatalf("20 KB 内的信号应命中，得到 %v", selectionIDs(got))
	}
	if got := SelectJudgeSkills(context.Background(), ParseDiff(outOfWindow), nil); len(got) != 0 {
		t.Fatalf("20 KB 外的信号不应命中（文本被截断），得到 %v", selectionIDs(got))
	}
	for _, in := range judgeSkillInputs(ParseDiff(outOfWindow)) {
		if in.Text != "" && len(in.Text) > judgeSkillFileTextMax {
			t.Errorf("单文件文本应 ≤%d 字节，得到 %d", judgeSkillFileTextMax, len(in.Text))
		}
	}

	// 文件数上限：250 个同等敏感度的文件，按稳定顺序只看前 200 个——信号在第 250 个文件里看不到，
	// 挪到第 200 个文件里就命中。
	var files []FileChange
	for i := 0; i < 250; i++ {
		files = append(files, FileChange{Path: "auth/h" + strconv.Itoa(i) + ".py", Hunks: []DiffHunk{{Lines: []string{"+ok"}}}})
	}
	withSignalAt := func(idx int) []FileChange {
		out := make([]FileChange, len(files))
		copy(out, files)
		out[idx] = FileChange{Path: files[idx].Path, Hunks: []DiffHunk{{Lines: []string{"+readObject gadget"}}}}
		return out
	}
	if got := SelectJudgeSkills(context.Background(), withSignalAt(250-1), nil); len(got) != 0 {
		t.Fatalf("排在第 %d 个的文件超出上限，信号不应命中，得到 %v", judgeSkillFileMax, selectionIDs(got))
	}
	if got := SelectJudgeSkills(context.Background(), withSignalAt(judgeSkillFileMax-1), nil); len(got) != 1 {
		t.Fatalf("排在前 %d 个的文件应被看到并命中，得到 %v", judgeSkillFileMax, selectionIDs(got))
	}

	// 排序与判定装箱同一口径（路径敏感度高的在前）：200 个 auth/ 文件把一个 vendor/ 下的 Java 文件
	// 挤出上限；少一个就轮得到它。diff 里 Java 文件排在最前也不影响——看的不是 diff 顺序。
	var crowded []FileChange
	crowded = append(crowded, ParseDiff(javaDeserDiff)...)
	for i := 0; i < judgeSkillFileMax; i++ {
		crowded = append(crowded, FileChange{Path: "auth/a" + strconv.Itoa(i) + ".py", Hunks: []DiffHunk{{Lines: []string{"+ok"}}}})
	}
	// Java 文件改到 vendor/ 下：路径敏感度最低（pathScore=0），但仍带 *.java 路径信号与词信号。
	crowded[0].Path = "vendor/com/x/App.java"
	if got := SelectJudgeSkills(context.Background(), crowded, nil); len(got) != 0 {
		t.Fatalf("低敏感度文件被挤出前 %d 个时不应命中，得到 %v", judgeSkillFileMax, selectionIDs(got))
	}
	if got := SelectJudgeSkills(context.Background(), crowded[:len(crowded)-1], nil); len(got) != 1 {
		t.Fatalf("不超过上限时每个文件都应被看到（Java 文件排在最后也照样入选），得到 %v", selectionIDs(got))
	}

	// 显式指定不看 diff：文件再多也无所谓。
	if got := SelectJudgeSkills(context.Background(), files, []string{"supply-chain"}); len(got) != 1 {
		t.Fatalf("显式指定不应受文件上限影响，得到 %v", selectionIDs(got))
	}
}

// captureChatModel 记录判定图发给模型的系统提示，并返回预设的 JSON。
type captureChatModel struct {
	systems []string
	reply   string
}

func (m *captureChatModel) Generate(_ context.Context, input []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	for _, msg := range input {
		if msg != nil && msg.Role == schema.System {
			m.systems = append(m.systems, msg.Content)
		}
	}
	out := schema.AssistantMessage(m.reply, nil)
	out.ResponseMeta = &schema.ResponseMeta{
		FinishReason: "stop",
		Usage:        &schema.TokenUsage{PromptTokens: 100, CompletionTokens: 20},
	}
	return out, nil
}

func (m *captureChatModel) Stream(ctx context.Context, input []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	msg, err := m.Generate(ctx, input, opts...)
	if err != nil {
		return nil, err
	}
	return schema.StreamReaderFromArray([]*schema.Message{msg}), nil
}

const plainVerdict = `{"is_security_fix":false,"vuln_class":"OTHER","severity":"info","confidence":0.5,` +
	`"title":"","reasoning":"普通重构","evidence":[],"evidence_snippets":[]}`

// newCaptureEvaluator 用假模型装一个走真实判定图的评测器。
func newCaptureEvaluator(t *testing.T, cm *captureChatModel) *SentinelEvaluator {
	t.Helper()
	graph, err := BuildJudgeGraph(context.Background(), cm, decodeJudgeVerdict)
	if err != nil {
		t.Fatalf("编译判定图失败: %v", err)
	}
	return &SentinelEvaluator{graph: graph, model: "capture"}
}

func captureCommit(diff string) *repo.GitCommit {
	files := ParseDiff(diff)
	return &repo.GitCommit{SHA: "0123456789abcdef", Subject: "test", Diff: diff, FilesChanged: len(files)}
}

// TestEvaluate_SkillInjection：带信号的提交，检查清单进了系统提示；无信号提交没有技能段落，
// 系统提示与改动前逐字相同，判定照常产出。
func TestEvaluate_SkillInjection(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	ctx := context.Background()

	// 1) 无信号：不加任何技能段落。
	cm := &captureChatModel{reply: plainVerdict}
	outcome, err := newCaptureEvaluator(t, cm).Evaluate(ctx, captureCommit(plainGoDiff), SelectJudgeSkills(ctx, ParseDiff(plainGoDiff), nil)...)
	if err != nil {
		t.Fatalf("无信号提交判定失败: %v", err)
	}
	if outcome.Skipped || outcome.Verdict == nil {
		t.Fatalf("无信号提交应照常判定，得到 %+v", outcome)
	}
	if len(cm.systems) != 1 || cm.systems[0] != sentinelJudgeSystemPrompt {
		t.Errorf("无信号时系统提示应与通用提示逐字相同，实际长度 %d（期望 %d）", len(cm.systems[0]), len(sentinelJudgeSystemPrompt))
	}
	if outcome.Run == nil || outcome.Run.PromptTokens != 100 || outcome.Run.CompletionTokens != 20 {
		t.Errorf("无信号提交应正常产出 token 用量，得到 %+v", outcome.Run)
	}

	// 2) 有信号：选中技能的清单追加在系统提示末尾，约束句沿用既有措辞。
	sels := SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), nil)
	if len(sels) != 1 {
		t.Fatalf("前置条件：Java 反序列化提交应选中一个技能，得到 %v", selectionIDs(sels))
	}
	cm = &captureChatModel{reply: plainVerdict}
	outcome, err = newCaptureEvaluator(t, cm).Evaluate(ctx, captureCommit(javaDeserDiff), sels...)
	if err != nil {
		t.Fatalf("带技能判定失败: %v", err)
	}
	want := sentinelJudgeSystemPrompt + skillPromptSuffix(sels)
	if len(cm.systems) != 1 || cm.systems[0] != want {
		t.Errorf("系统提示应为「通用提示 + 技能清单」:\n 得到 %q\n 期望 %q", cm.systems, want)
	}
	for _, wantText := range []string{"【审计技能：技能java-deser-audit v1.0】", "（以上是检查顺序，不改变输出 JSON 的字段与枚举约束。）"} {
		if !strings.Contains(cm.systems[0], wantText) {
			t.Errorf("系统提示应包含 %q", wantText)
		}
	}
	if !strings.HasPrefix(cm.systems[0], sentinelJudgeSystemPrompt) {
		t.Error("技能清单只能追加在通用提示之后，不能改动通用提示本身")
	}
	if outcome.Skipped || outcome.Verdict == nil || outcome.Verdict.VulnClass != "OTHER" {
		t.Errorf("带技能提交应照常产出判定，得到 %+v", outcome)
	}

	// 3) 跳过规则不变：文档提交即使显式指定了技能也不进模型。
	cm = &captureChatModel{reply: plainVerdict}
	outcome, err = newCaptureEvaluator(t, cm).Evaluate(ctx, captureCommit(docsOnlyDiff), ExplicitSkillSelection(judgeSkillCatalog()[1]))
	if err != nil || !outcome.Skipped || len(cm.systems) != 0 {
		t.Errorf("文档提交应被跳过且不调用模型，得到 outcome=%+v err=%v 调用=%d", outcome, err, len(cm.systems))
	}
}

// TestEvaluate_SkillsKeepEnumAndEvidenceChecks：技能不改变判定枚举、不触碰证据校验。
func TestEvaluate_SkillsKeepEnumAndEvidenceChecks(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	ctx := context.Background()
	commit := captureCommit(javaDeserDiff)
	sels := SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), nil)

	// 枚举外的 vuln_class 仍然被拒：三次都不合法 → partial + 兜底结论（而不是被技能清单带偏）。
	badClass := `{"is_security_fix":false,"vuln_class":"BACKDOOR","severity":"info","confidence":0.9,` +
		`"title":"","reasoning":"x","evidence":[],"evidence_snippets":[]}`
	cm := &captureChatModel{reply: badClass}
	outcome, err := newCaptureEvaluator(t, cm).Evaluate(ctx, commit, sels...)
	if err != nil {
		t.Fatalf("判定失败: %v", err)
	}
	if !outcome.Partial || outcome.Verdict == nil || outcome.Verdict.VulnClass != "OTHER" || outcome.Run.Attempts != judgeMaxAttempts {
		t.Errorf("枚举外的 vuln_class 应被拒绝并重试到用尽，得到 %+v / %+v", outcome.Verdict, outcome.Run)
	}

	// 编造的 hunk 头仍然被证据校验抓到：置信度减半并写明原因。
	fakeEvidence := `{"is_security_fix":true,"vuln_class":"DESERIALIZATION","severity":"high","confidence":0.9,` +
		`"title":"反序列化","attack_path":"a","impact":"b","fix_evidence":"c","reasoning":"r",` +
		`"evidence":["@@ -999,1 +999,2 @@ 不存在的 hunk"],"evidence_snippets":["not in diff"]}`
	outcome, err = newCaptureEvaluator(t, &captureChatModel{reply: fakeEvidence}).Evaluate(ctx, commit, sels...)
	if err != nil {
		t.Fatalf("判定失败: %v", err)
	}
	// 两项都对不上各减半一次：0.9 → 0.45 → 0.225（round 到 3 位）。
	checked := func(o *EvalOutcome) bool {
		return o.Verdict.Confidence == 0.225 &&
			strings.Contains(o.Verdict.Reasoning, "evidence 无法对上真实 hunk，置信度已减半") &&
			strings.Contains(o.Verdict.Reasoning, "evidence_snippets 摘录的代码行不在 diff 中，置信度已减半")
	}
	if !checked(outcome) {
		t.Errorf("证据对不上 diff 时置信度应两次减半并逐项写明原因，得到 confidence=%v reasoning=%q",
			outcome.Verdict.Confidence, outcome.Verdict.Reasoning)
	}

	// 对照：不带技能时同样的输入得到同样的结果——技能没有改变校验口径。
	outcome, err = newCaptureEvaluator(t, &captureChatModel{reply: fakeEvidence}).Evaluate(ctx, commit)
	if err != nil {
		t.Fatalf("判定失败: %v", err)
	}
	if !checked(outcome) {
		t.Errorf("不带技能时证据校验结论应相同，得到 confidence=%v reasoning=%q",
			outcome.Verdict.Confidence, outcome.Verdict.Reasoning)
	}
}

// TestJudgeSkillRecords：随判定记录落库的快照只留「用了哪个技能、为什么」，不带 Prompt。
func TestJudgeSkillRecords(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	ctx := context.Background()

	if got := JudgeSkillRecords(nil); got == nil || len(got) != 0 {
		t.Fatalf("没有技能应为空切片（序列化成 []），得到 %#v", got)
	}
	raw, err := json.Marshal(JudgeSkillRecords(nil))
	if err != nil || string(raw) != "[]" {
		t.Fatalf("空快照应序列化成 []，得到 %s err=%v", raw, err)
	}

	sels := SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), []string{"supply-chain"})
	sels = append(sels, SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), nil)...)
	recs := JudgeSkillRecords(sels)
	want := []repo.JudgmentSkill{
		{ID: "supply-chain", Name: "技能supply-chain", Version: "v1.0", Score: 0, Matched: []string{}, Source: SkillSourceExplicit},
		{ID: "java-deser-audit", Name: "技能java-deser-audit", Version: "v1.0", Score: 50,
			Matched: []string{"readobject", "objectinputstream", "gadget", "fastjson", "*.java"}, Source: SkillSourceSignal},
	}
	if !reflect.DeepEqual(recs, want) {
		t.Fatalf("快照应为:\n 期望 %+v\n 得到 %+v", want, recs)
	}
	// 显式指定的技能 matched 是空数组而不是 null；Prompt 不进快照。
	raw, _ = json.Marshal(recs)
	s := string(raw)
	if !strings.Contains(s, `"matched":[]`) || strings.Contains(s, "prompt") || strings.Contains(s, "xxxx") {
		t.Errorf("快照序列化应带空 matched 数组且不含 Prompt，得到 %s", s)
	}
	if !strings.Contains(s, `"source":"explicit"`) || !strings.Contains(s, `"source":"signal"`) {
		t.Errorf("快照应带选中方式，得到 %s", s)
	}
}

func TestJudgeSkillSummary(t *testing.T) {
	got := judgeSkillSummary([]repo.JudgmentSkill{
		{ID: "a", Name: "Java 反序列化审计", Version: "v1.2", Score: 30, Source: SkillSourceSignal},
		{ID: "b", Name: "依赖与供应链", Version: "v1.0", Source: SkillSourceExplicit},
	})
	want := "Java 反序列化审计 v1.2（信号匹配，30 分）、依赖与供应链 v1.0（手动指定）"
	if got != want {
		t.Errorf("得到 %q，期望 %q", got, want)
	}
}

func TestNormalizeSkillIDs(t *testing.T) {
	cases := map[string]struct {
		in   []string
		want []string
	}{
		"nil":         {nil, []string{}},
		"全是空白":        {[]string{"", " ", "\t"}, []string{}},
		"去空白并去重":      {[]string{" a ", "a", "b", " b "}, []string{"a", "b"}},
		"大小写不同是不同 id": {[]string{"Ab", "ab"}, []string{"Ab", "ab"}},
	}
	for name, c := range cases {
		got := normalizeSkillIDs(c.in)
		if got == nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s：得到 %#v，期望 %#v", name, got, c.want)
		}
	}
}

func TestEvenShare(t *testing.T) {
	// 101 个 token 分给 3 个技能：34 + 34 + 33 = 101，合计不丢不多，余数给靠前的份。
	var sum int
	for i := 0; i < 3; i++ {
		sum += evenShare(101, i, 3)
	}
	if sum != 101 || evenShare(101, 0, 3) != 34 || evenShare(101, 1, 3) != 34 || evenShare(101, 2, 3) != 33 {
		t.Errorf("均摊应为 34/34/33，得到 %d/%d/%d", evenShare(101, 0, 3), evenShare(101, 1, 3), evenShare(101, 2, 3))
	}
	if evenShare(5, 0, 0) != 0 || evenShare(0, 0, 2) != 0 || evenShare(2, 0, 5) != 1 || evenShare(2, 4, 5) != 0 {
		t.Error("均摊的边界：份数为 0 得 0；不够分时余数给靠前的份")
	}
}

// TestSentinelJudgeArgsSkillIDsTransport：skill_ids 随作业参数序列化往返，但不进去重键——
// River 的 ByArgs 去重只取带 river:"unique" 标签的字段，同一提交带不带技能都是同一条作业。
func TestSentinelJudgeArgsSkillIDsTransport(t *testing.T) {
	fields, err := structtag.SortedFieldsWithTag(SentinelJudgeArgs{CommitID: 7, SkillIDs: []string{"a"}}, "unique")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"commit_id"}; !reflect.DeepEqual(fields, want) {
		t.Fatalf("作业去重键应只含 %v（skill_ids 不参与），得到 %v", want, fields)
	}

	raw, err := json.Marshal(SentinelJudgeArgs{CommitID: 7, SkillIDs: []string{"java-deser-audit", "supply-chain"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"commit_id":7,"skill_ids":["java-deser-audit","supply-chain"]}`; string(raw) != want {
		t.Errorf("序列化:\n 得到 %s\n 期望 %s", raw, want)
	}
	var back SentinelJudgeArgs
	if err := json.Unmarshal(raw, &back); err != nil || back.CommitID != 7 ||
		!reflect.DeepEqual(back.SkillIDs, []string{"java-deser-audit", "supply-chain"}) {
		t.Errorf("往返后应一致，得到 %+v err=%v", back, err)
	}
	// 不带技能的作业（调度器入队的老形态）仍是 {"commit_id":N}，解出来 SkillIDs 为 nil。
	raw, _ = json.Marshal(SentinelJudgeArgs{CommitID: 7})
	if string(raw) != `{"commit_id":7}` {
		t.Errorf("不带技能时应省略 skill_ids，得到 %s", raw)
	}
	back = SentinelJudgeArgs{}
	if err := json.Unmarshal([]byte(`{"commit_id":9}`), &back); err != nil || back.CommitID != 9 || back.SkillIDs != nil {
		t.Errorf("老形态应能解析且 SkillIDs 为 nil，得到 %+v err=%v", back, err)
	}
}

// TestResolveExplicitSkillIDs：MCP judge_commit 的 skill_ids 在入队前校验，错误直接回给 agent。
func TestResolveExplicitSkillIDs(t *testing.T) {
	catalog := append(judgeSkillCatalog(), skillFixture("off", 9, 10, nil, nil))
	catalog[len(catalog)-1].Enabled = false
	stubSkillCatalog(t, catalog...)
	ctx := context.Background()

	for name, in := range map[string][]string{"不传": nil, "空数组": {}, "全是空白": {" ", ""}} {
		got, err := resolveExplicitSkillIDs(ctx, in)
		if err != nil || got != nil {
			t.Errorf("%s：应视为未指定（nil, nil），得到 %v err=%v", name, got, err)
		}
	}
	got, err := resolveExplicitSkillIDs(ctx, []string{" supply-chain ", "supply-chain", "java-deser-audit"})
	if err != nil || !reflect.DeepEqual(got, []string{"supply-chain", "java-deser-audit"}) {
		t.Fatalf("应整理为去空白去重后的 id，得到 %v err=%v", got, err)
	}
	if _, err := resolveExplicitSkillIDs(ctx, []string{"java-deser-audit", "supply-chain", "web-auth-audit", "iot-firmware"}); err == nil ||
		!strings.Contains(err.Error(), "最多指定 3 个") {
		t.Errorf("超过上限应报中文错误，得到 %v", err)
	}
	if _, err := resolveExplicitSkillIDs(ctx, []string{"ghost"}); err == nil ||
		!strings.Contains(err.Error(), "审计技能不存在或已停用: ghost") {
		t.Errorf("不存在的 id 应报中文错误，得到 %v", err)
	}
	if _, err := resolveExplicitSkillIDs(ctx, []string{"off"}); err == nil || !strings.Contains(err.Error(), "已停用") {
		t.Errorf("停用的 id 应报中文错误，得到 %v", err)
	}
}

// TestMCPSentinelJudgeCommitSkillIDsGate：skill_ids 不合法时在触碰数据层之前拒绝；
// 工具声明里写清了「不传则自动匹配，没有匹配就不使用技能」。
func TestMCPSentinelJudgeCommitSkillIDsGate(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	s := NewMCPService()
	scopes := []string{ScopeSentinelWrite, ScopeLLMInvoke}

	res := sentinelCall(t, s, scopes, nil, "sentinel_judge_commit", map[string]any{
		"commit_id": 1, "skill_ids": []any{"java-deser-audit", "supply-chain", "web-auth-audit", "iot-firmware"},
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "skill_ids 最多指定 3 个") {
		t.Fatalf("超过上限应在参数校验层拒绝，实际 %+v", res)
	}
	res = sentinelCall(t, s, scopes, nil, "sentinel_judge_commit", map[string]any{
		"commit_id": 1, "skill_ids": []any{"ghost"},
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "审计技能不存在或已停用: ghost") {
		t.Fatalf("不存在的技能应在参数校验层拒绝，实际 %+v", res)
	}
	res = sentinelCall(t, s, scopes, nil, "sentinel_judge_commit", map[string]any{
		"commit_id": 1, "skill_ids": "java-deser-audit",
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "参数格式错误") {
		t.Fatalf("skill_ids 不是数组应报参数格式错误，实际 %+v", res)
	}

	// 工具声明：参数 schema 与描述。
	var judge *mcpToolHandler
	for _, h := range s.sentinelTools() {
		if h.Tool.Name == "sentinel_judge_commit" {
			hh := h
			judge = &hh
		}
	}
	if judge == nil {
		t.Fatal("注册表里应有 sentinel_judge_commit")
	}
	if !skillDeclaresParam(judge, "skill_ids") {
		t.Error("sentinel_judge_commit 应声明可选参数 skill_ids")
	}
	prop := judge.Tool.InputSchema["properties"].(map[string]any)["skill_ids"].(map[string]any)
	if prop["type"] != "array" || prop["maxItems"] != judgeSkillMax {
		t.Errorf("skill_ids 应声明为最多 %d 项的字符串数组，得到 %v", judgeSkillMax, prop)
	}
	if required, _ := judge.Tool.InputSchema["required"].([]string); len(required) != 1 || required[0] != "commit_id" {
		t.Errorf("skill_ids 应是可选参数，required 仍只有 commit_id，得到 %v", judge.Tool.InputSchema["required"])
	}
	for _, want := range []string{"不传 skill_ids 则按变更文件的信号自动匹配", "没有匹配就不使用技能", "以显式指定为准"} {
		if !strings.Contains(judge.Tool.Description, want) {
			t.Errorf("描述应写明 %q：%s", want, judge.Tool.Description)
		}
	}
}

// TestDeepAnalysisSkills：深审沿用判定记录的技能，不重新匹配；判定没有记录时才按 diff 自动选。
func TestDeepAnalysisSkills(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	ctx := context.Background()
	files := ParseDiff(javaDeserDiff)

	// 记录里有显式指定的 supply-chain：即使 diff 命中的是 java-deser-audit，也只沿用 supply-chain。
	got := deepAnalysisSkills(ctx, []repo.JudgmentSkill{{ID: "supply-chain", Name: "依赖与供应链"}}, files)
	if want := []string{"supply-chain"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("深审应沿用判定记录的技能:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	// 没有命中信号的提交，记录里有技能也照用（显式指定的技能贯穿到深审）。
	got = deepAnalysisSkills(ctx, []repo.JudgmentSkill{{ID: "iot-firmware"}}, ParseDiff(plainGoDiff))
	if want := []string{"iot-firmware"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("无信号提交的深审也应沿用记录的技能，得到 %v", selectionIDs(got))
	}
	// 历史判定没有记录：按同一选择器、同一上限从 diff 重新选。
	got = deepAnalysisSkills(ctx, nil, files)
	if want := []string{"java-deser-audit"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("没有记录时应按 diff 自动匹配:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if got = deepAnalysisSkills(ctx, nil, ParseDiff(plainGoDiff)); len(got) != 0 {
		t.Fatalf("没有记录也没有信号时应为空，得到 %v", selectionIDs(got))
	}
	// 记录的技能已被删除：不回退到别的技能，深审不带技能段落。
	if got = deepAnalysisSkills(ctx, []repo.JudgmentSkill{{ID: "ghost"}}, files); len(got) != 0 {
		t.Fatalf("记录的技能已不存在时不应改用自动匹配的技能，得到 %v", selectionIDs(got))
	}
	// 记录超过上限：仍受 judgeSkillMax 约束。
	all := JudgeSkillRecords(SelectJudgeSkills(ctx, nil, []string{"java-deser-audit", "supply-chain", "web-auth-audit", "iot-firmware"}))
	if got = deepAnalysisSkills(ctx, append(all, repo.JudgmentSkill{ID: "iot-firmware"}), files); len(got) != judgeSkillMax {
		t.Fatalf("深审沿用技能也应受数量上限约束，得到 %v", selectionIDs(got))
	}
}

// TestDeepSkillPromptSuffix：深审后缀的头部与判定一致，结尾约束改成深审自己的输出要求。
func TestDeepSkillPromptSuffix(t *testing.T) {
	if got := deepSkillPromptSuffix(nil); got != "" {
		t.Fatalf("没有技能应为空串，得到 %q", got)
	}
	skill := SentinelSkill{ID: "x", Name: "Java 反序列化审计", Version: "v1.2", Prompt: "1. 找 readObject"}
	got := deepSkillPromptSuffix([]SkillSelection{ExplicitSkillSelection(skill)})
	if !strings.HasPrefix(got, "\n\n【审计技能：Java 反序列化审计 v1.2】\n1. 找 readObject\n") {
		t.Errorf("头部应与判定的技能段落一致，得到 %q", got)
	}
	if !strings.Contains(got, "以上是检查顺序，不改变上述输出要求") {
		t.Errorf("结尾应声明不改变深审的输出要求，得到 %q", got)
	}
	if strings.Contains(got, "JSON") {
		t.Errorf("深审输出是 Markdown，不应出现「输出 JSON」约束，得到 %q", got)
	}
}

// TestUnresolvedSkillIDs：显式指定里哪些没进选中结果（不存在 / 已停用），全部没生效时为空选中。
func TestUnresolvedSkillIDs(t *testing.T) {
	stubSkillCatalog(t, judgeSkillCatalog()...)
	ctx := context.Background()

	// 全部无效：选中为空，缺的就是请求的全部（空白项不算请求）。
	sels := SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), []string{"ghost", " ", "phantom"})
	used := JudgeSkillRecords(sels)
	if missing := unresolvedSkillIDs([]string{"ghost", "phantom"}, used); !reflect.DeepEqual(missing, []string{"ghost", "phantom"}) {
		t.Errorf("全部无效时应列出全部请求的 id，得到 %v", missing)
	}
	// 部分无效：有效的那条入选，缺的只有无效的那条。
	sels = SelectJudgeSkills(ctx, ParseDiff(javaDeserDiff), []string{"supply-chain", "ghost"})
	used = JudgeSkillRecords(sels)
	if missing := unresolvedSkillIDs([]string{"supply-chain", "ghost"}, used); !reflect.DeepEqual(missing, []string{"ghost"}) {
		t.Errorf("部分无效时应只列出无效的那条，得到 %v（选中 %v）", missing, selectionIDs(sels))
	}
	// 全部有效、或没有请求：没有缺的。
	if missing := unresolvedSkillIDs([]string{"supply-chain"}, used); len(missing) != 0 {
		t.Errorf("有效的不应算缺，得到 %v", missing)
	}
	if missing := unresolvedSkillIDs(nil, nil); missing != nil {
		t.Errorf("没有请求时应返回 nil，得到 %#v", missing)
	}
}
