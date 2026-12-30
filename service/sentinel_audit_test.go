package service

// 仓级审计的纯逻辑测试（无 DB / 无 git 依赖）：
//   - 计划解码与硬校验（category 命名、路径闸、总量截断）
//   - 链路结论校验（verdict 三态、vulnerable 必填项、深度截断）
//   - 预算解析（缺项回落 yaml 默认、会话覆盖优先）
//   - 证据纪律相关的小件（路径闸、related_exec 解析、复核历史合并）

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

func TestValidateAuditRelPath(t *testing.T) {
	bad := []string{"", "/abs/path", "a/../b", "..", `a\b.go`, "./x"}
	for _, p := range bad {
		if err := validateAuditRelPath(p); err == nil {
			t.Fatalf("路径 %q 应被拒绝", p)
		}
	}
	good := []string{"main.go", "internal/server/handler.go", "cmd/pocsmith/main.go"}
	for _, p := range good {
		if err := validateAuditRelPath(p); err != nil {
			t.Fatalf("路径 %q 应通过: %v", p, err)
		}
	}
}

func TestDecodeAuditPlan(t *testing.T) {
	var plan AuditPlan
	valid := `{"languages":[{"language":"Go","level":1,"risk_categories":[
		{"category":"sql_injection","level":2,"risk_description":"d","reasoning_basis":"r","path_scope":["internal/db/"]},
		{"category":"path_traversal","level":10,"risk_description":"","reasoning_basis":"","path_scope":[]}]}]}`
	if err := decodeAuditPlan(valid, &plan); err != nil {
		t.Fatalf("合法计划应通过: %v", err)
	}
	if len(plan.Languages) != 1 || len(plan.Languages[0].RiskCategories) != 2 {
		t.Fatalf("计划展开不符: %+v", plan)
	}
	// path_scope 尾斜杠被规整掉
	if got := plan.Languages[0].RiskCategories[0].PathScope[0]; got != "internal/db" {
		t.Fatalf("path_scope 应去掉尾斜杠，得到 %q", got)
	}

	// 非法 category 命名
	bad := `{"languages":[{"language":"Go","risk_categories":[{"category":"SQL Injection!","level":1}]}]}`
	if err := decodeAuditPlan(bad, &plan); err == nil || !strings.Contains(err.Error(), "小写下划线") {
		t.Fatalf("非法 category 应被拒绝，得到 %v", err)
	}

	// path_scope 路径穿越
	bad = `{"languages":[{"language":"Go","risk_categories":[{"category":"ssrf","path_scope":["../etc"]}]}]}`
	if err := decodeAuditPlan(bad, &plan); err == nil {
		t.Fatal("path_scope 含 .. 应被拒绝")
	}

	// 空计划
	if err := decodeAuditPlan(`{"languages":[]}`, &plan); err == nil {
		t.Fatal("空计划应被拒绝")
	}
}

func TestDecodeAuditPlanTruncatesToCap(t *testing.T) {
	// 30 个类别（level 0..29），截断到 auditMaxPlanUnits 后保留 level 最小的前 N 条
	var b strings.Builder
	b.WriteString(`{"languages":[{"language":"Go","risk_categories":[`)
	for i := 0; i < 30; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"category":"cat_`)
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString(`_`)
		b.WriteString(string(rune('a' + (i/26)%26)))
		b.WriteString(`_x","level":`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`}`)
	}
	b.WriteString(`]}]}`)
	var plan AuditPlan
	if err := decodeAuditPlan(b.String(), &plan); err != nil {
		t.Fatalf("解码失败: %v", err)
	}
	total := 0
	for _, l := range plan.Languages {
		total += len(l.RiskCategories)
	}
	if total != auditMaxPlanUnits {
		t.Fatalf("应截断到 %d 条，得到 %d", auditMaxPlanUnits, total)
	}
}

func TestDecodeAuditChainVerdictDiscipline(t *testing.T) {
	// 证据纪律：非法 verdict 拒绝；vulnerable 缺标题拒绝；inconclusive 可以没有标题。
	s := &SentinelAuditService{}
	sess := &repo.AuditSession{SHA: "abcdef1234567890"}
	var out AuditChainOut

	bad := `{"verdict":"safe"}`
	if err := decodeAuditChain(t.Context(), s, sess, bad, &out, 12); err == nil {
		t.Fatal("verdict=safe 应被拒绝（三态契约）")
	}

	bad = `{"verdict":"vulnerable","confidence":0.9}`
	if err := decodeAuditChain(t.Context(), s, sess, bad, &out, 12); err == nil || !strings.Contains(err.Error(), "vuln_title") {
		t.Fatalf("vulnerable 缺标题应被拒绝，得到 %v", err)
	}

	ok := `{"verdict":"inconclusive","confidence":0.3,"vuln_detail":"轮次不足"}`
	if err := decodeAuditChain(t.Context(), s, sess, ok, &out, 12); err != nil {
		t.Fatalf("inconclusive 应通过: %v", err)
	}
	if out.Confidence != 0.3 {
		t.Fatalf("confidence 应保留，得到 %v", out.Confidence)
	}
}

func TestDecodeAuditChainNodeValidation(t *testing.T) {
	s := &SentinelAuditService{}
	sess := &repo.AuditSession{SHA: "abcdef1234567890"}
	var out AuditChainOut
	// 节点路径穿越被拒（FileExistsAt 之前就拦）
	bad := `{"verdict":"not_vulnerable","nodes":[{"kind":"flow","path":"../secret","line_start":1,"line_end":2}]}`
	if err := decodeAuditChain(t.Context(), s, sess, bad, &out, 12); err == nil {
		t.Fatal("节点路径穿越应被拒绝")
	}
	// 行范围非法
	bad = `{"verdict":"not_vulnerable","nodes":[{"kind":"flow","path":"a/b.go","line_start":5,"line_end":2}]}`
	if err := decodeAuditChain(t.Context(), s, sess, bad, &out, 12); err == nil {
		t.Fatal("end_line < line_start 应被拒绝")
	}
}

func TestDecodeAuditReview(t *testing.T) {
	s := &SentinelAuditService{}
	sess := &repo.AuditSession{SHA: "abcdef1234567890"}
	var review AuditReview

	bad := `{"confirmation":"confirmed"}`
	if err := decodeAuditReview(t.Context(), s, sess, bad, &review); err == nil {
		t.Fatal("confirmation=confirmed 应被拒绝（枚举是 ai_confirmed）")
	}

	bad = `{"confirmation":"ai_confirmed"}`
	if err := decodeAuditReview(t.Context(), s, sess, bad, &review); err == nil {
		t.Fatal("ai_confirmed 缺标题/详情/reason 应被拒绝")
	}

	ok := `{"confirmation":"ai_refuted","severity":"high","confidence":0.8,"reason":"中间件已校验 app/mw.go:40"}`
	if err := decodeAuditReview(t.Context(), s, sess, ok, &review); err != nil {
		t.Fatalf("ai_refuted 应通过: %v", err)
	}
	if review.Severity != "high" {
		t.Fatalf("severity 应保留 high，得到 %q", review.Severity)
	}

	// 非法 severity 落 medium 兜底
	ok = `{"confirmation":"inconclusive","severity":"catastrophic"}`
	if err := decodeAuditReview(t.Context(), s, sess, ok, &review); err != nil {
		t.Fatalf("inconclusive 应通过: %v", err)
	}
	if review.Severity != "medium" {
		t.Fatalf("非法 severity 应回落 medium，得到 %q", review.Severity)
	}
}

func TestResolveAuditBudgets(t *testing.T) {
	sc := config.SentinelConfig{}
	sc.Normalize() // Audit 子结构的默认值在 SentinelConfig.Normalize 里补齐
	cfg := sc.Audit
	def := resolveAuditBudgets(nil, cfg)
	if def.MaxTokens != int64(cfg.MaxTokensPerSession) || def.MaxChainsPerUnit != cfg.MaxChainsPerUnit {
		t.Fatalf("缺省应回落 yaml 默认: %+v", def)
	}

	var raw = []byte(`{"max_tokens":100,"max_chains_per_unit":3}`)
	got := resolveAuditBudgets(raw, cfg)
	if got.MaxTokens != 100 || got.MaxChainsPerUnit != 3 {
		t.Fatalf("会话覆盖应优先生效: %+v", got)
	}
	// 未覆盖的字段仍走默认
	if got.MaxTokensPerChain != int64(cfg.MaxTokensPerChain) {
		t.Fatalf("未覆盖字段应走默认: %+v", got)
	}
	// 脏 JSON 不炸、全部走默认
	got = resolveAuditBudgets([]byte(`{bad`), cfg)
	if got.MaxTokens != int64(cfg.MaxTokensPerSession) {
		t.Fatalf("脏 JSON 应回落默认: %+v", got)
	}
}

func TestAuditCategoryToVulnClass(t *testing.T) {
	cases := map[string]string{
		"sql_injection":     "SQLI",
		"command_injection": "CMDI",
		"rce":               "RCE",
		"idor":              "AUTH_BYPASS",
		"ssrf":              "SSRF",
		"exotic_unknown":    "OTHER",
	}
	for cat, want := range cases {
		if got := auditCategoryToVulnClass(cat); got != want {
			t.Fatalf("category %s 应映射到 %s，得到 %s", cat, want, got)
		}
	}
}

func TestMergeAuditReview(t *testing.T) {
	// 首次复核：history 空、latest 落位
	var first AuditReview
	_ = json.Unmarshal([]byte(`{"confirmation":"ai_confirmed","reason":"r1"}`), &first)
	merged := mergeAuditReview(nil, &first)
	var out struct {
		History []json.RawMessage `json:"history"`
		Latest  *AuditReview      `json:"latest"`
	}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatalf("合并结果应合法: %v", err)
	}
	if out.Latest == nil || out.Latest.Reason != "r1" || len(out.History) != 0 {
		t.Fatalf("首次复核形态不符: %+v", out)
	}

	// 第二意见：旧 latest 进 history
	var second AuditReview
	_ = json.Unmarshal([]byte(`{"confirmation":"ai_refuted","reason":"r2"}`), &second)
	merged = mergeAuditReview(merged, &second)
	out = struct {
		History []json.RawMessage `json:"history"`
		Latest  *AuditReview      `json:"latest"`
	}{}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatalf("二次合并应合法: %v", err)
	}
	if len(out.History) != 1 || out.Latest == nil || out.Latest.Reason != "r2" {
		t.Fatalf("第二意见应把旧结论挪进 history: %+v", out)
	}
}

func TestParseAuditRelatedExecRejectsBadTags(t *testing.T) {
	s := &SentinelAuditService{source: &SentinelSource{cfg: config.SentinelConfig{MirrorDir: t.TempDir()}}}
	sess := &repo.AuditSession{SHA: "abcdef1234567890", RepoID: "nonexistent"}
	// 空 / 无冒号 / 行号非法：都在到达 git 之前返回 nil，不 panic
	for _, tag := range []string{"", "<>", "abc", "a/b.go:abc:fn", "a/b.go:0:fn"} {
		if got := parseAuditRelatedExec(t.Context(), s, sess, tag); got != nil {
			t.Fatalf("tag %q 应解析失败，得到 %+v", tag, got)
		}
	}
}

func TestSentinelSourcePathGuards(t *testing.T) {
	s := &SentinelSource{cfg: config.SentinelConfig{MirrorDir: t.TempDir()}}
	// revision 闸：非十六进制 SHA 全部拒绝（rev 语法元字符不进 git 参数）
	for _, sha := range []string{"", "HEAD", "main", "abc", "dead..beef", "abc;rm -rf"} {
		if err := CommitExistsCheck(t, s, "r", sha); err == nil {
			t.Fatalf("revision %q 应被拒绝", sha)
		}
	}
	// 合法十六进制但 mirror 不存在 → 不同错误（不是 revision 闸拦截）
	if err := CommitExistsCheck(t, s, "r", "abcdef1234567890"); err == nil {
		t.Fatal("mirror 不存在应报错")
	}
	// 文件路径闸：绝对路径与 .. 在 mirror 校验前拒绝
	for _, p := range []string{"", "/etc/passwd", "a/../b"} {
		if _, err := s.ReadCommitFile(t.Context(), "r", "abcdef1234567890", p, 1024); err == nil {
			t.Fatalf("路径 %q 应被拒绝", p)
		}
	}
	// 文件树路径前缀闸
	if _, _, err := s.ListTree(t.Context(), "r", "abcdef1234567890", "../x", 10); err == nil {
		t.Fatal("文件树前缀含 .. 应被拒绝")
	}
	// 检索词空闸
	if _, err := s.GrepAt(t.Context(), "r", "abcdef1234567890", "  ", "", 10); err == nil {
		t.Fatal("空检索词应被拒绝")
	}
}

// CommitExistsCheck 是 CommitExists 的测试薄壳（避免与导出 API 耦合）。
func CommitExistsCheck(t *testing.T, s *SentinelSource, repoID, sha string) error {
	t.Helper()
	return s.CommitExists(t.Context(), repoID, sha)
}
