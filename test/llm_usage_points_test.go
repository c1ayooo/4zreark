package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 统一用量记账（b3-usage-points）的验收测试。
//
// 两层：
//  1. 假仓储单测：recordLLMUsage 助手（经导出缝 service.LLMUsageInsert）的
//     purpose / 成本算式（与判定链同款）/ 失败仅打日志 / 双零不落行 / 无库静默跳过；
//  2. 带库用例：httptest 假 LLM 服务各跑一次采集 Gate 判定与一次高危深审
//     （顺带覆盖同链的 python-poc 与 nuclei 模板草拟），断言 llm_usage 各落一行、
//     purpose 正确、非对话写点 user_id / conversation_id 为空串。
//
// 带库用例打真实 PG，缺 ZRE_PG_PASSWORD 或本机没有 git 时跳过（test/ 包同一约定）。

// fakeLLMUsageConfig 是假 LLM 的模型配置：指向 httptest 服务，关闭应用层重试。
func fakeLLMUsageConfig(baseURL, model string) config.LLMConfig {
	return config.LLMConfig{
		BaseURL: baseURL, Model: model, APIKey: "sk-test",
		TimeoutSeconds: 60, MaxRetries: -1,
		PromptCostPer1K: 0.002, CompletionCostPer1K: 0.006,
	}
}

// newFakeLLMServer 按 system prompt 里的身份词回不同内容（与真实调用一一对应），
// 每种调用带独立 token 数，断言能按 purpose 归因。usage 随 OpenAI 兼容响应回。
func newFakeLLMServer(t *testing.T) *httptest.Server {
	t.Helper()
	// 假回包必须能通过各自的解析：gate 是严格 JSON；nuclei 要过模板安全校验
	//（含 info.severity 白名单）；深审与 python-poc 只要非空文本。
	nucleiYAML := "id: usage-points-gen-test\n" +
		"info:\n  name: usage-points-test\n  severity: info\n  tags: test\n" +
		"http:\n  - method: GET\n    path: \"{{BaseURL}}/\"\n" +
		"    matchers:\n      - type: status\n        status:\n          - 200"
	respond := func(content string, prompt, completion int) map[string]any {
		return map[string]any{
			"id": "chatcmpl-usage-test", "object": "chat.completion",
			"created": time.Now().Unix(), "model": "fake",
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{
				"prompt_tokens": prompt, "completion_tokens": completion,
				"total_tokens": prompt + completion,
			},
		}
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		body := buf.String()
		w.Header().Set("Content-Type", "application/json")
		var resp map[string]any
		switch {
		case strings.Contains(body, "信息收集裁判"):
			resp = respond(`{"keep":true,"score":0.9,"reason":"新接口上线","tags":["release"],"ambiguous":false}`, 321, 123)
		case strings.Contains(body, "资深漏洞审计员"):
			resp = respond("## 结论\n确认（完整上下文里成立）", 400, 200)
		case strings.Contains(body, "漏洞验证脚本工程师"):
			resp = respond("import requests\nprint('VULNERABLE')", 500, 250)
		case strings.Contains(body, "漏洞复现工程师"):
			resp = respond(nucleiYAML, 600, 300)
		default:
			resp = respond("ok", 1, 1)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestRecordLLMUsageFakeRepo(t *testing.T) {
	prevInsert := service.LLMUsageInsert
	prevRepo := repo.Default()
	t.Cleanup(func() {
		service.LLMUsageInsert = prevInsert
		repo.SetDefaultForTest(prevRepo)
	})

	var rows []*repo.LLMUsage
	service.LLMUsageInsert = func(ctx context.Context, u *repo.LLMUsage) error {
		rows = append(rows, u)
		return nil
	}

	cfg := config.LLMConfig{Model: "unit-model", PromptCostPer1K: 0.002, CompletionCostPer1K: 0.006}
	service.RecordSentinelEvalUsage(context.Background(), "eval-model", cfg, 1000, 500)

	if len(rows) != 1 {
		t.Fatalf("应落 1 行用量，得到 %d", len(rows))
	}
	row := rows[0]
	// purpose 枚举：离线评测是 sentinel_eval；模型名按实际调用（不是配置名）。
	if row.Purpose != "sentinel_eval" {
		t.Errorf("purpose = %q, want sentinel_eval", row.Purpose)
	}
	if row.Model != "eval-model" {
		t.Errorf("model = %q, want eval-model（显式传入的实际模型名）", row.Model)
	}
	// 成本算式与判定链同款：1000/1000×0.002 + 500/1000×0.006 = 0.005。
	if want := 1000.0/1000*0.002 + 500.0/1000*0.006; math.Abs(row.CostUSD-want) > 1e-9 {
		t.Errorf("cost = %v, want %v", row.CostUSD, want)
	}
	if row.PromptTokens != 1000 || row.CompletionTokens != 500 {
		t.Errorf("tokens = %d/%d, want 1000/500", row.PromptTokens, row.CompletionTokens)
	}
	// 非对话写点归属列为空串（统计口径 `= ''` 即非对话）。
	if row.UserID != "" || row.ConversationID != "" {
		t.Errorf("user_id/conversation_id = %q/%q, want 空串", row.UserID, row.ConversationID)
	}

	// 双零不落行：与判定链 recordUsage 同口径。
	rows = nil
	service.RecordSentinelEvalUsage(context.Background(), "eval-model", cfg, 0, 0)
	if len(rows) != 0 {
		t.Fatalf("双零 token 不应落行，得到 %d 行", len(rows))
	}

	// 失败仅打日志：写入缝报错不外抛（函数无返回值），错误行进日志。
	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })
	service.LLMUsageInsert = func(ctx context.Context, u *repo.LLMUsage) error {
		return errors.New("库炸了")
	}
	service.RecordSentinelEvalUsage(context.Background(), "eval-model", cfg, 10, 10) // 不得 panic
	if !strings.Contains(logBuf.String(), "[LLMUsage]") || !strings.Contains(logBuf.String(), "库炸了") {
		t.Errorf("失败应只打日志，日志 = %q", logBuf.String())
	}

	// 无库静默跳过：默认写入缝 + repo 未初始化（离线评测 CLI 场景）→ 不落行、不刷日志。
	service.LLMUsageInsert = prevInsert
	repo.SetDefaultForTest(nil)
	var quiet bytes.Buffer
	log.SetOutput(&quiet)
	service.RecordSentinelEvalUsage(context.Background(), "eval-model", cfg, 10, 10)
	if quiet.String() != "" {
		t.Errorf("无库应静默跳过，日志 = %q", quiet.String())
	}
}

// llmUsageRowsFor 查测试窗口内指定模型名的用量行（按 purpose 一行）。
func llmUsageRowsFor(t *testing.T, r *repo.Repo, ctx context.Context, since time.Time, models []string) map[string]*repo.LLMUsage {
	t.Helper()
	rows := map[string]*repo.LLMUsage{}
	for _, purpose := range []string{
		"sentinel_deep", "sentinel_finding", "sentinel_poc", "sentinel_pocverify", "collection_gate", "sentinel_eval",
	} {
		var (
			model              string
			userID, convID     string
			prompt, completion int
		)
		err := r.Pool().QueryRow(ctx, `
			select model, user_id, conversation_id, prompt_tokens, completion_tokens
			  from llm_usage
			 where purpose = $1 and created_at >= $2 and model = any($3)
			 order by id desc limit 1`,
			purpose, since, models).Scan(&model, &userID, &convID, &prompt, &completion)
		if err != nil {
			continue
		}
		rows[purpose] = &repo.LLMUsage{
			Model: model, Purpose: purpose, UserID: userID, ConversationID: convID,
			PromptTokens: prompt, CompletionTokens: completion,
		}
	}
	return rows
}

// TestLLMUsagePointsPG 带库验收：httptest 假 LLM 跑一次 Gate 判定与一次深审，
// llm_usage 各落一行、purpose / 归属列正确。深审链顺带覆盖 python-poc 与
// nuclei 模板草拟（同一条产物流水线上的其余两个写点）。
func TestLLMUsagePointsPG(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("跳过：本机没有 git")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	prevRepo := repo.Default()
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(prevRepo) })

	srv := newFakeLLMServer(t)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	since := time.Now().Add(-time.Second)

	// 用量行按模型名归因，测完清掉本次落行，不污染共享库（skill_usage 是深审链
	// 顺带落的技能调用记录，一并按模型名清）。
	cleanUsage := func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = r.Pool().Exec(bg, `delete from llm_usage where model = any($1)`,
			[]string{"fake-gate", "fake-deep"})
		_, _ = r.Pool().Exec(bg, `delete from skill_usage where model = any($1)`,
			[]string{"fake-gate", "fake-deep"})
	}
	cleanUsage()
	t.Cleanup(cleanUsage)

	// ---- 写点 1：采集 Gate 判定 → purpose=collection_gate ----
	store := repo.NewCollectionAIRepo()
	if store == nil {
		t.Fatal("CollectionAIRepo 未就绪")
	}
	rawID := "usage-points-raw-" + repo.NewChatID()
	if err := store.UpsertSnapshot(ctx, &repo.SnapshotRow{
		RawID: rawID, EntityID: "repo@example/ref", Source: "test",
		Body: "发布 v2.0：新增 /api/debug 接口", ContentHash: "hash-" + rawID,
	}); err != nil {
		t.Fatalf("写原文快照失败: %v", err)
	}
	gate := service.NewCollectionGate(fakeLLMUsageConfig(srv.URL, "fake-gate"))
	gate.SetEffectiveForTest(func(context.Context, config.LLMConfig) config.LLMConfig {
		return fakeLLMUsageConfig(srv.URL, "fake-gate")
	})
	if err := gate.Evaluate(ctx, rawID); err != nil {
		t.Fatalf("Gate 判定失败: %v", err)
	}

	// ---- 写点 2：高危深审（同链顺带 python-poc / nuclei 草拟）→ sentinel_deep 等 ----
	scfg := cfg.Sentinel
	scfg.MirrorDir = t.TempDir()
	scfg.Normalize()

	repoID := repo.NewChatID()
	mirror := filepath.Join(scfg.MirrorDir, repoID+".git")
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{
			"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
		}, args...)...)
		if dir != "" {
			cmd.Dir = dir
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v 失败: %v\n%s", args, err, out)
		}
	}
	git(work, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "fix: shell exec with user input")
	sha := strings.TrimSpace(func() string {
		cmd := exec.Command("git", "rev-parse", "HEAD")
		cmd.Dir = work
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("读 SHA 失败: %v", err)
		}
		return string(out)
	}())
	git("", "init", "-q", "--bare", mirror)
	git(work, "push", "-q", mirror, "HEAD:refs/heads/main")

	if err := r.Sentinel().CreateRepo(ctx, &repo.GitRepo{
		ID: repoID, FullName: "usage-test/" + repoID,
		CloneURL:      "https://github.com/usage-test/" + repoID,
		DefaultBranch: "main", Branch: "main", IntervalMinutes: 60,
	}); err != nil {
		t.Fatalf("建测试仓库失败: %v", err)
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_ = r.Sentinel().DeleteRepo(bg, repoID)
	})

	const diff = "diff --git a/main.go b/main.go\n" +
		"--- a/main.go\n" +
		"+++ b/main.go\n" +
		"@@ -1,2 +1,3 @@\n package main\n\n+runExec(userInput)\n"
	commitID, inserted, err := r.Sentinel().InsertCommit(ctx, &repo.GitCommit{
		RepoID: repoID, RepoFullName: "usage-test/" + repoID, SHA: sha,
		AuthorName: "t", AuthorEmail: "t@example.com", CommittedAt: time.Now(),
		Subject: "fix: shell exec with user input", Message: "fix: shell exec with user input",
		FilesChanged: 1, Additions: 1, Deletions: 0, Diff: diff,
	})
	if err != nil || !inserted {
		t.Fatalf("落提交失败: inserted=%v err=%v", inserted, err)
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = r.Pool().Exec(bg, `delete from finding where commit_id = $1`, commitID)
		_, _ = r.Pool().Exec(bg, `delete from commit where id = $1`, commitID)
	})
	findingID, err := r.Sentinel().CreateFinding(ctx, &repo.CommitFinding{
		CommitID: commitID, VulnClass: "RCE", Severity: "high", Status: "open",
		Title: "usage-points 深审夹具", Detail: "测试夹具", Grade: "P1",
	})
	if err != nil {
		t.Fatalf("建发现失败: %v", err)
	}

	restoreDeep := service.SetEffectiveDeepLLMForTest(func(context.Context) config.LLMConfig {
		return fakeLLMUsageConfig(srv.URL, "fake-deep")
	})
	defer restoreDeep()
	judge := service.NewSentinelJudge(scfg, config.LLMConfig{})
	if _, err := service.RunDeepAnalysisForTest(ctx, judge, findingID, commitID); err != nil {
		t.Fatalf("深审失败: %v", err)
	}
	if _, err := service.GeneratePythonPOC(ctx, findingID, ""); err != nil {
		t.Fatalf("python-poc 生成失败: %v", err)
	}
	if _, err := service.GenerateNucleiTemplate(ctx, findingID); err != nil {
		t.Fatalf("nuclei 模板草拟失败: %v", err)
	}

	// ---- 断言：每个写点各一行，purpose / 归属列正确 ----
	rows := llmUsageRowsFor(t, r, ctx, since, []string{"fake-gate", "fake-deep"})
	want := []struct {
		purpose            string
		prompt, completion int
	}{
		{"collection_gate", 321, 123},
		{"sentinel_deep", 400, 200},
		{"sentinel_poc", 500, 250},
		{"sentinel_finding", 600, 300},
	}
	for _, w := range want {
		row, ok := rows[w.purpose]
		if !ok {
			t.Errorf("purpose=%s 应落一行 llm_usage，实际没有（已落: %v）", w.purpose, purposeKeysOf(rows))
			continue
		}
		if row.PromptTokens != w.prompt || row.CompletionTokens != w.completion {
			t.Errorf("purpose=%s tokens = %d/%d, want %d/%d",
				w.purpose, row.PromptTokens, row.CompletionTokens, w.prompt, w.completion)
		}
		// 非对话写点：user_id / conversation_id 不带归属。user_id 列是 char(24)，
		// 空串入库会被补成 24 个空格再被 pgx 原样读回——按 trim 后为空断言。
		if strings.TrimSpace(row.UserID) != "" || row.ConversationID != "" {
			t.Errorf("purpose=%s user_id/conversation_id = %q/%q, want 空串",
				w.purpose, row.UserID, row.ConversationID)
		}
	}
	// 模型名：gate 记解析出的 fake-gate，深审链记 fake-deep。
	if row := rows["collection_gate"]; row != nil && row.Model != "fake-gate" {
		t.Errorf("collection_gate model = %q, want fake-gate", row.Model)
	}
	if row := rows["sentinel_deep"]; row != nil && row.Model != "fake-deep" {
		t.Errorf("sentinel_deep model = %q, want fake-deep", row.Model)
	}
}

func purposeKeysOf(m map[string]*repo.LLMUsage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
