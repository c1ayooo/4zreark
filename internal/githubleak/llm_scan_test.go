package githubleak

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSettingsMinScoreDefaults(t *testing.T) {
	cases := []struct {
		name       string
		in         int
		wantStored int
		want       int
	}{
		{"未配置补默认 70", 0, DefaultMinScore, DefaultMinScore},
		{"显式配置生效", 55, 55, 55},
		{"负数=关闭阈值，保留标记", -1, -1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			normalized, err := Settings{
				Token: "unit-test-token", FingerprintKey: "stable-unit-fingerprint-key",
				MinScore: tc.in,
			}.Normalize()
			if err != nil {
				t.Fatal(err)
			}
			if normalized.MinScore != tc.wantStored {
				t.Fatalf("Normalize 后 MinScore = %d, want %d", normalized.MinScore, tc.wantStored)
			}
			if got := normalized.ResolveMinScore(); got != tc.want {
				t.Fatalf("ResolveMinScore = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSettingsBuiltinLLMScanNormalizeAlwaysOn(t *testing.T) {
	normalized, err := Settings{Token: "unit-test-token", FingerprintKey: "stable-unit-fingerprint-key"}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if !normalized.BuiltinLLMScan {
		t.Fatal("BuiltinLLMScan 零值应被 Normalize 兜底为 true（本仓库自有部署期望）")
	}
	payload, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"builtin_llm_scan":true`) {
		t.Fatalf("JSON 序列化缺 builtin_llm_scan 字段: %s", payload)
	}
}

// ProjectID=0 的全局伪规则必须原样通过 Settings 校验（名称/关键词合法、无重复），
// 且编译后 ProjectID 保留——service 层合并 builtin/llm-key/* 伪规则依赖这一点。
func TestSettingsAcceptsGlobalProjectIDZeroRules(t *testing.T) {
	settings := Settings{
		Token: "unit-test-token", FingerprintKey: "stable-unit-fingerprint-key",
		IntervalSeconds: MinIntervalSeconds,
		Rules: []Rule{
			{Enabled: true, Name: "project-a: 内部关键词", Keywords: []string{"vendor.example"}, ProjectID: 42},
			{Enabled: true, Name: "builtin/llm-key/deepseek", Keywords: []string{"DEEPSEEK_API_KEY"}, ProjectID: 0},
			{Enabled: true, Name: "builtin/llm-key/dashscope", Keywords: []string{"DASHSCOPE_API_KEY"}, ProjectID: 0},
		},
	}
	normalized, err := settings.Normalize()
	if err != nil {
		t.Fatalf("ProjectID=0 全局规则被校验拒绝: %v", err)
	}
	if len(normalized.Rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(normalized.Rules))
	}
	for _, rule := range normalized.Rules {
		if strings.HasPrefix(rule.Name, "builtin/") && rule.ProjectID != 0 {
			t.Fatalf("伪规则 %s ProjectID = %d, want 0", rule.Name, rule.ProjectID)
		}
	}
	compiled, err := compiledRules(normalized, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rule := range compiled {
		if rule.Name == "builtin/llm-key/deepseek" {
			found = true
			if rule.ProjectID != 0 {
				t.Fatalf("编译后伪规则 ProjectID = %d, want 0", rule.ProjectID)
			}
			if rule.Query != `"DEEPSEEK_API_KEY" in:file` {
				t.Fatalf("伪规则查询 = %q", rule.Query)
			}
		}
	}
	if !found {
		t.Fatal("编译规则集缺 builtin/llm-key/deepseek")
	}
}

func TestCanonicalQueryMatchesKeywordRule(t *testing.T) {
	query, err := CanonicalQuery([]string{"vendor.example", "clientid"})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := newKeywordRule([]string{"clientid", "vendor.example"})
	if err != nil {
		t.Fatal(err)
	}
	if query != rule.Query {
		t.Fatalf("CanonicalQuery = %q, want 编译口径一致 %q", query, rule.Query)
	}
	if _, err := CanonicalQuery([]string{"x"}); err == nil {
		t.Fatal("过短关键词应报错")
	}
}

// PG 依赖用例：score/score_reasons 两列随 Upsert 落库、重复命中刷新分数。
func TestStorePersistsFindingScoreAndReasons(t *testing.T) {
	db := openTestDB(t)
	// NewStore 的 project_id 回填 JOIN projects 表。模板克隆路径下该表由全量
	// 迁移预置（此处 IF NOT EXISTS 为空操作）；无模板的裸隔离库则补最小骨架，
	// 让本用例不依赖其它包的迁移编排即可独立运行。
	if _, err := db.ExecContext(context.Background(),
		`CREATE TABLE IF NOT EXISTS projects (id bigserial PRIMARY KEY, name text NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	base := Candidate{
		RuleName: "builtin/llm-key/deepseek", Keyword: `"DEEPSEEK_API_KEY" in:file`,
		Repository: "owner/score-repo", Path: "config.env", BlobSHA: strings.Repeat("b", 40),
		Line:       1,
		SecretType: "api_key", Confidence: "suspected", Severity: "medium",
		Fingerprint: strings.Repeat("c", 64), MaskedExcerpt: "DEEPSEEK_API_KEY=<redacted:api_key>",
		HTMLURL:         "https://github.com/owner/score-repo/blob/main/config.env#L1",
		SourceUpdatedAt: now, Score: 80,
		ScoreReasons: []string{"上下文含 api_key 类变量名（+40）", "命中路径是敏感配置文件（+20）"},
	}
	if _, _, err := store.UpsertCandidates(ctx, []Candidate{base}, now); err != nil {
		t.Fatal(err)
	}
	finding, err := store.Get(ctx, func() string {
		rows, qerr := db.QueryContext(ctx, `SELECT id FROM github_leak_findings WHERE repository='owner/score-repo' LIMIT 1`)
		if qerr != nil {
			t.Fatal(qerr)
		}
		defer rows.Close()
		if !rows.Next() {
			t.Fatal("finding 未落库")
		}
		var id string
		_ = rows.Scan(&id)
		return id
	}())
	if err != nil {
		t.Fatal(err)
	}
	if finding.Score != 80 || len(finding.ScoreReasons) != 2 || finding.ScoreReasons[0] != base.ScoreReasons[0] {
		t.Fatalf("score 往返失真: score=%d reasons=%v", finding.Score, finding.ScoreReasons)
	}
	if finding.ProjectID != 0 {
		t.Fatalf("全局命中 project_id = %d, want 0", finding.ProjectID)
	}
	// 重复命中带新分数：ON CONFLICT 刷新 score/score_reasons。
	lower := base
	lower.Score = 15
	lower.ScoreReasons = nil
	if _, _, err = store.UpsertCandidates(ctx, []Candidate{lower}, now); err != nil {
		t.Fatal(err)
	}
	refreshed, err := store.Get(ctx, finding.ID)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Score != 15 || len(refreshed.ScoreReasons) != 0 {
		t.Fatalf("重复命中分数未刷新: score=%d reasons=%v", refreshed.Score, refreshed.ScoreReasons)
	}
}

// 监控轮分流回归：达标命中进通知聚合，低于阈值照常入库（score 照存）但
// 不通知、计入 filtered_noise。
func TestServiceRunScoreThresholdSplitsNotifyAndNoise(t *testing.T) {
	store := newServiceTestPersistence()
	provider := &serviceTestProvider{result: SearchResult{
		ETag: `"etag-score"`, RateRemaining: 17,
		Items: []SearchItem{
			{
				Repository: "owner/leak", Path: ".env", BlobSHA: "blob-env",
				HTMLURL:   "https://github.com/owner/leak/blob/main/.env#L1",
				Fragments: []string{"DEEPSEEK_API_KEY=sk-b1c2d3e4f5g6h7i8j9k0l1m2"},
			},
			{
				Repository: "owner/leak", Path: "src/main.go", BlobSHA: "blob-src",
				HTMLURL:   "https://github.com/owner/leak/blob/main/src/main.go#L1",
				Fragments: []string{"const endpoint = 'https://dashscope.aliyuncs.com/api/v1'"},
			},
		},
	}}
	detector := serviceTestDetector{candidates: []Candidate{{
		Line: 1, SecretType: "api_key", Confidence: "suspected", Severity: "medium",
		Fingerprint: "scored-fingerprint", MaskedExcerpt: "key=<redacted:api_key>",
	}}}
	service, err := newService(store, serviceSettings(true, "dashscope"), provider, detector, nil)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan Event, 4)
	service.SetNotify(func(e Event) { events <- e })
	service.Start(context.Background())
	if err = service.Trigger(context.Background()); err != nil {
		service.Close()
		t.Fatalf("trigger = %v", err)
	}
	run := waitForServiceRun(t, store.finished)
	service.Close()

	// 两命中均入库（低于阈值照常入库，score 照存）。
	store.mu.Lock()
	stored := len(store.candidates)
	scores := make([]int, 0, stored)
	for _, c := range store.candidates {
		scores = append(scores, c.Score)
	}
	store.mu.Unlock()
	if stored != 2 {
		t.Fatalf("入库命中数 = %d, want 2", stored)
	}
	if run.Detected != 2 {
		t.Fatalf("run.Detected = %d, want 2", run.Detected)
	}
	// 低于阈值（纯端点 +20）的命中计入 filtered_noise；达标命中（.env×sk-×api_key
	// = 80）不被计入。
	if run.FilteredNoise != 1 {
		t.Fatalf("run.FilteredNoise = %d, want 1；scores=%v", run.FilteredNoise, scores)
	}
	select {
	case e := <-events:
		if len(e.Items) != 1 {
			t.Fatalf("通知条目数 = %d, want 1（低分命中不得进入通知）", len(e.Items))
		}
		if !strings.Contains(e.Items[0].Sub, ".env") {
			t.Fatalf("通知条目应为 .env 高分命中: %+v", e.Items[0])
		}
	default:
		t.Fatal("达标命中未发通知")
	}
}
