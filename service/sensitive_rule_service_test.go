package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/webscan"
)

// fakeSensitiveRuleRepo 是 repo.SensitiveRuleRepo 的内存实现，用于单测服务逻辑。
type fakeSensitiveRuleRepo struct {
	mu             sync.Mutex
	nextID         int64
	rules          map[int64]*repo.SensitiveRule
	ensureCalls    int
	seedCalls      int
	listErr        error
	statsErr       error
	lastFilter     repo.SensitiveRuleFilter
	lastStatFilter repo.SensitiveStatFilter
	stats          *repo.SensitiveStatsRaw
	results        map[string]*repo.SensitiveStoredResult
	excerpts       map[string]string
}

func newFakeSensitiveRuleRepo() *fakeSensitiveRuleRepo {
	return &fakeSensitiveRuleRepo{
		rules:    make(map[int64]*repo.SensitiveRule),
		results:  make(map[string]*repo.SensitiveStoredResult),
		excerpts: make(map[string]string),
	}
}

func copySensitiveRule(r *repo.SensitiveRule) *repo.SensitiveRule {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

func (f *fakeSensitiveRuleRepo) byNameLocked(name string) (*repo.SensitiveRule, bool) {
	for _, r := range f.rules {
		if r.Name == name {
			return r, true
		}
	}
	return nil, false
}

func (f *fakeSensitiveRuleRepo) EnsureSchema(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureCalls++
	return nil
}

func (f *fakeSensitiveRuleRepo) List(ctx context.Context, filter repo.SensitiveRuleFilter) ([]*repo.SensitiveRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastFilter = filter
	if f.listErr != nil {
		return nil, f.listErr
	}
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	out := make([]*repo.SensitiveRule, 0, len(f.rules))
	for _, rule := range f.rules {
		if filter.Enabled != nil && rule.Enabled != *filter.Enabled {
			continue
		}
		if filter.Category != "" && rule.Category != filter.Category {
			continue
		}
		if search != "" {
			haystack := strings.ToLower(rule.Name + "\x00" + rule.Description + "\x00" + rule.Category + "\x00" + rule.Pattern)
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		out = append(out, copySensitiveRule(rule))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeSensitiveRuleRepo) ListEnabled(ctx context.Context) ([]*repo.SensitiveRule, error) {
	enabled := true
	return f.List(ctx, repo.SensitiveRuleFilter{Enabled: &enabled})
}

func (f *fakeSensitiveRuleRepo) GetByID(ctx context.Context, id int64) (*repo.SensitiveRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.rules[id]
	if !ok {
		return nil, repo.ErrNotFound
	}
	return copySensitiveRule(rule), nil
}

func (f *fakeSensitiveRuleRepo) GetByName(ctx context.Context, name string) (*repo.SensitiveRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.byNameLocked(name)
	if !ok {
		return nil, repo.ErrNotFound
	}
	return copySensitiveRule(rule), nil
}

func (f *fakeSensitiveRuleRepo) Create(ctx context.Context, rule *repo.SensitiveRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.byNameLocked(rule.Name); exists {
		return repo.ErrDuplicate
	}
	now := time.Now()
	f.nextID++
	rule.ID = f.nextID
	rule.CreatedAt = now
	rule.UpdatedAt = now
	f.rules[rule.ID] = copySensitiveRule(rule)
	return nil
}

func (f *fakeSensitiveRuleRepo) Update(ctx context.Context, rule *repo.SensitiveRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.rules[rule.ID]
	if !ok {
		return repo.ErrNotFound
	}
	if other, exists := f.byNameLocked(rule.Name); exists && other.ID != rule.ID {
		return repo.ErrDuplicate
	}
	rule.CreatedAt = existing.CreatedAt
	rule.UpdatedAt = time.Now()
	f.rules[rule.ID] = copySensitiveRule(rule)
	return nil
}

func (f *fakeSensitiveRuleRepo) SetEnabled(ctx context.Context, id int64, enabled bool) (*repo.SensitiveRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.rules[id]
	if !ok {
		return nil, repo.ErrNotFound
	}
	rule.Enabled = enabled
	rule.UpdatedAt = time.Now()
	return copySensitiveRule(rule), nil
}

func (f *fakeSensitiveRuleRepo) Delete(ctx context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.rules[id]; !ok {
		return repo.ErrNotFound
	}
	delete(f.rules, id)
	return nil
}

func (f *fakeSensitiveRuleRepo) SeedBuiltin(ctx context.Context, rules []*repo.SensitiveRule) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seedCalls++
	var inserted int64
	now := time.Now()
	for _, r := range rules {
		if r == nil {
			continue
		}
		if _, exists := f.byNameLocked(r.Name); exists {
			continue
		}
		f.nextID++
		c := *r
		c.ID = f.nextID
		c.CreatedAt = now
		c.UpdatedAt = now
		f.rules[c.ID] = &c
		inserted++
	}
	return inserted, nil
}

func (f *fakeSensitiveRuleRepo) Stats(ctx context.Context, filter repo.SensitiveStatFilter) (*repo.SensitiveStatsRaw, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastStatFilter = filter
	if f.statsErr != nil {
		return nil, f.statsErr
	}
	if f.stats == nil {
		return &repo.SensitiveStatsRaw{}, nil
	}
	return f.stats, nil
}

func (f *fakeSensitiveRuleRepo) GetSensitiveResult(ctx context.Context, id string) (*repo.SensitiveStoredResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stored, ok := f.results[id]
	if !ok {
		return nil, repo.ErrNotFound
	}
	c := *stored
	return &c, nil
}

func (f *fakeSensitiveRuleRepo) FindSensitiveBodyExcerpt(ctx context.Context, taskID, url string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	excerpt, ok := f.excerpts[taskID+"\x00"+url]
	if !ok {
		return "", false, nil
	}
	return excerpt, len(excerpt) > webscan.SensitiveBodyStoreLimit, nil
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

// ---------- 内置规则 ----------

func TestBuiltinSensitiveRulesValidAndCompile(t *testing.T) {
	rules := BuiltinSensitiveRules()
	if len(rules) < 8 {
		t.Fatalf("内置规则至少 8 条，当前 %d 条", len(rules))
	}
	samples := map[string]string{
		"builtin_aws_access_key_id":     "AKIA" + strings.Repeat("A", 16),
		"builtin_alibaba_access_key_id": "LTAI5t" + strings.Repeat("a", 18),
		// 合成样例在运行时拼接，避免源码字面量被 GitHub Push Protection 误判为真实凭据。
		"builtin_tencent_cloud_secret_id": "AKID" + strings.Repeat("a", 32),
		"builtin_google_api_key":          "AIza" + strings.Repeat("a", 35),
		"builtin_private_key_block":       "-----BEGIN RSA PRIVATE KEY-----",
		"builtin_jwt":                     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"builtin_db_connection_string":    "postgres://user:pass@db.example.com:5432/app",
		"builtin_hardcoded_password":      `password = "Sup3rS3cret"`,
		"builtin_bearer_token":            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
		"builtin_github_token":            "ghp_" + strings.Repeat("a", 36),
		"builtin_slack_webhook":           "https://hooks.slack.com/services/T00000000/" + "B00000000/abcdefghijklmnopqrstuvwx",
		"builtin_openai_style_secret_key": "sk-" + strings.Repeat("a", 32),
		"builtin_stripe_secret_key":       "sk_live_" + strings.Repeat("a", 26),
		"builtin_cn_id_card":              "110105199003071234",
	}
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if rule == nil {
			t.Fatal("内置规则不能为 nil")
		}
		if seen[rule.Name] {
			t.Fatalf("内置规则名称重复: %s", rule.Name)
		}
		seen[rule.Name] = true
		if !rule.Builtin {
			t.Fatalf("内置规则 %s 必须标记 builtin=true", rule.Name)
		}
		if !rule.Enabled {
			t.Fatalf("内置规则 %s 应默认启用", rule.Name)
		}
		c := copySensitiveRule(rule)
		if err := ValidateSensitiveRule(c); err != nil {
			t.Fatalf("内置规则 %s 校验失败: %v", rule.Name, err)
		}
		re, err := CompileSensitivePattern(rule.Pattern)
		if err != nil {
			t.Fatalf("内置规则 %s 正则无法编译: %v", rule.Name, err)
		}
		sample, ok := samples[rule.Name]
		if !ok {
			t.Fatalf("内置规则 %s 缺少样例断言", rule.Name)
		}
		loc := re.FindStringIndex(sample)
		if loc == nil {
			t.Fatalf("内置规则 %s 未命中样例 %q（pattern=%s）", rule.Name, sample, rule.Pattern)
		}
		if got := sample[loc[0]:loc[1]]; len(got) < 6 {
			t.Fatalf("内置规则 %s 命中过短: %q", rule.Name, got)
		}
		// 典型非敏感文本不应命中（控制误报）。
		if re.MatchString("the quick brown fox jumps over the lazy dog, lorem ipsum dolor sit amet") {
			t.Fatalf("内置规则 %s 命中普通文本（误报）", rule.Name)
		}
	}
	for name := range samples {
		if !seen[name] {
			t.Fatalf("样例断言引用了不存在或已改名的内置规则: %s", name)
		}
	}
}

// ---------- 纯函数：正则校验 ----------

func TestCompileSensitivePatternRejects(t *testing.T) {
	if _, err := CompileSensitivePattern(""); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("空表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := CompileSensitivePattern("   "); err == nil {
		t.Fatalf("空白表达式编译应失败")
	}
	if _, err := CompileSensitivePattern("("); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("非法正则应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := CompileSensitivePattern(strings.Repeat("a", SensitivePatternMaxLen+1)); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("超长表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	for _, emptyMatch := range []string{"a*", ".*", `\s*`, `^`, `(?:)`} {
		if _, err := CompileSensitivePattern(emptyMatch); !errors.Is(err, ErrSensitiveRuleInvalid) {
			t.Fatalf("可匹配空串的表达式 %q 应被拒绝, got=%v", emptyMatch, err)
		}
	}
	// 边界断言在空串上不会命中（Go regexp 中 \b 需要一侧是单词字符），因此允许。
	if _, err := CompileSensitivePattern(`\bAKIA[0-9A-Z]{16}\b`); err != nil {
		t.Fatalf("合法边界断言表达式应编译成功, got=%v", err)
	}
	re, err := CompileSensitivePattern(`tok_[0-9]{6}`)
	if err != nil || re == nil {
		t.Fatalf("合法表达式应编译成功: re=%v err=%v", re, err)
	}
	if !re.MatchString("prefix tok_123456 suffix") {
		t.Fatal("合法表达式应正确匹配")
	}
}

func TestValidateSensitiveRule(t *testing.T) {
	if err := ValidateSensitiveRule(nil); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("nil 规则应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}

	rule := &repo.SensitiveRule{Name: "  my corp token  ", Pattern: "  tok_[0-9]+  ", Severity: " HIGH ", Description: "  desc  "}
	if err := ValidateSensitiveRule(rule); err != nil {
		t.Fatalf("合法规则校验失败: %v", err)
	}
	if rule.Name != "my corp token" || rule.Pattern != "tok_[0-9]+" || rule.Severity != "high" || rule.Description != "desc" {
		t.Fatalf("字段规范化不符合预期: %+v", rule)
	}
	if rule.Color != SensitiveRuleDefaultColor || rule.Category != SensitiveRuleDefaultCategory {
		t.Fatalf("空颜色/分类应补默认值: color=%q category=%q", rule.Color, rule.Category)
	}

	bad := []struct {
		name string
		rule *repo.SensitiveRule
	}{
		{name: "空名称", rule: &repo.SensitiveRule{Name: "   ", Pattern: `tok_[0-9]+`}},
		{name: "名称过长", rule: &repo.SensitiveRule{Name: strings.Repeat("n", SensitiveRuleNameMaxLen+1), Pattern: `tok_[0-9]+`}},
		{name: "名称含控制字符", rule: &repo.SensitiveRule{Name: "bad\nname", Pattern: `tok_[0-9]+`}},
		{name: "空表达式", rule: &repo.SensitiveRule{Name: "ok", Pattern: "  "}},
		{name: "非法表达式", rule: &repo.SensitiveRule{Name: "ok", Pattern: `(`}},
		{name: "非法严重级别", rule: &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Severity: "urgent"}},
		{name: "非法颜色", rule: &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Color: "red"}},
		{name: "非法短颜色", rule: &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Color: "#12"}},
		{name: "分类过长", rule: &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Category: strings.Repeat("c", SensitiveRuleCategoryMaxLen+1)}},
		{name: "描述过长", rule: &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Description: strings.Repeat("d", SensitiveRuleDescMaxLen+1)}},
	}
	for _, tc := range bad {
		if err := ValidateSensitiveRule(tc.rule); !errors.Is(err, ErrSensitiveRuleInvalid) {
			t.Fatalf("%s: 应返回 ErrSensitiveRuleInvalid, got=%v", tc.name, err)
		}
	}

	for _, color := range []string{"#fff", "#2f54eb", "#2f54ebcc"} {
		r := &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Color: color}
		if err := ValidateSensitiveRule(r); err != nil {
			t.Fatalf("合法颜色 %q 被拒绝: %v", color, err)
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		r := &repo.SensitiveRule{Name: "ok", Pattern: `tok_[0-9]+`, Severity: sev}
		if err := ValidateSensitiveRule(r); err != nil {
			t.Fatalf("合法严重级别 %q 被拒绝: %v", sev, err)
		}
	}
}

// ---------- 纯函数：补丁合并 ----------

func TestBuildSensitiveRule(t *testing.T) {
	created, err := BuildSensitiveRule(SensitiveRulePatch{
		Name:    strPtr("  my_corp_token "),
		Pattern: strPtr(`corp_[0-9]{6}`),
	}, nil)
	if err != nil {
		t.Fatalf("新建规则失败: %v", err)
	}
	if created.Name != "my_corp_token" || created.Pattern != `corp_[0-9]{6}` {
		t.Fatalf("新建规则字段不正确: %+v", created)
	}
	if created.Severity != SensitiveRuleDefaultSeverity || created.Color != SensitiveRuleDefaultColor ||
		created.Category != SensitiveRuleDefaultCategory || !created.Enabled || created.Builtin {
		t.Fatalf("新建规则默认值不正确: %+v", created)
	}

	if _, err := BuildSensitiveRule(SensitiveRulePatch{Name: strPtr("no_pattern")}, nil); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("缺少表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := BuildSensitiveRule(SensitiveRulePatch{Pattern: strPtr(`corp_[0-9]+`)}, nil); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("缺少名称应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := BuildSensitiveRule(SensitiveRulePatch{Name: strPtr("bad"), Pattern: strPtr("(")}, nil); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("非法表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}

	base := &repo.SensitiveRule{ID: 9, Name: "builtin_jwt", Pattern: `eyJ[A-Za-z0-9_-]{10,}`, Severity: "medium", Color: "#123456", Category: "token", Description: "jwt", Enabled: true, Builtin: true}

	// 内置规则不允许改名。
	if _, err := BuildSensitiveRule(SensitiveRulePatch{Name: strPtr("jwt_renamed")}, base); !errors.Is(err, ErrSensitiveRuleBuiltin) {
		t.Fatalf("内置规则改名应返回 ErrSensitiveRuleBuiltin, got=%v", err)
	}
	// 名称相同（去空白后）不算改名。
	same, err := BuildSensitiveRule(SensitiveRulePatch{Name: strPtr("  builtin_jwt  "), Description: strPtr("new desc")}, base)
	if err != nil {
		t.Fatalf("内置规则同名更新失败: %v", err)
	}
	if same.Name != "builtin_jwt" || same.Description != "new desc" || same.Pattern != base.Pattern || !same.Builtin || !same.Enabled {
		t.Fatalf("同名更新应保留其它字段: %+v", same)
	}
	if base.Description != "jwt" {
		t.Fatal("BuildSensitiveRule 不应修改 base 指针")
	}
	// 内置规则允许改表达式与启停。
	patched, err := BuildSensitiveRule(SensitiveRulePatch{Pattern: strPtr(`eyJ[A-Za-z0-9_-]{20,}`), Enabled: boolPtr(false)}, base)
	if err != nil {
		t.Fatalf("内置规则改表达式/启停失败: %v", err)
	}
	if patched.Pattern != `eyJ[A-Za-z0-9_-]{20,}` || patched.Enabled || patched.Name != "builtin_jwt" || patched.Category != "token" {
		t.Fatalf("部分更新结果不正确: %+v", patched)
	}
}

// ---------- 纯函数：正则测试 ----------

func TestTestSensitivePattern(t *testing.T) {
	res, err := TestSensitivePattern(` tok-[0-9]+ `, "a tok-123 b tok-456")
	if err != nil {
		t.Fatalf("表达式测试失败: %v", err)
	}
	if !res.Matched || res.Count != 2 || res.Truncated || res.Pattern != "tok-[0-9]+" {
		t.Fatalf("测试结果不正确: %+v", res)
	}
	if len(res.Matches) != 2 || res.Matches[0].Value != "tok-123" || res.Matches[0].Start != 2 || res.Matches[0].End != 9 {
		t.Fatalf("命中明细不正确: %+v", res.Matches)
	}
	if res.Matches[1].Value != "tok-456" {
		t.Fatalf("第二个命中不正确: %+v", res.Matches[1])
	}

	noHit, err := TestSensitivePattern(`tok-[0-9]+`, "nothing here")
	if err != nil {
		t.Fatalf("无命中不应报错: %v", err)
	}
	if noHit.Matched || noHit.Count != 0 || len(noHit.Matches) != 0 {
		t.Fatalf("无命中结果不正确: %+v", noHit)
	}

	many, err := TestSensitivePattern(`tok-[0-9]+`, strings.Repeat("tok-123 ", 30))
	if err != nil {
		t.Fatalf("多条命中测试失败: %v", err)
	}
	if !many.Matched || many.Count != SensitiveRuleTestMaxMatches || !many.Truncated || len(many.Matches) != SensitiveRuleTestMaxMatches {
		t.Fatalf("命中数量应截到 %d 且 truncated=true: count=%d truncated=%v len=%d",
			SensitiveRuleTestMaxMatches, many.Count, many.Truncated, len(many.Matches))
	}

	long, err := TestSensitivePattern(`x+`, strings.Repeat("x", SensitiveRuleTestValueMaxBytes+100))
	if err != nil {
		t.Fatalf("长命中测试失败: %v", err)
	}
	if len(long.Matches) != 1 || len(long.Matches[0].Value) != SensitiveRuleTestValueMaxBytes {
		t.Fatalf("命中原文应截到 %d 字节: %+v", SensitiveRuleTestValueMaxBytes, long.Matches)
	}
	if long.Matches[0].Start != 0 || long.Matches[0].End != SensitiveRuleTestValueMaxBytes+100 {
		t.Fatalf("start/end 应反映完整命中范围: %+v", long.Matches[0])
	}

	if _, err := TestSensitivePattern("(", "text"); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("非法表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := TestSensitivePattern(`tok-[0-9]+`, strings.Repeat("a", SensitiveRuleTestMaxBytes+1)); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("超长待测文本应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := TestSensitivePattern(`tok-[0-9]+`, strings.Repeat("a", SensitiveRuleTestMaxBytes)); err != nil {
		t.Fatalf("恰好达到上限的待测文本应允许: %v", err)
	}
}

// ---------- 纯函数：聚合 ----------

func TestClampSensitiveStatsDays(t *testing.T) {
	cases := []struct{ in, want int }{
		{0, SensitiveRuleStatsDefaultDays},
		{-5, SensitiveRuleStatsDefaultDays},
		{1, 1},
		{7, 7},
		{SensitiveRuleStatsMaxDays, SensitiveRuleStatsMaxDays},
		{SensitiveRuleStatsMaxDays + 1, SensitiveRuleStatsMaxDays},
		{1 << 30, SensitiveRuleStatsMaxDays},
	}
	for _, tc := range cases {
		if got := ClampSensitiveStatsDays(tc.in); got != tc.want {
			t.Fatalf("ClampSensitiveStatsDays(%d)=%d want=%d", tc.in, got, tc.want)
		}
	}
}

func TestBuildSensitiveRuleStats(t *testing.T) {
	raw := &repo.SensitiveStatsRaw{
		ByPattern: []repo.SensitiveStatGroup{
			{Key: "builtin_jwt", Hits: 2, Matches: 2},
			{Key: "custom_deleted", Hits: 2, Matches: 3},
			{Key: "builtin_aws_access_key_id", Hits: 5, Matches: 9},
		},
		BySeverity: []repo.SensitiveStatGroup{
			{Key: "medium", Hits: 4, Matches: 5},
			{Key: "high", Hits: 5, Matches: 9},
		},
		ByURL: []repo.SensitiveStatGroup{
			{Key: "https://b.example/2", Hits: 2, Matches: 2},
			{Key: "https://a.example/1", Hits: 2, Matches: 2},
			{Key: "https://c.example/3", Hits: 6, Matches: 9},
			{Key: "https://d.example/4", Hits: 1, Matches: 1},
		},
	}
	rules := []*repo.SensitiveRule{
		{Name: "builtin_jwt", Category: "token", Severity: "medium", Color: "#00aa00", Builtin: true},
		{Name: "builtin_aws_access_key_id", Category: "cloud", Severity: "high", Color: "#aa0000", Builtin: true},
		{Name: "unused_rule", Category: "other", Severity: "low"},
	}

	stats := BuildSensitiveRuleStats(raw, rules, 3)
	if stats.TotalHits != 9 || stats.TotalMatches != 14 {
		t.Fatalf("总量口径不正确: hits=%d matches=%d", stats.TotalHits, stats.TotalMatches)
	}
	if len(stats.ByPattern) != 3 {
		t.Fatalf("by_pattern 行数不正确: %d", len(stats.ByPattern))
	}
	// 按 hits 降序、pattern 升序：aws(5) → custom_deleted(2, 且 "custom..."<"builtin_jwt"? 否) 见下断言。
	aws := stats.ByPattern[0]
	if aws.Pattern != "builtin_aws_access_key_id" || !aws.Configured || !aws.Builtin || aws.Name != "builtin_aws_access_key_id" ||
		aws.Category != "cloud" || aws.Severity != "high" || aws.Color != "#aa0000" || aws.Hits != 5 || aws.Matches != 9 {
		t.Fatalf("已配置规则的元数据合并不正确: %+v", aws)
	}
	// 同为 2 次命中：按 pattern 字符串升序 "builtin_jwt" < "custom_deleted"。
	if stats.ByPattern[1].Pattern != "builtin_jwt" || stats.ByPattern[2].Pattern != "custom_deleted" {
		t.Fatalf("by_pattern 排序不正确: %+v", stats.ByPattern)
	}
	jwt := stats.ByPattern[1]
	if !jwt.Configured || !jwt.Builtin || jwt.Category != "token" || jwt.Severity != "medium" || jwt.Color != "#00aa00" || jwt.Hits != 2 || jwt.Matches != 2 {
		t.Fatalf("jwt 元数据合并不正确: %+v", jwt)
	}
	gone := stats.ByPattern[2]
	if gone.Configured || gone.Builtin || gone.Name != "custom_deleted" || gone.Severity != "unknown" || gone.Category != "" || gone.Color != "" || gone.Hits != 2 || gone.Matches != 3 {
		t.Fatalf("已删除规则的回退展示不正确: %+v", gone)
	}

	if len(stats.BySeverity) != 2 || stats.BySeverity[0].Severity != "high" || stats.BySeverity[0].Hits != 5 ||
		stats.BySeverity[1].Severity != "medium" || stats.BySeverity[1].Hits != 4 || stats.BySeverity[1].Matches != 5 {
		t.Fatalf("by_severity 排序/内容不正确: %+v", stats.BySeverity)
	}

	if len(stats.TopURLs) != 3 {
		t.Fatalf("TopURLs 应截到 topN=3: %+v", stats.TopURLs)
	}
	if stats.TopURLs[0].URL != "https://c.example/3" || stats.TopURLs[0].Hits != 6 {
		t.Fatalf("TopURLs 排序不正确: %+v", stats.TopURLs)
	}
	// 命中相同按 URL 升序，且第 3 名之后的 d.example 被截掉。
	if stats.TopURLs[1].URL != "https://a.example/1" || stats.TopURLs[2].URL != "https://b.example/2" {
		t.Fatalf("TopURLs 并列排序不正确: %+v", stats.TopURLs)
	}

	// nil / 空值：切片非 nil、总量为 0。
	empty := BuildSensitiveRuleStats(nil, nil, 0)
	if empty.TotalHits != 0 || empty.TotalMatches != 0 || empty.ByPattern == nil || empty.BySeverity == nil || empty.TopURLs == nil {
		t.Fatalf("nil 输入应返回空统计且切片非 nil: %+v", empty)
	}
	if len(empty.ByPattern) != 0 || len(empty.BySeverity) != 0 || len(empty.TopURLs) != 0 {
		t.Fatalf("nil 输入不应有分组: %+v", empty)
	}

	// 缺少 severity 分组时总量回退到 pattern 之和。
	onlyPattern := BuildSensitiveRuleStats(&repo.SensitiveStatsRaw{
		ByPattern: []repo.SensitiveStatGroup{{Key: "p1", Hits: 3, Matches: 4}},
	}, nil, 0)
	if onlyPattern.TotalHits != 3 || onlyPattern.TotalMatches != 4 {
		t.Fatalf("pattern-only 总量回退不正确: %+v", onlyPattern)
	}
	// 缺少 pattern 分组时总量回退到 severity 之和。
	onlySeverity := BuildSensitiveRuleStats(&repo.SensitiveStatsRaw{
		BySeverity: []repo.SensitiveStatGroup{{Key: "high", Hits: 2, Matches: 5}},
	}, nil, 0)
	if onlySeverity.TotalHits != 2 || onlySeverity.TotalMatches != 5 {
		t.Fatalf("severity-only 总量回退不正确: %+v", onlySeverity)
	}
}

// ---------- 纯函数：回查证据 ----------

func TestBuildSensitiveEvidence(t *testing.T) {
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data := map[string]interface{}{
		"target":         "http://a.example/",
		"url":            "http://a.example/config.js",
		"type":           "cloud",
		"pattern":        "builtin_aws_access_key_id",
		"severity":       "high",
		"location":       "body",
		"matches":        []interface{}{"AKIAABCDEFGHIJKLMNOP", "AKIAZZZZZZZZZZZZZZZZ"},
		"context":        `AWS_KEY="AKIAABCDEFGHIJKLMNOP" region=us-east-1`,
		"line":           float64(3),
		"body_excerpt":   "line1\nline2\nAWS_KEY=AKIA...",
		"body_truncated": true,
		"body_size":      float64(300000),
	}
	ev := BuildSensitiveEvidence("0123456789abcdef01234567", "task-1", data, createdAt)
	if ev.ResultID != "0123456789abcdef01234567" || ev.TaskID != "task-1" || !ev.CreatedAt.Equal(createdAt) {
		t.Fatalf("回查身份字段不正确: %+v", ev)
	}
	if ev.URL != "http://a.example/config.js" || ev.Target != "http://a.example/" || ev.Type != "cloud" || ev.Pattern != "builtin_aws_access_key_id" ||
		ev.Severity != "high" || ev.Location != "body" {
		t.Fatalf("回查元数据不正确: %+v", ev)
	}
	if len(ev.Matches) != 2 || ev.Matches[0] != "AKIAABCDEFGHIJKLMNOP" || ev.Matches[1] != "AKIAZZZZZZZZZZZZZZZZ" {
		t.Fatalf("命中原文不正确: %+v", ev.Matches)
	}
	if !strings.Contains(ev.Context, "AKIAABCDEFGHIJKLMNOP") || ev.Line != 3 {
		t.Fatalf("命中上下文/行号不正确: line=%d context=%q", ev.Line, ev.Context)
	}
	if ev.BodyExcerpt != "line1\nline2\nAWS_KEY=AKIA..." || !ev.BodyTruncated || ev.BodySize != 300000 || !ev.BodyCaptured {
		t.Fatalf("响应体快照字段不正确: %+v", ev)
	}
	if ev.CaptureLimitBytes != 256*1024 {
		t.Fatalf("快照上限应对外暴露 256KB: %d", ev.CaptureLimitBytes)
	}

	// 历史结果（只有旧的脱敏字段）：原文/上下文为空，body_captured=false。
	legacy := BuildSensitiveEvidence("id", "task", map[string]interface{}{
		"url":      "http://a.example/",
		"pattern":  "aws_access_key",
		"severity": "high",
		"matches":  []interface{}{"AKIA****************"},
	}, createdAt)
	if legacy.Context != "" || legacy.BodyExcerpt != "" || legacy.BodyCaptured || legacy.BodyTruncated || legacy.Line != 0 || legacy.BodySize != 0 {
		t.Fatalf("历史结果不应伪造上下文或快照: %+v", legacy)
	}
	if len(legacy.Matches) != 1 || legacy.Matches[0] != "AKIA****************" {
		t.Fatalf("历史结果的 matches 应原样返回: %+v", legacy.Matches)
	}

	// nil data / 空 map：零值安全。
	empty := BuildSensitiveEvidence("id", "", nil, createdAt)
	if empty.BodyCaptured || empty.Context != "" || empty.BodyExcerpt != "" || empty.Matches == nil || len(empty.Matches) != 0 || empty.URL != "" {
		t.Fatalf("nil data 的零值处理不正确: %+v", empty)
	}

	// 长度防御：落库的 body_excerpt 被异常放大时再次截断到 256KB 并标记 truncated。
	huge := strings.Repeat("x", webscan.SensitiveBodyStoreLimit+123)
	capped := BuildSensitiveEvidence("id", "task", map[string]interface{}{"body_excerpt": huge}, createdAt)
	if len(capped.BodyExcerpt) != webscan.SensitiveBodyStoreLimit || !capped.BodyTruncated || !capped.BodyCaptured {
		t.Fatalf("超限快照应截断到 %d 字节并置 truncated=true: len=%d truncated=%v",
			webscan.SensitiveBodyStoreLimit, len(capped.BodyExcerpt), capped.BodyTruncated)
	}
	multi := strings.Repeat("秘", webscan.SensitiveBodyStoreLimit/3+50)
	cappedMulti := BuildSensitiveEvidence("id", "task", map[string]interface{}{"body_excerpt": multi}, createdAt)
	if len(cappedMulti.BodyExcerpt) > webscan.SensitiveBodyStoreLimit || !strings.HasPrefix(multi, cappedMulti.BodyExcerpt) || !cappedMulti.BodyTruncated {
		t.Fatalf("多字节超限快照截断不正确: len=%d truncated=%v", len(cappedMulti.BodyExcerpt), cappedMulti.BodyTruncated)
	}
}

// ---------- 服务：CRUD 与刷新触发 ----------

func TestSensitiveRuleServiceCRUDAndRefresh(t *testing.T) {
	ctx := context.Background()
	f := newFakeSensitiveRuleRepo()
	svc := NewSensitiveRuleServiceWithRepo(f)
	refreshCalls := 0
	svc.refresh = func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) {
		refreshCalls++
		return 7, nil
	}

	// 首次 ListRules 懒建表 + 幂等写种子。
	rules, err := svc.ListRules(ctx, "", nil, "")
	if err != nil {
		t.Fatalf("ListRules 失败: %v", err)
	}
	if len(rules) != len(BuiltinSensitiveRules()) {
		t.Fatalf("ListRules 应返回全部内置规则: got=%d want=%d", len(rules), len(BuiltinSensitiveRules()))
	}
	if f.ensureCalls != 1 || f.seedCalls != 1 {
		t.Fatalf("首次调用应执行一次建表与种子: ensure=%d seed=%d", f.ensureCalls, f.seedCalls)
	}
	if refreshCalls != 0 {
		t.Fatalf("ListRules 不应触发扫描器刷新: %d", refreshCalls)
	}
	if _, err := svc.ListRules(ctx, "", nil, ""); err != nil {
		t.Fatalf("第二次 ListRules 失败: %v", err)
	}
	if f.seedCalls != 1 {
		t.Fatalf("种子写入应幂等（每仓储一次）: seedCalls=%d", f.seedCalls)
	}

	// 列表筛选：search / enabled / category 透传到仓储。
	onlyEnabled := true
	filtered, err := svc.ListRules(ctx, "  aws  ", &onlyEnabled, "  cloud ")
	if err != nil {
		t.Fatalf("筛选 ListRules 失败: %v", err)
	}
	if f.lastFilter.Search != "aws" || f.lastFilter.Category != "cloud" || f.lastFilter.Enabled == nil || !*f.lastFilter.Enabled {
		t.Fatalf("筛选条件透传不正确: %+v", f.lastFilter)
	}
	if len(filtered) != 1 || filtered[0].Name != "builtin_aws_access_key_id" {
		t.Fatalf("search=aws 应只命中 AWS 规则: %+v", filtered)
	}
	onlyDisabled := false
	disabled, err := svc.ListRules(ctx, "", &onlyDisabled, "")
	if err != nil {
		t.Fatalf("按停用筛选失败: %v", err)
	}
	if len(disabled) != 0 {
		t.Fatalf("初始不应有停用规则: %d", len(disabled))
	}

	// 新建自定义规则：builtin=false、默认值生效、成功后刷新。
	created, err := svc.CreateRule(ctx, SensitiveRulePatch{
		Name:        strPtr("  custom_corp_token "),
		Pattern:     strPtr(`corp_[0-9]{6}`),
		Description: strPtr("内部系统令牌"),
		Category:    strPtr("custom"),
	})
	if err != nil {
		t.Fatalf("CreateRule 失败: %v", err)
	}
	if created.ID <= 0 || created.Name != "custom_corp_token" || created.Builtin || !created.Enabled ||
		created.Severity != SensitiveRuleDefaultSeverity || created.Color != SensitiveRuleDefaultColor {
		t.Fatalf("CreateRule 返回不正确: %+v", created)
	}
	if refreshCalls != 1 {
		t.Fatalf("CreateRule 后应刷新一次扫描器: %d", refreshCalls)
	}
	if _, exists := f.byNameLocked("custom_corp_token"); !exists {
		t.Fatal("CreateRule 应把规则写入仓储")
	}

	// 名称重复：仓储错误直接返回，且不刷新。
	if _, err := svc.CreateRule(ctx, SensitiveRulePatch{Name: strPtr("custom_corp_token"), Pattern: strPtr(`other_[0-9]+`)}); !errors.Is(err, repo.ErrDuplicate) {
		t.Fatalf("重复名称应返回 repo.ErrDuplicate, got=%v", err)
	}
	if refreshCalls != 1 {
		t.Fatalf("创建失败不应刷新扫描器: %d", refreshCalls)
	}
	// 非法规则：校验失败，不落库不刷新。
	if _, err := svc.CreateRule(ctx, SensitiveRulePatch{Name: strPtr("bad_regex"), Pattern: strPtr("(")}); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("非法表达式应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, exists := f.byNameLocked("bad_regex"); exists {
		t.Fatal("校验失败的规则不应落库")
	}
	if refreshCalls != 1 {
		t.Fatalf("校验失败不应刷新扫描器: %d", refreshCalls)
	}

	// 更新自定义规则：只改严重级别，其它字段保持不变。
	updated, err := svc.UpdateRule(ctx, created.ID, SensitiveRulePatch{Severity: strPtr("critical"), Color: strPtr("#ff0000")})
	if err != nil {
		t.Fatalf("UpdateRule 失败: %v", err)
	}
	if updated.ID != created.ID || updated.Name != "custom_corp_token" || updated.Pattern != `corp_[0-9]{6}` ||
		updated.Description != "内部系统令牌" || updated.Severity != "critical" || updated.Color != "#ff0000" || !updated.Enabled || updated.Builtin {
		t.Fatalf("UpdateRule 结果不正确: %+v", updated)
	}
	if refreshCalls != 2 {
		t.Fatalf("UpdateRule 后应刷新一次扫描器: %d", refreshCalls)
	}

	// 更新内置规则：改名被拒（403 语义），其余不变、不刷新。
	awsID := int64(0)
	for _, r := range rules {
		if r.Name == "builtin_aws_access_key_id" {
			awsID = r.ID
		}
	}
	if awsID == 0 {
		t.Fatal("未找到内置 AWS 规则")
	}
	if _, err := svc.UpdateRule(ctx, awsID, SensitiveRulePatch{Name: strPtr("renamed_aws")}); !errors.Is(err, ErrSensitiveRuleBuiltin) {
		t.Fatalf("内置规则改名应返回 ErrSensitiveRuleBuiltin, got=%v", err)
	}
	stored, err := f.GetByID(ctx, awsID)
	if err != nil {
		t.Fatalf("读取内置规则失败: %v", err)
	}
	if stored.Name != "builtin_aws_access_key_id" || stored.Pattern != `\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b` {
		t.Fatalf("改名被拒后内置规则不应被修改: %+v", stored)
	}
	if refreshCalls != 2 {
		t.Fatalf("更新被拒不应刷新扫描器: %d", refreshCalls)
	}
	// 内置规则允许调整表达式与说明，builtin 标记保持不变。
	newPattern := `\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`
	awsUpdated, err := svc.UpdateRule(ctx, awsID, SensitiveRulePatch{Description: strPtr("AWS AK 更新说明"), Pattern: strPtr(newPattern)})
	if err != nil {
		t.Fatalf("更新内置规则说明/表达式失败: %v", err)
	}
	if !awsUpdated.Builtin || awsUpdated.Name != "builtin_aws_access_key_id" || awsUpdated.Description != "AWS AK 更新说明" || awsUpdated.Pattern != newPattern {
		t.Fatalf("内置规则更新结果不正确: %+v", awsUpdated)
	}
	if refreshCalls != 3 {
		t.Fatalf("更新内置规则后应刷新一次扫描器: %d", refreshCalls)
	}

	// 更新不存在的规则透传 repo.ErrNotFound。
	if _, err := svc.UpdateRule(ctx, 999999, SensitiveRulePatch{Description: strPtr("x")}); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("更新不存在规则应返回 repo.ErrNotFound, got=%v", err)
	}

	// 启停：enabled=nil 取反；显式 true/false 按值设置；每次都刷新。
	toggled, err := svc.ToggleRule(ctx, created.ID, nil)
	if err != nil {
		t.Fatalf("ToggleRule 取反失败: %v", err)
	}
	if toggled.Enabled {
		t.Fatalf("取反应把启用改为停用: %+v", toggled)
	}
	if refreshCalls != 4 {
		t.Fatalf("ToggleRule 后应刷新扫描器: %d", refreshCalls)
	}
	enabledAgain, err := svc.ToggleRule(ctx, created.ID, boolPtr(true))
	if err != nil {
		t.Fatalf("ToggleRule 显式启用失败: %v", err)
	}
	if !enabledAgain.Enabled {
		t.Fatalf("显式启用未生效: %+v", enabledAgain)
	}
	builtinOff, err := svc.ToggleRule(ctx, awsID, nil)
	if err != nil {
		t.Fatalf("ToggleRule 内置规则失败: %v", err)
	}
	if builtinOff.Enabled || !builtinOff.Builtin {
		t.Fatalf("内置规则应允许停用且保留 builtin 标记: %+v", builtinOff)
	}
	if refreshCalls != 6 {
		t.Fatalf("ToggleRule 应各刷新一次: %d", refreshCalls)
	}
	if _, err := svc.ToggleRule(ctx, 999999, nil); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("启停不存在规则应返回 repo.ErrNotFound, got=%v", err)
	}

	// 删除：内置规则被拒（403 语义），自定义规则可删，重复删除→ErrNotFound。
	if err := svc.DeleteRule(ctx, awsID); !errors.Is(err, ErrSensitiveRuleBuiltin) {
		t.Fatalf("删除内置规则应返回 ErrSensitiveRuleBuiltin, got=%v", err)
	}
	if _, err := f.GetByID(ctx, awsID); err != nil {
		t.Fatalf("内置规则不应被删除: %v", err)
	}
	if refreshCalls != 6 {
		t.Fatalf("删除被拒不应刷新扫描器: %d", refreshCalls)
	}
	if err := svc.DeleteRule(ctx, created.ID); err != nil {
		t.Fatalf("删除自定义规则失败: %v", err)
	}
	if refreshCalls != 7 {
		t.Fatalf("删除后应刷新扫描器: %d", refreshCalls)
	}
	if err := svc.DeleteRule(ctx, created.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("重复删除应返回 repo.ErrNotFound, got=%v", err)
	}

	// Refresh 走注入的刷新函数并返回其计数。
	n, err := svc.Refresh(ctx)
	if err != nil || n != 7 {
		t.Fatalf("Refresh 返回值不正确: n=%d err=%v", n, err)
	}
	if refreshCalls != 8 {
		t.Fatalf("Refresh 应调用刷新函数: %d", refreshCalls)
	}
}

func TestSensitiveRuleServiceRefreshFailureDoesNotFailWrite(t *testing.T) {
	ctx := context.Background()
	f := newFakeSensitiveRuleRepo()
	svc := NewSensitiveRuleServiceWithRepo(f)
	svc.refresh = func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) {
		return 0, errors.New("scanner busy")
	}
	created, err := svc.CreateRule(ctx, SensitiveRulePatch{Name: strPtr("rule_a"), Pattern: strPtr(`rule_a_[0-9]+`), Enabled: boolPtr(false)})
	if err != nil {
		t.Fatalf("规则已落库时刷新失败不应让写入失败: %v", err)
	}
	if created.Enabled {
		t.Fatalf("enabled=false 应被尊重: %+v", created)
	}
	if _, err := f.GetByID(ctx, created.ID); err != nil {
		t.Fatalf("规则应已落库: %v", err)
	}
}

// ---------- 服务：统计 ----------

func TestSensitiveRuleServiceGetStats(t *testing.T) {
	ctx := context.Background()
	f := newFakeSensitiveRuleRepo()
	svc := NewSensitiveRuleServiceWithRepo(f)
	svc.refresh = func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) { return 0, nil }

	if _, err := svc.GetStats(ctx, -1, "", 7); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("负数 project_id 应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}
	if _, err := svc.GetStats(ctx, 0, "bad task id", 7); !errors.Is(err, ErrSensitiveRuleInvalid) {
		t.Fatalf("非法 task_id 应返回 ErrSensitiveRuleInvalid, got=%v", err)
	}

	f.stats = &repo.SensitiveStatsRaw{
		ByPattern: []repo.SensitiveStatGroup{
			{Key: "builtin_jwt", Hits: 2, Matches: 3},
			{Key: "legacy_pattern", Hits: 1, Matches: 1},
		},
		BySeverity: []repo.SensitiveStatGroup{
			{Key: "medium", Hits: 2, Matches: 3},
			{Key: "high", Hits: 1, Matches: 1},
		},
		ByURL: []repo.SensitiveStatGroup{
			{Key: "https://a.example/", Hits: 2, Matches: 3},
			{Key: "https://b.example/", Hits: 1, Matches: 1},
		},
	}

	taskID := "89abcdef0123456789abcdef"
	stats, err := svc.GetStats(ctx, 42, taskID, 0)
	if err != nil {
		t.Fatalf("GetStats 失败: %v", err)
	}
	if f.lastStatFilter.ProjectID != 42 || f.lastStatFilter.TaskID != taskID || f.lastStatFilter.Days != SensitiveRuleStatsDefaultDays {
		t.Fatalf("统计筛选透传不正确: %+v", f.lastStatFilter)
	}
	if stats.Days != SensitiveRuleStatsDefaultDays || stats.ProjectID != 42 || stats.TaskID != taskID {
		t.Fatalf("统计响应筛选回显不正确: %+v", stats)
	}
	if stats.TotalHits != 3 || stats.TotalMatches != 4 {
		t.Fatalf("统计总量不正确: hits=%d matches=%d", stats.TotalHits, stats.TotalMatches)
	}
	if len(stats.ByPattern) != 2 || stats.ByPattern[0].Pattern != "builtin_jwt" || stats.ByPattern[0].Severity != "medium" ||
		stats.ByPattern[0].Category != "token" || !stats.ByPattern[0].Configured || !stats.ByPattern[0].Builtin {
		t.Fatalf("by_pattern 应合并规则元数据: %+v", stats.ByPattern)
	}
	if stats.ByPattern[1].Configured || stats.ByPattern[1].Severity != "unknown" {
		t.Fatalf("未配置规则应标记 configured=false: %+v", stats.ByPattern[1])
	}
	if len(stats.BySeverity) != 2 || stats.BySeverity[0].Severity != "medium" || stats.BySeverity[0].Hits != 2 {
		t.Fatalf("by_severity 不正确: %+v", stats.BySeverity)
	}
	if len(stats.TopURLs) != 2 || stats.TopURLs[0].URL != "https://a.example/" || stats.TopURLs[0].Hits != 2 {
		t.Fatalf("top_urls 不正确: %+v", stats.TopURLs)
	}

	// days 上限截断。
	if _, err := svc.GetStats(ctx, 0, "", 999999); err != nil {
		t.Fatalf("超上限 days 应被截断而非报错: %v", err)
	}
	if f.lastStatFilter.Days != SensitiveRuleStatsMaxDays {
		t.Fatalf("days 应截到 %d: %d", SensitiveRuleStatsMaxDays, f.lastStatFilter.Days)
	}

	// 仓储错误向上传递。
	f.statsErr = errors.New("db down")
	if _, err := svc.GetStats(ctx, 0, "", 7); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("仓储错误应向上传递: %v", err)
	}
	f.statsErr = nil

	// 规则元数据读取失败不影响统计：pattern 原始键展示且 configured=false。
	f.listErr = errors.New("rules table missing")
	fallback, err := svc.GetStats(ctx, 0, "", 7)
	if err != nil {
		t.Fatalf("规则元数据失败不应让统计失败: %v", err)
	}
	for _, row := range fallback.ByPattern {
		if row.Configured || row.Severity != "unknown" {
			t.Fatalf("规则元数据缺失时应回退展示: %+v", row)
		}
	}
}

// ---------- 服务：命中原文/上下文回查 ----------

const (
	evResultID = "0123456789abcdef01234567"
	evTaskID   = "89abcdef0123456789abcdef"
	evURL      = "http://a.example/config.js"
)

func TestSensitiveRuleServiceGetSensitiveResultBody(t *testing.T) {
	ctx := context.Background()
	f := newFakeSensitiveRuleRepo()
	svc := NewSensitiveRuleServiceWithRepo(f)
	svc.refresh = func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) { return 0, nil }

	createdAt := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	data, _ := json.Marshal(map[string]interface{}{
		"target":         "http://a.example/",
		"url":            evURL,
		"type":           "cloud",
		"pattern":        "builtin_aws_access_key_id",
		"severity":       "high",
		"location":       "body",
		"matches":        []string{"AKIAABCDEFGHIJKLMNOP"},
		"context":        `key="AKIAABCDEFGHIJKLMNOP"`,
		"line":           7,
		"body_excerpt":   "full body excerpt",
		"body_truncated": false,
		"body_size":      17,
	})
	f.results[evResultID] = &repo.SensitiveStoredResult{ID: evResultID, TaskID: evTaskID, Data: data, CreatedAt: createdAt}

	ev, err := svc.GetSensitiveResultBody(ctx, "  "+evResultID+"  ", "")
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if ev.ResultID != evResultID || ev.TaskID != evTaskID || !ev.CreatedAt.Equal(createdAt) {
		t.Fatalf("回查身份字段不正确: %+v", ev)
	}
	if ev.URL != evURL || ev.Target != "http://a.example/" || ev.Pattern != "builtin_aws_access_key_id" || ev.Severity != "high" || ev.Location != "body" {
		t.Fatalf("回查元数据不正确: %+v", ev)
	}
	if len(ev.Matches) != 1 || ev.Matches[0] != "AKIAABCDEFGHIJKLMNOP" {
		t.Fatalf("命中原文不正确: %+v", ev.Matches)
	}
	if !strings.Contains(ev.Context, "AKIAABCDEFGHIJKLMNOP") || ev.Line != 7 {
		t.Fatalf("命中上下文/行号不正确: line=%d context=%q", ev.Line, ev.Context)
	}
	if ev.BodyExcerpt != "full body excerpt" || ev.BodyTruncated || ev.BodySize != 17 || !ev.BodyCaptured {
		t.Fatalf("响应体快照不正确: %+v", ev)
	}

	// 传入匹配的 task_id 可以通过；不匹配的 task_id 一律 404 语义。
	if _, err := svc.GetSensitiveResultBody(ctx, evResultID, evTaskID); err != nil {
		t.Fatalf("task_id 匹配时应允许回查: %v", err)
	}
	otherTask := "aaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := svc.GetSensitiveResultBody(ctx, evResultID, otherTask); !errors.Is(err, ErrSensitiveResultNotFound) {
		t.Fatalf("task_id 不匹配应返回 ErrSensitiveResultNotFound, got=%v", err)
	}

	// 非法 ID 直接 404 语义，不访问仓储。
	if _, err := svc.GetSensitiveResultBody(ctx, "not-a-valid-id", ""); !errors.Is(err, ErrSensitiveResultNotFound) {
		t.Fatalf("非法 result_id 应返回 ErrSensitiveResultNotFound, got=%v", err)
	}
	if _, err := svc.GetSensitiveResultBody(ctx, evResultID, "short"); !errors.Is(err, ErrSensitiveResultNotFound) {
		t.Fatalf("非法 task_id 应返回 ErrSensitiveResultNotFound, got=%v", err)
	}
	// 不存在的结果。
	if _, err := svc.GetSensitiveResultBody(ctx, "ffffffffffffffffffffffff", ""); !errors.Is(err, ErrSensitiveResultNotFound) {
		t.Fatalf("不存在的结果应返回 ErrSensitiveResultNotFound, got=%v", err)
	}
	// 非法 JSON 数据。
	badID := "111111111111111111111111"
	f.results[badID] = &repo.SensitiveStoredResult{ID: badID, TaskID: evTaskID, Data: json.RawMessage(`{not json`), CreatedAt: createdAt}
	if _, err := svc.GetSensitiveResultBody(ctx, badID, ""); err == nil || !strings.Contains(err.Error(), "解析敏感结果数据失败") {
		t.Fatalf("坏 JSON 应返回解析错误: %v", err)
	}
}

func TestSensitiveRuleServiceGetSensitiveResultBodyFallsBackToSiblingExcerpt(t *testing.T) {
	ctx := context.Background()
	f := newFakeSensitiveRuleRepo()
	svc := NewSensitiveRuleServiceWithRepo(f)
	svc.refresh = func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) { return 0, nil }

	// 同一页面的第二条命中：自身没有 body_excerpt，需要从同任务同 URL 的兄弟结果回查。
	id := "222222222222222222222222"
	data, _ := json.Marshal(map[string]interface{}{
		"url": evURL, "pattern": "builtin_jwt", "severity": "medium", "location": "body",
		"matches": []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"},
		"context": "jwt=...", "line": 2,
	})
	f.results[id] = &repo.SensitiveStoredResult{ID: id, TaskID: evTaskID, Data: data, CreatedAt: time.Now()}
	f.excerpts[evTaskID+"\x00"+evURL] = "SIBLING BODY EXCERPT"

	ev, err := svc.GetSensitiveResultBody(ctx, id, "")
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if ev.BodyExcerpt != "SIBLING BODY EXCERPT" || !ev.BodyCaptured || ev.BodyTruncated {
		t.Fatalf("应从兄弟结果回填响应体快照: %+v", ev)
	}
	if ev.BodySize != len("SIBLING BODY EXCERPT") {
		t.Fatalf("回填快照后 body_size 应等于快照长度: %d", ev.BodySize)
	}
	if len(ev.Matches) != 1 || !strings.HasPrefix(ev.Matches[0], "eyJ") {
		t.Fatalf("命中原文不正确: %+v", ev.Matches)
	}

	// 兄弟快照超长时同样截断到 256KB 并标记 truncated。
	bigID := "333333333333333333333333"
	bigData, _ := json.Marshal(map[string]interface{}{"url": "http://b.example/", "pattern": "p", "matches": []string{"m"}})
	f.results[bigID] = &repo.SensitiveStoredResult{ID: bigID, TaskID: evTaskID, Data: bigData, CreatedAt: time.Now()}
	f.excerpts[evTaskID+"\x00http://b.example/"] = strings.Repeat("z", webscan.SensitiveBodyStoreLimit+10)
	bigEv, err := svc.GetSensitiveResultBody(ctx, bigID, "")
	if err != nil {
		t.Fatalf("回查超长兄弟快照失败: %v", err)
	}
	if len(bigEv.BodyExcerpt) != webscan.SensitiveBodyStoreLimit || !bigEv.BodyTruncated || !bigEv.BodyCaptured {
		t.Fatalf("兄弟快照应截断到 %d 字节: len=%d truncated=%v", webscan.SensitiveBodyStoreLimit, len(bigEv.BodyExcerpt), bigEv.BodyTruncated)
	}

	// 没有任何快照（历史结果）：正文为空且 body_captured=false。
	legacyID := "444444444444444444444444"
	legacyData, _ := json.Marshal(map[string]interface{}{"url": "http://legacy.example/", "pattern": "aws_access_key", "matches": []string{"AKIA****************"}})
	f.results[legacyID] = &repo.SensitiveStoredResult{ID: legacyID, TaskID: evTaskID, Data: legacyData, CreatedAt: time.Now()}
	legacy, err := svc.GetSensitiveResultBody(ctx, legacyID, "")
	if err != nil {
		t.Fatalf("回查历史结果失败: %v", err)
	}
	if legacy.BodyCaptured || legacy.BodyExcerpt != "" || legacy.Context != "" || len(legacy.Matches) != 1 {
		t.Fatalf("历史结果不应伪造快照: %+v", legacy)
	}
}

// ---------- 服务 → 扫描器 动态规则联动 ----------

func TestRefreshSensitivePatternsDrivesWebscan(t *testing.T) {
	ctx := context.Background()
	webscan.ClearDynamicSensitivePatterns()
	defer webscan.ClearDynamicSensitivePatterns()
	baseline := webscan.ActiveSensitivePatternCount()
	if baseline == 0 {
		t.Fatal("回退的内置敏感规则集不应为空")
	}

	f := newFakeSensitiveRuleRepo()
	f.rules[1] = &repo.SensitiveRule{ID: 1, Name: "op_aws", Pattern: `\bAKIA[0-9A-Z]{16}\b`, Severity: "high", Category: "cloud", Enabled: true}
	f.rules[2] = &repo.SensitiveRule{ID: 2, Name: "op_disabled", Pattern: `DISABLEDSECRET_[0-9]+`, Severity: "low", Category: "custom", Enabled: false}
	f.nextID = 2

	// 只有启用的规则进入扫描器（停用规则不生效），且规则名/分类/严重级别被保留。
	n, err := refreshSensitivePatterns(ctx, f)
	if err != nil {
		t.Fatalf("refreshSensitivePatterns 失败: %v", err)
	}
	if n != 1 || webscan.ActiveSensitivePatternCount() != 1 {
		t.Fatalf("应只加载 1 条启用规则: n=%d active=%d", n, webscan.ActiveSensitivePatternCount())
	}
	// 用真实 ContentScanner 扫描验证：启用规则命中且保留分类/严重级别，停用规则不生效。
	const awsKey = "AKIAABCDEFGHIJKLMNOP"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AWS=" + awsKey + " and DISABLEDSECRET_12345 end"))
	}))
	defer srv.Close()
	scanner := &webscan.ContentScanner{HTTPClient: srv.Client()}
	res := scanner.ScanSensitiveInfo(ctx, srv.URL)
	if len(res.Findings) != 1 {
		t.Fatalf("应只命中一次（op_aws），实际 findings=%+v", res.Findings)
	}
	finding := res.Findings[0]
	if finding.Pattern != "op_aws" || finding.Type != "cloud" || finding.Severity != "high" ||
		len(finding.Matches) != 1 || finding.Matches[0] != awsKey {
		t.Fatalf("动态规则命中的元数据/原文不正确: %+v", finding)
	}
	if !strings.Contains(finding.Context, "AWS="+awsKey) || res.BodyExcerpt == "" {
		t.Fatalf("动态规则命中应带有上下文与响应体快照: finding=%+v excerptLen=%d", finding, len(res.BodyExcerpt))
	}

	// 全部停用（规则表非空）：安装空规则集，停止敏感匹配。
	f.rules[1].Enabled = false
	n, err = refreshSensitivePatterns(ctx, f)
	if err != nil {
		t.Fatalf("全部停用后刷新失败: %v", err)
	}
	if n != 0 || webscan.ActiveSensitivePatternCount() != 0 {
		t.Fatalf("全部停用后生效规则应为 0: n=%d active=%d", n, webscan.ActiveSensitivePatternCount())
	}

	// 规则表被清空：回退到扫描器内置规则，避免检测能力凭空消失。
	delete(f.rules, 1)
	delete(f.rules, 2)
	n, err = refreshSensitivePatterns(ctx, f)
	if err != nil || n != 0 {
		t.Fatalf("规则表清空后刷新不正确: n=%d err=%v", n, err)
	}
	if got := webscan.ActiveSensitivePatternCount(); got != baseline {
		t.Fatalf("规则表清空后应回退内置规则集: active=%d baseline=%d", got, baseline)
	}

	// 仓储报错时返回错误，不改动当前扫描器规则集（仍为内置回退）。
	f.listErr = errors.New("db down")
	if _, err := refreshSensitivePatterns(ctx, f); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("仓储错误应向上传递: %v", err)
	}
	if got := webscan.ActiveSensitivePatternCount(); got != baseline {
		t.Fatalf("刷新失败不应改动扫描器规则集: active=%d baseline=%d", got, baseline)
	}
}
