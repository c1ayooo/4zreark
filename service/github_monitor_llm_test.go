package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/githubleak"
	"github.com/c1ayooo/4zreark/internal/recon/githubsearch"
)

// 内置 LLM 伪规则编译与合并回归（全局规则集，不随项目，ProjectID=0）。

func TestBuiltinLLMPseudoRulesCompileFromWordPack(t *testing.T) {
	providers := githubsearch.LLMProviders()
	rules := builtinLLMPseudoRules(providers, nil, githubleak.MaxRules)
	if len(rules) != len(providers) {
		t.Fatalf("伪规则数 = %d, want 每厂商 1 条（%d）", len(rules), len(providers))
	}
	queries := make(map[string]struct{}, len(rules))
	names := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if !rule.Enabled {
			t.Fatalf("伪规则 %s 未启用", rule.Name)
		}
		if rule.ProjectID != 0 {
			t.Fatalf("伪规则 %s ProjectID = %d, want 0（全局，不随资产组）", rule.Name, rule.ProjectID)
		}
		if !strings.HasPrefix(rule.Name, "builtin/llm-key/") {
			t.Fatalf("伪规则命名不合规范: %q", rule.Name)
		}
		if len(rule.Keywords) != 1 {
			// GitHub Code Search 关键词是 AND 语义：一条规则只放厂商主 env 变量。
			t.Fatalf("伪规则 %s 关键词数 = %d, want 1（主 env 变量）", rule.Name, len(rule.Keywords))
		}
		if !strings.Contains(rule.Keywords[0], "_API_KEY") {
			t.Fatalf("伪规则 %s 主关键词不是 env 变量: %q", rule.Name, rule.Keywords[0])
		}
		names[rule.Name] = struct{}{}
		query, err := githubleak.CanonicalQuery(rule.Keywords)
		if err != nil {
			t.Fatalf("伪规则 %s 关键词非法: %v", rule.Name, err)
		}
		queries[query] = struct{}{}
	}
	if len(names) != len(rules) || len(queries) != len(rules) {
		t.Fatalf("伪规则名/查询存在重复: names=%d queries=%d rules=%d", len(names), len(queries), len(rules))
	}
	// 抽查厂商覆盖。
	for _, want := range []string{"builtin/llm-key/deepseek", "builtin/llm-key/moonshot", "builtin/llm-key/dashscope", "builtin/llm-key/spark"} {
		if _, ok := names[want]; !ok {
			t.Fatalf("缺伪规则 %s", want)
		}
	}
}

func TestBuiltinLLMPseudoRulesSkipCollisionsWithProjectRules(t *testing.T) {
	providers := githubsearch.LLMProviders()
	existing := []githubleak.Rule{
		{Enabled: true, Name: "资产组A: deepseek 盯防", Keywords: []string{"DEEPSEEK_API_KEY"}, ProjectID: 7},
	}
	merged := builtinLLMPseudoRules(providers, existing, githubleak.MaxRules)
	if len(merged) != len(providers)-1 {
		t.Fatalf("合并伪规则数 = %d, want %d（撞查询的厂商跳过）", len(merged), len(providers)-1)
	}
	for _, rule := range merged {
		if rule.Name == "builtin/llm-key/deepseek" {
			t.Fatal("资产组规则已占用 DEEPSEEK_API_KEY 查询，伪规则应跳过")
		}
	}
	// 同名项目规则也触发跳过（防御 Normalize duplicate name 报错冻结整轮同步）。
	existingName := []githubleak.Rule{{Enabled: true, Name: "builtin/llm-key/ark", Keywords: []string{"something-else"}, ProjectID: 3}}
	merged = builtinLLMPseudoRules(providers, existingName, githubleak.MaxRules)
	for _, rule := range merged {
		if rule.Name == "builtin/llm-key/ark" {
			t.Fatal("同名规则应跳过")
		}
	}
}

func TestBuiltinLLMPseudoRulesRespectMaxRulesBudget(t *testing.T) {
	providers := githubsearch.LLMProviders()
	existing := make([]githubleak.Rule, 0, 44)
	for i := 0; i < 44; i++ {
		existing = append(existing, githubleak.Rule{
			Enabled: true, Name: "资产组A: 规则" + strings.Repeat("x", i+1),
			Keywords:  []string{"keyword-" + strings.Repeat("y", i+1)},
			ProjectID: 1,
		})
	}
	merged := builtinLLMPseudoRules(providers, existing, githubleak.MaxRules)
	if len(existing)+len(merged) > githubleak.MaxRules {
		t.Fatalf("合并后规则数 %d 超过 MaxRules %d", len(existing)+len(merged), githubleak.MaxRules)
	}
	if len(merged) != githubleak.MaxRules-len(existing) {
		t.Fatalf("预算内伪规则数 = %d, want %d", len(merged), githubleak.MaxRules-len(existing))
	}
}

// 合并结果必须整体通过 Settings 校验（ProjectID=0 全局规则 + 项目规则混合），
// 这是 syncOnce 每轮热更的入口约束——合并任何一条非法规则都会冻结全部规则的更新。
func TestMergedBuiltinAndProjectRulesPassSettingsNormalize(t *testing.T) {
	providers := githubsearch.LLMProviders()
	projectRules := []githubleak.Rule{
		{Enabled: true, Name: "资产组A: vendor.example", Keywords: []string{"vendor.example"}, ProjectID: 42},
		{Enabled: true, Name: "资产组B: storage-service", Keywords: []string{"storage-service"}, ProjectID: 43},
	}
	merged := append(append([]githubleak.Rule(nil), projectRules...),
		builtinLLMPseudoRules(providers, projectRules, githubleak.MaxRules)...)
	settings := githubleak.Settings{
		Enabled: true, Token: "unit-test-token", FingerprintKey: "stable-unit-fingerprint-key",
		IntervalSeconds: githubleak.MinIntervalSeconds,
		Rules:           merged,
	}
	normalized, err := settings.Normalize()
	if err != nil {
		t.Fatalf("合并规则集未通过 Normalize: %v", err)
	}
	if normalized.MinScore != githubleak.DefaultMinScore {
		t.Fatalf("监控设置 MinScore = %d, want 默认 %d", normalized.MinScore, githubleak.DefaultMinScore)
	}
	if !normalized.BuiltinLLMScan {
		t.Fatal("Normalize 后 BuiltinLLMScan 应恒开")
	}
	global, projectScoped := 0, 0
	for _, rule := range normalized.Rules {
		if rule.ProjectID == 0 {
			global++
		} else {
			projectScoped++
		}
	}
	if global != len(providers) {
		t.Fatalf("全局伪规则数 = %d, want %d", global, len(providers))
	}
	if projectScoped != len(projectRules) {
		t.Fatalf("资产组规则数 = %d, want %d", projectScoped, len(projectRules))
	}
	// 编译口径抽查：伪规则查询与 githubleak 规则编译同源（CanonicalQuery）。
	query, err := githubleak.CanonicalQuery([]string{"DEEPSEEK_API_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "DEEPSEEK_API_KEY") || !strings.HasSuffix(query, " in:file") {
		t.Fatalf("伪规则查询形态异常: %q", query)
	}
}
