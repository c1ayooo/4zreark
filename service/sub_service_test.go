package service

import "testing"

// 订阅规则校验的离线单测（需要 DB 的渠道名校验走集成路径）。

func TestSubMinMaturityOK(t *testing.T) {
	for _, ok := range []string{"any", "T0", "T1", "T2", "T3", "T4"} {
		if !subMinMaturityOK(ok) {
			t.Errorf("subMinMaturityOK(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "t2", "T9", "T5", "high"} {
		if subMinMaturityOK(bad) {
			t.Errorf("subMinMaturityOK(%q) = true, want false", bad)
		}
	}
}

func TestSubMinSeverityOK(t *testing.T) {
	for _, ok := range []string{"any", "low", "medium", "high", "critical"} {
		if !subMinSeverityOK(ok) {
			t.Errorf("subMinSeverityOK(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "info", "LOW", "unknown"} {
		if subMinSeverityOK(bad) {
			t.Errorf("subMinSeverityOK(%q) = true, want false", bad)
		}
	}
}

func TestSanitizeSubKeywords(t *testing.T) {
	got := sanitizeSubKeywords([]string{"用友", " 用友 ", "", "nccloud", makeLongStr(subKeywordLenMax + 1)})
	if len(got) != 2 || got[0] != "用友" || got[1] != "nccloud" {
		t.Errorf("sanitizeSubKeywords = %v, want [用友 nccloud]", got)
	}
	// 数量上限是校验层语义（validateInput 报错拒绝），清洗层只去重不改数量。
	many := make([]string, subKeywordsMax+5)
	for i := range many {
		many[i] = "kw" + string(rune('a'+i%26)) + string(rune('0'+i%10))
	}
	if got := sanitizeSubKeywords(many); len(got) != len(many) {
		t.Errorf("清洗层去重误删了不同关键词: got %d, want %d", len(got), len(many))
	}
}

func TestSubRuleInputNameLimit(t *testing.T) {
	s := NewSubRuleService()
	long := makeLongStr(subRuleNameMax + 1)
	in := SubRuleInput{Name: long, MatchSource: "watch", MinMaturity: "any", MinSeverity: "any"}
	if _, err := s.validateInput(t.Context(), nil, "user-abc", in); err == nil {
		t.Fatalf("超长名称未拦截")
	}
	// 空名称
	in.Name = "  "
	if _, err := s.validateInput(t.Context(), nil, "user-abc", in); err == nil {
		t.Fatalf("空名称未拦截")
	}
}

// TestSubRuleInputKeywordLimit 关键词超上限在触碰渠道校验（需 DB）之前就被拒绝。
func TestSubRuleInputKeywordLimit(t *testing.T) {
	s := NewSubRuleService()
	tooMany := make([]string, subKeywordsMax+1)
	for i := range tooMany {
		tooMany[i] = "kw" + string(rune('a'+i%26)) + string(rune('0'+i%10))
	}
	in := SubRuleInput{Name: "规则", MatchSource: "watch", MinMaturity: "any",
		MinSeverity: "any", Keywords: tooMany}
	if _, err := s.validateInput(t.Context(), nil, "user-abc", in); err == nil ||
		!containsSubstring(err.Error(), "关键词") {
		t.Errorf("超过 %d 个关键词未被拦截: %v", subKeywordsMax, err)
	}
	// 非法来源 / 门槛同样先拦
	bad := SubRuleInput{Name: "规则", MatchSource: "wechat", MinMaturity: "any", MinSeverity: "any"}
	if _, err := s.validateInput(t.Context(), nil, "user-abc", bad); err == nil ||
		!containsSubstring(err.Error(), "产品来源") {
		t.Errorf("非法产品来源未拦截: %v", err)
	}
}

func makeLongStr(n int) string {
	out := make([]rune, n)
	for i := range out {
		out[i] = 'a'
	}
	return string(out)
}
