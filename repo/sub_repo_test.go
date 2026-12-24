package repo

import "testing"

// 订阅规则枚举白名单（契约 §0.2-11：repo 层校验是 service 层之外的第二道闸，
// 与 migration_sub_rules.sql 的 CHECK 同套）。
func TestSubRuleUpsertValidate(t *testing.T) {
	valid := SubRuleUpsert{
		Name:        "高危推送",
		MatchSource: "watch",
		MinMaturity: "T2",
		MinSeverity: "high",
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("合法载荷不应报错: %v", err)
	}

	noName := valid
	noName.Name = ""
	if err := noName.validate(); err == nil {
		t.Fatal("空名称应被拒绝")
	}

	for _, bad := range []string{"", "anyx", "t2", "T5"} {
		m := valid
		m.MinMaturity = bad
		if err := m.validate(); err == nil {
			t.Fatalf("MinMaturity=%q 应被拒绝", bad)
		}
	}
	for _, bad := range []string{"", "HIGH", "criticalx"} {
		s := valid
		s.MinSeverity = bad
		if err := s.validate(); err == nil {
			t.Fatalf("MinSeverity=%q 应被拒绝", bad)
		}
	}
	// any 档放行（P08「不过滤」档）。
	anyRule := valid
	anyRule.MinMaturity = "any"
	anyRule.MinSeverity = "any"
	if err := anyRule.validate(); err != nil {
		t.Fatalf("any 档应放行: %v", err)
	}
}
