package service

import (
	"testing"

	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
)

func TestGroupEmbeddedRulesCaseInsensitive(t *testing.T) {
	groups := groupEmbeddedRules([]reconfp.Rule{
		{Name: "SameApp", Expression: `body="a"`, Enabled: true, Source: reconfp.SourceFingers},
		{Name: "sameapp", Expression: `body="b"`, Enabled: true, Source: reconfp.SourceFingers},
	})
	if len(groups) != 1 || len(groups[0].rules) != 1 {
		t.Fatalf("内置规则大小写同名应合并为 1 条: %+v", groups)
	}
	if groups[0].merged != 1 {
		t.Fatalf("merged 应为 1，实际 %d", groups[0].merged)
	}
}
