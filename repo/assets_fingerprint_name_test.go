package repo

import (
	"reflect"
	"testing"
)

// 规则名匹配键归一：流水线报的名字大小写不固定（扫描器硬编码表写 OpenResty / Nginx，
// 规则库是 openresty / nginx；模板仓规则名本身混合大小写），而 fingerprint_rules.name
// 的唯一约束大小写敏感。ImportRecords 按 lower(name) 对齐，所以入参要先归一。
func TestHitRuleKeysNormalizesAndDedupes(t *testing.T) {
	got := hitRuleKeys([]string{" OpenResty ", "Nginx", "openresty", "nginx", "", "Jumpserver"})
	want := []string{"openresty", "nginx", "jumpserver"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hitRuleKeys = %v, want %v（小写、去空白、按首次出现去重）", got, want)
	}
	if got := hitRuleKeys(nil); len(got) != 0 {
		t.Fatalf("nil 入参应返回空，实际 %v", got)
	}
	if got := hitRuleKeys([]string{"", "  "}); len(got) != 0 {
		t.Fatalf("全空白入参应返回空，实际 %v", got)
	}
}
