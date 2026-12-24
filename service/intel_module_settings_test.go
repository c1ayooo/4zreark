package service

// 情报模块开关管理面与高危待捕纯函数的离线单测（不连库）。

import (
	"errors"
	"reflect"
	"testing"
)

func TestNormalizeHuntCVE(t *testing.T) {
	cases := map[string]string{
		"CVE-2026-1234":       "CVE-2026-1234",
		" cve-2026-1234 ":     "CVE-2026-1234",
		"CVE-2026-123456":     "CVE-2026-123456",
		"":                    "",
		"CVE-26-1234":         "",
		"CVE-2026-12":         "",
		"CVE-2026-1234-x":     "",
		"GHSA-aaaa-bbbb-cccc": "",
	}
	for in, want := range cases {
		if got := normalizeHuntCVE(in); got != want {
			t.Errorf("normalizeHuntCVE(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIntelModuleSettingsFillsDefaults(t *testing.T) {
	got := IntelModuleSettings(map[string]string{"intel.analysis.enabled": "true"})
	// 缺键补默认值；表里有的键一个不少；短名对得上。
	if len(got) != len(intelSwitchDefs) {
		t.Fatalf("应返回全部 %d 个开关: %d", len(intelSwitchDefs), len(got))
	}
	if got["analysis"] != "true" || got["kernel_sync"] != "true" || got["kernel_poc"] != "false" ||
		got["publish"] != "false" || got["analysis_scope"] != "manual" {
		t.Fatalf("取值不符: %v", got)
	}
	// 默认值里只有「内核同步」与「归并」是开的（硬规则 4）。
	for _, d := range intelSwitchDefs {
		if d.Default == "true" && d.Key != "intel.kernel.sync_enabled" && d.Key != "intel.merge.enabled" {
			t.Errorf("默认开的键应只有同步与归并，发现 %s", d.Key)
		}
	}
	// 短名与设置键都不能重复，否则补丁会互相覆盖。
	names, keys := map[string]bool{}, map[string]bool{}
	for _, d := range intelSwitchDefs {
		if names[d.Name] || keys[d.Key] {
			t.Fatalf("短名或设置键重复: %+v", d)
		}
		names[d.Name], keys[d.Key] = true, true
	}
}

func TestNormalizeModuleSettings(t *testing.T) {
	got, err := normalizeModuleSettings(map[string]any{
		"analysis":       true,
		"publish":        false,
		"analysis_scope": "critical_only",
	})
	if err != nil {
		t.Fatalf("normalizeModuleSettings: %v", err)
	}
	want := map[string]string{
		"intel.analysis.enabled": "true",
		"poc_publish.enabled":    "false",
		"intel.analysis.scope":   "critical_only",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("补丁不符: %v, want %v", got, want)
	}

	bad := []struct {
		name string
		in   map[string]any
	}{
		{"未知短名", map[string]any{"nope": true}},
		{"布尔键给了字符串", map[string]any{"analysis": "true"}},
		{"枚举键给了布尔", map[string]any{"analysis_scope": true}},
		{"枚举值不在可选范围", map[string]any{"analysis_scope": "everything"}},
	}
	for _, c := range bad {
		_, err := normalizeModuleSettings(c.in)
		if err == nil {
			t.Errorf("%s: 应报错", c.name)
			continue
		}
		if errors.Is(err, errNoModuleSetting) {
			t.Errorf("%s: 不该是「没有可用设置项」: %v", c.name, err)
		}
	}
}

func TestSettingChangeLabel(t *testing.T) {
	cases := map[string]string{"": "默认", "true": "开", "false": "关", "manual": "仅手动", "new_high": "新增高危", "critical_only": "仅严重", "other": "other"}
	for in, want := range cases {
		if got := settingChangeLabel(in); got != want {
			t.Errorf("settingChangeLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIntelSettingChangeAuditFlag(t *testing.T) {
	// 硬规则 4 点名的能力必须带审计标记：AI 研判、L2、自动归档、对外推送。
	audited := map[string]bool{}
	for _, d := range intelSwitchDefs {
		audited[d.Key] = d.Audit
	}
	for _, key := range []string{"intel.analysis.enabled", "intel.audit.l2_enabled", "intel.archive.auto", "poc_publish.enabled"} {
		if !audited[key] {
			t.Errorf("%s 应标记为需要审计", key)
		}
	}
	for _, key := range []string{"intel.merge.enabled", "intel.kernel.sync_enabled", "intel.exposure.enabled"} {
		if audited[key] {
			t.Errorf("%s 不属于危险能力，不该标审计", key)
		}
	}
}
