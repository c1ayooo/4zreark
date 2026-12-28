package fingerprint

import (
	"regexp"
	"testing"
)

// 扫描器输出的是「规则库名字」而不是 header 表的显示名，且同一个产品只出一个名字。
//
// 背景：Server 头的硬编码表（detectFromHeaders）写的是 OpenResty / Nginx 这类显示名，
// 规则库里是 openresty / nginx（fingers 快照 + 种子）。命中表按 lower(name) 把名字映射到
// rule_id，所以两边大小写不一致没关系；但同一个页面先被 DSL 规则命中、再被 header 表补一条
// 只差大小写的名字，sites.tech 就会出现 "nginx" 与 "Nginx" 两项。此前 matched 表按原文去重，
// 这种重复确实会发生。这里锁住：
//  1. Server: openresty 能被内置规则命中（种子 openresty），不再只靠 header 表；
//  2. DSL 命中与 header 表命中只差大小写时，只保留规则库的名字；
//  3. header 表独有的名字（规则库没有对应 DSL 规则）照常输出，不被误删。
func TestHeaderFallbackDoesNotDuplicateDSLMatchCaseVariant(t *testing.T) {
	e := NewDSLEngine()
	e.LoadBuiltinRules()
	s := &FingerprintScanner{
		DSLEngine:     e,
		JSLibPatterns: map[string]*regexp.Regexp{},
		PortServices:  map[int]string{},
	}

	run := func(server string) *FingerprintResult {
		result := &FingerprintResult{
			Target:       "https://dedupe.example.com/",
			URL:          "https://dedupe.example.com/",
			StatusCode:   200,
			Headers:      map[string]string{"Server": server},
			Fingerprints: make([]Fingerprint, 0),
			Technologies: make([]string, 0),
			JSLibraries:  make([]string, 0),
		}
		result.Server = server
		s.detectFingerprintsWithDSL(result, "<html><body>ok</body></html>", "", "")
		return result
	}

	counts := func(names []string) map[string]int {
		out := map[string]int{}
		for _, n := range names {
			out[n]++
		}
		return out
	}

	t.Run("openresty 由内置规则命中", func(t *testing.T) {
		got := run("openresty")
		if c := counts(got.Technologies); c["openresty"] != 1 || len(got.Technologies) != 1 {
			t.Fatalf("Technologies = %v，期望恰好 [openresty]（规则库名字；header 表的 OpenResty 不得再补一条）", got.Technologies)
		}
		if len(got.Fingerprints) != 1 || got.Fingerprints[0].Name != "openresty" || got.Fingerprints[0].Method != "dsl" {
			t.Fatalf("Fingerprints = %+v，期望一条 dsl 命中 openresty", got.Fingerprints)
		}
	})

	t.Run("nginx 只保留规则库名字", func(t *testing.T) {
		got := run("nginx/1.24.0")
		if c := counts(got.Technologies); c["nginx"] != 1 || len(got.Technologies) != 1 {
			t.Fatalf("Technologies = %v，期望恰好 [nginx]（不得同时出现 Nginx）", got.Technologies)
		}
	})

	t.Run("header 表独有的名字照常输出", func(t *testing.T) {
		// 内置规则里没有按 Server 头识别 Apache 的规则，header 表仍要兜底，且只出一条。
		got := run("Apache/2.4.41 (Unix)")
		if c := counts(got.Technologies); c["Apache"] != 1 {
			t.Fatalf("Technologies = %v，期望包含且仅包含一条 header 表的 Apache", got.Technologies)
		}
	})
}
