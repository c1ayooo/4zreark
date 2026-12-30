package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 处置分流：高危好利用（remote 型、可直驱载体）转模板；中低危、script（AI 关）、
// local/logic 一律归档。T0/T1 在候选查询处就被排除（upper(maturity) IN T2/T3/T4）。
func TestIsConvertEligible(t *testing.T) {
	cfg := DefaultIntelConvertConfig() // severities=critical,high; exploitable_only=true; ai_enabled=false（LLM 成本显式化）
	aiOn := cfg
	aiOn.AIEnabled = true

	cases := []struct {
		name       string
		severity   string
		kind       string
		verifyForm string
		want       bool
	}{
		{"高危remote nuclei", "high", "nuclei_yaml", "remote_http", true},
		{"严重unknown型", "critical", "http_pair", "unknown", true},
		{"verify空按unknown", "high", "nuclei_yaml", "", true},
		{"中危不转", "medium", "nuclei_yaml", "remote_http", false},
		{"低危不转", "low", "http_pair", "remote_http", false},
		{"高危local不转", "high", "nuclei_yaml", "local", false},
		{"高危logic不转", "critical", "http_pair", "logic", false},
		{"script（AI关默认）归档", "high", "script", "remote_http", false},
		{"advisory不转", "critical", "advisory", "remote_http", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isConvertEligible(tc.severity, tc.kind, tc.verifyForm, cfg); got != tc.want {
				t.Fatalf("isConvertEligible(%q,%q,%q)=%v want %v", tc.severity, tc.kind, tc.verifyForm, got, tc.want)
			}
		})
	}

	// script + AI 开启 → 转（好利用档内）
	if !isConvertEligible("high", "script", "remote_http", aiOn) {
		t.Fatalf("AI 开启时高危 script 应转模板")
	}

	// AI 关闭：script 不转（其余同档不受影响）
	if isConvertEligible("high", "script", "remote_http", cfg) {
		t.Fatalf("AI 关闭时 script 不应转模板")
	}
	if !isConvertEligible("high", "nuclei_yaml", "remote_http", cfg) {
		t.Fatalf("AI 关闭不影响 nuclei 直接收编")
	}

	// exploitable_only 关闭：local 型 nuclei 也转（severity 门仍然优先）
	noExploit := cfg
	noExploit.ExploitableOnly = false
	if !isConvertEligible("high", "nuclei_yaml", "local", noExploit) {
		t.Fatalf("关 exploitable_only 后 local 型 nuclei 也应转")
	}
	if isConvertEligible("medium", "nuclei_yaml", "local", noExploit) {
		t.Fatalf("severity 门优先于 exploitable_only（中危永不转模板）")
	}

	// severities 可配：只 critical
	onlyCrit := cfg
	onlyCrit.Severities = []string{"critical"}
	if isConvertEligible("high", "nuclei_yaml", "remote_http", onlyCrit) {
		t.Fatalf("只配 critical 时 high 不应转")
	}
	if !isConvertEligible("critical", "nuclei_yaml", "remote_http", onlyCrit) {
		t.Fatalf("只配 critical 时 critical 应转")
	}
}

// 报文对文本规则 → nuclei matcher 的确定性翻译。
func TestMatchRulesToMatchers(t *testing.T) {
	rules := []string{
		`status_code == 200 || 401`,
		`body contains "token" AND body contains "error"`,
		`header ~ "root:[0-9]+"`,
		`dsl: interactsh_protocol contains "dns"`,
	}
	ms := matchRulesToMatchers(rules)

	var status, wordAnd, regex, dropped int
	for _, m := range ms {
		switch m.Type {
		case "status":
			status++
			if len(m.Status) != 2 || m.Status[0] != 200 || m.Status[1] != 401 {
				t.Fatalf("status matcher 应含 200/401，got %+v", m)
			}
		case "word":
			if m.Condition == "and" {
				wordAnd++
				if len(m.Words) != 2 || m.Words[0] != "token" || m.Words[1] != "error" {
					t.Fatalf("word(and) 应含 token/error，got %+v", m)
				}
				if m.Part != "body" {
					t.Fatalf("word part 应为 body，got %q", m.Part)
				}
			}
		case "regex":
			regex++
			if m.Part != "header" || len(m.Regex) != 1 || m.Regex[0] != "root:[0-9]+" {
				t.Fatalf("regex matcher 异常，got %+v", m)
			}
		case "dsl":
			dropped++ // interactsh 丢弃；dsl 若为其它原文则保留——此处输入是 interactsh
		}
	}
	if status != 1 || wordAnd != 1 || regex != 1 {
		t.Fatalf("应各有 1 个 status/word(and)/regex matcher，got status=%d word=%d regex=%d", status, wordAnd, regex)
	}
	if dropped > 0 {
		t.Fatalf("interactsh 规则应被丢弃")
	}
}

// 报文对合成模板：结构完整、能过 parseTemplate 守卫（可用性的最低线）。
func TestSynthTemplateFromPairs(t *testing.T) {
	pairs := []*repo.IntelHTTPPairRow{
		{
			Title:      "RCE probe",
			RawRequest: "GET /actuator/env HTTP/1.1\nHost: {{Host}}\nUser-Agent: t",
			MatchRules: []string{`status_code == 200`, `body contains "\"propertySources\""`},
		},
		{
			Title:      "auth check",
			RawRequest: "GET /admin HTTP/1.1\nHost: {{Host}}\nUser-Agent: t",
			MatchRules: []string{`status_code == 401 || 403`},
		},
	}
	out, err := synthTemplateFromPairs("VP-2026-000123", "CVE-2022-22963", "critical", pairs)
	if err != nil {
		t.Fatalf("合成失败: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		"id: intel-2026-000123-pairs",
		"severity: critical",
		"tags: intel-derived",
		"- CVE-2022-22963",
		"GET /actuator/env HTTP/1.1",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("合成模板缺 %q；实际：\n%s", want, s)
		}
	}
	// 过守卫（结构/受限协议），证明是合法可入库模板。
	parsed, err := parseTemplate(out, "synth-test")
	if err != nil {
		t.Fatalf("合成模板应过 parseTemplate 守卫: %v\n%s", err, s)
	}
	if parsed.templateID != "intel-2026-000123-pairs" {
		t.Fatalf("template_id 应为 intel-2026-000123-pairs，got %q", parsed.templateID)
	}
	// AI 产物纪律：默认不含 verified 声明（扫描链默认不选用，验证链说了算）。
	if strings.Contains(s, "verified: true") {
		t.Fatalf("合成模板不应自称 verified")
	}
}

// 默认配置：开关关（硬规则 4）、高危档、好利用、AI 开。
func TestDefaultIntelConvertConfig(t *testing.T) {
	cfg := DefaultIntelConvertConfig()
	if cfg.Enabled {
		t.Fatalf("默认应关闭（硬规则 4）")
	}
	if !cfg.ExploitableOnly || !cfg.AutoPublishT4 {
		t.Fatalf("默认 exploitable/auto_publish_t4 应开启，got %+v", cfg)
	}
	if cfg.AIEnabled {
		t.Fatalf("默认 AI 应关闭（LLM 成本显式化），got %+v", cfg)
	}
	if len(cfg.Severities) != 2 || cfg.Severities[0] != "critical" || cfg.Severities[1] != "high" {
		t.Fatalf("默认危害等级应为 critical,high，got %v", cfg.Severities)
	}
}
