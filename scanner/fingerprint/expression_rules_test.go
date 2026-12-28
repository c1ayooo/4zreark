package fingerprint

import (
	"testing"
)

// LoadExpressionRules：探测侧把库内 expression 规则装进引擎（规则来自 fingerprint_rules 而不是
// 编译期快照）。编译失败 / 空名的条跳过且不算「已装入」——调用方据此决定 universe。
func TestLoadExpressionRulesSkipsBrokenAndMatchesLikeBuiltin(t *testing.T) {
	e := NewDSLEngine()
	n := e.LoadExpressionRules([]ExpressionRule{
		{ID: "r1", Name: "nginx", Category: "WebServer", Expression: `header ~= "nginx"`},
		{ID: "r2", Name: "broken", Expression: `header ~= "unclosed`},
		{ID: "r3", Name: "   ", Expression: `body = "x"`},
		{ID: "r4", Name: "no-expr", Expression: "  "},
	})
	if n != 1 || e.RulesCount() != 1 {
		t.Fatalf("应只装入 1 条，loaded=%d count=%d", n, e.RulesCount())
	}
	if !e.HasRule("nginx") || e.HasRule("broken") || e.HasRule("no-expr") {
		t.Fatalf("HasRule 与装入结果不一致: nginx=%v broken=%v no-expr=%v",
			e.HasRule("nginx"), e.HasRule("broken"), e.HasRule("no-expr"))
	}

	matches := e.AnalyzeResponse(&HTTPResponse{
		StatusCode: 200,
		Headers:    map[string]string{"Server": "nginx/1.24.0"},
		Body:       "<html><body>ok</body></html>",
		URL:        "https://a.example.com/",
	})
	if len(matches) != 1 || matches[0].RuleName != "nginx" || matches[0].Technology != "nginx" {
		t.Fatalf("命中不符: %+v", matches)
	}
	// 置信度口径与内置规则一致（builtin 且带分类 → 95）
	if matches[0].Confidence != 95 {
		t.Fatalf("Confidence = %d, want 95", matches[0].Confidence)
	}
	if got := e.AnalyzeResponse(&HTTPResponse{StatusCode: 200, Headers: map[string]string{"Server": "openresty"}}); len(got) != 0 {
		t.Fatalf("Server: openresty 不应命中 nginx 规则，实际 %+v", got)
	}

	// 同名覆盖：再装一条同名规则，替换而不叠加
	if n := e.LoadExpressionRules([]ExpressionRule{
		{ID: "r1b", Name: "nginx", Expression: `server = "nginx"`},
	}); n != 1 || e.RulesCount() != 1 {
		t.Fatalf("同名规则应覆盖，loaded=%d count=%d", n, e.RulesCount())
	}
	if got := e.AnalyzeResponse(&HTTPResponse{StatusCode: 200, Headers: map[string]string{"Server": "apache"}}); len(got) != 0 {
		t.Fatalf("替换后的规则不应命中 apache，实际 %+v", got)
	}
}
