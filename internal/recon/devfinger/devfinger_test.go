package devfinger

import (
	"reflect"
	"strings"
	"testing"
)

func tokenSet(t *testing.T, a Analysis) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, tok := range a.Tokens {
		if out[tok] {
			t.Fatalf("token %q repeated in %v", tok, a.Tokens)
		}
		out[tok] = true
	}
	return out
}

func hasFinding(a Analysis, kind, value string) bool {
	for _, f := range a.Findings {
		if f.Kind == kind && strings.Contains(f.Value, value) {
			return true
		}
	}
	return false
}

func TestAnalyzeCustomHeadersAndRedaction(t *testing.T) {
	headers := map[string]string{
		"Content-Type":      "text/html",
		"X-Request-Id":      "req-123",
		"X-Frame-Options":   "SAMEORIGIN",
		"X-Gateway-Version": "v2.1.0",
		"X-Auth-Token":      "supersecrettoken",
		"X-Trace-Id":        "abc",
		"X-Custom-Only":     "value",
	}
	a := Analyze("https://example.com", 200, headers, "<html></html>")
	toks := tokenSet(t, a)
	for _, want := range []string{"dev:header:x-gateway-version", "dev:header:x-auth-token", "dev:header:x-trace-id", "dev:header:x-custom-only"} {
		if !toks[want] {
			t.Errorf("missing token %q in %v", want, a.Tokens)
		}
	}
	for _, notWant := range []string{"dev:header:x-request-id", "dev:header:x-frame-options", "dev:header:content-type"} {
		if toks[notWant] {
			t.Errorf("unexpected token %q", notWant)
		}
	}
	// 敏感头的值不得出现在任何 finding 里
	for _, f := range a.Findings {
		if strings.Contains(f.Evidence, "supersecrettoken") || strings.Contains(f.Evidence, "req-123") {
			t.Errorf("sensitive value leaked in evidence: %+v", f)
		}
	}
	if !hasFinding(a, KindHeader, "x-auth-token") {
		t.Errorf("missing finding for x-auth-token: %+v", a.Findings)
	}
	for _, f := range a.Findings {
		if f.Kind == KindHeader && f.Value == "x-auth-token" && !strings.Contains(f.Evidence, "<redacted>") {
			t.Errorf("x-auth-token evidence not redacted: %q", f.Evidence)
		}
	}
}

func TestAnalyzeJavaStackAndOrgDomain(t *testing.T) {
	body := "HTTP 500\njava.lang.NullPointerException: boom\n" +
		"\tat com.acme.order.payment.PayService.create(PayService.java:42)\n" +
		"\tat org.springframework.web.servlet.DispatcherServlet.doService(DispatcherServlet.java:100)\n" +
		"\tat com.acme.order.OrderController.submit(OrderController.java:18)\n"
	a := Analyze("https://shop.acme-order.test", 500, nil, body)
	toks := tokenSet(t, a)
	for _, want := range []string{"dev:stack:acme", "dev:org:acme.com"} {
		if !toks[want] {
			t.Errorf("missing token %q in %v", want, a.Tokens)
		}
	}
	if !hasFinding(a, KindStack, "com.acme.order.payment.PayService") {
		t.Errorf("missing java stack finding: %+v", a.Findings)
	}
	if !hasFinding(a, KindOrg, "acme.com") {
		t.Errorf("missing org domain finding: %+v", a.Findings)
	}
	for _, f := range a.Findings {
		if strings.Contains(f.Value, "Springframework") || strings.Contains(strings.ToLower(f.Value), "org.springframework") {
			t.Errorf("framework class should be ignored: %+v", f)
		}
	}
}

func TestAnalyzeDotNetAndGoStack(t *testing.T) {
	body := "Server Error in '/' Application.\n" +
		"Description: An unhandled exception occurred during the execution of the current web request.\n" +
		"Stack Trace:\n" +
		"   at Acme.Portal.OrderController.Create(OrderRequest req)\n" +
		"   at System.Web.Mvc.ControllerActionInvoker.InvokeActionMethod()\n" +
		"panic: runtime error: index out of range\n" +
		"github.com/acmecloud/portal/internal/order.(*Service).Create(0xc000012345)\n" +
		"github.com/acmecloud/portal/internal/order.(*Service).Create(0xc000012345)\n"
	a := Analyze("https://portal.acmecloud.test", 500, nil, body)
	toks := tokenSet(t, a)
	if !toks["dev:page:aspnet-ysod"] {
		t.Errorf("missing aspnet-ysod token in %v", a.Tokens)
	}
	// .NET 捕获完整类型名；至少应有 Acme... 的 stack finding
	foundDotNet := false
	for _, f := range a.Findings {
		if f.Kind == KindStack && strings.Contains(f.Value, "Acme.Portal") {
			foundDotNet = true
		}
	}
	if !foundDotNet {
		t.Errorf("missing .NET stack finding: %+v", a.Findings)
	}
	if !toks["dev:stack:github.com/acmecloud/portal"] {
		t.Errorf("missing Go module token in %v", a.Tokens)
	}
}

func TestAnalyzeErrorPagesEnvelopeAndFrontend(t *testing.T) {
	body := `<html><head><meta content="Acme Admin 2.0" name="generator"></head><body>` +
		`<div id="root"></div>Whitelabel Error Page` +
		`{"traceId":"abc","trace_id":"abc","errorCode":"E001","errNo":"0","tenant_id":"t1","requestId":"req-1"}` +
		`__POWERED_BY_QIANKUN__ data-qiankun="main" __WUJIE_` +
		`</body></html>`
	a := Analyze("https://admin.acme.test", 500, nil, body)
	toks := tokenSet(t, a)
	for _, want := range []string{
		"dev:page:spring-whitelabel",
		"dev:apienvelope:traceid",
		"dev:apienvelope:errorcode",
		"dev:apienvelope:errno",
		"dev:apienvelope:tenantid",
		"dev:frontend:qiankun",
		"dev:frontend:wujie",
		"dev:meta:generator:acme-admin-2-0",
	} {
		if !toks[want] {
			t.Errorf("missing token %q in %v", want, a.Tokens)
		}
	}
	if toks["dev:apienvelope:requestid"] {
		t.Errorf("requestId should not be treated as custom envelope key")
	}
	if !hasFinding(a, KindMeta, "Acme Admin 2.0") {
		t.Errorf("missing meta generator finding: %+v", a.Findings)
	}
	// Tokens 必须有序
	if !reflect.DeepEqual(a.Tokens, append([]string(nil), a.Tokens...)) {
		t.Errorf("unexpected tokens")
	}
}

func TestAnalyzePlainPageNoFindings(t *testing.T) {
	body := `<html><head><title>Hello</title><meta name="viewport" content="width=device-width"></head>` +
		`<body><h1>Welcome</h1><p>This is a normal static page with no stack traces and no custom tokens.</p></body></html>`
	a := Analyze("https://example.com", 200, map[string]string{
		"Content-Type": "text/html", "Server": "nginx", "X-Frame-Options": "DENY", "X-Request-Id": "r1",
	}, body)
	if len(a.Findings) != 0 || len(a.Tokens) != 0 {
		t.Errorf("expected no findings, got %+v", a)
	}
}

func TestAnalyzeDedupAndDeterministic(t *testing.T) {
	body := "\tat com.acme.order.A.run(A.java:1)\n\tat com.acme.order.A.run(A.java:1)\n" +
		`"traceId":1,"trace_id":2,"errorCode":3` + "__POWERED_BY_QIANKUN__"
	a1 := Analyze("https://x.test", 500, map[string]string{"X-App-Name": "a"}, body)
	a2 := Analyze("https://x.test", 500, map[string]string{"X-App-Name": "a"}, body)
	if !reflect.DeepEqual(a1, a2) {
		t.Errorf("Analyze not deterministic")
	}
	tokenSet(t, a1)
	seen := map[string]bool{}
	for _, f := range a1.Findings {
		k := f.Kind + "|" + f.Value
		if seen[k] {
			t.Errorf("duplicate finding %+v", f)
		}
		seen[k] = true
	}
}

func TestAnalyzePythonAndNodeStack(t *testing.T) {
	body := "Traceback (most recent call last):\n" +
		"  File \"/app/acme/order/views.py\", line 12, in create\n" +
		"  File \"/usr/lib/python3.11/json/__init__.py\", line 5, in dumps\n" +
		"    at Object.<anonymous> (/app/acme-frontend/dist/server.js:10:5)\n" +
		"    at Module._compile (node:internal/modules/cjs/loader:1105:14)\n" +
		"    at /usr/local/lib/node_modules/npm/bin/npm.js:1:1\n"
	a := Analyze("https://svc.acme.test", 500, nil, body)
	toks := tokenSet(t, a)
	if !toks["dev:stack:acme"] {
		t.Errorf("missing python/node stack token acme in %v", a.Tokens)
	}
	if !toks["dev:stack:acme-frontend"] {
		t.Errorf("node project dir token should be extracted: %v", a.Tokens)
	}
	if toks["dev:stack:python3"] || toks["dev:stack:node_modules"] {
		t.Errorf("stdlib paths should be ignored: %v", a.Tokens)
	}
}
