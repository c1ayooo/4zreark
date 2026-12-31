package wih

import (
	"strings"
	"testing"
)

func candidatePathSet(cands []EndpointCandidate) map[string]EndpointCandidate {
	out := make(map[string]EndpointCandidate, len(cands))
	for _, c := range cands {
		out[c.Path] = c
	}
	return out
}

func TestDeriveSemanticCandidates(t *testing.T) {
	base := []EndpointCandidate{
		{Path: "/api/v1/order", Source: "js"},
		{Path: "/api/v1/user/order/123", Source: "js"},
		{Path: "/api/v1/order/list", Source: "js"},
		{Path: "/static/app.js", Source: "js"},
		{Path: "/api/v1/user/{id}", Source: "swagger"},
	}
	derived := DeriveSemanticCandidates(base)
	if len(derived) == 0 {
		t.Fatalf("应从实体路径推导出动作候选")
	}
	if len(derived) > MaxSemanticDerivedPerSite {
		t.Fatalf("推导候选 %d 超过上限 %d", len(derived), MaxSemanticDerivedPerSite)
	}
	got := candidatePathSet(derived)
	known := candidatePathSet(base)
	// 实体动作扩展
	for _, want := range []string{"/api/v1/order/detail", "/api/v1/order/create", "/api/v1/order/update", "/api/v1/order/delete", "/api/v1/order/export", "/api/v1/order/import", "/api/v1/order/cancel"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("缺少语义推导路径 %s", want)
		}
		if c := got[want]; c.Source != "semantic_verb" || c.Raw != "/api/v1/order" {
			t.Fatalf("%s 的来源/原文不对: %+v", want, c)
		}
	}
	// 数字尾段的 ±1 邻居与动作基准
	for _, want := range []string{"/api/v1/user/order/124", "/api/v1/user/order/122", "/api/v1/user/order/list", "/api/v1/user/order/detail"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("缺少 ID/动作 sibling 路径 %s", want)
		}
	}
	if c := got["/api/v1/user/order/124"]; c.Source != "semantic_sibling" {
		t.Fatalf("数字邻居来源应为 semantic_sibling: %+v", c)
	}
	// 已有路径不重复产出；静态资源与模板参数不推导
	if _, dup := got["/api/v1/order/list"]; dup {
		t.Fatalf("已有基础路径不应再次推导")
	}
	for p := range got {
		if _, dup := known[p]; dup {
			t.Fatalf("推导结果与基础候选重复: %s", p)
		}
		if strings.HasPrefix(p, "/static/app.js") || strings.Contains(p, "{") {
			t.Fatalf("不应从静态资源/模板参数推导: %s", p)
		}
	}
}

func TestDeriveSemanticCandidatesDeduplicates(t *testing.T) {
	base := []EndpointCandidate{
		{Path: "/api/order", Source: "js"},
		{Path: "/api/order/", Source: "spa_route"},
	}
	derived := DeriveSemanticCandidates(base)
	seen := make(map[string]struct{}, len(derived))
	for _, c := range derived {
		if _, dup := seen[c.Path]; dup {
			t.Fatalf("推导候选重复: %s", c.Path)
		}
		seen[c.Path] = struct{}{}
	}
}

func TestDeriveSemanticCandidatesEmpty(t *testing.T) {
	if got := DeriveSemanticCandidates(nil); len(got) != 0 {
		t.Fatalf("空输入不应有推导: %v", got)
	}
}

func TestErrorEchoSiblingsNumeric(t *testing.T) {
	body := `<html><pre>Cannot GET /api/v1/user/order/123</pre></html>`
	got := ErrorEchoSiblings("https://target.example.com/api/v1/user/order/123?x=1", 404, body)
	paths := candidatePathSet(got)
	for _, want := range []string{"/api/v1/user/order/124", "/api/v1/user/order/122", "/api/v1/user/order/list", "/api/v1/user/order/detail"} {
		c, ok := paths[want]
		if !ok {
			t.Fatalf("报错回显应推导出 %s，实际 %v", want, paths)
		}
		if c.Source != "error_sibling" {
			t.Fatalf("%s 来源应为 error_sibling: %+v", want, c)
		}
	}
}

func TestErrorEchoSiblingsEntity(t *testing.T) {
	got := ErrorEchoSiblings("https://target.example.com/api/v1/order", 500, "no route /api/v1/order matched")
	paths := candidatePathSet(got)
	for _, want := range []string{"/api/v1/order/list", "/api/v1/order/detail"} {
		if _, ok := paths[want]; !ok {
			t.Fatalf("实体报错回显应推导出 %s，实际 %v", want, paths)
		}
	}
}

func TestErrorEchoSiblingsJSONEscaped(t *testing.T) {
	body := `{"code":404,"message":"no handler","path":"\/api\/v1\/order\/42"}`
	got := ErrorEchoSiblings("https://target.example.com/api/v1/order/42", 404, body)
	if len(got) == 0 {
		t.Fatalf("JSON 转义斜杠的路径回显也应被识别")
	}
}

func TestErrorEchoSiblingsRequiresEchoAndErrorStatus(t *testing.T) {
	if got := ErrorEchoSiblings("https://x.example.com/api/order/1", 404, "page not found"); len(got) != 0 {
		t.Fatalf("正文未回显路径时不应推导: %v", got)
	}
	if got := ErrorEchoSiblings("https://x.example.com/api/order/1", 200, "path /api/order/1 ok"); len(got) != 0 {
		t.Fatalf("只有 4xx/5xx 才推导: %v", got)
	}
	if got := ErrorEchoSiblings("https://x.example.com/", 404, "Cannot GET /"); len(got) != 0 {
		t.Fatalf("根路径不应推导: %v", got)
	}
}
