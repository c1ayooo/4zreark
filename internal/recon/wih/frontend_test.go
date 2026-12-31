package wih

import "testing"

func TestParseOpenAPIDoc(t *testing.T) {
	body := []byte(`{
		"swagger": "2.0",
		"basePath": "/api",
		"paths": {
			"/user/profile": {"get": {}},
			"/order/list/": {},
			"/static/logo.png": {},
			"/": {}
		}
	}`)
	got := ParseOpenAPIDoc(body)
	if len(got) != 2 {
		t.Fatalf("want 2 paths, got %d: %+v", len(got), got)
	}
	byPath := map[string]string{}
	for _, c := range got {
		byPath[c.Path] = c.Source
	}
	if byPath["/api/order/list"] != "swagger" || byPath["/api/user/profile"] != "swagger" {
		t.Fatalf("unexpected swagger paths: %+v", got)
	}
	if len(ParseOpenAPIDoc([]byte(`{"paths":{"/a":{}}}`))) != 0 {
		t.Fatalf("document without swagger/openapi version must be rejected")
	}
	if len(ParseOpenAPIDoc([]byte(`not json`))) != 0 {
		t.Fatalf("non-json must yield no candidates")
	}
}

func TestExtractSPARoutesAndEnvHosts(t *testing.T) {
	body := `
const routes = [
  { path: "/order/list", component: OrderList },
  { path: '/settings', children: [] },
  { to: "/login" },
  { redirect: "/dashboard" },
  { path: "/logo.png" },
  { path: "relative/path" }
];
const cfg = { api: "https://test-api.example.com/order", api2: "https://api-uat.example.com:8443/v1",
  other: "https://contest.example.com", prod: "https://api.example.com" };
`
	got := ExtractSPARoutes("https://app.example.com/static/app.js", body)
	paths := map[string]bool{}
	for _, c := range got {
		paths[c.Path] = true
		if c.Source != "spa_route" {
			t.Fatalf("unexpected source: %+v", c)
		}
	}
	for _, want := range []string{"/order/list", "/settings", "/login", "/dashboard"} {
		if !paths[want] {
			t.Fatalf("missing route %s in %+v", want, got)
		}
	}
	if paths["/logo.png"] || paths["/relative/path"] {
		t.Fatalf("static/relative route must be dropped: %+v", got)
	}

	hosts := ExtractEnvHosts("https://app.example.com/", body)
	if len(hosts) != 2 {
		t.Fatalf("want 2 env hosts, got %d: %+v", len(hosts), hosts)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[h] = true
	}
	if !seen["https://test-api.example.com"] || !seen["https://api-uat.example.com:8443"] {
		t.Fatalf("unexpected env hosts: %+v", hosts)
	}
}

func TestAPIDocProbeCandidates(t *testing.T) {
	cands := APIDocProbeCandidates()
	if len(cands) != len(APIDocProbePaths) || len(cands) == 0 {
		t.Fatalf("unexpected candidates: %d", len(cands))
	}
	for _, c := range cands {
		if c.Source != "apidoc_probe" {
			t.Fatalf("unexpected source: %+v", c)
		}
	}
}
