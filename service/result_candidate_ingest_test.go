package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

func TestNormalizeCandidateHost(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://test-api.example.com:8443", "test-api.example.com"},
		{"test-api.example.com", "test-api.example.com"},
		{"  TEST-API.EXAMPLE.COM. ", "test-api.example.com"},
		{"http://staging.example.com/path", "staging.example.com"},
		{"http://10.0.0.5:8080", ""},
		{"http://127.0.0.1", ""},
		{"http://localhost:3000", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeCandidateHost(c.in); got != c.want {
			t.Fatalf("normalizeCandidateHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEnvHostCandidatesFromResults(t *testing.T) {
	results := []*models.ScanResult{
		nil,
		{Source: "wih", Data: map[string]any{"host": "api.example.com"}},
		{Source: jsEnvHostResultSource, Data: map[string]any{"origin": "https://test-api.example.com:8443"}},
		{Source: jsEnvHostResultSource, Data: map[string]any{"host": "TEST-API.EXAMPLE.COM"}}, // 去重
		{Source: jsEnvHostResultSource, Data: map[string]any{"url": "http://10.0.0.5:8080"}},  // IP 丢弃
		{Source: jsEnvHostResultSource, Data: map[string]any{"origin": "http://staging.example.com"}},
	}
	got := envHostCandidatesFromResults(results)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %+v", len(got), got)
	}
	if got[0].Value != "test-api.example.com" || got[0].Source != jsEnvHostResultSource || got[0].Kind != "domain" || got[0].Confidence != jsEnvHostConfidence {
		t.Fatalf("unexpected first candidate: %+v", got[0])
	}
	if got[1].Value != "staging.example.com" {
		t.Fatalf("unexpected second candidate: %+v", got[1])
	}
}

func TestEnvHostCandidatesFromResultsEmpty(t *testing.T) {
	if got := envHostCandidatesFromResults(nil); len(got) != 0 {
		t.Fatalf("expected nil/empty, got %+v", got)
	}
	if got := envHostCandidatesFromResults([]*models.ScanResult{{Source: "wih"}}); len(got) != 0 {
		t.Fatalf("expected empty for non-js_env_host results, got %+v", got)
	}
	// 无数据层/无项目时安全返回 0。
	if n, err := IngestEnvHostCandidatesFromResults(&models.Task{}, []*models.ScanResult{{Source: jsEnvHostResultSource, Data: map[string]any{"host": "test.example.com"}}}); err != nil || n != 0 {
		t.Fatalf("expected no-op without project, got n=%d err=%v", n, err)
	}
}

// 编译期确认候选构造用的是 repo.AssetCandidate 结构（类型变化时提前报错）。
var _ = repo.AssetCandidate{}

func TestAuthHintAdminHostCandidatesFromResults(t *testing.T) {
	results := []*models.ScanResult{
		nil,
		// 非 js_auth_hint 来源忽略
		{Source: jsEnvHostResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "admin.other.com"}},
		// role_field / admin_path 只是结果页线索，不进候选池
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "role_field", "hint_value": "isAdmin"}},
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_path", "hint_value": "/admin/user/list"}},
		// admin_host 线索 → 候选
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "admin.example.com"}},
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "ADMIN.EXAMPLE.COM."}}, // 去重
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "console.example.com:443"}},
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "10.0.0.5"}}, // IP 丢弃
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host"}},                           // 空值丢弃
	}
	got := authHintAdminHostCandidatesFromResults(results)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %+v", len(got), got)
	}
	if got[0].Value != "admin.example.com" || got[0].Kind != "domain" || got[0].Source != jsBEndCandidateSource || got[0].Confidence != jsBEndCandidateConfidence {
		t.Fatalf("unexpected first candidate: %+v", got[0])
	}
	if got[1].Value != "console.example.com" {
		t.Fatalf("unexpected second candidate: %+v", got[1])
	}
}

func TestAuthHintAdminHostCandidatesEmpty(t *testing.T) {
	if got := authHintAdminHostCandidatesFromResults(nil); len(got) != 0 {
		t.Fatalf("expected nil/empty, got %+v", got)
	}
	if n, err := IngestAuthHintCandidatesFromResults(&models.Task{}, []*models.ScanResult{
		{Source: jsAuthHintResultSource, Data: map[string]any{"hint_kind": "admin_host", "hint_value": "admin.example.com"}},
	}); err != nil || n != 0 {
		t.Fatalf("expected no-op without project, got n=%d err=%v", n, err)
	}
}
