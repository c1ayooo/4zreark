package pocengine

// 引擎级端到端测试：httptest 假目标 + 真实 neutron 模板加载/编译/执行。
// 覆盖：命中与证据（请求/响应原文）、非命中、选择器、来源过滤、墙钟内完成。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const engineFixtureYAML = `id: zz-engine-test
info:
  name: zz engine test
  severity: high
  tags: zz,engine
http:
  - path:
      - "{{BaseURL}}/acme"
    matchers:
      - type: word
        words:
          - "acme-marker"
        condition: and
`

const engineMissYAML = `id: zz-engine-miss
info:
  name: zz engine miss
  severity: low
http:
  - path:
      - "{{BaseURL}}/nope"
    matchers:
      - type: word
        words:
          - "never-matches-xyz"
`

func writeEngineFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"hit.yaml":  engineFixtureYAML,
		"miss.yaml": engineMissYAML,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestEngineRunHitAndMiss(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/acme", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello acme-marker world"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	engine := &Engine{}
	if err := engine.LoadTemplateDir(writeEngineFixtures(t), FilterOptions{
		TimeoutSeconds: 5,
		Severity:       []string{"high"}, // miss 模板是 low，应被过滤
	}); err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if engine.Count() != 1 {
		t.Fatalf("severity 过滤后应剩 1 个模板，实际 %d（loadErrors=%v）", engine.Count(), engine.LoadErrors())
	}

	res, err := engine.Run(context.Background(), RunOptions{
		Targets:        []string{srv.URL},
		Templates:      []string{"zz-engine-test"},
		IncludeRequest: true,
		RequestTimeout: 5,
		RateLimit:      1000,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Total != 1 || len(res.Results) != 1 {
		t.Fatalf("应命中 1 条，实际 %d（%+v）", res.Total, res)
	}
	hit := res.Results[0]
	if hit.TemplateID != "zz-engine-test" || hit.Severity != "high" || hit.Type != "http" {
		t.Fatalf("命中字段不符: %+v", hit)
	}
	if hit.Request == "" || !contains(hit.Request, "/acme") || !contains(hit.Request, "GET ") {
		t.Fatalf("请求原文缺失: %q", hit.Request)
	}
	if hit.Response == "" || !contains(hit.Response, "acme-marker") {
		t.Fatalf("响应原文缺失: %q", hit.Response)
	}

	// 无选择器 → 显式报错（防全量扫描回归线）。
	if _, err := engine.Run(context.Background(), RunOptions{Targets: []string{srv.URL}}); err == nil {
		t.Fatal("无选择器应报错")
	}
}

func TestEngineRunNoHit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	engine := &Engine{}
	if err := engine.LoadTemplateDir(writeEngineFixtures(t), FilterOptions{TimeoutSeconds: 5}); err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	res, err := engine.Run(context.Background(), RunOptions{
		Targets:   []string{srv.URL},
		Severity:  []string{"high", "low"},
		RateLimit: 1000,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Total != 0 {
		t.Fatalf("不应命中，实际 %+v", res.Results)
	}
}

func TestEngineSelectorByPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("acme-marker"))
	}))
	defer srv.Close()

	fixtures := writeEngineFixtures(t)
	engine := &Engine{}
	if err := engine.LoadTemplateDir(fixtures, FilterOptions{TimeoutSeconds: 5}); err != nil {
		t.Fatal(err)
	}
	// Templates 给磁盘路径：现场解析编译（绕过 severity 过滤直接选模板）。
	res, err := engine.Run(context.Background(), RunOptions{
		Targets:   []string{srv.URL},
		Templates: []string{filepath.Join(fixtures, "hit.yaml")},
		RateLimit: 1000,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Total != 1 {
		t.Fatalf("路径选择器应命中 1 条，实际 %d", res.Total)
	}

}

func TestEngineRunCoverageCountsAndCompleteFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/acme" {
			_, _ = w.Write([]byte("acme-marker"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	engine := &Engine{}
	if err := engine.LoadTemplateDir(writeEngineFixtures(t), FilterOptions{TimeoutSeconds: 5}); err != nil {
		t.Fatal(err)
	}
	res, err := engine.Run(context.Background(), RunOptions{
		Targets:   []string{srv.URL},
		Templates: []string{"zz-engine-test", "zz-engine-miss"},
		RateLimit: 1000,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.PairsTotal != 2 || res.PairsMatched != 1 || res.PairsClean != 1 ||
		res.PairsExecuted != 2 || res.PairsFailed != 0 {
		t.Fatalf("覆盖计数不符: %+v", res)
	}
	if len(res.TemplateIDs) != 2 {
		t.Fatalf("TemplateIDs 应包含选中模板: %+v", res.TemplateIDs)
	}
	if !res.Complete {
		t.Fatalf("所有配对都成功执行后 Complete 应为 true: %+v", res)
	}
}

func TestEngineRunCanceledIsIncomplete(t *testing.T) {
	engine := &Engine{}
	if err := engine.LoadTemplateDir(writeEngineFixtures(t), FilterOptions{TimeoutSeconds: 5}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := engine.Run(ctx, RunOptions{
		Targets:   []string{"http://127.0.0.1:1"},
		Templates: []string{"zz-engine-test"},
		RateLimit: 1000,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Complete {
		t.Fatalf("上下文取消时 Complete 必须为 false: %+v", res)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
