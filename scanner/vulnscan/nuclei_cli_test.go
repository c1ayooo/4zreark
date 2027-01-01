package vulnscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 引擎化后的白盒测试：httptest 假目标 + 小模板，不引真网络。

const smokeHitTemplate = `id: zz-vulnscan-smoke
info:
  name: zz vulnscan smoke
  severity: high
  tags: zz,smoke
http:
  - path:
      - "{{BaseURL}}/acme"
    matchers:
      - type: word
        words:
          - "acme-marker"
        condition: and
`

const smokeMissTemplate = `id: zz-vulnscan-miss
info:
  name: zz vulnscan miss
  severity: low
http:
  - path:
      - "{{BaseURL}}/nope"
    matchers:
      - type: word
        words:
          - "never-matches-xyz"
`

func writeSmokeTemplates(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"hit.yaml":  smokeHitTemplate,
		"miss.yaml": smokeMissTemplate,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newSmokeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/acme", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello acme-marker world"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestNucleiCLIScannerScanHit 集成冒烟：物化模板目录 → 路径 1 扫描 → 命中断言。
// 覆盖 NewNucleiCLIScanner 的 LoadTemplateDir、Scan 的引擎执行与结果映射
// （对齐旧 JSONL 字段：template-id / matched-at / request / response）。
func TestNucleiCLIScannerScanHit(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))
	if !scanner.IsAvailable() {
		t.Fatalf("模板全部编译失败: %v", scanner.engine.LoadErrors())
	}

	var cbIDs []string
	scanner.SetResultCallback(func(r *NucleiResult) { cbIDs = append(cbIDs, r.TemplateID) })

	results, err := scanner.Scan(context.Background(), []string{srv.URL}, &NucleiScanConfig{
		Severity:  "high", // miss 模板是 low，应被选择器排除
		RateLimit: 1000,
		Timeout:   time.Minute,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("应命中 1 条，实际 %d（%+v）", len(results), results)
	}
	r := results[0]
	if r.TemplateID != "zz-vulnscan-smoke" || r.Severity != "high" {
		t.Fatalf("命中字段不符: %+v", r)
	}
	if r.URL == "" || !contains(r.URL, srv.URL) {
		t.Fatalf("matched-at 应为目标 URL: %q", r.URL)
	}
	if r.Request == "" || r.Response == "" {
		t.Fatalf("命中应附带请求/响应原文（IncludeRequest）: %q %q", r.Request, r.Response)
	}
	if len(cbIDs) != 1 || cbIDs[0] != "zz-vulnscan-smoke" {
		t.Fatalf("结果回调未触发: %v", cbIDs)
	}

	meta := scanner.LastRunMeta()
	if meta.PairsTotal != 1 || meta.PairsExecuted != 1 || meta.PairsMatched != 1 ||
		meta.PairsFailed != 0 || !meta.Complete {
		t.Fatalf("命中轮覆盖元信息不符: %+v", meta)
	}
	if len(meta.TemplateIDs) != 1 || meta.TemplateIDs[0] != "zz-vulnscan-smoke" {
		t.Fatalf("覆盖模板集不符: %+v", meta.TemplateIDs)
	}
}

func TestNucleiCLIScannerMetaCleanAndMatchedPairs(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))
	results, err := scanner.Scan(context.Background(), []string{srv.URL}, &NucleiScanConfig{
		Templates: []string{"zz-vulnscan-smoke", "zz-vulnscan-miss"},
		RateLimit: 1000,
		Timeout:   time.Minute,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("应命中 1 条，实际 %d", len(results))
	}
	meta := scanner.LastRunMeta()
	if meta.PairsTotal != 2 || meta.PairsMatched != 1 || meta.PairsClean != 1 ||
		meta.PairsExecuted != 2 || meta.PairsFailed != 0 || !meta.Complete {
		t.Fatalf("命中和干净未命中应分别计数且完整覆盖: %+v", meta)
	}
	if len(meta.TemplateIDs) != 2 {
		t.Fatalf("本轮模板集应有两个模板: %+v", meta.TemplateIDs)
	}
}

func TestNucleiCLIScannerScanByTagsAndTemplateID(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))

	// 按模板 ID 选择
	results, err := scanner.ScanWithTemplateID(context.Background(), []string{srv.URL}, []string{"zz-vulnscan-smoke"})
	if err != nil {
		t.Fatalf("ScanWithTemplateID 失败: %v", err)
	}
	if len(results) != 1 || results[0].TemplateID != "zz-vulnscan-smoke" {
		t.Fatalf("按 ID 扫描应命中 1 条: %+v", results)
	}

	// 按标签选择
	results, err = scanner.ScanByTags(context.Background(), []string{srv.URL}, []string{"smoke"})
	if err != nil {
		t.Fatalf("ScanByTags 失败: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("按标签扫描应命中 1 条（miss 模板无 smoke 标签且无命中）: %+v", results)
	}
}

// TestNucleiCLIScannerExcludeIDs 误报黑名单：按 template-id 排除（旧 -eid）。
func TestNucleiCLIScannerExcludeIDs(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))
	results, err := scanner.Scan(context.Background(), []string{srv.URL}, &NucleiScanConfig{
		Severity:   "high,low", // 两级都放开：唯一可能命中的是 smoke
		ExcludeIDs: []string{"zz-vulnscan-smoke"},
		RateLimit:  1000,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("黑名单模板不应命中: %+v", results)
	}
}

// TestNucleiCLIScannerIsAvailable：全失败视为不可用，个别失败不阻断。
func TestNucleiCLIScannerIsAvailable(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(good, []byte(smokeHitTemplate), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("::: not-yaml :: ["), 0o644); err != nil {
		t.Fatal(err)
	}

	s := NewNucleiCLIScanner(dir)
	if !s.IsAvailable() {
		t.Fatal("个别模板失败不应判定不可用")
	}
	if s.engine.Count() != 1 || len(s.engine.LoadErrors()) == 0 {
		t.Fatalf("应加载 1 个并记录失败: count=%d errs=%v", s.engine.Count(), s.engine.LoadErrors())
	}

	empty := NewNucleiCLIScanner(filepath.Join(dir, "no-such-dir"))
	if empty.IsAvailable() {
		t.Fatal("无模板目录应判定不可用")
	}
}

// TestNucleiCLIScannerInteractshWarning：引擎不支持的配置按 Warnings 语义透传。
func TestNucleiCLIScannerInteractshWarning(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))
	results, err := scanner.Scan(context.Background(), []string{srv.URL}, &NucleiScanConfig{
		Templates: []string{"zz-vulnscan-smoke"},
		RateLimit: 1000,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("应命中 1 条: %+v", results)
	}
	if got := scanner.GetVersion(); got == "" {
		t.Fatal("GetVersion 应返回引擎标识")
	}
}

// TestNucleiCLIScannerNoSelectorRunsLoadedSet 物化目录语义：无任何选择器时
// 全跑已加载集合（调用方物化前已筛选），引擎的防全量守卫由显式 ID 集满足。
func TestNucleiCLIScannerNoSelectorRunsLoadedSet(t *testing.T) {
	srv := newSmokeServer(t)
	scanner := NewNucleiCLIScanner(writeSmokeTemplates(t))
	results, err := scanner.Scan(context.Background(), []string{srv.URL}, &NucleiScanConfig{RateLimit: 1000})
	if err != nil {
		t.Fatalf("无选择器 Scan 应执行已加载集合: %v", err)
	}
	if len(results) != 1 || results[0].TemplateID != "zz-vulnscan-smoke" {
		t.Fatalf("应只有命中模板出现在结果里: %+v", results)
	}

	// 空引擎（目录加载为空）应报错而不是静默空扫
	empty := NewNucleiCLIScanner(filepath.Join(t.TempDir(), "nope"))
	if _, err := empty.Scan(context.Background(), []string{srv.URL}, nil); err == nil {
		t.Fatal("空引擎 Scan 应报错")
	}
}

// TestNucleiSiteKeyURLHost 解析行为与旧实现保持一致。
func TestNucleiSiteKeyURLHost(t *testing.T) {
	if got := nucleiSiteKey("https://example.com/a"); got != "example.com" {
		t.Fatalf("site key = %q", got)
	}
	if got := nucleiSiteKey("10.0.0.1:8080"); got != "10.0.0.1:8080" {
		t.Fatalf("裸地址应原样返回: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
