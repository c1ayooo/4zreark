package pipeline

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLooksLikeJS(t *testing.T) {
	cases := []struct {
		url, ct string
		want    bool
	}{
		{"https://a.com/static/app.js", "", true},
		{"https://a.com/main.js?v=1", "", true},
		{"https://a.com/x.mjs", "", true},
		{"https://a.com/api/user", "", false},
		{"https://a.com/index.html", "", false},
		{"https://a.com/any", "application/javascript", true},
		{"https://a.com/any", "text/javascript; charset=utf-8", true},
		{"https://a.com/any", "application/json", false},
	}
	for _, c := range cases {
		if got := looksLikeJS(c.url, c.ct); got != c.want {
			t.Errorf("looksLikeJS(%q,%q)=%v want %v", c.url, c.ct, got, c.want)
		}
	}
}

func TestExtractJSURL(t *testing.T) {
	u, ct := extractJSURL(UrlResult{Output: "https://a.com/app.js", ContentType: "application/javascript"})
	if u != "https://a.com/app.js" || ct != "application/javascript" {
		t.Fatalf("UrlResult 提取失败: %q %q", u, ct)
	}
	u, ct = extractJSURL(AssetHttp{URL: "https://a.com/x.js"})
	if u != "https://a.com/x.js" || ct != "" {
		t.Fatalf("AssetHttp 提取失败: %q %q", u, ct)
	}
	u, _ = extractJSURL("https://a.com/raw.js")
	if u != "https://a.com/raw.js" {
		t.Fatalf("string 提取失败: %q", u)
	}
	u, _ = extractJSURL(12345)
	if u != "" {
		t.Fatalf("未知类型应返回空，得到 %q", u)
	}
}

func TestLooksLikeHTML(t *testing.T) {
	if !looksLikeHTML([]byte("<!DOCTYPE html><html></html>")) {
		t.Error("doctype 应判为 HTML")
	}
	if !looksLikeHTML([]byte("  <html lang=en>")) {
		t.Error("html 标签应判为 HTML")
	}
	if looksLikeHTML([]byte("function a(){return 1}")) {
		t.Error("JS 不应判为 HTML")
	}
}

// TestJSAuditFetchesAndScans 的 nuclei file 模板链路已移除；端到端用例
// 改走进程内检测器，见文件末尾 TestJSAuditFetchesAndDetects。

// collectSink 是最小化的下游模块，只把收到的数据存下来。
type collectSink struct {
	mu      chan struct{}
	input   chan interface{}
	results []interface{}
}

func newCollectSink() *collectSink {
	s := &collectSink{mu: make(chan struct{}, 1), input: make(chan interface{}, 100)}
	s.mu <- struct{}{}
	return s
}

func (s *collectSink) ModuleRun() error {
	for v := range s.input {
		<-s.mu
		s.results = append(s.results, v)
		s.mu <- struct{}{}
	}
	return nil
}
func (s *collectSink) SetInput(ch chan interface{}) { s.input = ch }
func (s *collectSink) GetInput() chan interface{}   { return s.input }
func (s *collectSink) CloseInput()                  { close(s.input) }
func (s *collectSink) GetName() string              { return "CollectSink" }

// jsAuditTestKey 测试用指纹密钥（≥16 字节，满足 HMAC 密钥下限）。
const jsAuditTestKey = "4zreark-js-audit-test-key-0123456789"

// jsAuditTestAK 形态合规的假阿里云 AK（LTAI+16 位，3 类字符、熵达标，
// 能过 credibleStrongSecret 的可信度闸）。
const jsAuditTestAK = "LTAI5tQmZ4kR8vXw2YnB"

func TestJSSecretAnalyzerDetectsAliyunAccessKey(t *testing.T) {
	a := newJSSecretAnalyzerWithKey(jsAuditTestKey)
	if a.detector == nil {
		t.Fatal("检测器未初始化")
	}
	content := []byte("var config={accessKey:'" + jsAuditTestAK + "'};\n")
	hits := a.Analyze("https://target.example.com/app.js", content)
	if len(hits) == 0 {
		t.Fatal("未检出阿里云 AK")
	}
	kindOK := false
	for _, h := range hits {
		if h.Kind == "aliyun_access_key" {
			kindOK = true
		}
		if h.Fingerprint == "" {
			t.Fatal("命中缺指纹，跨任务去重会失效")
		}
	}
	if !kindOK {
		t.Fatalf("期望 aliyun_access_key，得到 %+v", hits)
	}
	// 指纹稳定性：同内容两次分析结果一致（跨任务去重依赖它）。
	again := a.Analyze("https://target.example.com/app.js", content)
	if len(again) != len(hits) || again[0].Fingerprint != hits[0].Fingerprint {
		t.Fatalf("指纹不稳定: %q vs %q", hits[0].Fingerprint, again[0].Fingerprint)
	}
}

func TestJSSecretAnalyzerEmptyKeyYieldsNoDetector(t *testing.T) {
	a := newJSSecretAnalyzerWithKey("  ")
	if a.detector != nil {
		t.Fatal("空密钥不应构造检测器")
	}
	if hits := a.Analyze("x", []byte("LTAI5tQmZ4kR8vXw2YnB")); hits != nil {
		t.Fatal("无检测器应返回 nil")
	}
}

func TestJSSecretChunksLineAlignedWithOverlap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "line-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxx\n", i) // ~38B/行
	}
	chunks := jsSecretChunks([]byte(b.String()), 600)
	if len(chunks) < 2 {
		t.Fatalf("期望多个分片，得到 %d", len(chunks))
	}
	// 行对齐 + 重叠：下一分片的起始行必须落在上一分片内部（多行密钥块
	// 被边界切开时靠重叠覆盖）。
	for k := 1; k < len(chunks); k++ {
		prev := chunks[k-1]
		prevLines := strings.Count(prev.text, "\n")
		if chunks[k].line <= prev.line || chunks[k].line >= prev.line+prevLines {
			t.Fatalf("分片 %d 无重叠：prev.line=%d prevLines=%d line=%d",
				k, prev.line, prevLines, chunks[k].line)
		}
	}
	// 覆盖：首行与末行都要出现在某个分片里。
	if !strings.Contains(chunks[0].text, "line-0000") {
		t.Fatal("首行缺失")
	}
	lastFound := false
	for _, c := range chunks {
		if strings.Contains(c.text, "line-0119") {
			lastFound = true
		}
	}
	if !lastFound {
		t.Fatal("末行缺失")
	}
}

func TestJSSecretChunksLongLineUTF8Safe(t *testing.T) {
	// 3 字节/字 × 5000 = 15000B > max：硬切必须落在 UTF-8 边界，
	// 否则非法片段会被检测器整体跳过。
	line := strings.Repeat("中", 5000)
	chunks := jsSecretChunks([]byte(line), 600)
	joined := ""
	for _, c := range chunks {
		if !utf8.ValidString(c.text) {
			t.Fatal("分片不是合法 UTF-8")
		}
		if c.line != 1 {
			t.Fatalf("单行分片行号应为 1，得到 %d", c.line)
		}
		joined += c.text
	}
	if joined != line {
		t.Fatalf("硬切内容丢失：got %dB want %dB", len(joined), len(line))
	}
}

// TestJSAuditFetchesAndDetects 端到端：httptest 供 JS → 模块下载落盘 →
// 进程内检测 → 下游收到脱敏 VulnResult（替代已移除的 nuclei file 模板链路）。
func TestJSAuditFetchesAndDetects(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "var accessKey='%s';\nfetch('/api/v1/users');\n", jsAuditTestAK)
	}))
	defer ts.Close()

	sink := newCollectSink()
	// 不再手工 go sink.ModuleRun()：ModuleRun 内部会拉起 nextModule（即本 sink），
	// 手工再拉一份就有两个消费者 range 同一通道，模块只等自己那份（nextWg.Wait），
	// 另一份可能卡在「收到值→append」之间，主测试 goroutine 先抢到 sink.mu 读
	// results 就丢事件——CI 4 核负载下实测复现（results=1 假红），本地高速机几乎不触发。
	m := NewJSAuditModule(t.Context(), sink, 1)
	m.analyzer = newJSSecretAnalyzerWithKey(jsAuditTestKey)
	m.SetEmitEndpointCandidates(true)

	in := make(chan interface{}, 4)
	m.SetInput(in)
	jsURL := ts.URL + "/static/app.js"
	in <- UrlResult{Output: jsURL, ContentType: "application/javascript"}
	close(in)
	// ModuleRun 在输入关闭后同步完成检测并等下游收尾；返回即结果已齐。
	if err := m.ModuleRun(); err != nil {
		t.Fatalf("ModuleRun: %v", err)
	}
	<-sink.mu
	results := append([]interface{}(nil), sink.results...)
	sink.mu <- struct{}{}

	found := false
	endpoints := false
	for _, v := range results {
		vr, ok := v.(VulnResult)
		if !ok || vr.Type != "js_secret" {
			if evt, isEvt := v.(JSEndpoints); isEvt {
				if evt.Target == jsURL && len(evt.Endpoints) == 1 && evt.Endpoints[0] == "/api/v1/users" {
					endpoints = true
				}
			}
			continue
		}
		found = true
		if vr.Target != jsURL {
			t.Fatalf("Target = %q, want %q", vr.Target, jsURL)
		}
		if vr.Source != "js-audit" {
			t.Fatalf("Source = %q, want js-audit", vr.Source)
		}
		if strings.Contains(vr.Evidence, jsAuditTestAK) {
			t.Fatal("证据含明文密钥，违反凭据纪律（硬规则 6）")
		}
		if !strings.Contains(vr.Evidence, "type=aliyun_access_key") {
			t.Fatalf("证据缺类型标注: %q", vr.Evidence)
		}
	}
	if !found {
		t.Fatalf("未收到 js_secret 命中，results=%d", len(results))
	}
	if !endpoints {
		t.Fatalf("未收到 JSEndpoints 事件（应含 /api/v1/users），results=%d", len(results))
	}
}

// TestJSAuditSkipsSecretlessFiles 静态内容无密钥时不产出 VulnResult，
// 且非 JS 数据照常透传（下游资产信息不断流）。
func TestJSAuditSkipsSecretlessFiles(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "function add(a,b){return a+b}\n")
	}))
	defer ts.Close()

	sink := newCollectSink()
	// 同 TestJSAuditFetchesAndDetects：sink 由 ModuleRun 内部拉起，不手工再拉一份。
	m := NewJSAuditModule(t.Context(), sink, 1)
	m.analyzer = newJSSecretAnalyzerWithKey(jsAuditTestKey)

	in := make(chan interface{}, 4)
	m.SetInput(in)
	in <- UrlResult{Output: ts.URL + "/static/app.js", ContentType: "application/javascript"}
	passed := UrlResult{Output: ts.URL + "/api/users", ContentType: "text/html"}
	in <- passed
	close(in)
	if err := m.ModuleRun(); err != nil {
		t.Fatalf("ModuleRun: %v", err)
	}
	<-sink.mu
	results := append([]interface{}(nil), sink.results...)
	sink.mu <- struct{}{}

	for _, v := range results {
		if vr, ok := v.(VulnResult); ok && vr.Type == "js_secret" {
			t.Fatalf("无密钥文件不应产出命中: %+v", vr)
		}
	}
	passthrough := false
	for _, v := range results {
		if vr, ok := v.(UrlResult); ok && vr.Output == passed.Output {
			passthrough = true
		}
	}
	if !passthrough {
		t.Fatal("非 JS 数据应透传到下游")
	}
}
