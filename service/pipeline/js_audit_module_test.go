package pipeline

import (
	"testing"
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

// TestJSAuditFetchesAndScans 已随引擎切换移除：file 协议 keys 模板（审计的
// 执行载体）在进程内 neutron 引擎中不受支持，模块自任务执行器起不再装配，
// 端到端链路无法打通。纯函数测试（上方）保留；引擎具备 file 能力后恢复。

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
