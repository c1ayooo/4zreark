package webscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFilterSoft404(t *testing.T) {
	softBody := "<html><head><title>Page Not Found</title></head><body>" + strings.Repeat("x", 400) + "</body></html>"
	realBody := "<html><head><title>Admin Panel</title></head><body>" + strings.Repeat("y", 1200) + "</body></html>"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte(realBody))
			return
		}
		_, _ = w.Write([]byte(softBody))
	}))
	defer srv.Close()

	entries := []SprayEntry{
		{URL: srv.URL + "/nope", Path: "/nope", StatusCode: 200, BodyLength: int64(len(softBody)), Title: "Page Not Found", ContentType: "text/html"},
		{URL: srv.URL + "/admin", Path: "/admin", StatusCode: 200, BodyLength: int64(len(realBody)), Title: "Admin Panel", ContentType: "text/html"},
	}

	got := FilterSoft404(context.Background(), srv.URL, entries, srv.Client())
	if len(got) != 1 || got[0].Path != "/admin" {
		t.Fatalf("软 404 应被过滤，只保留 /admin，实际 %+v", got)
	}

	// 批量入口同样生效
	got = FilterSoft404Entries(context.Background(), entries, srv.Client())
	if len(got) != 1 || got[0].Path != "/admin" {
		t.Fatalf("批量过滤结果不符: %+v", got)
	}
}

func TestFilterSoft404NoBaselineWhenResponsesVary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// 每个路径的标题与长度都不同 -> 不建立软 404 基线
		_, _ = fmt.Fprintf(w, "<html><head><title>%s</title></head><body>%s</body></html>",
			r.URL.Path, strings.Repeat("z", len(r.URL.Path)*37))
	}))
	defer srv.Close()

	entries := []SprayEntry{
		{URL: srv.URL + "/a", Path: "/a", StatusCode: 200, BodyLength: 100, Title: "a", ContentType: "text/html"},
		{URL: srv.URL + "/b", Path: "/b", StatusCode: 200, BodyLength: 200, Title: "b", ContentType: "text/html"},
	}
	got := FilterSoft404(context.Background(), srv.URL, entries, srv.Client())
	if len(got) != len(entries) {
		t.Fatalf("响应不一致时不应过滤: %+v", got)
	}
}

// errBody 网关统一错误页：任意路径 503 同一张页。
var errBody = "<html><head><title>503 Service Temporarily Unavailable</title></head><body>nginx</body></html>"

// TestUniformSoft404ErrorBaseline 错误态统一响应：双随机基线一致且状态码
// 命中 {400,418,421,502,503,504} 时建立错误基线，UniformSoft404 为真——
// 字典爆破/文件探测整站早退。
func TestUniformSoft404ErrorBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(errBody))
	}))
	defer srv.Close()

	if !UniformSoft404(context.Background(), srv.URL, srv.Client()) {
		t.Fatal("任意路径 503 同页应建立错误基线并整站早退")
	}

	// 同形扫描结果按错误基线过滤：状态码/标题/长度同签名的条目剔除。
	entries := []SprayEntry{
		{URL: srv.URL + "/backup.sql", Path: "/backup.sql", StatusCode: 503, BodyLength: int64(len(errBody)), Title: "503 Service Temporarily Unavailable", ContentType: "text/html"},
		{URL: srv.URL + "/other", Path: "/other", StatusCode: 200, BodyLength: 900, Title: "Real Page", ContentType: "text/html"},
	}
	got := FilterSoft404(context.Background(), srv.URL, entries, srv.Client())
	if len(got) != 1 || got[0].Path != "/other" {
		t.Fatalf("同签名的错误条目应被剔除: %+v", got)
	}
}

// TestUniformSoft404ErrorStatusNotInSet 不在错误态集合里的状态码（404 等
// 真实错误）不建立基线—— spray 自身的 valid 判定负责它们。
func TestUniformSoft404ErrorStatusNotInSet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(errBody))
	}))
	defer srv.Close()

	if UniformSoft404(context.Background(), srv.URL, srv.Client()) {
		t.Fatal("404 不在错误态集合，不应建立基线")
	}
}

// TestUniformSoft404ErrorMixedWithSuccess 错误态与成功态混出（网关时好时坏）
// 基线不成立，不早退——宁可漏杀。
func TestUniformSoft404ErrorMixedWithSuccess(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "text/html")
		if n%2 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(errBody))
			return
		}
		_, _ = w.Write([]byte(errBody)) // 200 带同页：状态码不同形
	}))
	defer srv.Close()

	if UniformSoft404(context.Background(), srv.URL, srv.Client()) {
		t.Fatal("状态码在 200/503 间抖动时不应建立基线")
	}
}
