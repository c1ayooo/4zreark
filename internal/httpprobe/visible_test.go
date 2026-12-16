package httpprobe

import (
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/useragent"
)

// DoRequestVisible（误报修复 P3.1）：跟随重定向 + 站点 UA 会话；
// DoRequest 原行为不变：不跟随、Go 默认 UA。两组断言并排放，防回归。
func TestDoRequestVisibleFollowsRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("final page"))
	})
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := DoRequestVisible(context.Background(), Request{URL: srv.URL + "/start", TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("探测失败: %v", err)
	}
	if res.StatusCode != 200 || res.RespBody != "final page" {
		t.Fatalf("应跟随跳转拿到最终页: %d %q", res.StatusCode, res.RespBody)
	}
	if !strings.Contains(res.FinalURL, "/final") {
		t.Fatalf("FinalURL 应指向最终地址: %q", res.FinalURL)
	}

	// 对照组：DoRequest 保持不跟随
	old, err := DoRequest(context.Background(), Request{URL: srv.URL + "/start", TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("DoRequest 失败: %v", err)
	}
	if old.StatusCode != http.StatusFound {
		t.Fatalf("DoRequest 不应跟随跳转: %d", old.StatusCode)
	}
	if strings.Contains(old.FinalURL, "/final") {
		t.Fatalf("DoRequest FinalURL 不应指向跳转后地址: %q", old.FinalURL)
	}
}

func TestDoRequestVisibleUsesSiteSession(t *testing.T) {
	var mu = make(chan string, 8) // 记录每次请求的 UA
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case mu <- r.UserAgent():
		default:
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := DoRequestVisible(context.Background(), Request{URL: srv.URL, TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("探测失败: %v", err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("状态码 = %d", res.StatusCode)
	}
	ua := <-mu
	if strings.HasPrefix(ua, "Go-http-client") {
		t.Fatalf("巡检不应暴露 Go 默认 UA: %q", ua)
	}
	known := false
	for _, d := range useragent.Desktop {
		if ua == d {
			known = true
		}
	}
	if !known {
		t.Fatalf("UA 应来自桌面池: %q", ua)
	}
	// 同站第二次请求 UA 一致（ForSite 固定盐派生）
	if _, err := DoRequestVisible(context.Background(), Request{URL: srv.URL, TimeoutSeconds: 5}); err != nil {
		t.Fatalf("第二次探测失败: %v", err)
	}
	if ua2 := <-mu; ua2 != ua {
		t.Fatalf("同站 UA 应一致: %q vs %q", ua, ua2)
	}

	// 对照组：DoRequest 保持 Go 默认 UA
	if _, err := DoRequest(context.Background(), Request{URL: srv.URL, TimeoutSeconds: 5}); err != nil {
		t.Fatalf("DoRequest 失败: %v", err)
	}
	if defaultUA := <-mu; !strings.HasPrefix(defaultUA, "Go-http-client") {
		t.Fatalf("DoRequest 应保持 Go 默认 UA: %q", defaultUA)
	}
}

// 站点会话显式声明 Accept-Encoding 后 Transport 不再自动解压：gzip 正文必须
// 在这里手动解包，否则归一化与 hash 全部失真。
func TestDoRequestVisibleDecodesGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte("hello visible"))
		_ = zw.Close()
	}))
	defer srv.Close()

	res, err := DoRequestVisible(context.Background(), Request{URL: srv.URL, TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("探测失败: %v", err)
	}
	if res.RespBody != "hello visible" {
		t.Fatalf("gzip 正文应解包: %q", res.RespBody)
	}
}
