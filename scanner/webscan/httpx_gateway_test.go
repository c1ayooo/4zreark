package webscan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// gwErrBody / gwPage 网关形态假源站的两种响应：根路径的网关错误页与
// /status 的真实状态页。
var (
	gwErrBody = "<html><head><title>502 Bad Gateway</title></head><body>gateway</body></html>"
	gwPage    = "<html><head><title>Status Page</title></head><body>" + strings.Repeat("s", 300) + "</body></html>"
)

// gatewayServer 根路径回网关错误页（可指定空体 418/421），/status 回真实页。
func gatewayServer(t *testing.T, rootStatus int, rootBody string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(gwPage))
			return
		}
		w.WriteHeader(rootStatus)
		_, _ = w.Write([]byte(rootBody))
	}))
}

// TestProbeDropsGatewayRejectEmptyBody 网关拒收（418/421）+ 空体：丢弃不入库。
func TestProbeDropsGatewayRejectEmptyBody(t *testing.T) {
	for _, code := range []int{http.StatusTeapot, http.StatusMisdirectedRequest} {
		srv := gatewayServer(t, code, "")
		defer srv.Close()
		h := NewHttpxScanner(2)
		if r := h.Probe(context.Background(), srv.Listener.Addr().String()); r != nil {
			t.Fatalf("status=%d 空体应返回 nil 丢弃，实际 %+v", code, r)
		}
	}
}

// TestProbeAdmitsGatewayRejectWithBody 网关拒收但带正文：照常放行。
func TestProbeAdmitsGatewayRejectWithBody(t *testing.T) {
	srv := gatewayServer(t, http.StatusTeapot, gwErrBody)
	defer srv.Close()
	h := NewHttpxScanner(2)
	r := h.Probe(context.Background(), srv.Listener.Addr().String())
	if r == nil || r.StatusCode != http.StatusTeapot {
		t.Fatalf("带正文的 418 应放行，实际 %+v", r)
	}
}

// TestProbeGatewayFallbackMergesFallbackPage 网关端口根路径 ≥400：按固定
// 路径回退探测一次，命中 /status 后用其响应替换站点画像。
func TestProbeGatewayFallbackMergesFallbackPage(t *testing.T) {
	// 固定一个网关特征端口，让完整 Probe 路径走到端口判定。
	srv := gatewayServer(t, http.StatusBadGateway, gwErrBody)
	srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:8848") // 8848 在自建网关端口词表内
	if err != nil {
		t.Skipf("网关端口 8848 被占用，跳过完整链路用例: %v", err)
	}
	s2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "TestGW/1")
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(gwPage))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(gwErrBody))
	}))
	s2.Listener = ln
	s2.Start()
	defer s2.Close()

	h := NewHttpxScanner(2)
	r := h.Probe(context.Background(), "127.0.0.1:8848")
	if r == nil {
		t.Fatal("根路径 502 + 回退命中不应返回 nil")
	}
	if r.StatusCode != http.StatusOK || r.Title != "Status Page" {
		t.Fatalf("回退命中后应替换为 /status 的响应: status=%d title=%q", r.StatusCode, r.Title)
	}
	if !strings.Contains(r.URL, "8848") || strings.HasSuffix(r.URL, "/status") {
		t.Fatalf("站点 URL 应保持 origin，不含回退路径: %q", r.URL)
	}
}

// TestProbeNoFallbackOnNonGatewayPort 非网关端口根路径报错不回退，保留原响应。
func TestProbeNoFallbackOnNonGatewayPort(t *testing.T) {
	srv := gatewayServer(t, http.StatusBadGateway, gwErrBody)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	if IsGatewayPort(port) {
		t.Skipf("动态端口 %d 恰好落在网关词表内", port)
	}
	h := NewHttpxScanner(2)
	r := h.Probe(context.Background(), srv.Listener.Addr().String())
	if r == nil || r.StatusCode != http.StatusBadGateway || r.Title != "502 Bad Gateway" {
		t.Fatalf("非网关端口不应回退，应保留根路径原响应: %+v", r)
	}
}

// TestProbeGatewayFallbackAllMiss 回退路径全部未命中时保留根路径原响应，
// 不引入新的丢弃。
func TestProbeGatewayFallbackAllMiss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(gwErrBody)) // 所有路径都是 502
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	h := NewHttpxScanner(2)
	// 直接打回退核心（动态端口不满足网关词表，完整链路走不到）。
	result := &HttpxResult{URL: fmt.Sprintf("http://127.0.0.1:%d", port), StatusCode: http.StatusBadGateway, Title: "502 Bad Gateway"}
	h.probeGatewayPaths(context.Background(), fmt.Sprintf("http://127.0.0.1:%d", port), result)
	if result.StatusCode != http.StatusBadGateway || result.Title != "502 Bad Gateway" {
		t.Fatalf("回退全部未命中应保留原响应: %+v", result)
	}
}

// TestSplitGatewayTarget 目标拆解：显式端口 / scheme 默认端口 / 裸域名 / 非法输入。
func TestSplitGatewayTarget(t *testing.T) {
	cases := []struct {
		in        string
		origin    string
		port      int
		isGateway bool
	}{
		{"127.0.0.1:8848", "http://127.0.0.1:8848", 8848, true},
		{"https://gw.example.com:8443", "https://gw.example.com:8443", 8443, true},
		{"https://gw.example.com", "https://gw.example.com", 443, true},
		{"http://gw.example.com", "http://gw.example.com", 80, true},
		{"gw.example.com", "http://gw.example.com", 80, true},
		{"ftp://legacy.example.com", "", 0, false},
		{"", "", 0, false},
	}
	for _, c := range cases {
		origin, port := SplitGatewayTarget(c.in)
		if origin != c.origin || port != c.port || IsGatewayPort(port) != c.isGateway {
			t.Errorf("SplitGatewayTarget(%q) = (%q, %d), 期望 (%q, %d, gateway=%v)",
				c.in, origin, port, c.origin, c.port, c.isGateway)
		}
	}
}

// TestIsGatewayPort 网关端口词表的代表性判定。
func TestIsGatewayPort(t *testing.T) {
	for _, p := range []int{80, 443, 8080, 8443, 8848, 7001, 9443, 6443} {
		if !IsGatewayPort(p) {
			t.Errorf("IsGatewayPort(%d) = false, 应为 true", p)
		}
	}
	for _, p := range []int{22, 3306, 6379, 12345} {
		if IsGatewayPort(p) {
			t.Errorf("IsGatewayPort(%d) = true, 应为 false", p)
		}
	}
}
