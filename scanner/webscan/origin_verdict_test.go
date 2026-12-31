package webscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClassifyOrigin(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		scannable bool
		class     Soft404Class
		baseline  bool
	}{
		{name: "native_404可扫", status: http.StatusNotFound, body: "<html><title>404 Not Found</title>not found</html>", scannable: true, class: ClassNative404, baseline: false},
		{name: "软200整站跳过", status: http.StatusOK, body: "<html><title>首页</title>same homepage body for any path</html>", scannable: false, class: ClassSoft200, baseline: true},
		{name: "统一403整站跳过", status: http.StatusForbidden, body: "<html><title>403 Forbidden</title>blocked by waf</html>", scannable: false, class: ClassUniform403, baseline: false},
		{name: "统一401整站跳过", status: http.StatusUnauthorized, body: "<html><title>401</title>login required</html>", scannable: false, class: ClassUniformAuth, baseline: false},
		{name: "统一502整站跳过", status: http.StatusBadGateway, body: "<html><title>502</title>bad gateway</html>", scannable: false, class: ClassUniformError, baseline: true},
		{name: "统一301整站跳过", status: http.StatusMovedPermanently, body: "<html><title>redirect</title>go away</html>", scannable: false, class: ClassSoftRedirect, baseline: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// 正文里故意带上路径，验证判定只看标题/状态/长度而不被路径差异干扰
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, "%s<!-- %s -->", tc.body, r.URL.Path)
			}))
			defer srv.Close()
			v := ClassifyOrigin(context.Background(), srv.URL, srv.Client())
			if v.Class != tc.class {
				t.Fatalf("class=%s reason=%s, want %s", v.Class, v.Reason, tc.class)
			}
			if v.Scannable != tc.scannable {
				t.Fatalf("scannable=%v reason=%s, want %v", v.Scannable, v.Reason, tc.scannable)
			}
			if v.NeedsBaseline() != tc.baseline {
				t.Fatalf("needsBaseline=%v class=%s, want %v", v.NeedsBaseline(), v.Class, tc.baseline)
			}
			if v.Probes < 2 {
				t.Fatalf("probes=%d, want >=2", v.Probes)
			}
			// 对可扫（native_404）UniformSoft404 应为 false；对不可扫应为 true
			if got := UniformSoft404(context.Background(), srv.URL, srv.Client()); got == v.Scannable {
				t.Fatalf("UniformSoft404 与 SkipDirScan 口径不一致: got=%v class=%s scannable=%v", got, v.Class, v.Scannable)
			}
		})
	}
}

func TestClassifyOriginNormalWhenRandomPathsDiffer(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		i := atomic.AddInt32(&n, 1)
		if i%2 == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "<html><title>not found</title>%s</html>", r.URL.Path)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "<html><title>denied</title>%s</html>", r.URL.Path)
	}))
	defer srv.Close()
	v := ClassifyOrigin(context.Background(), srv.URL, srv.Client())
	if v.Class != ClassNormal || !v.Scannable {
		t.Fatalf("随机路径响应不一致应判 normal 可扫，得到 class=%s scannable=%v reason=%s", v.Class, v.Scannable, v.Reason)
	}
}

func TestClassifyOriginUnreachableIsUnknownScannable(t *testing.T) {
	v := ClassifyOrigin(context.Background(), "http://127.0.0.1:1", &http.Client{Timeout: 500_000_000})
	if v.Class != ClassUnknown {
		t.Fatalf("不可达站点应判 unknown，得到 %s", v.Class)
	}
	if !v.Scannable {
		t.Fatalf("unknown 应保守按可扫处理")
	}
}

func TestClassifyOriginOwnerLayer(t *testing.T) {
	cases := []struct {
		name       string
		sig        soft404Signature
		class      Soft404Class
		wantOwner  string
		wantLayer  string
		wantServer string
	}{
		{
			name:      "cloudflare统一403判WAF",
			sig:       soft404Signature{status: 403, server: "cloudflare", cfRay: "8a1b2c3d", title: "403 Forbidden", bodySample: "blocked by waf"},
			class:     ClassUniform403,
			wantOwner: "cdn_waf", wantLayer: "waf", wantServer: "cloudflare",
		},
		{
			name:      "nginx统一403判访问控制",
			sig:       soft404Signature{status: 403, server: "nginx/1.24.0", title: "403 Forbidden", bodySample: "403 Forbidden"},
			class:     ClassUniform403,
			wantOwner: "web_server", wantLayer: "access_control", wantServer: "nginx/1.24.0",
		},
		{
			name:      "kong统一403判反代路由",
			sig:       soft404Signature{status: 403, server: "nginx", title: "403", bodySample: "Kong Gateway"},
			class:     ClassUniform403,
			wantOwner: "gateway", wantLayer: "reverse_proxy", wantServer: "nginx",
		},
		{
			name:      "spring鉴权401判应用鉴权",
			sig:       soft404Signature{status: 401, server: "nginx", title: "401", bodySample: "Whitelabel Error Page"},
			class:     ClassUniformAuth,
			wantOwner: "app_framework", wantLayer: "app_auth", wantServer: "nginx",
		},
		{
			name:      "软200判软404层",
			sig:       soft404Signature{status: 200, server: "tengine", title: "首页", bodySample: "same homepage"},
			class:     ClassSoft200,
			wantOwner: "web_server", wantLayer: "soft_404", wantServer: "tengine",
		},
		{
			name:      "网关502判网关错误页",
			sig:       soft404Signature{status: 502, server: "nginx", title: "502 Bad Gateway", bodySample: "bad gateway"},
			class:     ClassUniformError,
			wantOwner: "web_server", wantLayer: "gateway_error", wantServer: "nginx",
		},
		{
			name:      "原生404判应用404层",
			sig:       soft404Signature{status: 404, server: "nginx", title: "404 Not Found", bodySample: "not found"},
			class:     ClassNative404,
			wantOwner: "web_server", wantLayer: "app_404", wantServer: "nginx",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			owner, layer, server := classifyOriginOwnerLayer(tc.sig, tc.class)
			if owner != tc.wantOwner || layer != tc.wantLayer || server != tc.wantServer {
				t.Fatalf("got owner=%q layer=%q server=%q, want owner=%q layer=%q server=%q",
					owner, layer, server, tc.wantOwner, tc.wantLayer, tc.wantServer)
			}
		})
	}
}
