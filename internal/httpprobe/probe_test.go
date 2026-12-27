package httpprobe

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/outbound"
)

func TestDoRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") != "1" {
			http.Error(w, "missing header", http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Reply", "ok")
		_, _ = w.Write([]byte("hello probe"))
	}))
	defer srv.Close()

	res, err := DoRequest(context.Background(), Request{
		URL: srv.URL, Headers: map[string]string{"X-Test": "1"}, TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatalf("探测失败: %v", err)
	}
	if res.StatusCode != 200 || res.RespBody != "hello probe" {
		t.Fatalf("响应不符: %d %q", res.StatusCode, res.RespBody)
	}
	if res.RespHeaders.Get("X-Reply") != "ok" {
		t.Fatalf("响应头未保留: %v", res.RespHeaders)
	}
	if !strings.Contains(res.Transcript, RequestMarker) || !strings.Contains(res.Transcript, ResponseMarker) {
		t.Fatalf("报文缺少标记: %q", res.Transcript)
	}
	if !strings.Contains(res.RequestText, "X-Test: 1") {
		t.Fatalf("请求报文缺少自定义头: %q", res.RequestText)
	}
}

func TestDoRequestValidation(t *testing.T) {
	if _, err := DoRequest(context.Background(), Request{}); err == nil {
		t.Fatal("空 URL 应报错")
	}
	if _, err := DoRequest(context.Background(), Request{URL: "://bad"}); err == nil {
		t.Fatal("非法 URL 应报错")
	}
}

// ---- scan 域三态出口（P4 修订）----

// policyStore 是可变的 outbound.Store 桩：用例改策略后 ReloadPolicies 立即生效。
type policyStore struct{ policy *outbound.PolicyConfig }

func (s *policyStore) Get(_ context.Context, key string, out any) (bool, error) {
	if key != outbound.PolicySettingsKey || s.policy == nil {
		return false, nil
	}
	b, err := json.Marshal(s.policy)
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, out)
}

// stubNodes 给任何节点 id 回同一个出口（TEST-NET-3 地址，过 safehttp 判定）。
type stubNodes struct{ url string }

func (n *stubNodes) ExitURLs(_ context.Context, ids []int64) ([]string, error) {
	out := make([]string, len(ids))
	for i := range ids {
		out[i] = n.url
	}
	return out, nil
}

// TestScanProxyFuncTriState 扫描域出口三态：未配置 → 跟随环境变量（存量行为）；
// 显式 direct → 真直连（覆盖环境变量代理）；节点出口 → 走节点，但内网字面 IP 旁路
// 命中 → 真直连（不经环境变量代理、也不经节点）。旧实现把「直连」也回落到环境变量
// 代理，这里 direct 与旁路两例会读成 env。
func TestScanProxyFuncTriState(t *testing.T) {
	st := &policyStore{}
	outbound.SetStore(st)
	t.Cleanup(func() {
		outbound.SetNodeProvider(nil)
		outbound.SetStore(nil)
	})
	// 显式设置环境变量代理：三态里只有「未配置」才该跟随它。
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	t.Setenv("NO_PROXY", "")

	envProxyPtr := reflect.ValueOf(http.ProxyFromEnvironment).Pointer()
	kind := func(fn func(*http.Request) (*url.URL, error)) string {
		switch {
		case fn == nil:
			return "direct"
		case reflect.ValueOf(fn).Pointer() == envProxyPtr:
			return "env"
		}
		u, err := fn(&http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}})
		if err != nil || u == nil {
			return "other"
		}
		return "proxy:" + u.String()
	}

	st.policy = nil
	outbound.ReloadPolicies()
	if got := kind(scanProxyFunc("example.com")); got != "env" {
		t.Errorf("未配置应跟随环境变量代理（存量行为），得到 %q", got)
	}

	st.policy = &outbound.PolicyConfig{Scan: outbound.DomainPolicy{Mode: outbound.PolicyModeDirect}}
	outbound.ReloadPolicies()
	if got := kind(scanProxyFunc("example.com")); got != "direct" {
		t.Errorf("显式 direct 应是真直连（覆盖环境变量代理），得到 %q", got)
	}

	st.policy = &outbound.PolicyConfig{Scan: outbound.DomainPolicy{Mode: outbound.PolicyModeNode, NodeIDs: []int64{1}}}
	outbound.SetNodeProvider(&stubNodes{url: "http://203.0.113.80:8080"}) // 注入即令策略缓存失效
	if got := kind(scanProxyFunc("example.com")); got != "proxy:http://203.0.113.80:8080" {
		t.Errorf("公网目标应走节点出口，得到 %q", got)
	}
	if got := kind(scanProxyFunc("10.0.0.5")); got != "direct" {
		t.Errorf("内网字面 IP 旁路命中应真直连，得到 %q", got)
	}
}

// TestDoRequestScanBypassGoesDirect 节点模式下打内网目标（RFC1918 字面 IP）：旁路
// 命中 → 直连可达。节点桩指向一个不存在的代理，若请求走了出口就不是直连。
// 回环地址在本包测试里被接缝放行、不算内网段，所以要用宿主机的私网 IPv4 起服务。
func TestDoRequestScanBypassGoesDirect(t *testing.T) {
	ip := privateIPv4(t)
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("私网地址 %s 不可监听，跳过: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("direct hit"))
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	st := &policyStore{policy: &outbound.PolicyConfig{Scan: outbound.DomainPolicy{Mode: outbound.PolicyModeNode, NodeIDs: []int64{1}}}}
	outbound.SetStore(st)
	t.Cleanup(func() {
		outbound.SetNodeProvider(nil)
		outbound.SetStore(nil)
	})
	// 出口指向一个不存在的代理：任何「走出口」的路径都连不上
	outbound.SetNodeProvider(&stubNodes{url: "http://203.0.113.81:9"})

	res, err := DoRequest(context.Background(), Request{URL: srv.URL, TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("旁路命中的内网目标应直连可达: %v", err)
	}
	if res.StatusCode != 200 || !strings.Contains(res.RespBody, "direct hit") {
		t.Fatalf("响应不符: %d %q", res.StatusCode, res.RespBody)
	}
}

// privateIPv4 找宿主机第一块在用的网卡上的 RFC1918 IPv4；没有就跳过用例。
func privateIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("取不到网卡地址，跳过: %v", err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 != nil && ip4.IsPrivate() {
			return ip4.String()
		}
	}
	t.Skip("宿主机没有 RFC1918 私网 IPv4，跳过")
	return ""
}
