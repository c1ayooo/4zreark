package pipeline

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/vhostdedup"
)

// obsOf 构造一个待去噪观测（口径与 service/pipeline 的 AssetHttp 映射一致：
// BodyLen = 响应体长度，favicon 为空）。
func obsOf(url, ip string, port int, title, body, server string, business bool) SiteObservation {
	return SiteObservation{
		URL: url, Scheme: "http", IP: ip, Port: port,
		Response: vhostdedup.Response{StatusCode: 200, BodyLen: len(body), Title: title},
		Server:   server, Business: business,
	}
}

// stableCatchAllServer 任意 Host 都返回同一张默认页（基线成立 → 候选剔除）。
func stableCatchAllServer(t *testing.T, server string) *httptest.Server {
	t.Helper()
	body := fmt.Sprintf("<html><title>Parked Page</title><body>%s</body></html>", strings.Repeat("p ", 200))
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if server != "" {
			w.Header().Set("Server", server)
		}
		fmt.Fprint(w, body)
	}))
}

// TestDenoiseSitesBaselineDrop 业务特赦不剔除、无特赦的同形候选按基线剔除。
func TestDenoiseSitesBaselineDrop(t *testing.T) {
	srv := stableCatchAllServer(t, "")
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	sites := []SiteObservation{
		obsOf(fmt.Sprintf("http://a.example.com:%d", port), "127.0.0.1", port, "Parked Page", strings.Repeat("p ", 400), "", false),
		obsOf(fmt.Sprintf("http://biz.example.com:%d", port), "127.0.0.1", port, "Parked Page", strings.Repeat("p ", 400), "", true),
	}
	drop, mark, stats := DenoiseSites(context.Background(), &http.Client{Timeout: 5 * time.Second}, sites)

	if !drop[0] {
		t.Fatal("无特赦的同形候选应按基线剔除")
	}
	if drop[1] || mark[1] {
		t.Fatal("业务特赦站点不应剔除或打标")
	}
	if stats.Filtered != 1 || stats.ClusterMarked != 0 || stats.CrossIPMarked != 0 {
		t.Fatalf("统计不符: %+v", stats)
	}
}

// loopbackServer 在指定回环地址上起服务（127.0.0.2/127.0.0.3 也是回环段，
// 两个「源站」要有不同的 IP 字符串才能触发跨 IP 桶而不是同 IP 聚类）。
func loopbackServer(t *testing.T, ip string, h http.HandlerFunc) (*httptest.Server, int) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen %s: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, ln.Addr().(*net.TCPAddr).Port
}

// TestDenoiseSitesCrossIPBucket 基线探针被源站轮换响应挫败（每 IP 5 个候选
// 不构成同 IP 聚类），但两个源站共 10 个同形态站点命中跨 IP 桶：整组打标
// 不剔除。
func TestDenoiseSitesCrossIPBucket(t *testing.T) {
	mk := func(w http.ResponseWriter, r *http.Request, n *int32) {
		w.Header().Set("Server", "TestGW/1.0")
		title := "Default Page"
		if strings.HasSuffix(r.Host, ".invalid") && atomic.AddInt32(n, 1)%2 == 0 {
			title = "Wheel Other" // 随机 Host 基线两次观测不同形 → 基线不成立
		}
		fmt.Fprintf(w, "<html><title>%s</title><body>%s</body></html>", title, strings.Repeat("x", 250))
	}
	var n1, n2 int32
	_, p1 := loopbackServer(t, "127.0.0.2", func(w http.ResponseWriter, r *http.Request) { mk(w, r, &n1) })
	_, p2 := loopbackServer(t, "127.0.0.3", func(w http.ResponseWriter, r *http.Request) { mk(w, r, &n2) })

	body := fmt.Sprintf("<html><title>Default Page</title><body>%s</body></html>", strings.Repeat("x", 500))
	var sites []SiteObservation
	for i := 0; i < 5; i++ {
		sites = append(sites,
			obsOf(fmt.Sprintf("http://s%d.one.example.com:%d", i, p1), "127.0.0.2", p1, "Default Page", body, "TestGW/1.0", false),
			obsOf(fmt.Sprintf("http://s%d.two.example.com:%d", i, p2), "127.0.0.3", p2, "Default Page", body, "TestGW/1.0", false))
	}

	drop, mark, stats := DenoiseSites(context.Background(), &http.Client{Timeout: 5 * time.Second}, sites)

	if len(drop) != 0 {
		t.Fatalf("跨 IP 桶只打标不剔除: drop=%v", drop)
	}
	if stats.BaselineFailed != 2 {
		t.Fatalf("两个 IP 的基线都应失败: %+v", stats)
	}
	if stats.ClusterMarked != 0 {
		t.Fatalf("每 IP 5 个不构成同 IP 聚类: %+v", stats)
	}
	if stats.CrossIPMarked != len(sites) {
		t.Fatalf("%d 个同形态站点应整组跨 IP 打标: %+v", len(sites), stats)
	}
	for i := range sites {
		if !mark[i] {
			t.Fatalf("第 %d 个站点应被打标", i)
		}
	}
}

// TestDenoiseSitesSkipsNilClientAndUnknownIP nil 客户端 / 无 IP 站点整体放行。
func TestDenoiseSitesSkipsNilClientAndUnknownIP(t *testing.T) {
	sites := []SiteObservation{
		obsOf("http://cdn.example.com", "", 80, "Parked Page", "x", "CDN", false),
	}
	drop, mark, stats := DenoiseSites(context.Background(), nil, sites)
	if len(drop) != 0 || len(mark) != 0 || stats != (DenoiseStats{}) {
		t.Fatalf("nil 客户端应整体放行: %v %v %+v", drop, mark, stats)
	}
	drop, mark, stats = DenoiseSites(context.Background(), &http.Client{Timeout: 5 * time.Second}, sites)
	if len(drop) != 0 || len(mark) != 0 || stats != (DenoiseStats{}) {
		t.Fatalf("无 IP 站点应放行且不计数: %v %v %+v", drop, mark, stats)
	}
}

// TestNormalizeServer Server 头大小写与空白抖动不参与跨 IP 桶键比较。
func TestNormalizeServer(t *testing.T) {
	a := normalizeServer("TestGW/1.0")
	b := normalizeServer("  testgw/1.0  ")
	if a != b {
		t.Fatalf("归一化不等: %q vs %q", a, b)
	}
}
