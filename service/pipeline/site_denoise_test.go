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
)

// denoiseRecorder 收集去噪模块转发给下游的全部数据，供测试断言。
type denoiseRecorder struct {
	BaseModule
	out chan interface{}
}

func (r *denoiseRecorder) ModuleRun() error {
	for data := range r.input {
		r.out <- data
	}
	close(r.out)
	return nil
}

// parkedBody 停放默认页：任意 Host 同一张页。
var parkedBody = fmt.Sprintf("<html><title>Parked Page</title><body>%s</body></html>", strings.Repeat("p ", 200))

// runDenoise 把喂入数据送过去噪模块，返回下游收到的一切。
func runDenoise(t *testing.T, client *http.Client, maxBuffer int, in []interface{}) []interface{} {
	t.Helper()
	out := make(chan interface{}, 1024)
	rec := &denoiseRecorder{out: out}
	rec.SetInput(make(chan interface{}, 1024))

	m := NewSiteDenoiseModule(context.Background(), rec, client)
	m.SetFlushParams(maxBuffer, 0) // 不启用定时器：攒批只按阈值与输入关闭触发
	m.SetInput(make(chan interface{}, 1024))

	done := make(chan error, 1)
	go func() { done <- m.ModuleRun() }()
	for _, d := range in {
		m.GetInput() <- d
	}
	m.CloseInput()
	if err := <-done; err != nil {
		t.Fatalf("ModuleRun: %v", err)
	}
	var got []interface{}
	for d := range out {
		got = append(got, d)
	}
	return got
}

// assetOf 构造一个探活产物（口径与 fingerprint/http_probe 产出一致）。
func assetOf(url, ip string, port int, title string, bodyLen int64, server string, fps, tech []string) AssetHttp {
	return AssetHttp{
		Host: "example.com", IP: ip, Port: fmt.Sprintf("%d", port),
		URL: url, Title: title, StatusCode: 200,
		Server: server, BodyLength: bodyLen, Fingerprints: fps, Technologies: tech,
	}
}

// TestSiteDenoiseDropsCatchAllExemptsBusiness 基线同形的 catch-all 候选写库前
// 剔除；命中业务指纹（WordPress）的站点特赦放行；只命中基础设施指纹
// （Nginx）的站点无特赦，同形即剔除。
func TestSiteDenoiseDropsCatchAllExemptsBusiness(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, parkedBody)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	urlOf := fmt.Sprintf("http://127.0.0.1:%d", port)

	in := []interface{}{
		assetOf(urlOf, "127.0.0.1", port, "Parked Page", int64(len(parkedBody)), "", nil, []string{"WordPress"}),
		assetOf(urlOf, "127.0.0.1", port, "Parked Page", int64(len(parkedBody)), "", nil, []string{"WordPress"}),
		assetOf(urlOf, "127.0.0.1", port, "Parked Page", int64(len(parkedBody)), "", []string{"Nginx"}, nil),
		assetOf(urlOf, "127.0.0.1", port, "Parked Page", int64(len(parkedBody)), "", nil, nil),
	}
	got := runDenoise(t, srv.Client(), 2, in)

	if len(got) != 2 {
		t.Fatalf("业务特赦 2 个应放行、其余 2 个应剔除，实际收到 %d: %+v", len(got), got)
	}
	for _, d := range got {
		a := d.(AssetHttp)
		if a.InfraOnly {
			t.Fatal("WordPress 业务站不应被打 infra_only 标")
		}
		if a.CatchAllSuspect {
			t.Fatal("特赦站点不应被打 catch_all 标")
		}
	}
}

// TestSiteDenoiseMarksCrossIPCluster 基线探针被源站轮换挫败、同 IP 各 5 个
// 不构成聚类时，10 个跨源站同形态站点应整组打 CatchAllSuspect 标（不剔除）。
func TestSiteDenoiseMarksCrossIPCluster(t *testing.T) {
	mk := func(ip string) (*httptest.Server, int) {
		var n int32
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatalf("listen %s: %v", ip, err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "TestGW/1.0")
			title := "Default Page"
			if strings.HasSuffix(r.Host, ".invalid") && atomic.AddInt32(&n, 1)%2 == 0 {
				title = "Wheel Other"
			}
			fmt.Fprintf(w, "<html><title>%s</title><body>%s</body></html>", title, strings.Repeat("x", 250))
		}))
		srv.Listener = ln
		srv.Start()
		t.Cleanup(srv.Close)
		return srv, ln.Addr().(*net.TCPAddr).Port
	}
	s1, p1 := mk("127.0.0.2")
	s2, p2 := mk("127.0.0.3")
	_ = s1
	_ = s2

	body := int64(len(strings.Repeat("x", 500)))
	in := make([]interface{}, 0, 10)
	for i := 0; i < 5; i++ {
		in = append(in,
			assetOf(fmt.Sprintf("http://s%d.one.example.com:%d", i, p1), "127.0.0.2", p1, "Default Page", body, "TestGW/1.0", nil, nil),
			assetOf(fmt.Sprintf("http://s%d.two.example.com:%d", i, p2), "127.0.0.3", p2, "Default Page", body, "TestGW/1.0", nil, nil))
	}
	got := runDenoise(t, &http.Client{Timeout: 5 * 1e9}, 10, in)

	if len(got) != len(in) {
		t.Fatalf("跨 IP 桶只打标不剔除，应全部到达下游: %d/%d", len(got), len(in))
	}
	marked := 0
	for _, d := range got {
		a := d.(AssetHttp)
		if !a.CatchAllSuspect {
			t.Fatalf("%s 应被打 catch_all 标", a.URL)
		}
		marked++
	}
	if marked != len(in) {
		t.Fatalf("应整组打标 %d，实际 %d", len(in), marked)
	}
}

// TestSiteDenoisePassesNonAssetThrough 端口结果等非站点数据原样透传。
func TestSiteDenoisePassesNonAssetThrough(t *testing.T) {
	pa := PortAlive{Host: "h.example.com", IP: "127.0.0.1", Port: "8080", Service: "http"}
	got := runDenoise(t, nil, 4, []interface{}{pa})
	if len(got) != 1 {
		t.Fatalf("非站点数据应透传，实际收到 %d", len(got))
	}
	if p, ok := got[0].(PortAlive); !ok || p.Port != "8080" {
		t.Fatalf("透传数据被改形: %+v", got[0])
	}
}

// TestDenoiseTarget 拆基线探测目标：URL 优先，Port 兜底，scheme 缺省 http。
func TestDenoiseTarget(t *testing.T) {
	if s, p := denoiseTarget(&AssetHttp{URL: "https://h.example.com:8443/"}); s != "https" || p != 8443 {
		t.Fatalf("URL 拆解不符: %q %d", s, p)
	}
	if s, p := denoiseTarget(&AssetHttp{URL: "", Host: "h", Port: "9000"}); s != "" || p != 9000 {
		t.Fatalf("Port 兜底不符: %q %d", s, p)
	}
	if _, p := denoiseTarget(&AssetHttp{URL: "https://h.example.com"}); p != 443 {
		t.Fatalf("https 缺省端口应为 443: %d", p)
	}
	if _, p := denoiseTarget(&AssetHttp{URL: "http://h.example.com"}); p != 80 {
		t.Fatalf("http 缺省端口应为 80: %d", p)
	}
}
