package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestHttpProbeModuleProbesURLTargets 锁住 S2 独立探活的输入口径：
// 阶段目标来自 raw_records.value（完整 URL，如 https://www.example.com），
// 纯 Go 回退探活器 HttpxScanner.Probe 只接受裸主机名（自己拼 https/http 两种
// scheme 尝试）。此前 URL 被原样传入，拼出 https://https://... 非法地址，
// 两个 scheme 全部失败，S2 恒为 0 产出，分阶段计划在此断粮。
// 修复口径：URL 目标先取 host:port 再交给探活器。
func TestHttpProbeModuleProbesURLTargets(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "e2e-test")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := newProbeModuleForTest(t)
	// 传入带 scheme 的完整 URL（S2 的真实输入形态）
	m.probe(srv.URL)

	select {
	case asset := <-m.resultChan:
		a, ok := asset.(AssetHttp)
		if !ok {
			t.Fatalf("结果类型不符: %T", asset)
		}
		if a.StatusCode != http.StatusOK {
			t.Fatalf("状态码不符: got %d want %d", a.StatusCode, http.StatusOK)
		}
		if a.URL == "" || a.Host == "" {
			t.Fatalf("结果缺 URL/Host: %+v", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("10s 内无探活结果：URL 目标没有产出存活资产")
	}
}

// 对照组：裸主机名（DNS-only 记录剥掉 scheme 后的形态）同样能探活。
func TestHttpProbeModuleProbesBareHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := newProbeModuleForTest(t)
	host := srv.URL[strings.LastIndex(srv.URL, "//")+2:]
	m.probe(host)

	select {
	case <-m.resultChan:
	case <-time.After(10 * time.Second):
		t.Fatalf("10s 内无探活结果：裸主机名目标没有产出存活资产")
	}
}

// newProbeModuleForTest 构造带下游收集器的探活模块
// （构造函数会调 nextModule.GetInput()，不能传 nil）。
func newProbeModuleForTest(t *testing.T) *HttpProbeModule {
	t.Helper()
	ctx := context.Background()
	collector := NewResultCollectorModule(ctx, make(chan interface{}, 16))
	collector.SetInput(make(chan interface{}, 16))
	return NewHttpProbeModule(ctx, collector, 2, "")
}
