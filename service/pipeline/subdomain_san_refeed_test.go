package pipeline

import (
	"context"
	"sync"
	"testing"

	"github.com/c1ayooo/4zreark/scanner/scope"
)

// 证书 SAN 回灌（§3.3）：scope 校验（硬规则 1）→ 任务级防环 → 一轮解析
// → source=ssl_cert 产物（返回给指纹模块下发）。解析走注入桩，不触网。

func newRefeedModule(targets []string, resolved map[string][]string) *SubdomainScanModule {
	m := NewSubdomainScanModuleWithConfig(context.Background(), nil, DefaultSubdomainScanConfig())
	if len(targets) > 0 {
		m.SetScope(scope.New(targets))
	}
	m.ipResolver = func(host string) []string { return resolved[host] }
	return m
}

// 用例 1：scope 内 SAN 解析成功 → 产物 source=ssl_cert，根域名取注册域。
func TestRefeedCertSANsInScope(t *testing.T) {
	m := newRefeedModule([]string{"example.com"}, map[string][]string{
		"portal.example.com": {"10.1.1.1"},
	})
	got := m.CollectCertSANs([]string{"portal.example.com", "EXAMPLE.COM."})
	if len(got) != 1 {
		t.Fatalf("应回灌 1 条（example.com 本身解析不出不产出），got %+v", got)
	}
	r := got[0]
	if r.Host != "portal.example.com" || r.Source != "ssl_cert" {
		t.Fatalf("产物应为 portal.example.com / ssl_cert，got %+v", r)
	}
	if len(r.IPs) != 1 || r.IPs[0] != "10.1.1.1" {
		t.Fatalf("IP 应来自回灌解析，got %+v", r.IPs)
	}
	if r.RootDomain != "example.com" || r.Domain != "example.com" {
		t.Fatalf("根域名应为 example.com，got %+v", r)
	}
}

// 用例 2：越界 SAN 不出网（硬规则 1）——连解析请求都不发。
func TestRefeedCertSANsOutOfScopeDropped(t *testing.T) {
	queries := map[string]int{}
	m := newRefeedModule([]string{"example.com"}, nil)
	m.ipResolver = func(host string) []string {
		queries[host]++
		return []string{"10.0.0.1"}
	}
	got := m.CollectCertSANs([]string{"evil.example.net", "other.org"})
	if len(got) != 0 {
		t.Fatalf("越界 SAN 不得产出，got %+v", got)
	}
	if len(queries) != 0 {
		t.Fatalf("越界 SAN 连解析都不能发（硬规则 1），got %v", queries)
	}
}

// 用例 3：通配符 SAN 剥星号回灌父域。
func TestRefeedCertSANsWildcardStripped(t *testing.T) {
	m := newRefeedModule([]string{"example.com"}, map[string][]string{
		"dev.example.com": {"10.2.2.2"},
	})
	got := m.CollectCertSANs([]string{"*.dev.example.com"})
	if len(got) != 1 || got[0].Host != "dev.example.com" {
		t.Fatalf("通配符应剥星号回灌父域，got %+v", got)
	}
}

// 用例 4：任务级防环——同一 SAN 重复回灌只产出一次。
func TestRefeedCertSANsOncePerTask(t *testing.T) {
	m := newRefeedModule([]string{"example.com"}, map[string][]string{
		"portal.example.com": {"10.1.1.1"},
	})
	first := m.CollectCertSANs([]string{"portal.example.com"})
	second := m.CollectCertSANs([]string{"portal.example.com"})
	if len(first) != 1 || len(second) != 0 {
		t.Fatalf("同一 SAN 整任务只回灌一次，first=%d second=%d", len(first), len(second))
	}
}

// 用例 5：解析不出 IP 的 SAN 不产出；畸形输入丢弃。
func TestRefeedCertSANsUnresolvableAndMalformed(t *testing.T) {
	m := newRefeedModule([]string{"example.com"}, map[string][]string{})
	if got := m.CollectCertSANs([]string{"dead.example.com", "1.2.3.4", "localhost", "nas.home", "bad_host.example.com"}); len(got) != 0 {
		t.Fatalf("死域名/畸形名不得产出，got %+v", got)
	}
}

// 用例 6：并发回灌去重不串（指纹阶段多站点同时带出同一批 SAN）。
func TestRefeedCertSANsConcurrentDedup(t *testing.T) {
	m := newRefeedModule([]string{"example.com"}, map[string][]string{
		"portal.example.com": {"10.1.1.1"},
	})
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := len(m.CollectCertSANs([]string{"portal.example.com"}))
			mu.Lock()
			total += got
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 1 {
		t.Fatalf("并发回灌同一 SAN 应只产出一次，got %d 条", total)
	}
}
