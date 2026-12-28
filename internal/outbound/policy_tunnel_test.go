package outbound

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/safehttp"
)

// 隧道出口（c 代理型节点）的受控豁免——专项 SSRF 用例。
//
// 代理型节点的出口是平台自己监督的本机 rem 客户端：代理池里一行 host=127.0.0.1 的
// socks5 节点。出口侧的 SSRF 复判对回环一律拒绝，这类出口要能用，豁免必须同时满足：
//   ① host 是环回地址的字面 IP；
//   ② ip:port 在 safehttp 的可信本机出口登记处（隧道监督进程在引擎拉起后登记、
//      停掉时撤销）。
// 手工录入的环回代理没有登记、链路本地 / 云元数据 / CGNAT 地址登记不进去——都照常
// 被摘出池。

func resetTrustedExits(t *testing.T) {
	t.Helper()
	safehttp.UntrustLocalProxy("127.0.0.1", 10800)
	safehttp.UntrustLocalProxy("127.0.0.1", 10801)
	safehttp.UntrustLocalProxy("::1", 10802)
	t.Cleanup(func() {
		safehttp.UntrustLocalProxy("127.0.0.1", 10800)
		safehttp.UntrustLocalProxy("127.0.0.1", 10801)
		safehttp.UntrustLocalProxy("::1", 10802)
	})
}

func tunnelPolicyResolver(t *testing.T, exit string) *Resolver {
	t.Helper()
	return newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{7}},
	}, nil, &fakeNodes{urls: map[int64]string{7: exit}})
}

const tunnelExitURL = "socks5://eAbCdEf:secretPass@127.0.0.1:10800"

// 未登记的环回出口：被 SSRF 复判摘掉，域内没有可用节点。
func TestTunnelExitRejectedBeforeTrusted(t *testing.T) {
	resetTrustedExits(t)
	r := tunnelPolicyResolver(t, tunnelExitURL)
	raw, err := r.ExitURL(context.Background(), DomainScan)
	if err == nil || !strings.Contains(err.Error(), "没有可用的代理节点") {
		t.Fatalf("未登记的环回出口应被摘掉，得到 raw=%q err=%v", raw, err)
	}
}

// 已登记的环回出口：放行，出口 URL 原样返回（含凭据，只给出网客户端）。
func TestTunnelExitAllowedWhenTrusted(t *testing.T) {
	resetTrustedExits(t)
	r := tunnelPolicyResolver(t, tunnelExitURL)
	if err := safehttp.TrustLocalProxy("127.0.0.1", 10800); err != nil {
		t.Fatal(err)
	}
	r.InvalidatePolicies()
	raw, err := r.ExitURL(context.Background(), DomainScan)
	if err != nil {
		t.Fatalf("已登记的隧道出口应可用: %v", err)
	}
	if raw != tunnelExitURL {
		t.Fatalf("出口 URL 应原样返回，得到 %q", raw)
	}
	// 三态判定：走节点出口
	d, err := r.ResolveExit(context.Background(), DomainScan, "93.184.216.34")
	if err != nil || d.Kind != ExitProxy || d.URL != tunnelExitURL {
		t.Fatalf("应为节点出口: %+v err=%v", d, err)
	}
	// 目标命中旁路（内网段字面 IP）仍是真直连，不因出口已登记而改变
	d, _ = r.ResolveExit(context.Background(), DomainScan, "10.1.2.3")
	if d.Kind != ExitDirect {
		t.Fatalf("内网目标应旁路直连，得到 %+v", d)
	}
	// 撤销登记后策略快照失效，出口随即被摘掉
	safehttp.UntrustLocalProxy("127.0.0.1", 10800)
	r.InvalidatePolicies()
	if _, err := r.ExitURL(context.Background(), DomainScan); err == nil {
		t.Fatal("撤销登记后出口应被摘掉")
	}
}

// 豁免只认「环回字面 IP ＋ 已登记的 ip:port」：端口不同、登记不上、主机名形态、
// 链路本地 / 元数据 / CGNAT 一律不在豁免内。
func TestTrustedLocalExitShape(t *testing.T) {
	resetTrustedExits(t)
	if err := safehttp.TrustLocalProxy("127.0.0.1", 10800); err != nil {
		t.Fatal(err)
	}
	if err := safehttp.TrustLocalProxy("::1", 10802); err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"socks5://u:p@127.0.0.1:10800":       true,  // 已登记
		"socks5://127.0.0.1:10800":           true,  // 已登记（无凭据形态也认端口）
		"socks5://[::1]:10802":               true,  // IPv6 回环已登记
		"socks5://u:p@127.0.0.1:10801":       false, // 同 IP 其它端口未登记
		"socks5://u:p@127.0.0.1":             false, // 没有端口
		"socks5://u:p@localhost:10800":       false, // 主机名不是字面 IP
		"socks5://u:p@169.254.169.254:10800": false, // 云元数据
		"socks5://u:p@100.100.100.200:10800": false, // CGNAT 元数据
		"socks5://u:p@10.0.0.1:10800":        false, // 私网
		"socks5://u:p@203.0.113.9:10800":     false, // 公网
		"garbage":                            false,
		"":                                   false,
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if raw != "garbage" && raw != "" && err != nil {
			t.Fatalf("解析 %q: %v", raw, err)
		}
		if got := trustedLocalExit(u); got != want {
			t.Errorf("trustedLocalExit(%q) = %v，期望 %v", raw, got, want)
		}
	}
}

// 元数据地址登记不进去：TrustLocalProxy 对非环回一律拒绝，所以不存在「把云元数据
// 登记成出口」这条路。
func TestMetadataAddressCannotBeTrusted(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "100.100.100.200", "10.0.0.1", "0.0.0.0", "fe80::1"} {
		if err := safehttp.TrustLocalProxy(host, 80); err == nil {
			t.Errorf("%s 不应可登记为可信本机出口", host)
		}
		if safehttp.IsTrustedLocalProxy(host, 80) {
			t.Errorf("%s 不应在登记处", host)
		}
	}
	// 轮转模式同样只认已登记出口：两个出口一个已登记一个未登记，只剩一个可用
	resetTrustedExits(t)
	if err := safehttp.TrustLocalProxy("127.0.0.1", 10800); err != nil {
		t.Fatal(err)
	}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{7, 8}},
	}, nil, &fakeNodes{urls: map[int64]string{
		7: "socks5://a:b@127.0.0.1:10800",
		8: "socks5://c:d@127.0.0.1:10801",
	}})
	seen := map[string]bool{}
	for i := 0; i < 12; i++ {
		raw, err := r.ExitURL(context.Background(), DomainScan)
		if err != nil {
			t.Fatalf("轮转出口应可用: %v", err)
		}
		seen[raw] = true
	}
	if !seen["socks5://a:b@127.0.0.1:10800"] || seen["socks5://c:d@127.0.0.1:10801"] {
		t.Fatalf("轮转应只在已登记出口间进行，实际出现: %v", seen)
	}
}
