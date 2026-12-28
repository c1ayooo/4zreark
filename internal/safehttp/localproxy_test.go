package safehttp

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 可信本机出口登记处（代理型节点的 rem 出口型隧道）的专项验证。
//
// 口径：回环地址在所有模式下都禁止直连，这是 SSRF 守卫的底线；代理型节点的出口
// 是平台自己监督的本机 rem 客户端（127.0.0.1:<端口> 上带随机凭据的 SOCKS5），它要能
// 工作，只允许「已登记的那一个 ip:port」经代理感知的拨号器放行，其余照常拒绝。

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = ln.Close() })
	return port
}

func resetTrustedLocal(t *testing.T) {
	t.Helper()
	trustedLocalMu.Lock()
	saved := trustedLocal
	trustedLocal = map[string]struct{}{}
	trustedLocalMu.Unlock()
	t.Cleanup(func() {
		trustedLocalMu.Lock()
		trustedLocal = saved
		trustedLocalMu.Unlock()
	})
}

func TestTrustLocalProxyAcceptsOnlyLoopbackLiteral(t *testing.T) {
	resetTrustedLocal(t)
	cases := []struct {
		host string
		port int
		ok   bool
		why  string
	}{
		{"127.0.0.1", 10800, true, "IPv4 回环"},
		{"127.0.0.2", 10801, true, "IPv4 回环段内其它地址"},
		{"::1", 10802, true, "IPv6 回环"},
		{"[::1]", 10803, true, "带方括号的 IPv6 回环"},
		{"169.254.169.254", 80, false, "云元数据（链路本地）"},
		{"100.100.100.200", 80, false, "CGNAT 段元数据"},
		{"10.0.0.1", 1080, false, "私网地址"},
		{"8.8.8.8", 53, false, "公网地址"},
		{"localhost", 1080, false, "主机名（不是字面 IP）"},
		{"127.0.0.1", 0, false, "端口 0"},
		{"127.0.0.1", 65536, false, "端口越界"},
		{"", 1080, false, "空地址"},
	}
	for _, tc := range cases {
		err := TrustLocalProxy(tc.host, tc.port)
		if tc.ok && err != nil {
			t.Errorf("%s（%s）应可登记: %v", tc.host, tc.why, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s（%s）不应可登记", tc.host, tc.why)
		}
	}
	// 被拒绝的地址没有进登记处；被接受的进了
	for _, bad := range []struct {
		h string
		p int
	}{{"169.254.169.254", 80}, {"10.0.0.1", 1080}, {"localhost", 1080}} {
		if IsTrustedLocalProxy(bad.h, bad.p) {
			t.Errorf("%s:%d 不应在登记处", bad.h, bad.p)
		}
	}
	if !IsTrustedLocalProxy("127.0.0.1", 10800) || !IsTrustedLocalProxy("::1", 10802) {
		t.Error("回环字面地址应可查询到")
	}
	// 同一个 IP 的其它端口不在登记处（按端口精确匹配）
	if IsTrustedLocalProxy("127.0.0.1", 10801) {
		t.Error("127.0.0.1 只登记了 10800，10801 不应命中")
	}
	// 撤销后消失
	UntrustLocalProxy("127.0.0.1", 10800)
	if IsTrustedLocalProxy("127.0.0.1", 10800) {
		t.Error("撤销后不应再命中")
	}
	// 撤销一个没登记的地址不 panic
	UntrustLocalProxy("127.0.0.1", 1)
	UntrustLocalProxy("not-an-ip", 1)
}

// 代理感知的拨号器：登记前连本机出口被拒（回环），登记后放行，同 IP 其它端口仍被拒，
// 撤销后再次被拒。
func TestProxyAwareDialerAllowsOnlyTrustedLoopbackEndpoint(t *testing.T) {
	resetTrustedLocal(t)
	other := freeLoopbackPort(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	dial := NewProxyAwareDialer(ModeScan, 2*time.Second)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialErr := func(a string) error {
		c, err := dial.DialContext(ctx, "tcp", a)
		if c != nil {
			c.Close()
		}
		return err
	}
	if err := dialErr(addr); err == nil || !strings.Contains(err.Error(), "安全策略拒绝") {
		t.Fatalf("登记前连本机出口应被 SSRF 守卫拒绝，得到 %v", err)
	}
	if err := TrustLocalProxy("127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	if err := dialErr(addr); err != nil {
		t.Fatalf("登记后连本机出口应放行: %v", err)
	}
	if err := dialErr(net.JoinHostPort("127.0.0.1", strconv.Itoa(other))); err == nil {
		t.Fatal("同 IP 的其它端口不在登记处，应仍被拒")
	}
	UntrustLocalProxy("127.0.0.1", port)
	if err := dialErr(addr); err == nil {
		t.Fatal("撤销登记后应再次被拒")
	}
}

// 直连拨号器（没有代理语境）不认登记处：登记了可信本机出口，直连回环仍被拒——
// 豁免只对「经代理出站时连接代理地址」这一条路生效。
func TestDirectDialerIgnoresTrustedLocalProxy(t *testing.T) {
	resetTrustedLocal(t)
	port := freeLoopbackPort(t)
	if err := TrustLocalProxy("127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	dial := NewDialer(ModeScan, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if c != nil {
		c.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "安全策略拒绝") {
		t.Fatalf("直连拨号器对回环应始终拒绝，得到 %v", err)
	}
	if !Forbidden(ModeScan, net.ParseIP("127.0.0.1")) {
		t.Fatal("Forbidden 对回环的判定不应因登记处改变")
	}
}

// CheckHost 是请求级的目标校验：登记处不改变它——出口行 host 是回环，请求级判定
// 对它照样报拒绝，出口侧的豁免由 internal/outbound 显式做，不在这里偷偷放行。
func TestCheckHostUnaffectedByTrustedLocalProxy(t *testing.T) {
	resetTrustedLocal(t)
	if err := TrustLocalProxy("127.0.0.1", 10800); err != nil {
		t.Fatal(err)
	}
	if err := CheckHost(ModeScan, "127.0.0.1"); err == nil {
		t.Fatal("CheckHost 对回环应始终拒绝")
	}
}
