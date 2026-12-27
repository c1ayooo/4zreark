package pocengine

// safedial_test.go：连接级 SSRF 校验的语义测试。 Control 在 connect 前拿到
// 解析后的对端 IP，断言「该挡的挡、该放的放」；真实连接行为（回环假靶场）
// 由 run_test.go / runner_test.go 覆盖（loopback_seam_test.go 置位接缝）。

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/safehttp"
)

const errSSRFGuard = "安全策略拒绝"

func dialOnce(t *testing.T, dc func(ctx context.Context, network, address string) (net.Conn, error), addr string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := dc(ctx, "tcp", addr)
	if conn != nil {
		_ = conn.Close()
	}
	return err
}

// 云元数据地址必须被连接级校验拒绝（预检层之外的第二道闸）。
func TestSafeDialContextBlocksMetadata(t *testing.T) {
	for _, addr := range []string{"169.254.169.254:80", "100.100.100.200:80"} {
		err := dialOnce(t, safeDialContext("", 1), addr)
		if err == nil || !strings.Contains(err.Error(), errSSRFGuard) {
			t.Fatalf("连接 %s 应被 SSRF 守卫拒绝，got %v", addr, err)
		}
	}
}

// RFC1918 内网是 ModeScan 的合法扫描目标：错误可以是网络层失败（超时/拒绝），
// 但绝不能是 SSRF 守卫拒绝——守卫不得越权把内网资产也挡掉。
func TestSafeDialContextAllowsPrivateScanTargets(t *testing.T) {
	for _, addr := range []string{"10.255.255.1:1", "172.18.0.9:6379", "192.0.2.10:22"} {
		err := dialOnce(t, safeDialContext("", 1), addr)
		if err != nil && strings.Contains(err.Error(), errSSRFGuard) {
			t.Fatalf("内网目标 %s 属于 ModeScan 授权范围，不应被 SSRF 守卫拒绝，got %v", addr, err)
		}
	}
}

// 配置了代理：代理出口自身放行（端口精确匹配），其余地址照常校验。
func TestSafeDialContextProxyEndpointExemption(t *testing.T) {
	// 本测试需要真实的「回环被禁」语义：临时关掉包级测试接缝。
	saved := safehttp.AllowLoopbackForTests
	safehttp.AllowLoopbackForTests = false
	t.Cleanup(func() { safehttp.AllowLoopbackForTests = saved })

	proxy := "http://127.0.0.1:39999"
	dc := safeDialContext(proxy, 1)

	// 代理出口地址本身：不走守卫（未监听时表现为 connection refused）。
	err := dialOnce(t, dc, "127.0.0.1:39999")
	if err != nil && strings.Contains(err.Error(), errSSRFGuard) {
		t.Fatalf("代理出口 %s 应被放行，got %v", proxy, err)
	}
	// 同一 IP 的其他端口不享受豁免。
	err = dialOnce(t, dc, "127.0.0.1:39998")
	if err == nil || !strings.Contains(err.Error(), errSSRFGuard) {
		t.Fatalf("非代理端口 127.0.0.1:39998 应被 SSRF 守卫拒绝，got %v", err)
	}
}

// 代理主机名解析失败：白名单为空 = 不放行任何地址（fail-safe 方向）。
func TestSafeDialContextProxyUnresolvableFailsClosed(t *testing.T) {
	saved := safehttp.AllowLoopbackForTests
	safehttp.AllowLoopbackForTests = false
	t.Cleanup(func() { safehttp.AllowLoopbackForTests = saved })

	dc := safeDialContext("http://proxy.invalid.example:8080", 1)
	err := dialOnce(t, dc, "127.0.0.1:8080")
	if err == nil || !strings.Contains(err.Error(), errSSRFGuard) {
		t.Fatalf("代理域名不可解析时应回退为不放行，got %v", err)
	}
}
