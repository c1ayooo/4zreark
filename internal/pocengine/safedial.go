package pocengine

// safedial.go：把连接级 SSRF 校验注入 neutron 的编译选项（审计缺口修复）。
//
// 此前编译只传 Timeout/ProxyURL，Options.DialContext 为空——neutron 的
// http / network / ssl 协议在 DialContext 为空时用裸 net.Dialer 直连
// （third_party/neutron/protocols/http/client.go newTransport、
// network/request.go executeRequestWithPayloads、ssl/request.go）。后果：
// 上层的 safehttp.CheckHost 预检只在「解析→执行」之间的一瞬间有效，存在
// ① 预检解析与引擎实际拨号之间的 DNS 重绑定窗口；② 模板写 redirects: true
// 时 RedirectPolicy=FollowAllRedirect 任意跳转，302/307 的每一跳完全不经过
// 任何复检。把校验下沉到 Dialer.Control（connect 系统调用前，拿到的已是
// 解析后的对端 IP）之后，预检层保留不动、两层叠加，上述两个窗口同时关闭。
//
// 模式固定 safehttp.ModeScan：内网资产（RFC1918、docker --internal 的
// 172.16/12 靶场网段）是合法扫描目标；回环 / 链路本地（含 169.254.169.254
// 云元数据）/ 未指定 / 组播 / CGNAT（100.100.100.200）一律拒绝——靶场
// neutron-runner（internal/pocengine/runner.go）打的是同内网 172.x 靶标，
// 不受影响。
//
// 配置了代理时（FilterOptions.Proxy / RunOptions.Proxy，当前全部调用路径
// 均为直连）HTTP 协议的连接对端是代理出口而非目标：放行代理地址本身
// （按端口精确匹配，同一 IP 的其他端口仍按 SSRF 目标处理），目标侧校验由
// 代理出站策略承接（internal/safehttp 包注释的分层口径）；network 协议
// 不走代理、仍直连目标，Control 照常校验目标地址。

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/c1ayooo/4zreark/internal/safehttp"
)

// safeDialContext 返回注入 neutron Options.DialContext 的安全拨号函数。
// proxyURL 为空时即 safehttp.NewDialer(ModeScan, timeout)。
func safeDialContext(proxyURL string, timeoutSec int) func(ctx context.Context, network, address string) (net.Conn, error) {
	timeout := time.Duration(timeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := safehttp.NewDialer(safehttp.ModeScan, timeout)
	proxy := strings.TrimSpace(proxyURL)
	if proxy == "" {
		return d.DialContext
	}
	allow, port := proxyEndpoint(proxy)
	if allow == nil {
		// 代理 URL 解析不出可用出口：不放行任何地址（宁可代理路径失败，
		// 也不悄悄放开连接级校验）。
		return d.DialContext
	}
	d.Control = func(network, address string, c syscall.RawConn) error {
		host, sport, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("连接地址无效 %q: %w", address, err)
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("连接目标不是 IP: %q", address)
		}
		if sport == port {
			if _, ok := allow[ip.String()]; ok {
				return nil // 配置的代理出口自身（HTTP 协议走代理时的连接对端）
			}
		}
		if safehttp.Forbidden(safehttp.ModeScan, ip) {
			return fmt.Errorf("目标地址 %s 被安全策略拒绝（SSRF 防护）", address)
		}
		return nil
	}
	return d.DialContext
}

// proxyEndpoint 解析代理 URL，返回（出口 IP 白名单, 端口）。白名单键是代理
// 主机的全部解析 IP（3 秒解析上限；字面量 IP 直接可用）。解析失败返回空
// 白名单 = 不放行任何地址。
func proxyEndpoint(proxyURL string) (map[string]struct{}, string) {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	host := u.Hostname()
	allowed := map[string]struct{}{}
	if ip := net.ParseIP(host); ip != nil {
		allowed[ip.String()] = struct{}{}
		return allowed, port
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx, host)
	cancel()
	if lerr != nil {
		return allowed, port
	}
	for _, a := range addrs {
		allowed[a.IP.String()] = struct{}{}
	}
	return allowed, port
}
