package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// 代理池服务单元测试（无数据库）。安全四类用例里的「SSRF 拦截」与「凭据脱敏」
// 在此覆盖：节点 host 的 safehttp 判定、回显白名单、凭据加密与掩码。
// 带库的加密落库 / 工作区隔离用例在 repo/proxy_node_repo_test.go（缺
// ZRE_PG_PASSWORD 自动跳过）。

// ---------------------------------------------------------------- 掩码

func TestMaskUsername(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"u", "u***"},
		{"user", "u***"},
		{"长用户名ABC", "长***"},
	}
	for _, tc := range cases {
		if got := maskUsername(tc.in); got != tc.want {
			t.Fatalf("maskUsername(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestViewNeverLeaksCredentials(t *testing.T) {
	// 硬规则 6：API 视图不带密文与明文。密文进 view 前先解密成掩码，
	// 序列化结果里不允许出现 enc:v1 前缀或明文密码。
	key := strings.Repeat("ab", 32) // 64 位 hex
	t.Setenv("ZRE_SECRET_KEY", key)
	encU, err := secretbox.EncryptText("alice")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	encP, _ := secretbox.EncryptText("s3cret-pw")
	n := &repo.ProxyNode{
		ID: 1, Name: "节点A", Type: "socks5", Host: "203.0.113.9", Port: 1080,
		UsernameCipher: []byte(encU), PasswordCipher: []byte(encP),
	}
	s := NewProxyPoolService()
	v := s.view(n)
	if v.Username != "a***" {
		t.Fatalf("username 掩码 = %q", v.Username)
	}
	if !v.HasPassword {
		t.Fatalf("has_password 应为 true")
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	js := string(b)
	for _, leak := range []string{"s3cret-pw", "enc:v1", "alice", secretbox.Prefix} {
		if strings.Contains(js, leak) {
			t.Fatalf("视图泄露 %q: %s", leak, js)
		}
	}
	// 解密失败（密钥轮换）时掩码位显示 ***，不回原文。
	t.Setenv("ZRE_SECRET_KEY", strings.Repeat("cd", 32))
	v2 := s.view(n)
	if v2.Username != "***" {
		t.Fatalf("解密失败时应显示 ***，实际 %q", v2.Username)
	}
}

// ---------------------------------------------------------------- SSRF 守卫

// strictForbidden 复刻 safehttp.Forbidden(ModeScan) 的禁段表——不读环境开关。
// 用它替换接缝是为了绕开本包 probe_test.go 的全局放行 init()；真实 safehttp
// 语义已在 internal/outbound 的干净二进制里覆盖（bypassHost 用例）。
func strictForbidden(_ safehttp.Mode, ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		cgnat := &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
		if cgnat.Contains(v4) {
			return true
		}
	}
	return false
}

// strictGuard 字面 IP 版严格判定（守卫用例只压字面 IP，不依赖 DNS）。
func strictGuard(_ safehttp.Mode, host string) error {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(h); ip != nil {
		if strictForbidden(safehttp.ModeScan, ip) {
			return errors.New("目标地址 " + host + " 被安全策略拒绝（SSRF 防护）")
		}
		return nil
	}
	return nil
}

// withStrictGuards 把守卫接缝换成严格桩，测试结束还原。
func withStrictGuards(t *testing.T) {
	t.Helper()
	savedG, savedF := guardHost, forbiddenIP
	guardHost, forbiddenIP = strictGuard, strictForbidden
	t.Cleanup(func() { guardHost, forbiddenIP = savedG, savedF })
}

func TestCheckNodeHostRejectsForbiddenAddresses(t *testing.T) {
	withStrictGuards(t)
	// 硬要求：代理节点自身必须过 SSRF 守卫——回环/链路本地（云元数据）/
	// CGNAT 一律拒绝。字面 IP 不走 DNS，判定稳定。
	cases := []struct{ host, why string }{
		{"127.0.0.1", "回环"},
		{"[::1]", "IPv6 回环"},
		{"169.254.169.254", "云元数据（链路本地）"},
		{"fe80::1", "链路本地 IPv6"},
		{"100.100.100.200", "CGNAT 段元数据"},
		{"0.0.0.0", "未指定地址"},
	}
	for _, tc := range cases {
		err := checkNodeHost(tc.host)
		if err == nil {
			t.Fatalf("%s（%s）应被拒绝", tc.host, tc.why)
		}
		if !strings.Contains(err.Error(), "SSRF") {
			t.Fatalf("%s 的错误应标明 SSRF: %v", tc.host, err)
		}
		if !strings.Contains(err.Error(), ErrProxyNodeInput.Error()) {
			t.Fatalf("守卫错误应可映射为 ErrProxyNodeInput: %v", err)
		}
	}
}

func TestCheckNodeHostAllowsLegalHosts(t *testing.T) {
	// 内网代理是合法形态（ModeScan 放行 RFC1918）；公网 IP 同样放行。
	for _, host := range []string{"10.0.0.5", "192.168.1.10", "172.16.3.4", "203.0.113.9"} {
		if err := checkNodeHost(host); err != nil {
			t.Fatalf("%s 不应被拒绝: %v", host, err)
		}
	}
}

func TestCheckNodeHostDefersUnresolvableHost(t *testing.T) {
	// 解析失败不挡录入（.invalid 保证 NXDOMAIN）——使用与探活时会再判。
	if err := checkNodeHost("definitely-not-resolvable-4zreark.invalid"); err != nil {
		t.Fatalf("解析失败的主机不应在保存时被拒（使用时再拦）: %v", err)
	}
}

func TestValidateNodeInputRejects(t *testing.T) {
	withStrictGuards(t)
	cases := []struct {
		name string
		in   ProxyNodeInput
	}{
		{"空名称", ProxyNodeInput{Name: " ", Type: "http", Host: "203.0.113.9", Port: 8080}},
		{"坏类型", ProxyNodeInput{Name: "x", Type: "socks4", Host: "203.0.113.9", Port: 8080}},
		{"回环 host", ProxyNodeInput{Name: "x", Type: "http", Host: "127.0.0.1", Port: 8080}},
		{"带 scheme", ProxyNodeInput{Name: "x", Type: "http", Host: "http://1.2.3.4", Port: 8080}},
		{"带路径", ProxyNodeInput{Name: "x", Type: "http", Host: "1.2.3.4/admin", Port: 8080}},
		{"带凭据", ProxyNodeInput{Name: "x", Type: "http", Host: "u@1.2.3.4", Port: 8080}},
		{"端口越界", ProxyNodeInput{Name: "x", Type: "http", Host: "203.0.113.9", Port: 0}},
		{"端口过大", ProxyNodeInput{Name: "x", Type: "http", Host: "203.0.113.9", Port: 70000}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			if _, _, _, _, _, _, err := validateNodeInput(&in); err == nil {
				t.Fatalf("want error, got nil")
			} else if !strings.Contains(err.Error(), ErrProxyNodeInput.Error()) {
				t.Fatalf("应映射 ErrProxyNodeInput: %v", err)
			}
		})
	}
}

// ---------------------------------------------------------------- 凭据加密

func TestEncryptNodeSecretRequiresKey(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", "")
	if _, err := encryptNodeSecret("secret", "密码"); err == nil {
		t.Fatalf("未配置主密钥时应拒绝保存")
	}
	c, err := encryptNodeSecret("", "密码")
	if err != nil || c != nil {
		t.Fatalf("空凭据应存空: %v %v", c, err)
	}
}

func TestEncryptNodeSecretRoundtrip(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", strings.Repeat("ab", 32))
	c, err := encryptNodeSecret("p@ss word ", "密码")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(string(c), secretbox.Prefix) {
		t.Fatalf("密文应带信封前缀: %q", string(c))
	}
	plain, err := secretbox.DecryptText(string(c))
	if err != nil || plain != "p@ss word " {
		t.Fatalf("roundtrip: %q %v", plain, err)
	}
	// 凭据不去空白：密码前后空格是合法字符。
}

func TestExitURLBuildsProxyURL(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", strings.Repeat("ab", 32))
	mk := func(plain string) []byte {
		enc, err := secretbox.EncryptText(plain)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		return []byte(enc)
	}
	n := &repo.ProxyNode{
		Name: "n1", Type: "socks5", Host: "203.0.113.9", Port: 1080,
		UsernameCipher: mk("user"), PasswordCipher: mk("p w"),
	}
	raw, err := exitURL(n)
	if err != nil {
		t.Fatalf("exitURL: %v", err)
	}
	// URL 形态正确（凭据被 url 转义；这里只断言结构不打印内容）。
	if !strings.HasPrefix(raw, "socks5://") || !strings.HasSuffix(raw, "@203.0.113.9:1080") {
		t.Fatalf("exitURL 形态不符（凭据应经 User 转义）: %s", "socks5://***@203.0.113.9:1080 expected")
	}
	if strings.Contains(raw, " ") {
		t.Fatalf("URL 不应含未转义空白: %q", "含空格")
	}
	// 匿名节点：无密文 → 无 userinfo。
	n2 := &repo.ProxyNode{Name: "n2", Type: "http", Host: "192.168.1.2", Port: 3128}
	raw2, err := exitURL(n2)
	if err != nil || raw2 != "http://192.168.1.2:3128" {
		t.Fatalf("匿名节点 exitURL = %q %v", raw2, err)
	}
	// 凭据损坏（密钥轮换）：报错而不产出半吊子 URL。
	t.Setenv("ZRE_SECRET_KEY", strings.Repeat("cd", 32))
	if _, err := exitURL(n); err == nil {
		t.Fatalf("解密失败应报错")
	}
}

// ---------------------------------------------------------------- 回显白名单

func TestWhitelistedEchoGuard(t *testing.T) {
	for _, h := range []string{"api.ipify.org", "api64.ipify.org", "ifconfig.me"} {
		if err := whitelistedEchoGuard(h); err != nil {
			t.Fatalf("白名单内 %s 不应拒绝: %v", h, err)
		}
	}
	// 白名单外、仿冒后缀（子域/拼接）一律拒绝——出站域名只认精确登记。
	for _, h := range []string{"ip.evil.example", "api.ipify.org.evil.example", "xapi.ipify.org", "ifconfig.me.evil.example", "169.254.169.254"} {
		if err := whitelistedEchoGuard(h); err == nil {
			t.Fatalf("白名单外 %s 应拒绝", h)
		}
	}
}

// ---------------------------------------------------------------- 探活

func TestProbeOneRejectsForbiddenNodeBeforeAnyDial(t *testing.T) {
	withStrictGuards(t)
	// SSRF 守卫在探活路径同样生效：回环节点在任何拨号之前被拒绝。
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200"} {
		n := &repo.ProxyNode{ID: 1, Name: "bad", Type: "http", Host: host, Port: 8080}
		res := probeOne(context.Background(), n)
		if res.OK {
			t.Fatalf("%s 不应探活成功", host)
		}
		if !strings.Contains(res.Error, "SSRF") {
			t.Fatalf("%s 的探活错误应标明 SSRF: %s", host, res.Error)
		}
		if res.TCPMS != 0 {
			t.Fatalf("%s 不应发生 TCP 拨号", host)
		}
	}
}

func TestProbeOneTCPStageAndBestEffortExitIP(t *testing.T) {
	// 放行环回（测试接缝，生产不得置位）：TCP 直拨阶段可对本地 httptest 完成，
	// 之后的回显阶段依赖外部回显服务——无论失败原因，结论都必须如实标注
	// best-effort 且不冒充成功（出口 IP 为空）。
	safehttp.AllowLoopbackForTests = true
	t.Cleanup(func() { safehttp.AllowLoopbackForTests = false })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound) // 不是代理：CONNECT 不会成功
	}))
	defer srv.Close()
	host, _, ok := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	if !ok {
		t.Fatalf("httptest 地址异常: %s", srv.URL)
	}
	lnAddr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener 地址异常: %T", srv.Listener.Addr())
	}
	n := &repo.ProxyNode{ID: 2, Name: "tcp", Type: "http", Host: host, Port: lnAddr.Port}
	res := probeOne(context.Background(), n)
	// TCP 阶段已越过（错误来自其后的回显阶段；本地建连快于 1ms，tcp_ms 恒 0）。
	if !strings.Contains(res.Error, "回显") || strings.Contains(res.Error, "TCP 连接失败") {
		t.Fatalf("TCP 直拨应成功并进入回显阶段: %+v", res)
	}
	if res.OK || res.ExitIP != "" {
		t.Fatalf("回显未证实可达性时不得冒充成功: %+v", res)
	}
	if res.Error == "" || res.ExitIPNote == "" || !strings.Contains(res.ExitIPNote, "best-effort") {
		t.Fatalf("结果应如实标注 best-effort: %+v", res)
	}
}

func TestProbeResultJSONShape(t *testing.T) {
	// last_probe_result 落库与 API 返回共用结构：字段名稳定，密文无关。
	res := &ProxyProbeResult{OK: true, TCPMS: 5, LatencyMS: 120, Status: 200,
		ExitIP: "203.0.113.77", ExitIPSource: "api.ipify.org", ProbedAt: time.Unix(0, 0).UTC()}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, k := range []string{"ok", "tcp_ms", "latency_ms", "status", "exit_ip", "exit_ip_source", "probed_at"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("缺少字段 %q: %s", k, b)
		}
	}
}
