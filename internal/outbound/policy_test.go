package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 出口分域（policy.go）测试：结构校验、旁路判定、三域解析（直连/指定节点/轮转）、
// 旁路命中直连、坏策略回落存量配置。SSRF 语义与存量行为一起压：
//   - 未配置策略时模块解析与既有行为完全一致（不破坏存量单出口配置）；
//   - 策略出口的节点 host 在解析时过 safehttp 判定，受限地址被摘出池。

// fakeNodes 充当 NodeProvider：按 ids 返回预设 URL，未预设的（含禁用节点）
// 返回空串。
type fakeNodes struct {
	urls   map[int64]string
	called [][]int64
	err    error
}

func (f *fakeNodes) ExitURLs(_ context.Context, ids []int64) ([]string, error) {
	cp := make([]int64, len(ids))
	copy(cp, ids)
	f.called = append(f.called, cp)
	if f.err != nil {
		return nil, f.err
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = f.urls[id]
	}
	return out, nil
}

func policyJSON(t *testing.T, cfg PolicyConfig) []byte {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func newPolicyResolver(t *testing.T, pol *PolicyConfig, legacy *Config, nodes NodeProvider) *Resolver {
	t.Helper()
	fs := &fakeStore{}
	fs.data = map[string][]byte{}
	if legacy != nil {
		fs.data[SettingsKey] = cfgJSON(t, *legacy)
	}
	if pol != nil {
		fs.data[PolicySettingsKey] = policyJSON(t, *pol)
	}
	r := NewResolver(fs)
	if nodes != nil {
		r.SetNodeProvider(nodes)
	}
	return r
}

// ---------------------------------------------------------------- ValidatePolicies

func TestValidatePoliciesAcceptsAndNormalizes(t *testing.T) {
	out, err := ValidatePolicies(PolicyConfig{
		Scan:          DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{3, 0, 3, 1}},
		OSINT:         DomainPolicy{Mode: PolicyModeDirect},
		Intel:         DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{7}},
		BypassNoProxy: []string{".Example.com ", "*.foo.internal", "10.0.0.0/8", " corp.lan "},
	})
	if err != nil {
		t.Fatalf("ValidatePolicies: %v", err)
	}
	if out.Scan.Mode != PolicyModeRotate {
		t.Fatalf("scan mode = %q", out.Scan.Mode)
	}
	if len(out.Scan.NodeIDs) != 2 || out.Scan.NodeIDs[0] != 3 || out.Scan.NodeIDs[1] != 1 {
		t.Fatalf("scan node_ids 应去重去零: %v", out.Scan.NodeIDs)
	}
	if out.OSINT.Mode != PolicyModeDirect || len(out.OSINT.NodeIDs) != 0 {
		t.Fatalf("osint = %+v", out.OSINT)
	}
	// 旁路条目归一：去首点/通配/空白、小写。
	want := []string{"example.com", "foo.internal", "10.0.0.0/8", "corp.lan"}
	if len(out.BypassNoProxy) != len(want) {
		t.Fatalf("bypass = %v, want %v", out.BypassNoProxy, want)
	}
	for i, w := range want {
		if out.BypassNoProxy[i] != w {
			t.Fatalf("bypass[%d] = %q, want %q", i, out.BypassNoProxy[i], w)
		}
	}
}

// 全新安装时三个域都是零值：接口必须给 "node_ids": [] 而不是 null——
// 前端按数组取值（ProxyPoolPanel 的 join），null 会让设置页整页崩溃。
func TestDomainPolicyMarshalsEmptyNodeIDsAsArray(t *testing.T) {
	raw, err := json.Marshal(PolicyConfig{})
	if err != nil {
		t.Fatalf("Marshal(PolicyConfig{{}}): %v", err)
	}
	for _, want := range []string{
		`"scan":{"mode":"","node_ids":[]}`,
		`"osint":{"mode":"","node_ids":[]}`,
		`"intel":{"mode":"","node_ids":[]}`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("Marshal(PolicyConfig{}) = %s, 应包含 %s", raw, want)
		}
	}

	// 已配置的域原样输出，且往返不丢节点。
	cfg, err := ValidatePolicies(PolicyConfig{
		Scan:  DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{7, 8}},
		Intel: DomainPolicy{Mode: PolicyModeDirect},
	})
	if err != nil {
		t.Fatalf("ValidatePolicies: %v", err)
	}
	raw, err = json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if want := `"scan":{"mode":"node","node_ids":[7,8]}`; !strings.Contains(string(raw), want) {
		t.Fatalf("Marshal = %s, 应包含 %s", raw, want)
	}
	if want := `"intel":{"mode":"direct","node_ids":[]}`; !strings.Contains(string(raw), want) {
		t.Fatalf("Marshal = %s, 应包含 %s", raw, want)
	}
	var back PolicyConfig
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(back.Scan.NodeIDs) != 2 || back.Scan.NodeIDs[1] != 8 {
		t.Fatalf("往返后 scan.node_ids = %v", back.Scan.NodeIDs)
	}
}

func TestValidatePoliciesRejects(t *testing.T) {
	cases := []struct {
		name string
		cfg  PolicyConfig
	}{
		{"非法模式", PolicyConfig{Scan: DomainPolicy{Mode: "bypass"}}},
		{"node 缺节点", PolicyConfig{Intel: DomainPolicy{Mode: PolicyModeNode}}},
		{"rotate 只给零值节点", PolicyConfig{Intel: DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{0}}}},
		{"坏 CIDR", PolicyConfig{BypassNoProxy: []string{"10.0.0.0/99"}}},
		{"带 scheme", PolicyConfig{BypassNoProxy: []string{"http://example.com"}}},
		{"空条目", PolicyConfig{BypassNoProxy: []string{"  "}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidatePolicies(tc.cfg); err == nil {
				t.Fatalf("want error, got nil")
			}
		})
	}
}

// ---------------------------------------------------------------- 旁路判定

func TestBypassHostInternalSegments(t *testing.T) {
	// 内网段字面 IP 一律旁路（RFC1918 ∪ safehttp ModeScan 禁段）。
	for _, host := range []string{
		"10.1.2.3", "192.168.1.1", "172.16.0.9", // RFC1918
		"127.0.0.1", "169.254.169.254", "100.100.100.200", "100.64.0.1", // 环回/元数据/CGNAT
		"[::1]",
	} {
		if !bypassHost(nil, host) {
			t.Fatalf("内网目标 %s 应命中旁路", host)
		}
	}
	for _, host := range []string{"93.184.216.34", "api.github.com", ""} {
		if bypassHost(nil, host) {
			t.Fatalf("公网目标 %s 不应命中旁路", host)
		}
	}
}

func TestBypassHostCustomEntries(t *testing.T) {
	entries := []bypassEntry{
		{suffix: "example.com"},
		{suffix: "corp.lan"},
		{cidr: mustCIDR(t, "198.18.0.0/15")},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"a.example.com", true},
		{"a.EXAMPLE.com.", true},  // 大小写与 FQDN 尾点
		{"notexample.com", false}, // 后缀必须按点边界
		{"deep.sub.corp.lan", true},
		{"198.18.3.4", true},
		{"198.19.255.255", true},
		{"198.20.0.1", false},
		{"github.com", false},
	}
	for _, tc := range cases {
		if got := bypassHost(entries, tc.host); got != tc.want {
			t.Fatalf("bypassHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func mustCIDR(t *testing.T, raw string) *net.IPNet {
	t.Helper()
	_, ipnet, err := net.ParseCIDR(raw)
	if err != nil {
		t.Fatalf("ParseCIDR %q: %v", raw, err)
	}
	return ipnet
}

// ---------------------------------------------------------------- 域出口解析

func TestExitURLScanDomainUnconfigured(t *testing.T) {
	// scan 域未配置策略：恒为直连（存量行为），不依赖节点提供者。
	r := newPolicyResolver(t, nil, nil, nil)
	raw, err := r.ExitURL(context.Background(), DomainScan)
	if err != nil || raw != "" {
		t.Fatalf("未配置 scan 策略应为直连: %q %v", raw, err)
	}
}

func TestExitURLNodeMode(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{
		1: "socks5://u:p@203.0.113.21:1080",
		2: "socks5://u:p@203.0.113.22:1080",
	}}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{2, 1}},
	}, nil, nodes)
	raw, err := r.ExitURL(context.Background(), DomainScan)
	if err != nil {
		t.Fatalf("ExitURL: %v", err)
	}
	if raw != "socks5://u:p@203.0.113.22:1080" {
		t.Fatalf("node 模式应按 NodeIDs 序取第一个可用节点: %q", raw)
	}
	// node 模式恒取第一个可用节点（按 NodeIDs 序），多次调用不轮转。
	for i := 0; i < 3; i++ {
		again, _ := r.ExitURL(context.Background(), DomainScan)
		if again != raw {
			t.Fatalf("node 模式不应轮转: %q vs %q", again, raw)
		}
	}
}

func TestExitURLRotateAlternates(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{
		1: "socks5://u:p@203.0.113.10:1080",
		2: "socks5://u:p@203.0.113.11:1080",
	}}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{1, 2}},
	}, nil, nodes)
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		raw, err := r.ExitURL(context.Background(), DomainScan)
		if err != nil || raw == "" {
			t.Fatalf("rotate 调用 %d: %q %v", i, raw, err)
		}
		seen[raw]++
	}
	if len(seen) != 2 {
		t.Fatalf("轮转应覆盖两个节点，实际 %v", seen)
	}
}

func TestExitURLDisabledOrMissingNodeSkipped(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{
		1: "", // 禁用/缺失 → 空串
		2: "socks5://u:p@203.0.113.12:1080",
	}}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
	}, nil, nodes)
	if _, err := r.ExitURL(context.Background(), DomainScan); err == nil {
		t.Fatalf("唯一节点不可用时应报错")
	}
	// 再补上可用节点：node 模式跳过不可用节点取下一个。
	nodes2 := &fakeNodes{urls: map[int64]string{1: "", 2: "socks5://u:p@203.0.113.12:1080"}}
	r2 := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1, 2}},
	}, nil, nodes2)
	raw, err := r2.ExitURL(context.Background(), DomainScan)
	if err != nil || raw != "socks5://u:p@203.0.113.12:1080" {
		t.Fatalf("应跳过不可用节点: %q %v", raw, err)
	}
}

func TestExitURLProviderErrorAndNoProvider(t *testing.T) {
	// 提供者报错 → ExitURL 返回错误（调用方回落）。
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{1}},
	}, nil, &fakeNodes{err: errors.New("db down")})
	if _, err := r.ExitURL(context.Background(), DomainScan); err == nil {
		t.Fatalf("提供者失败应报错")
	}
	// 未接入提供者 → node 模式报错；direct 模式不受影响。
	r2 := newPolicyResolver(t, &PolicyConfig{
		Scan:  DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
		OSINT: DomainPolicy{Mode: PolicyModeDirect},
	}, nil, nil)
	if _, err := r2.ExitURL(context.Background(), DomainScan); err == nil {
		t.Fatalf("未接入提供者的 node 模式应报错")
	}
	if raw, err := r2.ExitURL(context.Background(), DomainOSINT); err != nil || raw != "" {
		t.Fatalf("direct 模式应为直连: %q %v", raw, err)
	}
}

// ---------------------------------------------------------------- 与存量配置的融合

func TestPolicyOverridesModuleConfig(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{1: "http://203.0.113.20:8080"}}
	legacy := &Config{
		Global:  ProxyEntry{Enabled: true, URL: "http://legacy-global:7890"},
		Modules: map[string]Override{"intel": {Mode: ModeCustom, URL: "socks5://legacy:1080"}},
	}
	r := newPolicyResolver(t, &PolicyConfig{
		Intel: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
	}, legacy, nodes)
	// intel 模块所属域配置了策略 → 模块级 custom 与全局都被覆盖。
	u, err := r.ProxyFor(context.Background(), "intel")
	if err != nil || u == nil || u.Host != "203.0.113.20:8080" {
		t.Fatalf("策略应覆盖模块配置: %v %v", u, err)
	}
	// notify 不参与域策略 → 照旧走存量全局代理。
	un, err := r.ProxyFor(context.Background(), "notify")
	if err != nil || un == nil || un.Host != "legacy-global:7890" {
		t.Fatalf("notify 应保持存量模块语义: %v %v", un, err)
	}
}

func TestUnconfiguredPolicyKeepsLegacyBehavior(t *testing.T) {
	// 策略 KV 缺失时，模块解析与存量行为完全一致（平滑替换红线）。
	legacy := &Config{
		Global:  ProxyEntry{Enabled: true, URL: "http://global:7890"},
		Modules: map[string]Override{"tool_download": {Mode: ModeDirect}},
	}
	r := newPolicyResolver(t, nil, legacy, nil)
	ctx := context.Background()
	if got := r.ModeFor(ctx, "tool_download"); got != ModeDirect {
		t.Fatalf("tool_download mode = %q", got)
	}
	if u, _ := r.ProxyFor(ctx, "recon"); u == nil || u.Host != "global:7890" {
		t.Fatalf("recon 应跟随存量全局代理: %v", u)
	}
	if fn := r.ProxyFuncFor(ctx, "intel"); fn == nil {
		t.Fatalf("跟随全局应回退环境变量函数")
	}
}

func TestPolicyDirectOverridesLegacyGlobal(t *testing.T) {
	legacy := &Config{Global: ProxyEntry{Enabled: true, URL: "http://global:7890"}}
	r := newPolicyResolver(t, &PolicyConfig{
		Intel: DomainPolicy{Mode: PolicyModeDirect},
	}, legacy, nil)
	if u, err := r.ProxyFor(context.Background(), "intel"); err != nil || u != nil {
		t.Fatalf("域直连应覆盖存量全局代理: %v %v", u, err)
	}
	if fn := r.ProxyFuncFor(context.Background(), "intel"); fn != nil {
		t.Fatalf("域直连的 ProxyFuncFor 应为 nil")
	}
}

func TestPolicyErrorFallsBackToLegacy(t *testing.T) {
	legacy := &Config{Global: ProxyEntry{Enabled: true, URL: "http://global:7890"}}
	r := newPolicyResolver(t, &PolicyConfig{
		Intel: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{9}}, // 提供者解析失败
	}, legacy, &fakeNodes{err: errors.New("db down")})
	u, err := r.ProxyFor(context.Background(), "intel")
	if err != nil || u == nil || u.Host != "global:7890" {
		t.Fatalf("策略解析失败应回落存量配置: %v %v", u, err)
	}
}

func TestPolicyProxyFuncBypassesInternalTargets(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{1: "http://203.0.113.30:8080"}}
	r := newPolicyResolver(t, &PolicyConfig{
		Intel:         DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
		BypassNoProxy: []string{"corp.internal"},
	}, nil, nodes)
	fn := r.ProxyFuncFor(context.Background(), "intel")
	if fn == nil {
		t.Fatalf("策略出口应产出 Proxy 函数")
	}
	// 公网目标 → 走节点。
	if u, err := fn(&http.Request{URL: mustURL(t, "https://api.github.com/x")}); err != nil || u == nil {
		t.Fatalf("公网目标应走节点: %v %v", u, err)
	}
	// 旁路条目命中 → 直连（nil 代理）。
	if u, err := fn(&http.Request{URL: mustURL(t, "https://git.corp.internal/x")}); err != nil || u != nil {
		t.Fatalf("旁路命中应直连: %v %v", u, err)
	}
	// 内网段字面 IP → 直连。
	if u, err := fn(&http.Request{URL: mustURL(t, "https://10.0.0.5/x")}); err != nil || u != nil {
		t.Fatalf("内网段应直连: %v %v", u, err)
	}
}

func TestExitURLForHostBypass(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{1: "http://203.0.113.40:8080"}}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan:          DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
		BypassNoProxy: []string{"10.0.0.0/8"},
	}, nil, nodes)
	ctx := context.Background()
	if raw, _ := r.ExitURLForHost(ctx, DomainScan, "internal.host.lan"); raw == "" {
		// 主机名不做内网段预判（见包注释），未被自定义条目命中 → 走节点。
		t.Fatalf("未命中条目的域名应走节点")
	}
	if raw, _ := r.ExitURLForHost(ctx, DomainScan, "10.2.3.4"); raw != "" {
		t.Fatalf("内网字面 IP 应直连, got %q", raw)
	}
	if raw, _ := r.ExitURLForHost(ctx, DomainScan, "scan.example.com"); raw == "" {
		t.Fatalf("公网域名应走节点")
	}
}

func TestHTTPClientForDomain(t *testing.T) {
	nodes := &fakeNodes{urls: map[int64]string{1: "http://203.0.113.50:8080"}}
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
	}, nil, nodes)
	c := r.HTTPClientForDomain(context.Background(), DomainScan, 5*time.Second)
	if c == nil || c.Timeout != 5*time.Second {
		t.Fatalf("客户端构造不符: %+v", c)
	}
	// 未配置域的客户端：代理函数存在但每个请求都解析为直连。
	c2 := r.HTTPClientForDomain(context.Background(), DomainOSINT, 0)
	if c2 == nil {
		t.Fatalf("未配置域也应返回可用客户端")
	}
}

func TestPolicyInvalidStillReportsForDomainAPI(t *testing.T) {
	r := newPolicyResolver(t, &PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeRotate, NodeIDs: []int64{1}},
	}, nil, nil) // 未接入提供者
	if _, err := r.ExitURL(context.Background(), DomainScan); err == nil {
		t.Fatalf("域 API 对解析失败应报错（进程级 ExitURLFor 负责回落）")
	}
	if _, err := r.ProxyFuncForDomain(context.Background(), "nope"); err == nil {
		t.Fatalf("未知域应报错")
	}
}

func TestProxyURLLeaksNoCredentialInRedact(t *testing.T) {
	// 存量守则复核：RedactProxy 不带凭据；策略出口串本身含凭据但只进客户端。
	u, _ := url.Parse("socks5://user:secret@203.0.113.60:1080")
	if s := RedactProxy(u); strings.Contains(s, "secret") || strings.Contains(s, "user") {
		t.Fatalf("RedactProxy 泄露凭据: %q", s)
	}
}

// ---------------------------------------------------------------- 三态判定

// TestResolveExitTriState 域出口三态把「未配置」「显式直连」分开（ExitURLForHost 把
// 两者都压成空串）：显式 direct 与旁路命中都是 ExitDirect（真直连），未配置是
// ExitUnconfigured（调用方回落存量语义），节点出口是 ExitProxy 且带出口串。
func TestResolveExitTriState(t *testing.T) {
	ctx := context.Background()
	nodes := &fakeNodes{urls: map[int64]string{1: "http://203.0.113.70:8080"}}

	// 未配置：即便配了全局代理，域层面仍是「未配置」而非「直连」
	r := newPolicyResolver(t, &PolicyConfig{BypassNoProxy: []string{"corp.internal"}}, nil, nodes)
	if d, err := r.ResolveExit(ctx, DomainScan, "scan.example.com"); err != nil || d.Kind != ExitUnconfigured || d.URL != "" {
		t.Fatalf("未配置应为 ExitUnconfigured: %+v %v", d, err)
	}
	// 未配置时旁路条目也不改变判定（没有出口可绕）
	if d, _ := r.ResolveExit(ctx, DomainScan, "10.0.0.5"); d.Kind != ExitUnconfigured {
		t.Fatalf("未配置时内网目标仍是 ExitUnconfigured: %+v", d)
	}

	// 显式 direct：公网 / 内网目标都是真直连
	rd := newPolicyResolver(t, &PolicyConfig{Scan: DomainPolicy{Mode: PolicyModeDirect}}, nil, nodes)
	for _, host := range []string{"scan.example.com", "10.0.0.5"} {
		if d, err := rd.ResolveExit(ctx, DomainScan, host); err != nil || d.Kind != ExitDirect {
			t.Fatalf("显式 direct 应为 ExitDirect（%s）: %+v %v", host, d, err)
		}
	}

	// 节点模式：公网目标走节点（带出口串）；内网字面 IP 与自定义 NO_PROXY 命中即直连
	rn := newPolicyResolver(t, &PolicyConfig{
		Scan:          DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}},
		BypassNoProxy: []string{"corp.internal"},
	}, nil, nodes)
	if d, err := rn.ResolveExit(ctx, DomainScan, "scan.example.com"); err != nil || d.Kind != ExitProxy || d.URL != "http://203.0.113.70:8080" {
		t.Fatalf("公网目标应走节点出口: %+v %v", d, err)
	}
	for _, host := range []string{"10.0.0.5", "git.corp.internal"} {
		if d, err := rn.ResolveExit(ctx, DomainScan, host); err != nil || d.Kind != ExitDirect || d.URL != "" {
			t.Fatalf("旁路命中应直连（%s）: %+v %v", host, d, err)
		}
	}

	// 坏配置：解析失败原样报错，由调用方决定回落
	if _, err := rn.ResolveExit(ctx, "nope", ""); err == nil {
		t.Fatal("未知域应报错")
	}
}

// TestResolveExitForFallsBackToUnconfigured 进程级入口对解析失败（坏配置）按
// ExitUnconfigured 返回并记日志，调用方回落各自的存量语义——坏配置不断网。
func TestResolveExitForFallsBackToUnconfigured(t *testing.T) {
	fs := &fakeStore{}
	fs.data = map[string][]byte{PolicySettingsKey: policyJSON(t, PolicyConfig{
		Scan: DomainPolicy{Mode: PolicyModeNode, NodeIDs: []int64{1}}, // 没有节点提供者 → 解析失败
	})}
	SetStore(fs)
	t.Cleanup(func() { SetStore(nil) })
	ReloadPolicies()
	if d := ResolveExitFor(DomainScan, "scan.example.com"); d.Kind != ExitUnconfigured {
		t.Fatalf("解析失败应按未配置处理: %+v", d)
	}
}
