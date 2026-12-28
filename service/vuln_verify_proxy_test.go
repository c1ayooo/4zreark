package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/c1ayooo/4zreark/internal/outbound"
)

// 自动验证的 scan 域出口：按任务目标解析，内网旁路命中即直连（P4 修订）。此前接缝
// 无参、内部 host 恒空，bypassHost 恒 false——配了 scan 节点策略后内网站点的验证流量
// 也走外部代理节点。

func TestTargetHost(t *testing.T) {
	cases := map[string]string{
		"http://10.0.0.5:8080/path?q=1": "10.0.0.5",
		"https://intranet.corp/":        "intranet.corp",
		"10.0.0.5":                      "10.0.0.5",
		"intranet.corp:8443":            "intranet.corp",
		"[::1]:80":                      "::1",
		"  http://x.io  ":               "x.io",
		"not a url":                     "not a url",
	}
	for in, want := range cases {
		if got := targetHost(in); got != want {
			t.Errorf("targetHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// policyOnlyStore 是只应答 network.proxy.policies 的 outbound.Store 桩。
type policyOnlyStore struct{ policy *outbound.PolicyConfig }

func (s *policyOnlyStore) Get(_ context.Context, key string, out any) (bool, error) {
	if key != outbound.PolicySettingsKey || s.policy == nil {
		return false, nil
	}
	b, err := json.Marshal(s.policy)
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, out)
}

// fixedNodes 给任何节点 id 回同一个出口（TEST-NET-3，过 safehttp 判定）。
type fixedNodes struct{ url string }

func (n *fixedNodes) ExitURLs(_ context.Context, ids []int64) ([]string, error) {
	out := make([]string, len(ids))
	for i := range ids {
		out[i] = n.url
	}
	return out, nil
}

// TestScanExitProxyBypassesIntranetTargets scan 域配了节点：公网目标的验证流量走节点
// 出口；内网段字面 IP 与自定义 NO_PROXY 命中的目标直连（空串），不经外部节点出网；
// 域未配置时一律直连（存量行为）。
func TestScanExitProxyBypassesIntranetTargets(t *testing.T) {
	st := &policyOnlyStore{}
	outbound.SetStore(st)
	t.Cleanup(func() {
		outbound.SetNodeProvider(nil)
		outbound.SetStore(nil)
	})

	st.policy = &outbound.PolicyConfig{
		Scan:          outbound.DomainPolicy{Mode: outbound.PolicyModeNode, NodeIDs: []int64{1}},
		BypassNoProxy: []string{"corp.internal"},
	}
	outbound.SetNodeProvider(&fixedNodes{url: "http://203.0.113.90:8080"})

	if got := scanExitProxy("http://pub.example.com:8443/x"); got != "http://203.0.113.90:8080" {
		t.Errorf("公网目标应走节点出口，得到 %q", got)
	}
	for _, target := range []string{"http://10.0.0.5:8080/", "http://192.168.1.9", "https://git.corp.internal/x", "172.16.0.9:80"} {
		if got := scanExitProxy(target); got != "" {
			t.Errorf("内网 / 旁路目标 %q 应直连，得到 %q", target, got)
		}
	}

	st.policy = nil
	outbound.ReloadPolicies()
	if got := scanExitProxy("http://pub.example.com/"); got != "" {
		t.Errorf("域未配置时应直连（存量行为），得到 %q", got)
	}
}
