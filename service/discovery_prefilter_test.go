package service

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// 候选存活预检（误报修复 P2.1）：解析失败（NXDOMAIN / 无记录 / 超时）的
// 域名不进候选池。resolver 注入假解析器，不真发 DNS。
func TestPrefilterUnresolvable(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "alive.example.com":
			return []net.IPAddr{{IP: net.IPv4(1, 2, 3, 4)}}, nil
		case "empty.example.com":
			return nil, nil // 解析成功但无记录：与 NXDOMAIN 同判
		case "slow.example.com":
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
				return nil, errors.New("unreachable")
			}
		default:
			return nil, errors.New("nxdomain")
		}
	}
	items := []repo.AssetCandidate{
		{Kind: "domain", Value: "alive.example.com", Source: "crtsh", Confidence: 60},
		{Kind: "domain", Value: "dead.example.com", Source: "passive", Confidence: 50},
		{Kind: "domain", Value: "empty.example.com", Source: "engine", Confidence: 55},
		{Kind: "domain", Value: "slow.example.com", Source: "passive", Confidence: 50},
		{Kind: "domain", Value: "ALIVE.example.com", Source: "crtsh", Confidence: 60},  // 归一后命中解析成功
		{Kind: "domain", Value: "*.wild.example.com", Source: "crtsh", Confidence: 60}, // 非常规形态跳过预检
		{Kind: "cert_org", Value: "某某科技有限公司", Source: "manual", Confidence: 50},        // 非 domain 跳过
	}
	kept, dropped := prefilterUnresolvable(context.Background(), items, 4, 50*time.Millisecond, lookup)
	if dropped != 3 {
		t.Fatalf("丢弃数 = %d, want 3（dead/empty/slow）", dropped)
	}
	if len(kept) != 4 {
		t.Fatalf("保留数 = %d, want 4: %+v", len(kept), kept)
	}
	want := []string{"alive.example.com", "ALIVE.example.com", "*.wild.example.com", "某某科技有限公司"}
	for i, w := range want {
		if kept[i].Value != w {
			t.Fatalf("kept[%d] = %q, want %q（顺序应保持稳定）", i, kept[i].Value, w)
		}
	}
}

func TestPrefilterUnresolvableEmpty(t *testing.T) {
	kept, dropped := prefilterUnresolvable(context.Background(), nil, 0, time.Second,
		func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("x") })
	if dropped != 0 || len(kept) != 0 {
		t.Fatalf("空入参应原样返回: kept=%d dropped=%d", len(kept), dropped)
	}
}

// favicon 反查开关（误报修复 P2.3）：env 单项覆盖 > config > 默认关闭。
func TestDiscoveryIconReverseEnabled(t *testing.T) {
	t.Setenv("ZRE_DISCOVERY_ICON_REVERSE", "1")
	if !discoveryIconReverseEnabled() {
		t.Fatal("ZRE_DISCOVERY_ICON_REVERSE=1 应开启")
	}
	t.Setenv("ZRE_DISCOVERY_ICON_REVERSE", "false")
	if discoveryIconReverseEnabled() {
		t.Fatal("ZRE_DISCOVERY_ICON_REVERSE=false 应关闭")
	}
}

func TestDiscoveryIconReverseDefaultOff(t *testing.T) {
	if discoveryIconReverseEnabled() {
		t.Fatal("未配置时 favicon 反查应默认关闭")
	}
}

// 冷却 key 构造（误报修复 P1.2）：value 非空为资产级事件；value 为空为项目级
// 事件，key 不含 asset 段、由调用方拼全（含项目维度）。
func TestAssetNotifyCooldownKey(t *testing.T) {
	if got := assetNotifyCooldownKey(5, "content_change", "a.example.com"); got != "asset:5:content_change:a.example.com" {
		t.Fatalf("资产级 key = %q", got)
	}
	if got := assetNotifyCooldownKey(5, "collection:5:discovery_candidates", ""); got != "collection:5:discovery_candidates" {
		t.Fatalf("资产组级 key 应原样透传 = %q", got)
	}
}
