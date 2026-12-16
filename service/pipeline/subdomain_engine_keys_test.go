package pipeline

import (
	"context"
	"testing"
)

// TestSubdomainScanConfigKeysReachActiveScanner 引擎 key 必须全量透传到
// ActiveScannerConfig.EngineKeys：五引擎（fofa/hunter/quake/zoomeye/shodan）
// 走 spacemap 枚举，securitytrails 只作被动源 key。此前 zoomeye/shodan 在
// pipeline 透传层被丢弃，worker 上引擎枚举静默缺源。
func TestSubdomainScanConfigKeysReachActiveScanner(t *testing.T) {
	cfg := DefaultSubdomainScanConfig()
	cfg.EnableAPI = true
	cfg.FofaKey = "fofa-k"
	cfg.HunterKey = "hunter-k"
	cfg.QuakeKey = "quake-k"
	cfg.ZoomeyeKey = "zoomeye-k"
	cfg.ShodanKey = "shodan-k"
	cfg.SecurityTrailsKey = "st-k"

	m := NewSubdomainScanModuleWithConfig(context.Background(), nil, cfg)
	want := map[string]string{
		"fofa":           "fofa-k",
		"hunter":         "hunter-k",
		"quake":          "quake-k",
		"zoomeye":        "zoomeye-k",
		"shodan":         "shodan-k",
		"securitytrails": "st-k",
	}
	for provider, expected := range want {
		if got := m.config.EngineKeys[provider]; got != expected {
			t.Fatalf("引擎 %s 的 key 未透传到 ActiveScannerConfig：期望 %q 实际 %q", provider, expected, got)
		}
	}
}
