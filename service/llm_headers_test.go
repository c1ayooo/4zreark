package service

import (
	"context"
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

func TestLLMExtraHeadersPersistAndEffective(t *testing.T) {
	store := newFakeSettingsStore()
	setLLMStore(t, store)
	t.Setenv("ZRE_SECRET_KEY", testLLMSecret)
	ctx := context.Background()
	headers := map[string]string{"x-opencode-session": "4zreark"}
	view, err := SaveLLMSettings(ctx, LLMSettingsInput{
		BaseURL: "https://opencode.ai/inference/go/openai/v1", Model: "deepseek-v4.1-flash",
		APIKey: "test-key", ExtraHeaders: headers,
	}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if view.ExtraHeaders["x-opencode-session"] != "4zreark" {
		t.Fatalf("视图未返回额外请求头：%+v", view.ExtraHeaders)
	}
	live := EffectiveLLMConfig(ctx, config.LLMConfig{})
	if live.ExtraHeaders["x-opencode-session"] != "4zreark" {
		t.Fatalf("生效配置未带额外请求头：%+v", live.ExtraHeaders)
	}
	// 老客户端不传 extra_headers 时保留已存值，传 {} 才清空。
	if _, err := SaveLLMSettings(ctx, LLMSettingsInput{BaseURL: view.BaseURL, Model: "glm-5.3-flash"}, "tester"); err != nil {
		t.Fatal(err)
	}
	live = EffectiveLLMConfig(ctx, config.LLMConfig{})
	if live.ExtraHeaders["x-opencode-session"] != "4zreark" {
		t.Fatalf("未传请求头时不应清掉旧值：%+v", live.ExtraHeaders)
	}
}
