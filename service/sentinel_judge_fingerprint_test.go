package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

// llmFingerprint：「设置 → 模型接入」能改的任何一项变了，指纹都要变，判定链才会重建模型。
// 重点压「换一把等长的密钥」（密钥轮换）——此前指纹只看密钥长度，这种情况会漏掉，
// 判定继续拿旧密钥请求直到重启；配置不变时指纹要稳定，不能每次判定都重建图。
func TestLLMFingerprintCoversEverySetting(t *testing.T) {
	base := config.LLMConfig{BaseURL: "https://llm.example/v1", Model: "m", APIKey: "stub-key-CCCC1111",
		Temperature: 0.2, MaxTokens: 2048, TimeoutSeconds: 60}
	if llmFingerprint(base) != llmFingerprint(base) {
		t.Errorf("配置不变时指纹应稳定")
	}

	cases := []struct {
		name   string
		change func(c *config.LLMConfig)
	}{
		{"等长的另一把密钥", func(c *config.LLMConfig) { c.APIKey = "stub-key-DDDD2222" }},
		{"终结点", func(c *config.LLMConfig) { c.BaseURL = "https://other.example/v1" }},
		{"模型名", func(c *config.LLMConfig) { c.Model = "m2" }},
		{"温度", func(c *config.LLMConfig) { c.Temperature = 0.7 }},
		{"最大输出", func(c *config.LLMConfig) { c.MaxTokens = 4096 }},
		{"超时", func(c *config.LLMConfig) { c.TimeoutSeconds = 30 }},
	}
	for _, tc := range cases {
		changed := base
		tc.change(&changed)
		if llmFingerprint(changed) == llmFingerprint(base) {
			t.Errorf("改了%s 之后指纹应变化", tc.name)
		}
	}
	if fp := llmFingerprint(base); strings.Contains(fp, base.APIKey) {
		t.Errorf("指纹里不能出现密钥明文: %q", fp)
	}
}
