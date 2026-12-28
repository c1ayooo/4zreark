package service

// 用途覆盖接线用例（终审缺陷回帰护栏）：intel_report / pipeline 两个用途此前
// 「能存、能展示、但没有运行时消费点」，配置了永不生效。本文件钉死三件事：
//  1. 两条用途解析缝各自只吃自己的覆盖（pipeline ≠ intel_report ≠ 全局）；
//  2. 深审链的 ≥8192 输出下限在 pipeline 覆盖之后套用（plan §2.9 口径）；
//  3. 研判服务 / 采集 Gate / 判定评测器的默认接缝按对应用途解析，不再退回全局口径。

import (
	"context"
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

// seedPurposeRecord 落一份含 pipeline / intel_report / chat 覆盖的设置记录并接管存取入口。
func seedPurposeRecord(t *testing.T) {
	t.Helper()
	store := newFakeSettingsStore()
	setLLMStore(t, store)
	rec := &llmSettingsRecord{
		BaseURL: "https://global.example.com/v1",
		Model:   "global-model",
		APIKey:  mustEncrypt(t, "global-key"),
		Purposes: map[string]*llmPurposeOverride{
			LLMPurposePipeline: {
				FollowGlobal: false,
				BaseURL:      "https://pipeline.example.com/v1",
				Model:        "pipeline-model",
				APIKey:       mustEncrypt(t, "pipeline-key"),
				MaxTokens:    9000,
			},
			LLMPurposeIntelReport: {
				FollowGlobal: false,
				Model:        "report-model",
				APIKey:       mustEncrypt(t, "report-key"),
			},
			LLMPurposeChat: {FollowGlobal: true},
		},
	}
	if err := store.Set(context.Background(), llmSettingsKey, rec); err != nil {
		t.Fatalf("写入种子记录失败: %v", err)
	}
	InvalidateLLMSettings()
}

// TestPurposeSeamsResolveOwnOverride 两条用途缝各吃各的覆盖；跟随全局的 chat
// 与缺用途的表现由 TestEffectiveLLMConfigForPurposeOverride 覆盖，这里不重复。
func TestPurposeSeamsResolveOwnOverride(t *testing.T) {
	seedPurposeRecord(t)
	ctx := context.Background()
	fb := envFallback()

	pipeline := effectivePipelineLLMConfig(ctx, fb)
	assertConfigEq(t, "pipeline", pipeline, config.LLMConfig{
		BaseURL:        "https://pipeline.example.com/v1",
		Model:          "pipeline-model",
		APIKey:         "pipeline-key",
		Temperature:    fb.Temperature,
		MaxTokens:      9000,
		TimeoutSeconds: fb.TimeoutSeconds,
	})

	report := effectiveIntelReportLLMConfig(ctx, fb)
	assertConfigEq(t, "intel_report", report, config.LLMConfig{
		BaseURL:        "https://global.example.com/v1",
		Model:          "report-model",
		APIKey:         "report-key",
		Temperature:    fb.Temperature,
		MaxTokens:      fb.MaxTokens,
		TimeoutSeconds: fb.TimeoutSeconds,
	})
}

// TestDeepChainFloorAfterPipelineOverride 深审链（深审/发现/POC/靶场共用
// effectiveDeepLLMOf 缝）：pipeline 覆盖先生效，≥8192 的输出下限在覆盖之后兜底——
// 覆盖值 ≥8192 时不放大也不压回；覆盖没带 MaxTokens 时抬到 8192。
func TestDeepChainFloorAfterPipelineOverride(t *testing.T) {
	// 生产缝 effectiveDeepLLMConfig 经 config.GetConfig() 取启动兜底（未加载会
	// log.Fatal）；按包内既有模式先加载仓配置（幂等，sync.Once）。
	config.LoadConfig("../config/config.yaml")
	ctx := context.Background()

	seedPurposeRecord(t) // pipeline 覆盖 MaxTokens=9000
	live := effectiveDeepLLMOf(ctx)
	if live.cfg.Model != "pipeline-model" {
		t.Fatalf("深审链应吃到 pipeline 覆盖模型，实际 %q", live.cfg.Model)
	}
	if live.cfg.MaxTokens != 9000 {
		t.Fatalf("覆盖 MaxTokens=9000 ≥ 下限，应原样保留，实际 %d", live.cfg.MaxTokens)
	}

	// 覆盖未带 MaxTokens：下限在覆盖之后兜底到 8192。
	store := newFakeSettingsStore()
	setLLMStore(t, store)
	if err := store.Set(ctx, llmSettingsKey, &llmSettingsRecord{
		BaseURL: "https://global.example.com/v1", Model: "global-model", APIKey: mustEncrypt(t, "global-key"),
		Purposes: map[string]*llmPurposeOverride{
			LLMPurposePipeline: {FollowGlobal: false, Model: "pipeline-model", APIKey: mustEncrypt(t, "pipeline-key")},
		},
	}); err != nil {
		t.Fatalf("写入种子记录失败: %v", err)
	}
	InvalidateLLMSettings()
	live = effectiveDeepLLMOf(ctx)
	if live.cfg.Model != "pipeline-model" {
		t.Fatalf("深审链应吃到 pipeline 覆盖模型，实际 %q", live.cfg.Model)
	}
	if live.cfg.MaxTokens != 8192 {
		t.Fatalf("覆盖未带 MaxTokens 时应兜底 8192，实际 %d", live.cfg.MaxTokens)
	}
}

// TestIntelReportServiceDefaultSeamConsumesPurposeOverride 研判服务的默认接缝
// 必须按 intel_report 用途解析（此前默认 EffectiveLLMConfig，覆盖永不生效）。
func TestIntelReportServiceDefaultSeamConsumesPurposeOverride(t *testing.T) {
	seedPurposeRecord(t)
	s := NewIntelReportService()
	if s.effective == nil {
		t.Fatal("NewIntelReportService 必须装配 effective 接缝")
	}
	live := s.effective(context.Background(), config.LLMConfig{})
	if live.Model != "report-model" {
		t.Fatalf("研判服务默认接缝应吃到 intel_report 覆盖模型，实际 %q", live.Model)
	}
	if live.APIKey != "report-key" {
		t.Fatalf("研判服务默认接缝应吃到 intel_report 覆盖密钥，实际 %q", live.APIKey)
	}
}

// TestCollectionGateDefaultSeamConsumesPurposeOverride 采集 Gate 的默认接缝
// 必须按 pipeline 用途解析。
func TestCollectionGateDefaultSeamConsumesPurposeOverride(t *testing.T) {
	seedPurposeRecord(t)
	g := NewCollectionGate(config.LLMConfig{})
	if g.effective == nil {
		t.Fatal("NewCollectionGate 必须装配 effective 接缝")
	}
	live := g.effective(context.Background(), config.LLMConfig{})
	if live.Model != "pipeline-model" {
		t.Fatalf("采集 Gate 默认接缝应吃到 pipeline 覆盖模型，实际 %q", live.Model)
	}
}

// TestSentinelEvaluatorConsumesPipelineOverride 判定评测器（线上判定与离线评测
// 共用构造函数）内部按 pipeline 用途解析，评测器模型名应等于覆盖模型。
func TestSentinelEvaluatorConsumesPipelineOverride(t *testing.T) {
	seedPurposeRecord(t)
	e, err := NewSentinelEvaluator(config.SentinelConfig{}, config.LLMConfig{APIKey: "seed"})
	if err != nil {
		t.Fatalf("构建评测器失败: %v", err)
	}
	if e.ModelName() != "pipeline-model" {
		t.Fatalf("评测器应使用 pipeline 覆盖模型，实际 %q", e.ModelName())
	}
}

// TestSentinelJudgeCurrentEvaluatorConsumesPipelineOverride 判定服务的
// currentEvaluator（热更新缝）按 pipeline 用途解析，配置变化触发重建。
func TestSentinelJudgeCurrentEvaluatorConsumesPipelineOverride(t *testing.T) {
	seedPurposeRecord(t)
	j := &SentinelJudge{llmCfg: config.LLMConfig{APIKey: "seed"}, sentCfg: config.SentinelConfig{}}
	eval, err := j.currentEvaluator(context.Background())
	if err != nil {
		t.Fatalf("构建评测器失败: %v", err)
	}
	if eval.ModelName() != "pipeline-model" {
		t.Fatalf("判定服务应使用 pipeline 覆盖模型，实际 %q", eval.ModelName())
	}
}
