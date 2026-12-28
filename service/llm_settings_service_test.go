package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// 测试主密钥：32 字节原始字符串，secretbox 直接接受。
const testLLMSecret = "0123456789abcdef0123456789abcdef"

// fakeSettingsStore 是 appSettingsStore 的内存假实现：Set 走 JSON 序列化、
// Get 反序列化，与真仓储的落库形态一致，验证 record 的 JSON 结构不退化。
type fakeSettingsStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newFakeSettingsStore() *fakeSettingsStore {
	return &fakeSettingsStore{data: map[string][]byte{}}
}

func (f *fakeSettingsStore) Get(_ context.Context, key string, out any) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.data[key]
	if !ok {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return false, err
	}
	return true, nil
}

func (f *fakeSettingsStore) Set(_ context.Context, key string, value any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f.data[key] = b
	return nil
}

// setLLMStore 置换设置存取入口并失效缓存，测试结束还原，避免污染同包其他用例。
func setLLMStore(t *testing.T, store appSettingsStore) {
	t.Helper()
	prev := llmSettingsStoreOf
	llmSettingsStoreOf = func() appSettingsStore { return store }
	InvalidateLLMSettings()
	t.Cleanup(func() {
		llmSettingsStoreOf = prev
		InvalidateLLMSettings()
	})
}

func mustEncrypt(t *testing.T, plain string) string {
	t.Helper()
	t.Setenv("ZRE_SECRET_KEY", testLLMSecret)
	enc, err := secretbox.EncryptText(plain)
	if err != nil {
		t.Fatalf("加密测试密钥失败: %v", err)
	}
	return enc
}

func mustDecrypt(t *testing.T, stored string) string {
	t.Helper()
	t.Setenv("ZRE_SECRET_KEY", testLLMSecret)
	plain, err := secretbox.DecryptText(stored)
	if err != nil {
		t.Fatalf("解密测试密钥失败: %v", err)
	}
	return plain
}

// assertConfigEq 逐字段比较两份模型配置，失败时带字段名报错。
func assertConfigEq(t *testing.T, name string, got, want config.LLMConfig) {
	t.Helper()
	if got.BaseURL != want.BaseURL {
		t.Errorf("%s BaseURL = %q, want %q", name, got.BaseURL, want.BaseURL)
	}
	if got.Model != want.Model {
		t.Errorf("%s Model = %q, want %q", name, got.Model, want.Model)
	}
	if got.APIKey != want.APIKey {
		t.Errorf("%s APIKey = %q, want %q", name, got.APIKey, want.APIKey)
	}
	if got.APIKeyEnv != want.APIKeyEnv {
		t.Errorf("%s APIKeyEnv = %q, want %q", name, got.APIKeyEnv, want.APIKeyEnv)
	}
	if got.Temperature != want.Temperature {
		t.Errorf("%s Temperature = %v, want %v", name, got.Temperature, want.Temperature)
	}
	if got.MaxTokens != want.MaxTokens {
		t.Errorf("%s MaxTokens = %d, want %d", name, got.MaxTokens, want.MaxTokens)
	}
	if got.TimeoutSeconds != want.TimeoutSeconds {
		t.Errorf("%s TimeoutSeconds = %d, want %d", name, got.TimeoutSeconds, want.TimeoutSeconds)
	}
}

// envFallback 构造一份「环境变量启动配置」形态的 fallback。
func envFallback() config.LLMConfig {
	return config.LLMConfig{
		BaseURL:        "https://env.example.com/v1",
		Model:          "env-model",
		APIKey:         "env-key",
		APIKeyEnv:      "ZRE_LLM_API_KEY",
		Temperature:    0.1,
		MaxTokens:      111,
		TimeoutSeconds: 11,
	}
}

// TestEffectiveLLMConfigGlobalFallbacks 锁死全局口径的既有语义（§2.9：本函数
// 行为零改动，用途覆盖只是在其上叠加 EffectiveLLMConfigFor）：
//   - 无库记录 → 原样返回 fallback；
//   - 库记录覆盖非空字段、清掉 APIKeyEnv；
//   - 密钥解密失败或密文为空 → 整体退回 fallback；
//   - 记录里为空的字段下落 fallback。
func TestEffectiveLLMConfigGlobalFallbacks(t *testing.T) {
	ctx := context.Background()
	fb := envFallback()

	t.Run("无记录原样返回fallback", func(t *testing.T) {
		setLLMStore(t, newFakeSettingsStore())
		assertConfigEq(t, "empty", EffectiveLLMConfig(ctx, fb), fb)
	})

	t.Run("记录覆盖非空字段并清掉env名", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{
			BaseURL: "https://db.example.com/v1", Model: "db-model",
			APIKey:      mustEncrypt(t, "db-key"),
			Temperature: 0.3, MaxTokens: 333, TimeoutSeconds: 33,
		}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入测试记录失败: %v", err)
		}
		InvalidateLLMSettings()

		want := fb
		want.BaseURL = "https://db.example.com/v1"
		want.Model = "db-model"
		want.APIKey = "db-key"
		want.APIKeyEnv = ""
		want.Temperature = 0.3
		want.MaxTokens = 333
		want.TimeoutSeconds = 33
		assertConfigEq(t, "db-over", EffectiveLLMConfig(ctx, fb), want)
	})

	t.Run("记录空字段下落fallback", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{APIKey: mustEncrypt(t, "db-key")}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入测试记录失败: %v", err)
		}
		InvalidateLLMSettings()

		want := fb
		want.APIKey = "db-key"
		want.APIKeyEnv = ""
		assertConfigEq(t, "partial", EffectiveLLMConfig(ctx, fb), want)
	})

	t.Run("密文解密失败整体退回fallback", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{BaseURL: "https://db.example.com/v1", APIKey: secretbox.Prefix + "corrupted"}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入测试记录失败: %v", err)
		}
		InvalidateLLMSettings()
		assertConfigEq(t, "decrypt-fail", EffectiveLLMConfig(ctx, fb), fb)
	})

	t.Run("密文为空整体退回fallback", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{APIKey: mustEncrypt(t, "   ")}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入测试记录失败: %v", err)
		}
		InvalidateLLMSettings()
		assertConfigEq(t, "blank-key", EffectiveLLMConfig(ctx, fb), fb)
	})
}

// TestEffectiveLLMConfigForPurposeOverride 用途覆盖合并：
//   - 覆盖非空字段压在全局之上、空值逐字段下落全局；
//   - follow_global=true 全下落（与 EffectiveLLMConfig 逐字段一致）；
//   - 用途自有密钥生效、为空时保留全局密钥；
//   - 未登记的用途与全局一致。
func TestEffectiveLLMConfigForPurposeOverride(t *testing.T) {
	ctx := context.Background()
	fb := envFallback()

	seed := func(t *testing.T, purposes map[string]*llmPurposeOverride) {
		t.Helper()
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			APIKey:      mustEncrypt(t, "global-key"),
			Temperature: 0.2, MaxTokens: 222, TimeoutSeconds: 22,
			Purposes: purposes,
		}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入测试记录失败: %v", err)
		}
		InvalidateLLMSettings()
	}

	global := func(t *testing.T) config.LLMConfig {
		t.Helper()
		return EffectiveLLMConfig(ctx, fb)
	}

	t.Run("覆盖非空字段空值下落全局", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeChat: {
				FollowGlobal: false,
				Model:        "chat-model", APIKey: mustEncrypt(t, "chat-key"),
				MaxTokens: 4096,
			},
		})
		got := EffectiveLLMConfigFor(ctx, fb, LLMPurposeChat)
		g := global(t)
		want := config.LLMConfig{
			BaseURL: g.BaseURL, // 覆盖层 BaseURL 为空 → 下落全局
			Model:   "chat-model",
			APIKey:  "chat-key", APIKeyEnv: "",
			Temperature:    g.Temperature, // 覆盖层为 0 → 下落全局
			MaxTokens:      4096,
			TimeoutSeconds: g.TimeoutSeconds, // 覆盖层为 0 → 下落全局
		}
		assertConfigEq(t, "merge", got, want)
	})

	t.Run("follow_global全下落", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeChat: {FollowGlobal: true, Model: "被忽略", MaxTokens: 9999},
		})
		assertConfigEq(t, "follow", EffectiveLLMConfigFor(ctx, fb, LLMPurposeChat), global(t))
	})

	t.Run("覆盖层全空下落全局", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeIntelReport: {FollowGlobal: false},
		})
		assertConfigEq(t, "blank", EffectiveLLMConfigFor(ctx, fb, LLMPurposeIntelReport), global(t))
	})

	t.Run("未登记用途与全局一致", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeChat: {FollowGlobal: false, Model: "chat-model"},
		})
		assertConfigEq(t, "absent", EffectiveLLMConfigFor(ctx, fb, LLMPurposePipeline), global(t))
	})

	t.Run("用途密钥为空保留全局密钥", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeChat: {FollowGlobal: false, Model: "chat-model"},
		})
		got := EffectiveLLMConfigFor(ctx, fb, LLMPurposeChat)
		g := global(t)
		if got.APIKey != g.APIKey || got.APIKeyEnv != g.APIKeyEnv {
			t.Fatalf("用途密钥为空时应保留全局密钥: got %q/%q want %q/%q",
				got.APIKey, got.APIKeyEnv, g.APIKey, g.APIKeyEnv)
		}
	})

	t.Run("空purpose等价全局口径", func(t *testing.T) {
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposeChat: {FollowGlobal: false, Model: "chat-model"},
		})
		assertConfigEq(t, "empty-purpose", EffectiveLLMConfigFor(ctx, fb, ""), global(t))
	})

	t.Run("覆盖后不再有输出下限", func(t *testing.T) {
		// 深审 ≥8192 / 模板 ≥16384 的下限是调用方职责（sentinel_deep / sentinel_finding），
		// 本函数必须原样透出覆盖值，不做二次放大。
		seed(t, map[string]*llmPurposeOverride{
			LLMPurposePipeline: {FollowGlobal: false, MaxTokens: 500},
		})
		if got := EffectiveLLMConfigFor(ctx, fb, LLMPurposePipeline); got.MaxTokens != 500 {
			t.Fatalf("覆盖 MaxTokens=500 应原样透出，实际 %d", got.MaxTokens)
		}
	})
}

// TestSaveLLMSettingsKeyThreeStatesWithPurposes 密钥三态（清空/换新/沿用）
// 在含 purposes 的记录上不回归，且用途覆盖在未提交时不被整体保存抹掉。
func TestSaveLLMSettingsKeyThreeStatesWithPurposes(t *testing.T) {
	ctx := context.Background()

	type saved struct {
		store *fakeSettingsStore
	}

	seed := func(t *testing.T) saved {
		t.Helper()
		t.Setenv("ZRE_SECRET_KEY", testLLMSecret)
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		rec := &llmSettingsRecord{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			APIKey: mustEncrypt(t, "global-key"),
			Purposes: map[string]*llmPurposeOverride{
				LLMPurposeChat: {
					FollowGlobal: false, BaseURL: "https://chat.example.com/v1",
					Model: "chat-model", APIKey: mustEncrypt(t, "chat-key"), MaxTokens: 4096,
				},
			},
		}
		if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
			t.Fatalf("写入种子记录失败: %v", err)
		}
		InvalidateLLMSettings()
		return saved{store: store}
	}

	input := func(apiKey string, clear bool) LLMSettingsInput {
		return LLMSettingsInput{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			APIKey: apiKey, ClearKey: clear, Temperature: 0.2, MaxTokens: 222, TimeoutSeconds: 22,
		}
	}

	readBack := func(t *testing.T, s saved) *llmSettingsRecord {
		t.Helper()
		InvalidateLLMSettings()
		var rec llmSettingsRecord
		found, err := s.store.Get(ctx, llmSettingsKey, &rec)
		if err != nil || !found {
			t.Fatalf("读回保存结果失败: found=%v err=%v", found, err)
		}
		return &rec
	}

	assertChatKept := func(t *testing.T, rec *llmSettingsRecord, wantPlain string) {
		t.Helper()
		ov := rec.Purposes[LLMPurposeChat]
		if ov == nil {
			t.Fatal("保存后用途 chat 的覆盖丢失")
		}
		if got := mustDecrypt(t, ov.APIKey); got != wantPlain {
			t.Fatalf("用途 chat 密钥 = %q, want %q", got, wantPlain)
		}
		if ov.Model != "chat-model" || ov.MaxTokens != 4096 {
			t.Fatalf("用途 chat 其他字段应原样保留: model=%q max_tokens=%d", ov.Model, ov.MaxTokens)
		}
	}

	t.Run("留空沿用旧密钥且用途保留", func(t *testing.T) {
		s := seed(t)
		view, err := SaveLLMSettings(ctx, input("", false), "tester")
		if err != nil {
			t.Fatalf("保存失败: %v", err)
		}
		if !view.APIKeyConfigured || view.APIKeyMasked == "" {
			t.Fatalf("沿用旧密钥后视图应显示已配置: %+v", view)
		}
		rec := readBack(t, s)
		if got := mustDecrypt(t, rec.APIKey); got != "global-key" {
			t.Fatalf("留空应沿用旧全局密钥，实际 %q", got)
		}
		assertChatKept(t, rec, "chat-key")
	})

	t.Run("传新值重新加密且用途保留", func(t *testing.T) {
		s := seed(t)
		view, err := SaveLLMSettings(ctx, input("sk-new-key", false), "tester")
		if err != nil {
			t.Fatalf("保存失败: %v", err)
		}
		if !view.APIKeyConfigured {
			t.Fatal("换了新密钥后视图应显示已配置")
		}
		rec := readBack(t, s)
		if got := mustDecrypt(t, rec.APIKey); got != "sk-new-key" {
			t.Fatalf("传新值应重新加密，实际解出 %q", got)
		}
		assertChatKept(t, rec, "chat-key")
	})

	t.Run("显式清空密钥且用途保留", func(t *testing.T) {
		s := seed(t)
		view, err := SaveLLMSettings(ctx, input("", true), "tester")
		if err != nil {
			t.Fatalf("保存失败: %v", err)
		}
		if view.APIKeyConfigured {
			t.Fatal("显式清空后视图不应显示已配置")
		}
		rec := readBack(t, s)
		if rec.APIKey != "" {
			t.Fatalf("显式清空后密文应为空，实际 %q", rec.APIKey)
		}
		assertChatKept(t, rec, "chat-key")
	})

	t.Run("提交用途覆盖时逐用途密钥三态", func(t *testing.T) {
		s := seed(t)
		// chat 提交 follow_global=true 但不传密钥 → 沿用旧密文；intel_report 新登记且自带密钥。
		view, err := SaveLLMSettings(ctx, LLMSettingsInput{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			APIKey: "sk-new-key",
			Purposes: map[string]LLMPurposeInput{
				LLMPurposeChat: {FollowGlobal: true},
				LLMPurposeIntelReport: {
					FollowGlobal: false, Model: "intel-model", APIKey: "intel-key", MaxTokens: 8192,
				},
			},
		}, "tester")
		if err != nil {
			t.Fatalf("保存失败: %v", err)
		}
		if len(view.Purposes) != 2 {
			t.Fatalf("视图应回 2 个用途覆盖，实际 %d: %+v", len(view.Purposes), view.Purposes)
		}
		rec := readBack(t, s)
		chat := rec.Purposes[LLMPurposeChat]
		if chat == nil || !chat.FollowGlobal {
			t.Fatal("chat 覆盖应更新为 follow_global=true")
		}
		// 用途提交是整体替换：未提交的字段不与旧值合并（不静默保留），
		// 只有密文按三态沿用——不传密钥 → 保留旧密文。
		if got := mustDecrypt(t, chat.APIKey); got != "chat-key" {
			t.Fatalf("用途 chat 不传密钥应沿用旧密文，实际 %q", got)
		}
		if chat.Model != "" || chat.MaxTokens != 0 {
			t.Fatalf("用途提交应整体替换（不与旧值合并），实际 model=%q max_tokens=%d", chat.Model, chat.MaxTokens)
		}
		intel := rec.Purposes[LLMPurposeIntelReport]
		if intel == nil {
			t.Fatal("pipeline 之外的 intel_report 覆盖丢失")
		}
		if got := mustDecrypt(t, intel.APIKey); got != "intel-key" {
			t.Fatalf("intel_report 新密钥应加密落库，实际 %q", got)
		}
		// pipeline 未提交 → 不在记录里，也不该被凭空造出来。
		if _, ok := rec.Purposes[LLMPurposePipeline]; ok {
			t.Fatal("未提交的用途不应被凭空造出")
		}
	})

	t.Run("用途显式清空密钥", func(t *testing.T) {
		s := seed(t)
		if _, err := SaveLLMSettings(ctx, LLMSettingsInput{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			Purposes: map[string]LLMPurposeInput{
				LLMPurposeChat: {FollowGlobal: false, ClearKey: true, Model: "chat-model"},
			},
		}, "tester"); err != nil {
			t.Fatalf("保存失败: %v", err)
		}
		rec := readBack(t, s)
		chat := rec.Purposes[LLMPurposeChat]
		if chat == nil || chat.APIKey != "" {
			t.Fatalf("用途显式清空后密文应为空，实际 %+v", chat)
		}
	})

	t.Run("未知用途键被拒绝", func(t *testing.T) {
		s := seed(t)
		_, err := SaveLLMSettings(ctx, LLMSettingsInput{
			BaseURL: "https://global.example.com/v1", Model: "global-model",
			Purposes: map[string]LLMPurposeInput{
				"nope": {FollowGlobal: true},
			},
		}, "tester")
		if err == nil || !strings.Contains(err.Error(), "不支持的模型用途") {
			t.Fatalf("未知用途键应被拒绝且报中文错误，实际 err=%v", err)
		}
		// 拒绝后原记录不被破坏。
		rec := readBack(t, s)
		assertChatKept(t, rec, "chat-key")
	})
}

// newFakeOpenAI 构造一个假 OpenAI 兼容端点：无 tools 字段的请求按 ping 应答，
// 带 tools 字段的请求按 scenario 应答（tools / notools / connerr）。
func newFakeOpenAI(t *testing.T, model string, scenario string) *httptest.Server {
	t.Helper()
	completion := func(content string, toolCalls []map[string]any) string {
		msg := map[string]any{"role": "assistant", "content": content}
		if toolCalls != nil {
			msg["tool_calls"] = toolCalls
		}
		body := map[string]any{
			"id": "chatcmpl-test", "object": "chat.completion", "created": 1700000000,
			"model":   model,
			"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
		}
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("构造假响应失败: %v", err)
		}
		return string(b)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1<<16)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(body, `"tools"`) {
			// 连通 ping：普通文本应答
			_, _ = w.Write([]byte(completion("可用", nil)))
			return
		}
		switch scenario {
		case "tools":
			tc := []map[string]any{{
				"id": "call_1", "type": "function",
				"function": map[string]any{"name": "probe_ready", "arguments": "{}"},
			}}
			// 工具调用的真实形态是 content 为空：恰好验证探测路径不被
			// 「空内容」判定吞掉（探测模型已关应用层重试）。
			_, _ = w.Write([]byte(completion("", tc)))
		case "notools":
			_, _ = w.Write([]byte(completion("好的，我直接回答，不调用工具。", nil)))
		case "connerr":
			// 不回包直接断连：探测请求的连接错误
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			_ = conn.Close()
		default:
			http.Error(w, "unknown scenario", http.StatusInternalServerError)
		}
	}))
}

// TestTestLLMSettingsToolProbe 能力探测三分支（httptest 假 OpenAI 服务）：
// 带 tool_calls 判支持、无 tool_calls 判不支持、探测请求连接错误判不支持；
// 结论落 llmSettingsRecord，并经 GetLLMSettings 视图的 supports_tools 读回。
func TestTestLLMSettingsToolProbe(t *testing.T) {
	ctx := context.Background()

	// run 跑一次完整探测；withRecord 决定是否有库记录（落库断言的前提）。
	run := func(t *testing.T, scenario string, withRecord bool) (*LLMSettingsView, *fakeSettingsStore) {
		t.Helper()
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		if withRecord {
			rec := &llmSettingsRecord{
				BaseURL: "https://global.example.com/v1", Model: "global-model",
				APIKey: mustEncrypt(t, "global-key"),
			}
			if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
				t.Fatalf("写入种子记录失败: %v", err)
			}
			InvalidateLLMSettings()
		}
		srv := newFakeOpenAI(t, "test-model", scenario)
		t.Cleanup(srv.Close)

		out, err := TestLLMSettings(ctx, LLMSettingsInput{
			BaseURL: srv.URL, Model: "test-model", APIKey: "sk-test",
			TimeoutSeconds: 5, MaxTokens: 64,
		})
		if err != nil {
			t.Fatalf("TestLLMSettings 失败: %v", err)
		}
		if out.Reply == "" {
			t.Fatal("连通 ping 应有模型原话作为证据")
		}
		if !withRecord {
			return nil, store
		}
		view, verr := GetLLMSettings(ctx)
		if verr != nil {
			t.Fatalf("读视图失败: %v", verr)
		}
		return view, store
	}

	t.Run("带tool_calls判支持并落库", func(t *testing.T) {
		view, store := run(t, "tools", true)
		if view.SupportsTools == nil || !*view.SupportsTools {
			t.Fatalf("tool_calls 应判支持，视图 supports_tools=%v", view.SupportsTools)
		}
		// 结论随探测时间落 llmSettingsRecord。
		var rec llmSettingsRecord
		InvalidateLLMSettings()
		found, err := store.Get(ctx, llmSettingsKey, &rec)
		if err != nil || !found {
			t.Fatalf("读回记录失败: found=%v err=%v", found, err)
		}
		if rec.SupportsTools == nil || !*rec.SupportsTools || rec.SupportsToolsCheckedAt == nil {
			t.Fatalf("探测结论与时间应落记录: %+v", rec.SupportsTools)
		}
	})

	t.Run("无tool_calls判不支持", func(t *testing.T) {
		view, _ := run(t, "notools", true)
		if view.SupportsTools == nil || *view.SupportsTools {
			t.Fatalf("无 tool_calls 应判不支持，视图 supports_tools=%v", view.SupportsTools)
		}
	})

	t.Run("探测连接错误判不支持", func(t *testing.T) {
		view, _ := run(t, "connerr", true)
		if view.SupportsTools == nil || *view.SupportsTools {
			t.Fatalf("连接错误应判不支持，视图 supports_tools=%v", view.SupportsTools)
		}
	})

	t.Run("无库记录不落库仅回响应", func(t *testing.T) {
		// env 配置（无库记录）：探测结论只回给调用方，不凭空造一条设置记录。
		_, store := run(t, "tools", false)
		if found, _ := store.Get(ctx, llmSettingsKey, &llmSettingsRecord{}); found {
			t.Fatal("无库记录时不应凭空造出设置记录")
		}
	})

	t.Run("未配置密钥报错", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		_, err := TestLLMSettings(ctx, LLMSettingsInput{})
		if err == nil || !strings.Contains(err.Error(), "未配置 API Key") {
			t.Fatalf("未配置密钥应明确报错，实际 err=%v", err)
		}
	})
}

// TestGetLLMSettingsSupportsToolsAndPurposes 视图三态与用途掩码：
// supports_tools 未探测=nil、探测过=值；用途覆盖只回掩码不回明文。
func TestGetLLMSettingsSupportsToolsAndPurposes(t *testing.T) {
	ctx := context.Background()

	t.Run("未探测为nil", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		if err := store.Set(ctx, llmSettingsKey, &llmSettingsRecord{
			BaseURL: "https://global.example.com/v1", Model: "m", APIKey: mustEncrypt(t, "k"),
		}); err != nil {
			t.Fatalf("写入失败: %v", err)
		}
		InvalidateLLMSettings()
		view, err := GetLLMSettings(ctx)
		if err != nil {
			t.Fatalf("读视图失败: %v", err)
		}
		if view.SupportsTools != nil {
			t.Fatalf("未探测应返回 nil，实际 %v", *view.SupportsTools)
		}
	})

	t.Run("探测结果与用途掩码", func(t *testing.T) {
		store := newFakeSettingsStore()
		setLLMStore(t, store)
		supported := false
		now := time.Now()
		if err := store.Set(ctx, llmSettingsKey, &llmSettingsRecord{
			BaseURL: "https://global.example.com/v1", Model: "m", APIKey: mustEncrypt(t, "k"),
			SupportsTools:          &supported,
			SupportsToolsCheckedAt: &now,
			Purposes: map[string]*llmPurposeOverride{
				LLMPurposeChat: {FollowGlobal: false, Model: "chat-model", APIKey: mustEncrypt(t, "chat-key")},
			},
		}); err != nil {
			t.Fatalf("写入失败: %v", err)
		}
		InvalidateLLMSettings()
		view, err := GetLLMSettings(ctx)
		if err != nil {
			t.Fatalf("读视图失败: %v", err)
		}
		if view.SupportsTools == nil || *view.SupportsTools {
			t.Fatalf("supports_tools 应为 false，实际 %v", view.SupportsTools)
		}
		if len(view.Purposes) != 1 {
			t.Fatalf("应回 1 个用途覆盖，实际 %d", len(view.Purposes))
		}
		pv := view.Purposes[0]
		if pv.Purpose != LLMPurposeChat || !pv.APIKeyConfigured || pv.APIKeyMasked == "" {
			t.Fatalf("用途视图不应为空且只回掩码: %+v", pv)
		}
		if strings.Contains(pv.APIKeyMasked, "chat-key") {
			t.Fatalf("掩码泄露明文: %q", pv.APIKeyMasked)
		}
	})

	t.Run("env配置未探测用途为空", func(t *testing.T) {
		setLLMStore(t, newFakeSettingsStore())
		view, err := GetLLMSettings(ctx)
		if err != nil {
			t.Fatalf("读视图失败: %v", err)
		}
		if view.SupportsTools != nil || len(view.Purposes) != 0 {
			t.Fatalf("env 配置下 supports_tools 应为 nil、用途应为空: %v %+v", view.SupportsTools, view.Purposes)
		}
	})
}

// TestLLMUsageReportAggregation 用量按用途汇总：聚合键原样透传（含存量
// poc_audit_l2，不存在 poc_audit 这个值也不做白名单过滤），合计正确。
func TestLLMUsageReportAggregation(t *testing.T) {
	ctx := context.Background()

	setUsageRows := func(t *testing.T, rows []repo.PurposeSummary, err error) {
		t.Helper()
		prev := llmUsageRows
		llmUsageRows = func(_ context.Context, _ time.Time) ([]repo.PurposeSummary, error) {
			return rows, err
		}
		t.Cleanup(func() { llmUsageRows = prev })
	}

	t.Run("存量poc_audit_l2键透传与合计", func(t *testing.T) {
		setUsageRows(t, []repo.PurposeSummary{
			{Purpose: "sentinel_judge", Calls: 3, PromptTokens: 100, CompletionTokens: 50, CostUSD: 0.5},
			{Purpose: "poc_audit_l2", Calls: 2, PromptTokens: 200, CompletionTokens: 80, CostUSD: 0.2},
			{Purpose: LLMPurposeChat, Calls: 1, PromptTokens: 10, CompletionTokens: 5, CostUSD: 0.01},
		}, nil)
		report, err := GetLLMUsageReport(ctx, 30)
		if err != nil {
			t.Fatalf("汇总失败: %v", err)
		}
		if len(report.Items) != 3 {
			t.Fatalf("应透出 3 个用途，实际 %d: %+v", len(report.Items), report.Items)
		}
		found := false
		for _, item := range report.Items {
			if item.Purpose == "poc_audit_l2" {
				found = true
				if item.TotalTokens != 280 {
					t.Fatalf("poc_audit_l2 total_tokens = %d, want 280", item.TotalTokens)
				}
			}
			if item.Purpose == "poc_audit" {
				t.Fatal("不存在 poc_audit 这个用途键，出现即为脏数据")
			}
		}
		if !found {
			t.Fatal("存量 poc_audit_l2 键必须原样透出，不得被白名单过滤掉")
		}
		want := LLMPurposeUsage{Purpose: "all", Calls: 6, PromptTokens: 310, CompletionTokens: 135, TotalTokens: 445, CostUSD: 0.71}
		got := report.Total
		if got.Calls != want.Calls || got.PromptTokens != want.PromptTokens ||
			got.CompletionTokens != want.CompletionTokens || got.TotalTokens != want.TotalTokens ||
			got.CostUSD < want.CostUSD-1e-9 || got.CostUSD > want.CostUSD+1e-9 {
			t.Fatalf("合计不符: got %+v want %+v", got, want)
		}
	})

	t.Run("查询失败返回错误", func(t *testing.T) {
		setUsageRows(t, nil, errors.New("db down"))
		if _, err := GetLLMUsageReport(ctx, 30); err == nil {
			t.Fatal("查询失败应返回错误而不是空报告")
		}
	})

	t.Run("窗口天数边界", func(t *testing.T) {
		setUsageRows(t, []repo.PurposeSummary{}, nil)
		before := time.Now()
		report, err := GetLLMUsageReport(ctx, 0)
		if err != nil {
			t.Fatalf("days=0 应回落默认 30: %v", err)
		}
		if d := report.Since.Sub(before.AddDate(0, 0, -30)); d < -time.Minute || d > time.Minute {
			t.Fatalf("days=0 的窗口起点应约为 30 天前，实际 %v（偏移 %v）", report.Since, d)
		}
		before = time.Now()
		report, err = GetLLMUsageReport(ctx, 9999)
		if err != nil {
			t.Fatalf("days 超上限应收敛: %v", err)
		}
		if d := report.Since.Sub(before.AddDate(0, 0, -365)); d < -time.Minute || d > time.Minute {
			t.Fatalf("days 超上限应收敛到 365，实际偏移 %v", d)
		}
	})
}
