package service

import (
	"context"
	"errors"
	"testing"
)

// TestChatAssistantSettingsDefaultsWhenNothingSaved 钉死「从未保存过」的默认值。
//
// 回归背景（2026-12-28 浏览器走查发现）：settingsRepo.Get 对不存在的键返回
// (found=false, err=nil)，读取处曾丢弃 found、只看 err——缺键被当成「值是 0」，
// 每日额度默认 200000 被读成 0（0＝当日禁用对话），开箱即用的对话被额度闸拒绝。
// 三个布尔开关走同一条路径，只是默认 false 恰等于零值没暴露，所以一并断言。
// 假仓储的 Get 语义与真仓储一致（缺键 false, nil），本用例在修复前必红。
func TestChatAssistantSettingsDefaultsWhenNothingSaved(t *testing.T) {
	ctx := context.Background()

	// 什么都没存：三闸关、额度 200000；用量 0 不得被额度闸拒绝。
	setLLMStore(t, newFakeSettingsStore())
	prevUsage := chatQuotaUsage
	chatQuotaUsage = func(context.Context, string) (int64, error) { return 0, nil }
	t.Cleanup(func() { chatQuotaUsage = prevUsage })

	st := chatAssistantSettingsOf(ctx)
	if st.WriteToolsEnabled || st.ScansRunEnabled || st.LLMInvokeEnabled {
		t.Fatalf("未保存时三个开关应全关（危险能力默认关）: %+v", st)
	}
	if st.DailyTokenQuota != ChatDefaultDailyTokenQuota {
		t.Fatalf("未保存时每日额度应为默认 %d，得到 %d", ChatDefaultDailyTokenQuota, st.DailyTokenQuota)
	}
	if _, limit, err := checkChatDailyQuota(ctx, "user-1"); err != nil || limit != ChatDefaultDailyTokenQuota {
		t.Fatalf("默认额度下用量 0 不应被拒（limit=%d）: %v", limit, err)
	}

	// 显式存 0 仍是合法配置：当日禁用对话。found=true 时读出 0，不能被默认值盖掉。
	store := newFakeSettingsStore()
	if err := store.Set(ctx, ChatKeyDailyTokenQuota, int64(0)); err != nil {
		t.Fatalf("写入额度 0 失败: %v", err)
	}
	setLLMStore(t, store)
	if got := chatAssistantSettingsOf(ctx).DailyTokenQuota; got != 0 {
		t.Fatalf("显式保存的 0 应原样读出，得到 %d", got)
	}
	if _, _, err := checkChatDailyQuota(ctx, "user-1"); !errors.Is(err, ErrChatQuotaExceeded) {
		t.Fatalf("额度 0 ＝ 当日禁用对话，应 ErrChatQuotaExceeded，得到 %v", err)
	}

	// 只存了开关、没存额度：额度仍回默认，不被另一个键的存在与否影响。
	store2 := newFakeSettingsStore()
	if err := store2.Set(ctx, ChatKeyWriteToolsEnabled, true); err != nil {
		t.Fatalf("写入开关失败: %v", err)
	}
	setLLMStore(t, store2)
	st2 := chatAssistantSettingsOf(ctx)
	if !st2.WriteToolsEnabled || st2.DailyTokenQuota != ChatDefaultDailyTokenQuota {
		t.Fatalf("只存开关时额度应仍为默认: %+v", st2)
	}
}
