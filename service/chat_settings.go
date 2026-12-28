package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 对话助手设置（app_settings，经这里的读写与校验，方案 §2.11）。
//
// 四个键全部是「危险能力默认关」的闸门：写工具总闸、发包（scans:run）独立闸、
// 平台模型（llm:invoke）独立闸，以及每用户每日 token 额度。本期（b3-chat-loop）
// 只消费额度键——工具循环按它判每日配额；三个开关键的读取函数先落好，供
// 写操作闸门工作包（确认卡）与角色 scope 分支直接使用，避免两处各读各的。
//
// 所有写操作都记操作日志（Module=对话），管理员改闸门必须可追溯。

// app_settings 里的键名。前缀 chat.assistant.* 与方案一致；改键名等于改对外契约。
const (
	ChatKeyWriteToolsEnabled = "chat.assistant.write_tools_enabled"
	ChatKeyScansRunEnabled   = "chat.assistant.scans_run_enabled"
	ChatKeyLLMInvokeEnabled  = "chat.assistant.llm_invoke_enabled"
	ChatKeyDailyTokenQuota   = "chat.assistant.daily_token_quota"
)

// ChatDefaultDailyTokenQuota 是每日 token 额度的默认值（purpose='chat' 口径，
// 输入＋输出合计）。管理员可调，0 表示当日禁用对话（合法配置）。
const ChatDefaultDailyTokenQuota = 200000

// chatQuotaUpperBound 是额度入参的上限护栏：管理面不接受天文数字（typo 防护）。
const chatQuotaUpperBound = 1_000_000_000

// ChatAssistantSettings 是对话助手的当前生效设置（读出的值，含默认兜底）。
type ChatAssistantSettings struct {
	WriteToolsEnabled bool  `json:"write_tools_enabled"`
	ScansRunEnabled   bool  `json:"scans_run_enabled"`
	LLMInvokeEnabled  bool  `json:"llm_invoke_enabled"`
	DailyTokenQuota   int64 `json:"daily_token_quota"`
}

// ChatAssistantSettingsInput 是保存入参（整体替换语义：没传的键按 false/默认落库）。
// DailyTokenQuota 用指针区分「未传」（回默认 20 万）与「显式传 0」（当日禁用对话，
// 合法配置）；json 键与视图/设置键一致。
type ChatAssistantSettingsInput struct {
	WriteToolsEnabled bool   `json:"write_tools_enabled"`
	ScansRunEnabled   bool   `json:"scans_run_enabled"`
	LLMInvokeEnabled  bool   `json:"llm_invoke_enabled"`
	DailyTokenQuota   *int64 `json:"daily_token_quota,omitempty"`
}

// chatDayStartUTC 返回东八区「今天」的零点（额度日界定案：东八区）。
func chatDayStartUTC(now time.Time) time.Time {
	loc := time.FixedZone("CST", 8*3600)
	y, m, d := now.In(loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, loc)
}

// chatAssistantSettingsOf 返回设置读取入口；数据层未就绪（CLI/无库单测）时为 nil，
// 语义为全部按默认值。
//
// 读取必须看 found：settingsRepo.Get 对不存在的键返回 (false, nil)——只看 err 会把
// 「键不存在」当成「值是 0」，每日额度默认 200000 就被读成 0（0＝当日禁用对话），
// 开箱即用的对话被额度闸直接拒绝（2026-12-28 浏览器走查发现；布尔开关同路径，
// 只是默认 false 恰等于零值没暴露）。用例：TestChatAssistantSettingsDefaultsWhenNothingSaved。
func chatAssistantSettingsOf(ctx context.Context) *ChatAssistantSettings {
	out := &ChatAssistantSettings{DailyTokenQuota: ChatDefaultDailyTokenQuota}
	store := llmSettingsStoreOf()
	if store == nil {
		return out
	}
	var b bool
	if found, err := store.Get(ctx, ChatKeyWriteToolsEnabled, &b); err == nil && found {
		out.WriteToolsEnabled = b
	}
	if found, err := store.Get(ctx, ChatKeyScansRunEnabled, &b); err == nil && found {
		out.ScansRunEnabled = b
	}
	if found, err := store.Get(ctx, ChatKeyLLMInvokeEnabled, &b); err == nil && found {
		out.LLMInvokeEnabled = b
	}
	var q int64
	if found, err := store.Get(ctx, ChatKeyDailyTokenQuota, &q); err == nil && found && q >= 0 {
		out.DailyTokenQuota = q
	}
	return out
}

// GetChatAssistantSettings 返回当前设置（无库/未配置时全部为默认：三闸关、额度 20 万）。
func GetChatAssistantSettings(ctx context.Context) *ChatAssistantSettings {
	return chatAssistantSettingsOf(ctx)
}

// SaveChatAssistantSettings 校验并整体保存设置；改动写操作日志审计。
// 数据层未就绪时返回中文错误（与 SaveLLMSettings 的窄接缝同语义）。
func SaveChatAssistantSettings(ctx context.Context, in ChatAssistantSettingsInput, operator string) (*ChatAssistantSettings, error) {
	quota := int64(ChatDefaultDailyTokenQuota)
	if in.DailyTokenQuota != nil {
		quota = *in.DailyTokenQuota
	}
	if quota < 0 {
		return nil, errors.New("每日 token 额度不能为负数")
	}
	if quota > chatQuotaUpperBound {
		return nil, fmt.Errorf("每日 token 额度不能超过 %d", chatQuotaUpperBound)
	}

	store := llmSettingsStoreOf()
	if store == nil {
		return nil, errors.New("数据层未初始化，无法保存对话设置")
	}
	// app_settings 的值按 JSON 存取：标量直接 Set，Get 端同名标量读出。
	if err := store.Set(ctx, ChatKeyWriteToolsEnabled, in.WriteToolsEnabled); err != nil {
		return nil, err
	}
	if err := store.Set(ctx, ChatKeyScansRunEnabled, in.ScansRunEnabled); err != nil {
		return nil, err
	}
	if err := store.Set(ctx, ChatKeyLLMInvokeEnabled, in.LLMInvokeEnabled); err != nil {
		return nil, err
	}
	if err := store.Set(ctx, ChatKeyDailyTokenQuota, quota); err != nil {
		return nil, err
	}

	auditChatSettings(operator, in)
	return chatAssistantSettingsOf(ctx), nil
}

// auditChatSettings 把设置改动写进操作日志。失败只打日志：设置已生效，
// 审计缺失不该把管理员挡在保存结果之外（与 auditToolCall 同口径）。
func auditChatSettings(operator string, in ChatAssistantSettingsInput) {
	a := mcpAuditSink()
	if a == nil {
		return
	}
	quota := int64(ChatDefaultDailyTokenQuota)
	if in.DailyTokenQuota != nil {
		quota = *in.DailyTokenQuota
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = a.Add(ctx, &models.OperationLog{
		Username: operator,
		Action:   "chat_settings_update",
		Module:   "对话",
		Detail: fmt.Sprintf("write_tools=%v scans_run=%v llm_invoke=%v daily_token_quota=%d",
			in.WriteToolsEnabled, in.ScansRunEnabled, in.LLMInvokeEnabled, quota),
		Status:    1,
		CreatedAt: time.Now(),
		UserAgent: "chat",
	})
}

// chatQuotaUsage 汇总当前用户今天的对话 token 用量（purpose='chat' 口径）。
// 数据层不可用返回 err，调用方按放行处理（额度是运营护栏，不放大故障）。
// 声明成接缝变量：无库单测注入假用量验证额度闸，不必起数据库。
var chatQuotaUsage = func(ctx context.Context, userID string) (int64, error) {
	r := repo.Default()
	if r == nil || strings.TrimSpace(userID) == "" {
		return 0, errors.New("数据层未初始化")
	}
	return r.LLMUsage().UserTokensSince(ctx, userID, LLMPurposeChat, chatDayStartUTC(time.Now()))
}

// ErrChatQuotaExceeded 是每日额度闸的判别标记（errors.Is）：额度拒绝发生在任何落库
// 之前——超额请求不产生用户消息行，前端据此显示「本轮消息未保存」而非「已保存，可
// 重试」（api/chat_handler.go 的 streamErrorHint 按本哨兵选提示文案）。
var ErrChatQuotaExceeded = errors.New("今日对话 token 额度已用尽")

// checkChatDailyQuota 是 StreamMessage 入口的额度闸：超过当日额度返回中文业务错误
// （以 ErrChatQuotaExceeded 为根因，errors.Is 可判别）。文案里的「额度已用尽」同时是
// 前端错误气泡的判别锚点（ChatMessages.tsx），改措辞两处同笔。返回 (used, limit, nil)
// 供 run.finished 附带 quota；数据层不可用时放行（used=0）。
func checkChatDailyQuota(ctx context.Context, userID string) (int64, int64, error) {
	cfg := chatAssistantSettingsOf(ctx)
	used, err := chatQuotaUsage(ctx, userID)
	if err != nil {
		return 0, cfg.DailyTokenQuota, nil
	}
	if used >= cfg.DailyTokenQuota {
		return used, cfg.DailyTokenQuota, fmt.Errorf(
			"%w（已用 %d / 上限 %d），请明天再试或联系管理员在「设置 → 情报凭据 → 对话助手」中调整",
			ErrChatQuotaExceeded, used, cfg.DailyTokenQuota)
	}
	return used, cfg.DailyTokenQuota, nil
}
