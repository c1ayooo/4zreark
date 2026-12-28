package service

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 写操作闸门与确认流的验收测试（对话模块方案 §2.11，b5-write-gate）。
//
// 全部用例离线跑：设置读写走 fakeSettingsStore（llm_settings_service_test.go，同包）、
// 台账与会话走 chat_write_gate 专用假实现、Dispatch/审计走包级接缝。覆盖：
//   - 验收①：四个设置键默认值 ＋ 总闸关（默认）时 operator/admin 循环不出现任何
//     写工具与 request_intel_analysis（注册断言）；
//   - 验收②：开闸后写工具动态附加、调用落 pending_confirm 不执行、模型收到等待文本；
//   - 验收③：confirm 复核（开关已关 / viewer 无 scope / scans:run 独立开关）＋
//     项目边界三条专门用例（无新参数 / 缺 project_id / 发包守卫行为不变）；
//   - 验收④：执行成功后台账行更新并回执消息回填会话（刷新回放一致）；
//   - 验收⑤：设置改动写操作日志（Module=对话）。

// ---------------- 假实现与接缝装配 ----------------

// writeGateFakeLedger 同时实现 chatLedgerStore（循环内三方法）与
// chatConfirmLedgerStore（confirm 的 Get/Confirm），语义对齐 repo.chatToolCallRepo：
// Get/Confirm 按（行 id＋会话＋用户）三键定位，任何一键不符都是 ErrNotFound。
type writeGateFakeLedger struct {
	mu       sync.Mutex
	rows     []repo.ChatToolCall
	nextID   int64
	attached map[int64]int64
}

func newWriteGateLedger() *writeGateFakeLedger {
	return &writeGateFakeLedger{nextID: 900, attached: map[int64]int64{}}
}

func (f *writeGateFakeLedger) InsertRunning(_ context.Context, c *repo.ChatToolCall) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	c.ID = f.nextID
	if c.Status == "" {
		c.Status = repo.ChatToolCallRunning
	}
	f.rows = append(f.rows, *c)
	return nil
}

func (f *writeGateFakeLedger) Finish(_ context.Context, c *repo.ChatToolCall) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == c.ID {
			f.rows[i].Status = c.Status
			f.rows[i].ResultText = c.ResultText
			f.rows[i].Error = c.Error
			f.rows[i].DurationMS = c.DurationMS
		}
	}
	return nil
}

func (f *writeGateFakeLedger) AttachMessages(_ context.Context, messageID int64, ids []int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		f.attached[id] = messageID
	}
	return nil
}

func (f *writeGateFakeLedger) Get(_ context.Context, id int64, conversationID, userID string) (*repo.ChatToolCall, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].ConversationID == conversationID && f.rows[i].UserID == userID {
			out := f.rows[i]
			return &out, nil
		}
	}
	return nil, repo.ErrNotFound
}

func (f *writeGateFakeLedger) ClaimForConfirm(_ context.Context, id int64, conversationID, userID string) (*repo.ChatToolCall, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].ConversationID == conversationID && f.rows[i].UserID == userID {
			// 与真仓储同语义：status 条件不满足（含行不存在、跨用户、状态已变）
			// 一律 ErrNotFound，由调用方用 Get 细分。
			if f.rows[i].Status != repo.ChatToolCallPendingConfirm {
				return nil, repo.ErrNotFound
			}
			f.rows[i].Status = repo.ChatToolCallExecuting
			now := time.Now()
			f.rows[i].ConfirmedAt = &now
			out := f.rows[i]
			return &out, nil
		}
	}
	return nil, repo.ErrNotFound
}

func (f *writeGateFakeLedger) Deny(_ context.Context, id int64, conversationID, userID, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].ConversationID == conversationID && f.rows[i].UserID == userID {
			if f.rows[i].Status != repo.ChatToolCallPendingConfirm {
				return repo.ErrNotFound
			}
			f.rows[i].Status = repo.ChatToolCallDenied
			f.rows[i].ResultText = reason
			now := time.Now()
			f.rows[i].ConfirmedAt = &now
			return nil
		}
	}
	return repo.ErrNotFound
}

func (f *writeGateFakeLedger) Confirm(_ context.Context, id int64, conversationID, userID, status, resultText string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].ID == id && f.rows[i].ConversationID == conversationID && f.rows[i].UserID == userID {
			// 真仓储只从 executing 收尾（认领后的回填），假实现保持同一契约。
			if f.rows[i].Status != repo.ChatToolCallExecuting {
				return repo.ErrNotFound
			}
			f.rows[i].Status = status
			f.rows[i].ResultText = resultText
			now := time.Now()
			f.rows[i].ConfirmedAt = &now
			return nil
		}
	}
	return repo.ErrNotFound
}

func (f *writeGateFakeLedger) lastRow() repo.ChatToolCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rows[len(f.rows)-1]
}

func (f *writeGateFakeLedger) rowByID(id int64) (repo.ChatToolCall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.ID == id {
			return r, true
		}
	}
	return repo.ChatToolCall{}, false
}

// installWriteGateLedger 同时接上循环侧与 confirm 侧的台账接缝（同一假实例）。
// store 由调用方持有传入（回执消息断言要用同一个实例）。
func installWriteGateLedger(t *testing.T, store chatSessionStore, led *writeGateFakeLedger) {
	t.Helper()
	installChatSeams(t, store, led)
	prev := chatConfirmLedgerStoreOf
	chatConfirmLedgerStoreOf = func() chatConfirmLedgerStore { return led }
	t.Cleanup(func() { chatConfirmLedgerStoreOf = prev })
}

// setChatSwitches 写入三个闸门键（额度键不碰，走默认 20 万）。
func setChatSwitches(t *testing.T, writeTools, scansRun, llmInvoke bool) {
	t.Helper()
	st := newFakeSettingsStore()
	ctx := context.Background()
	if err := st.Set(ctx, ChatKeyWriteToolsEnabled, writeTools); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}
	if err := st.Set(ctx, ChatKeyScansRunEnabled, scansRun); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}
	if err := st.Set(ctx, ChatKeyLLMInvokeEnabled, llmInvoke); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}
	setLLMStore(t, st)
}

// dispatchCounter 接管 chatDispatch：计数、记录入参，返回固定结果。
// isErr=true 时返回 toolError；capture 非空时按台账参数断言用。
type dispatchCounter struct {
	mu    sync.Mutex
	calls int
	names []string
	args  []json.RawMessage
}

func installDispatchCounter(t *testing.T, res *mcpToolResult) *dispatchCounter {
	t.Helper()
	c := &dispatchCounter{}
	prev := chatDispatch
	chatDispatch = func(_ context.Context, _ *MCPService, _ Caller, name string, args json.RawMessage) *mcpToolResult {
		c.mu.Lock()
		c.calls++
		c.names = append(c.names, name)
		c.args = append(c.args, args)
		c.mu.Unlock()
		return res
	}
	t.Cleanup(func() { chatDispatch = prev })
	return c
}

func (c *dispatchCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func (c *dispatchCounter) lastArgs() json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.args) == 0 {
		return nil
	}
	return c.args[len(c.args)-1]
}

// fakeAuditSink 是 repo.AuditRepo 的内存假实现，只记 Add。
type fakeAuditSink struct {
	mu   sync.Mutex
	logs []*models.OperationLog
}

func (f *fakeAuditSink) Add(_ context.Context, l *models.OperationLog) error {
	f.mu.Lock()
	f.logs = append(f.logs, l)
	f.mu.Unlock()
	return nil
}

func (f *fakeAuditSink) List(context.Context, int) ([]*models.OperationLog, error) { return nil, nil }

func (f *fakeAuditSink) ListFiltered(context.Context, repo.AuditFilter) ([]*models.OperationLog, int64, error) {
	return nil, 0, nil
}

func (f *fakeAuditSink) all() []*models.OperationLog {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*models.OperationLog(nil), f.logs...)
}

func installAuditSink(t *testing.T) *fakeAuditSink {
	t.Helper()
	f := &fakeAuditSink{}
	prev := mcpAuditSink
	mcpAuditSink = func() repo.AuditRepo { return f }
	t.Cleanup(func() { mcpAuditSink = prev })
	return f
}

func int64Ptr(v int64) *int64 { return &v }

func captureSend() (func(string, map[string]any) error, func() []ChatStreamEvent) {
	var mu sync.Mutex
	var evs []ChatStreamEvent
	return func(typ string, p map[string]any) error {
			mu.Lock()
			evs = append(evs, ChatStreamEvent{Type: typ, Payload: p})
			mu.Unlock()
			return nil
		}, func() []ChatStreamEvent {
			mu.Lock()
			defer mu.Unlock()
			return append([]ChatStreamEvent(nil), evs...)
		}
}

// seedPendingRow 直接落一行 pending_confirm（模拟循环内确认流已发生）。
func seedPendingRow(t *testing.T, led *writeGateFakeLedger, convID, userID, toolName, args string) int64 {
	t.Helper()
	row := &repo.ChatToolCall{
		ConversationID: convID,
		UserID:         userID,
		ToolName:       toolName,
		Module:         chatModuleForTool(mustToolHandler(t, toolName)),
		Args:           json.RawMessage(args),
		Status:         repo.ChatToolCallPendingConfirm,
	}
	if err := led.InsertRunning(context.Background(), row); err != nil {
		t.Fatalf("落 pending 行失败: %v", err)
	}
	return row.ID
}

func mustToolHandler(t *testing.T, name string) mcpToolHandler {
	t.Helper()
	h, ok := chatFindTool(NewMCPService(), name)
	if !ok {
		t.Fatalf("注册表缺工具 %s", name)
	}
	return h
}

func resultText(res *mcpToolResult) string {
	out, _, _ := chatToolResultText(res)
	return out
}

// ---------------- 验收①：设置默认值 ＋ 总闸关时注册断言 ----------------

// TestChatAssistantSettingsDefaults 验收①（默认值）：三个闸门键默认 false、
// daily_token_quota 默认 200000；键名与方案 §2.11 一致（键名即对外契约）。
func TestChatAssistantSettingsDefaults(t *testing.T) {
	// 键名钉死：改键名等于改对外契约（chat_settings.go 头注释同笔提醒）。
	if ChatKeyWriteToolsEnabled != "chat.assistant.write_tools_enabled" ||
		ChatKeyScansRunEnabled != "chat.assistant.scans_run_enabled" ||
		ChatKeyLLMInvokeEnabled != "chat.assistant.llm_invoke_enabled" ||
		ChatKeyDailyTokenQuota != "chat.assistant.daily_token_quota" {
		t.Fatalf("设置键名漂移: %s / %s / %s / %s",
			ChatKeyWriteToolsEnabled, ChatKeyScansRunEnabled, ChatKeyLLMInvokeEnabled, ChatKeyDailyTokenQuota)
	}
	st := GetChatAssistantSettings(context.Background())
	if st.WriteToolsEnabled || st.ScansRunEnabled || st.LLMInvokeEnabled {
		t.Errorf("三个闸门键默认应全关: %+v", st)
	}
	if st.DailyTokenQuota != ChatDefaultDailyTokenQuota || ChatDefaultDailyTokenQuota != 200000 {
		t.Errorf("daily_token_quota 默认 = %d, want 200000", st.DailyTokenQuota)
	}
}

// TestChatAssistantSettingsInputJSONBinding 锁死 PUT /api/chat/settings 的请求键名：
// daily_token_quota 必须能绑进指针——缺 json 标签时 encoding/json 会静默丢键，
// 额度永远回默认；未传时指针为 nil（整体替换语义，按默认落库）。
func TestChatAssistantSettingsInputJSONBinding(t *testing.T) {
	var in ChatAssistantSettingsInput
	body := []byte(`{"write_tools_enabled":true,"scans_run_enabled":false,"llm_invoke_enabled":true,"daily_token_quota":123456}`)
	if err := json.Unmarshal(body, &in); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !in.WriteToolsEnabled || in.ScansRunEnabled || !in.LLMInvokeEnabled {
		t.Errorf("布尔键绑定不符: %+v", in)
	}
	if in.DailyTokenQuota == nil || *in.DailyTokenQuota != 123456 {
		t.Errorf("daily_token_quota 应绑定为 123456，got %v", in.DailyTokenQuota)
	}
	var in2 ChatAssistantSettingsInput
	if err := json.Unmarshal([]byte(`{"write_tools_enabled":true}`), &in2); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if in2.DailyTokenQuota != nil {
		t.Errorf("未传额度指针应为 nil（按默认落库），got %v", *in2.DailyTokenQuota)
	}
}

// TestChatAssistantSettingsSaveAudit 验收①＋⑤：保存经校验、写后读回一致、
// 每次改动写一条操作日志（Module=对话）；非法额度拒绝且不落审计。
func TestChatAssistantSettingsSaveAudit(t *testing.T) {
	setLLMStore(t, newFakeSettingsStore())
	audit := installAuditSink(t)
	ctx := context.Background()

	quota := int64(300000)
	st, err := SaveChatAssistantSettings(ctx, ChatAssistantSettingsInput{
		WriteToolsEnabled: true,
		ScansRunEnabled:   false,
		LLMInvokeEnabled:  true,
		DailyTokenQuota:   &quota,
	}, "op-admin")
	if err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if !st.WriteToolsEnabled || st.ScansRunEnabled || !st.LLMInvokeEnabled || st.DailyTokenQuota != 300000 {
		t.Errorf("保存返回值不符: %+v", st)
	}
	// 写后读回（同一存储）
	if got := GetChatAssistantSettings(ctx); got.DailyTokenQuota != 300000 || !got.WriteToolsEnabled || !got.LLMInvokeEnabled {
		t.Errorf("读回不符: %+v", got)
	}
	// 操作日志：Module=对话、Action=chat_settings_update、明细含四个键值
	logs := audit.all()
	if len(logs) != 1 {
		t.Fatalf("应落一条操作日志，实际 %d", len(logs))
	}
	l := logs[0]
	if l.Module != "对话" || l.Action != "chat_settings_update" || l.Username != "op-admin" {
		t.Errorf("操作日志归属不符: module=%s action=%s username=%s", l.Module, l.Action, l.Username)
	}
	if !strings.Contains(l.Detail, "write_tools=true") ||
		!strings.Contains(l.Detail, "scans_run=false") ||
		!strings.Contains(l.Detail, "llm_invoke=true") ||
		!strings.Contains(l.Detail, "daily_token_quota=300000") {
		t.Errorf("操作日志明细缺键值: %s", l.Detail)
	}

	// 非法额度：负数 / 超上限都拒绝且不落审计
	before := len(audit.all())
	if _, err := SaveChatAssistantSettings(ctx, ChatAssistantSettingsInput{DailyTokenQuota: int64Ptr(-1)}, "op-admin"); err == nil ||
		!strings.Contains(err.Error(), "不能为负") {
		t.Errorf("负额度应拒绝，got %v", err)
	}
	if _, err := SaveChatAssistantSettings(ctx, ChatAssistantSettingsInput{DailyTokenQuota: int64Ptr(chatQuotaUpperBound + 1)}, "op-admin"); err == nil ||
		!strings.Contains(err.Error(), "不能超过") {
		t.Errorf("超上限额度应拒绝，got %v", err)
	}
	if got := len(audit.all()); got != before {
		t.Errorf("被拒绝的保存不应落操作日志，before=%d after=%d", before, got)
	}
}

// TestWriteGateClosedExcludesWriteTools 验收①（注册断言）：总闸关（默认）时，
// operator/admin 的工具循环里不出现任何写工具与受控工具 request_intel_analysis；
// 只读目录不受影响。逐个注册表条目断言，不依赖个别工具名。
func TestWriteGateClosedExcludesWriteTools(t *testing.T) {
	// 无设置存储 → 全部默认（三闸全关）
	mcp := NewMCPService()
	ctx := context.Background()

	controlled := 0
	for _, h := range mcp.toolRegistry() {
		if chatToolIsControlled(h) {
			controlled++
		}
	}
	if controlled == 0 {
		t.Fatalf("注册表里应存在写工具（分类口径失效则本测试无意义）")
	}

	for _, role := range []string{"admin", "operator", "viewer"} {
		caller := newChatCaller(role, "u-"+role, "user-"+role, "convGate")
		env := &chatRunEnv{caller: caller}
		_, allowed := buildChatToolset(ctx, mcp, caller, env)
		for _, h := range mcp.toolRegistry() {
			if !chatToolIsControlled(h) {
				continue
			}
			if allowed[h.Tool.Name] {
				t.Errorf("角色 %s 总闸关时不应出现写工具 %s（scopes=%v）", role, h.Tool.Name, chatToolDangerScopes(h))
			}
		}
		if allowed["request_intel_analysis"] {
			t.Errorf("角色 %s 总闸关时不应出现受控工具 request_intel_analysis", role)
		}
		if !allowed["load_skill"] {
			t.Errorf("角色 %s 应始终有 load_skill", role)
		}
		if role != "viewer" && (!allowed["search_intel"] || !allowed["list_projects"]) {
			t.Errorf("角色 %s 只读目录不应被闸门影响", role)
		}
	}
}

// ---------------- 验收②：开闸后动态附加与 pending_confirm 拦截 ----------------

// TestWriteGateOpenAttachesWriteTools 验收②（附加矩阵）：总闸开才出现写工具；
// scans:run 与 llm:invoke 各自独立放行；operator 无 intel:write/llm:invoke scope
// 即使总闸全开也拿不到 request_intel_analysis；viewer 有总闸也只读。
func TestWriteGateOpenAttachesWriteTools(t *testing.T) {
	mcp := NewMCPService()
	ctx := context.Background()

	attached := func(role string) map[string]bool {
		caller := newChatCaller(role, "u", "user-1", "convOpen")
		env := &chatRunEnv{caller: caller}
		_, allowed := buildChatToolset(ctx, mcp, caller, env)
		return allowed
	}

	// 总闸开、两个独立开关都关：出现普通写工具，不出现发包与平台模型工具
	setChatSwitches(t, true, false, false)
	admin := attached("admin")
	if !admin["update_project"] || !admin["create_task"] {
		t.Errorf("总闸开后 admin 应拿到项目/任务写工具: update_project=%v create_task=%v", admin["update_project"], admin["create_task"])
	}
	if admin["scan_ports"] || admin["scan_vulns"] || admin["get_domain_info"] {
		t.Errorf("scans:run 独立开关关时不应出现发包工具")
	}
	if admin["request_intel_analysis"] {
		t.Errorf("llm:invoke 独立开关关时不应出现 request_intel_analysis")
	}

	// scans:run 独立开：发包工具出现
	setChatSwitches(t, true, true, false)
	admin = attached("admin")
	if !admin["scan_ports"] {
		t.Errorf("scans_run_enabled=true 后 admin 应拿到发包工具")
	}
	if admin["request_intel_analysis"] {
		t.Errorf("llm:invoke 仍关，request_intel_analysis 不应出现")
	}

	// llm:invoke 独立开：受控工具出现（admin 持有 intel:write ＋ llm:invoke）
	setChatSwitches(t, true, true, true)
	admin = attached("admin")
	if !admin["request_intel_analysis"] {
		t.Errorf("llm_invoke_enabled=true 后 admin 应拿到 request_intel_analysis")
	}

	// operator：scope 没有 intel:write / llm:invoke / scans:run——总闸全开也拿不到
	oper := attached("operator")
	if oper["request_intel_analysis"] {
		t.Errorf("operator 无 intel:write/llm:invoke scope，不应拿到 request_intel_analysis")
	}
	if oper["scan_ports"] {
		t.Errorf("operator 无 scans:run scope，不应拿到发包工具")
	}
	if !oper["create_task"] {
		t.Errorf("operator 应拿到 tasks:write 域的写工具")
	}

	// viewer：总闸全开仍只读（scope 过滤在前）
	viewer := attached("viewer")
	for _, h := range mcp.toolRegistry() {
		if chatToolIsControlled(h) && viewer[h.Tool.Name] {
			t.Errorf("viewer 即使总闸全开也不应拿到写工具 %s", h.Tool.Name)
		}
	}
}

// TestWriteGatePendingConfirmIntercept 验收②（拦截本体）：写工具被调用时不执行，
// 落 pending_confirm 行、发 tool.result{status:"pending_confirm"}、模型收到等待文本；
// 调用时复核闸门：管理员中途关闸 → 行记 denied、不执行。
func TestWriteGatePendingConfirmIntercept(t *testing.T) {
	setChatSwitches(t, true, false, false)
	led := newWriteGateLedger()
	counter := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
	send, evsOf := captureSend()
	env := &chatRunEnv{
		mcp:       NewMCPService(),
		caller:    newChatCaller("admin", "tester", "user-1", "convPC"),
		ledger:    led,
		send:      send,
		sendDelta: func(string) error { return nil },
	}
	tool := &chatMCPTool{env: env, name: "update_project", module: chatToolModuleRecon, confirm: true}

	out, err := tool.InvokableRun(context.Background(), `{"project_id":7,"name":"改个名字"}`)
	if err != nil {
		t.Fatalf("InvokableRun 失败: %v", err)
	}
	if counter.count() != 0 {
		t.Fatalf("pending_confirm 分支不应执行 Dispatch，实际 %d 次", counter.count())
	}
	if !strings.Contains(out, "待确认") {
		t.Errorf("模型应收到等待文本，got: %s", out)
	}
	row := led.lastRow()
	if row.Status != repo.ChatToolCallPendingConfirm {
		t.Errorf("台账行状态 = %s, want pending_confirm", row.Status)
	}
	if row.ToolName != "update_project" || row.ConversationID != "convPC" || row.UserID != "user-1" {
		t.Errorf("台账行归属不符: %+v", row)
	}
	// pending 行的 args 原样落库（confirm 按它执行，12KB 截断会破坏参数）
	var argsMap map[string]any
	if err := json.Unmarshal(row.Args, &argsMap); err != nil {
		t.Fatalf("台账 args 应是合法 JSON: %v", err)
	}
	if v, _ := argsMap["project_id"].(float64); v != 7 {
		t.Errorf("台账 args 应原样含 project_id=7: %s", row.Args)
	}
	// 事件序列：pending / call / result(status=pending_confirm)
	types := []string{}
	var resultPayload map[string]any
	for _, ev := range evsOf() {
		types = append(types, ev.Type)
		if ev.Type == "tool.result" {
			resultPayload = ev.Payload
		}
	}
	if strings.Join(types, ",") != "tool.pending,tool.call,tool.result" {
		t.Errorf("事件序列不符: %v", types)
	}
	if resultPayload == nil || resultPayload["status"] != repo.ChatToolCallPendingConfirm {
		t.Errorf("tool.result status = %v, want pending_confirm", resultPayload)
	}
	if resultPayload["call_id"] != fmtRowID(row.ID) {
		t.Errorf("tool.result call_id = %v, want %d", resultPayload["call_id"], row.ID)
	}
	// 行 id 记入本轮 callIDs（persist 后回填 message_id）
	env.mu.Lock()
	n := len(env.callIDs)
	env.mu.Unlock()
	if n != 1 {
		t.Errorf("callIDs 应记 1 行，实际 %d", n)
	}

	// 调用时复核：管理员中途把总闸关掉 → denied，不执行、不进确认流
	setChatSwitches(t, false, false, false)
	out2, err := tool.InvokableRun(context.Background(), `{"project_id":7}`)
	if err != nil {
		t.Fatalf("关闸后调用不应报错: %v", err)
	}
	if counter.count() != 0 {
		t.Errorf("denied 分支同样不应执行 Dispatch")
	}
	if !strings.Contains(out2, "拒绝") {
		t.Errorf("关闸后模型应收到拒绝文本，got: %s", out2)
	}
	if row2 := led.lastRow(); row2.Status != repo.ChatToolCallDenied {
		t.Errorf("关闸后台账行状态 = %s, want denied", row2.Status)
	}
}

// TestWriteGateLoopEndToEndPendingConfirm 验收②（端到端）：假 OpenAI 先回写工具
// 调用再回终文，SSE 里出现 tool.result{status:"pending_confirm"}、台账行 pending、
// Dispatch 零调用、终文照常落库——模型收到等待文本后正常收尾本轮。
func TestWriteGateLoopEndToEndPendingConfirm(t *testing.T) {
	ts := newFakeChatLLM(t,
		fakeChatStep{tool: "update_project", args: `{"project_id":1,"name":"资产组改名"}`, usageIn: 5, usageOt: 1},
		fakeChatStep{deltas: []string{"已收到，", "操作已提交确认。"}, usageIn: 6, usageOt: 2},
	)
	store := newFakeChatStore()
	store.addConv("convE2E", "user-1")
	led := newWriteGateLedger()
	installChatSeams(t, store, led)
	setChatSwitches(t, true, false, false)
	withSupportsTools(t, true)
	counter := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))

	emit, evs := collectEvents(0)
	svc := NewChatSessionService(chatTestLLMCfg(ts.URL))
	msg, err := svc.StreamMessage(context.Background(), "convE2E", "user-1", "帮我把资产组改个名字吧",
		nil, "", emit, ChatStreamOptions{Role: "admin", Username: "tester"})
	if err != nil {
		t.Fatalf("StreamMessage 失败: %v", err)
	}
	if counter.count() != 0 {
		t.Errorf("确认流不应触发 Dispatch，实际 %d 次", counter.count())
	}

	// 事件流里有 tool.result status=pending_confirm
	found := false
	for _, e := range *evs {
		if e.Type == "tool.result" && e.Payload["status"] == repo.ChatToolCallPendingConfirm {
			found = true
		}
	}
	if !found {
		types := eventTypes(*evs)
		t.Errorf("事件流缺 pending_confirm 的 tool.result: %v", types)
	}
	// 台账行 pending、回执终文落库
	row := led.lastRow()
	if row.Status != repo.ChatToolCallPendingConfirm || row.ToolName != "update_project" {
		t.Errorf("台账行不符: status=%s tool=%s", row.Status, row.ToolName)
	}
	if msg == nil || !strings.Contains(msg.Content, "已提交确认") {
		t.Errorf("模型收到等待文本后应正常收尾本轮，got: %q", msgContent(msg))
	}
	// 刷新回放：助手消息 events 含 pending_confirm
	var persisted []ChatStreamEvent
	if err := json.Unmarshal(store.persisted[0].Events, &persisted); err != nil {
		t.Fatalf("events 反序列化失败: %v", err)
	}
	replay := false
	for _, e := range persisted {
		if e.Type == "tool.result" && e.Payload["status"] == repo.ChatToolCallPendingConfirm {
			replay = true
		}
	}
	if !replay {
		t.Errorf("落库 events 应可回放 pending_confirm（实际 %v）", eventTypes(persisted))
	}
	if led.attached[row.ID] != msg.ID {
		t.Errorf("pending 行也应回填 message_id（%d → %v）", row.ID, led.attached)
	}
}

func fmtRowID(id int64) string {
	return strconv.FormatInt(id, 10)
}

func msgContent(m *repo.ChatMessage) string {
	if m == nil {
		return ""
	}
	return m.Content
}

// ---------------- 验收③：confirm 复核（开关 / scope / 边界） ----------------

// TestConfirmToolCallRevalidation 验收③（复核矩阵）：确认执行前重新校验——
// 开关已被关掉被拒、viewer 无写 scope 被拒、scans:run 独立开关关被拒、
// 重复确认被拒、跨用户 404；被拒行记 denied、不执行。
func TestConfirmToolCallRevalidation(t *testing.T) {
	type fixture struct {
		led    *writeGateFakeLedger
		store  *fakeChatStore
		svc    *ChatSessionService
		fake   *dispatchCounter
		ledID  int64
		caller struct{ convID, userID string }
	}
	setup := func(t *testing.T, switches func(t *testing.T)) *fixture {
		f := &fixture{}
		f.led = newWriteGateLedger()
		f.store = newFakeChatStore()
		f.store.addConv("convC", "user-1")
		installWriteGateLedger(t, f.store, f.led)
		if switches != nil {
			switches(t)
		}
		f.fake = installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		f.svc = NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		f.ledID = seedPendingRow(t, f.led, "convC", "user-1", "update_project", `{"project_id":3,"name":"x"}`)
		f.caller.convID, f.caller.userID = "convC", "user-1"
		return f
	}

	t.Run("开关已被关掉后确认被拒", func(t *testing.T) {
		f := setup(t, func(t *testing.T) { setChatSwitches(t, true, false, false) })
		setChatSwitches(t, false, false, false) // 确认前总闸被关
		row, err := f.svc.ConfirmToolCall(context.Background(), f.caller.convID, f.caller.userID, f.ledID, "admin", "tester")
		if !errors.Is(err, ErrChatConfirmDenied) {
			t.Fatalf("应 ErrChatConfirmDenied，got %v", err)
		}
		if !strings.Contains(err.Error(), "总闸") {
			t.Errorf("拒绝原因应指明总闸，got: %v", err)
		}
		if row.Status != repo.ChatToolCallDenied {
			t.Errorf("台账行应记 denied，got %s", row.Status)
		}
		if f.fake.count() != 0 {
			t.Errorf("被拒确认不应执行 Dispatch")
		}
	})

	t.Run("viewer 无写 scope 被拒", func(t *testing.T) {
		f := setup(t, func(t *testing.T) { setChatSwitches(t, true, false, false) })
		_, err := f.svc.ConfirmToolCall(context.Background(), f.caller.convID, f.caller.userID, f.ledID, "viewer", "vw")
		if !errors.Is(err, ErrChatConfirmDenied) {
			t.Fatalf("应 ErrChatConfirmDenied，got %v", err)
		}
		if !strings.Contains(err.Error(), "权限") {
			t.Errorf("拒绝原因应指明 scope，got: %v", err)
		}
		if row, _ := f.led.rowByID(f.ledID); row.Status != repo.ChatToolCallDenied {
			t.Errorf("台账行应记 denied，got %s", row.Status)
		}
		if f.fake.count() != 0 {
			t.Errorf("被拒确认不应执行 Dispatch")
		}
	})

	t.Run("scans:run 独立开关关被拒", func(t *testing.T) {
		f := setup(t, func(t *testing.T) { setChatSwitches(t, true, false, false) })
		// 行换成发包工具：总闸开、scans:run 独立开关关
		id := seedPendingRow(t, f.led, "convC", "user-1", "scan_ports", `{"target":"svc.local"}`)
		_, err := f.svc.ConfirmToolCall(context.Background(), f.caller.convID, f.caller.userID, id, "admin", "tester")
		if !errors.Is(err, ErrChatConfirmDenied) {
			t.Fatalf("应 ErrChatConfirmDenied，got %v", err)
		}
		if !strings.Contains(err.Error(), "扫描") || !strings.Contains(err.Error(), "独立开关") {
			t.Errorf("拒绝原因应指明 scans:run 独立开关，got: %v", err)
		}
		if row, _ := f.led.rowByID(id); row.Status != repo.ChatToolCallDenied {
			t.Errorf("台账行应记 denied，got %s", row.Status)
		}
		if f.fake.count() != 0 {
			t.Errorf("被拒确认不应执行 Dispatch")
		}
	})

	t.Run("重复确认被拒且不改台账", func(t *testing.T) {
		f := setup(t, func(t *testing.T) { setChatSwitches(t, true, false, false) })
		// 先正常确认一次（走假 Dispatch 成功）
		if _, err := f.svc.ConfirmToolCall(context.Background(), f.caller.convID, f.caller.userID, f.ledID, "admin", "tester"); err != nil {
			t.Fatalf("首次确认失败: %v", err)
		}
		before, _ := f.led.rowByID(f.ledID)
		_, err := f.svc.ConfirmToolCall(context.Background(), f.caller.convID, f.caller.userID, f.ledID, "admin", "tester")
		if err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Fatalf("重复确认应被拒，got %v", err)
		}
		if errors.Is(err, ErrChatConfirmDenied) {
			t.Errorf("重复确认是状态错误，不应记 denied（400 语义）")
		}
		after, _ := f.led.rowByID(f.ledID)
		if after.Status != before.Status || after.ResultText != before.ResultText {
			t.Errorf("重复确认不应改台账: before=%s/%q after=%s/%q", before.Status, before.ResultText, after.Status, after.ResultText)
		}
	})

	t.Run("跨用户确认一律404", func(t *testing.T) {
		f := setup(t, func(t *testing.T) { setChatSwitches(t, true, false, false) })
		_, err := f.svc.ConfirmToolCall(context.Background(), "convC", "attacker-9", f.ledID, "admin", "atk")
		if !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("跨用户确认应 ErrNotFound（handler→404），got %v", err)
		}
		// 会话号不符同样 404（三键定位）
		if _, err := f.svc.ConfirmToolCall(context.Background(), "conv-other", "user-1", f.ledID, "admin", "tester"); !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("会话号不符应 ErrNotFound，got %v", err)
		}
		if f.fake.count() != 0 {
			t.Errorf("404 路径不应执行 Dispatch")
		}
	})
}

// TestConfirmToolCallBoundary 验收③（项目边界三条专门用例，方案 §2.11 边界①②③）：
// (a) confirm 不接受任何新参数、按台账行 args 原样执行——服务方法签名没有参数入口，
//
//	Dispatch 收到的 args 与台账行逐字节一致；
//
// (b) 台账 args 缺合法 project_id 的项目维度工具 confirm 被拒，报 resolveKeyProject
//
//	的中文错误，行记 denied；
//
// (c) 发包类范围守卫（硬规则 1）在 chat 来源下行为不变——绑定资产组的 key 拒绝
//
//	范围外目标（仓储不可用 fail-closed），chat 虚拟 key 不绕过 scope 闸。
func TestConfirmToolCallBoundary(t *testing.T) {
	ctx := context.Background()

	t.Run("confirm无新参数_按台账args原样执行", func(t *testing.T) {
		led := newWriteGateLedger()
		installWriteGateLedger(t, newFakeChatStore(), led)
		setChatSwitches(t, true, false, false)
		fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convB", "user-1", "update_project", `{"project_id":7,"code":"p7"}`)

		// ConfirmToolCall 签名没有任何参数入口（编译期即锁死「不接受新参数」）；
		// 这里只断言到达 Dispatch 的参数与台账行原值一致。
		row, err := svc.ConfirmToolCall(ctx, "convB", "user-1", id, "admin", "tester")
		if err != nil {
			t.Fatalf("确认执行失败: %v", err)
		}
		if fake.count() != 1 || fake.names[0] != "update_project" {
			t.Fatalf("应按台账行工具名执行一次 Dispatch，got %d/%v", fake.count(), fake.names)
		}
		if string(fake.lastArgs()) != `{"project_id":7,"code":"p7"}` {
			t.Errorf("执行参数应与台账行 args 原样一致，got %s", fake.lastArgs())
		}
		if row.Status != repo.ChatToolCallOK {
			t.Errorf("执行成功行状态 = %s", row.Status)
		}
	})

	t.Run("args缺合法project_id被拒报中文错误", func(t *testing.T) {
		for _, args := range []string{`{}`, `{"project_id":0}`, `{"project_id":-3}`} {
			led := newWriteGateLedger()
			installWriteGateLedger(t, newFakeChatStore(), led)
			setChatSwitches(t, true, false, false)
			fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
			svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
			id := seedPendingRow(t, led, "convB", "user-1", "update_project", args)

			_, err := svc.ConfirmToolCall(ctx, "convB", "user-1", id, "admin", "tester")
			if !errors.Is(err, ErrChatConfirmDenied) {
				t.Fatalf("args=%s 应被边界复核拒绝，got %v", args, err)
			}
			// resolveKeyProject 的中文拒绝语义（mcp_service.go 同句）
			if !strings.Contains(err.Error(), "project_id") || !strings.Contains(err.Error(), "显式传") {
				t.Errorf("拒绝信息应与 resolveKeyProject 同句，got: %v", err)
			}
			if row, _ := led.rowByID(id); row.Status != repo.ChatToolCallDenied {
				t.Errorf("args=%s 边界拒绝应记 denied，got %s", args, row.Status)
			}
			if fake.count() != 0 {
				t.Errorf("args=%s 边界拒绝不应执行 Dispatch", args)
			}
		}
		// 非项目维度工具不受该复核影响（无 project_id 参数也放行进 Dispatch）
		led := newWriteGateLedger()
		installWriteGateLedger(t, newFakeChatStore(), led)
		setChatSwitches(t, true, false, false)
		fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convB", "user-1", "cancel_task", `{"task_id":"abc"}`)
		if _, err := svc.ConfirmToolCall(ctx, "convB", "user-1", id, "admin", "tester"); err != nil {
			t.Fatalf("非项目维度写工具不应被 project_id 复核拒绝: %v", err)
		}
		if fake.count() != 1 {
			t.Errorf("非项目维度工具应放行执行一次，实际 %d", fake.count())
		}
	})

	t.Run("发包范围守卫在chat来源下行为不变", func(t *testing.T) {
		mcp := NewMCPService()
		// ① 绑定资产组的 key：守卫照常校验目标归属；仓储不可用时 fail-closed
		//（错误而非放行）——守卫在工具内部，chat 来源走同一份代码、不绕过。
		bound := &repo.APIKey{ID: 2, Name: "k-bound", Scopes: []string{ScopeScansRun}, ProjectID: int64Ptr(1)}
		err := mcp.ensureScanTargetsAllowed(ctx, bound, []string{"out-of-scope.example.com"})
		if err == nil || !strings.Contains(err.Error(), "校验目标") {
			t.Fatalf("绑定资产组的 key 应走目标守卫且 fail-closed，got %v", err)
		}
		// ② chat 虚拟 key（不绑定资产组）：守卫口径与「全部资产组」key 一致——
		// 目标不限，但发包能力受 scans:run scope ＋ scans_run_enabled 独立开关 ＋
		// 确认流约束（其余两道闸有专门用例）。
		chatKey := &repo.APIKey{ID: 0, Name: "chat:tester", Scopes: []string{ScopeScansRun}}
		if err := mcp.ensureScanTargetsAllowed(ctx, chatKey, []string{"any-target.example.com"}); err != nil {
			t.Fatalf("chat 虚拟 key 的守卫口径不应改变（全库 key 不限目标），got %v", err)
		}
		// ③ chat 来源 Dispatch 发包工具仍过 scans:run scope：没有即拒（守卫链不绕过）
		noScope := Caller{
			Origin:    CallerOriginChat,
			Key:       &repo.APIKey{ID: 0, Name: "chat:viewer", Scopes: []string{ScopeProjectsRead}},
			UserID:    "user-1",
			SessionID: "convB",
		}
		res := mcp.Dispatch(ctx, noScope, "scan_ports", json.RawMessage(`{"target":"x.example.com"}`))
		if res == nil || !res.IsError || !strings.Contains(resultText(res), "scans:run") {
			t.Errorf("chat 来源缺 scans:run scope 应被 Dispatch 拒绝，got %+v", res)
		}
	})
}

// ---------------- 验收④：执行成功后台账更新并回填会话 ----------------

// TestConfirmToolCallExecutesAndBackfills 验收④：执行成功后台账行更新
// （status/result_text/confirmed_at），回执消息（assistant 角色＋tool.result 事件）
// 回填会话，刷新回放一致；工具执行失败行记 error、回执照常、不视作确认失败。
func TestConfirmToolCallExecutesAndBackfills(t *testing.T) {
	ctx := context.Background()
	newFixture := func(t *testing.T, res *mcpToolResult) (*writeGateFakeLedger, *fakeChatStore, *dispatchCounter, *ChatSessionService, int64) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convD", "user-1")
		installWriteGateLedger(t, store, led)
		setChatSwitches(t, true, false, false)
		fake := installDispatchCounter(t, res)
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convD", "user-1", "update_project", `{"project_id":9,"name":"y"}`)
		return led, store, fake, svc, id
	}

	t.Run("成功执行_台账更新并回执回填", func(t *testing.T) {
		led, store, _, svc, id := newFixture(t, toolOK(map[string]any{"executed": true}))
		row, err := svc.ConfirmToolCall(ctx, "convD", "user-1", id, "admin", "tester")
		if err != nil {
			t.Fatalf("确认执行失败: %v", err)
		}
		if row.Status != repo.ChatToolCallOK || row.ConfirmedAt == nil {
			t.Fatalf("台账行应更新为 ok 且带 confirmed_at: %+v", row)
		}
		if !strings.Contains(row.ResultText, "executed") {
			t.Errorf("result_text 应写执行结果: %q", row.ResultText)
		}
		if stored, _ := led.rowByID(id); stored.Status != repo.ChatToolCallOK || stored.ConfirmedAt == nil {
			t.Errorf("台账存储行应同步更新: %+v", stored)
		}
		// 回执消息：assistant 角色、events 带同 call_id 的 tool.result（confirmed）
		if len(store.persisted) == 0 {
			t.Fatalf("回执消息应落库")
		}
		receipt := store.persisted[len(store.persisted)-1]
		if receipt.Role != "assistant" || receipt.ConversationID != "convD" {
			t.Errorf("回执消息角色/归属不符: %+v", receipt)
		}
		if !strings.Contains(receipt.Content, "已确认执行") {
			t.Errorf("回执正文应说明已确认执行: %q", receipt.Content)
		}
		var events []ChatStreamEvent
		if err := json.Unmarshal(receipt.Events, &events); err != nil {
			t.Fatalf("回执 events 反序列化失败: %v", err)
		}
		if len(events) != 1 || events[0].Type != "tool.result" {
			t.Fatalf("回执 events 应是一条 tool.result: %v", eventTypes(events))
		}
		p := events[0].Payload
		if p["call_id"] != fmtRowID(id) || p["status"] != repo.ChatToolCallOK || p["confirmed"] != true {
			t.Errorf("回执事件不符: %v", p)
		}
	})

	t.Run("执行失败_行记error且回执照常", func(t *testing.T) {
		_, store, _, svc, id := newFixture(t, toolError("资产组不存在或不在该 API key 的授权范围内"))
		row, err := svc.ConfirmToolCall(ctx, "convD", "user-1", id, "admin", "tester")
		if err != nil {
			t.Fatalf("工具内部失败不算确认失败，got %v", err)
		}
		if row.Status != repo.ChatToolCallError {
			t.Errorf("行状态应记 error，got %s", row.Status)
		}
		if row.ConfirmedAt == nil {
			t.Errorf("error 行同样要有 confirmed_at")
		}
		if len(store.persisted) == 0 || !strings.Contains(store.persisted[len(store.persisted)-1].Content, "执行失败") {
			t.Errorf("失败回执应回填会话")
		}
	})

	t.Run("工具已下线_行记denied", func(t *testing.T) {
		led, _, fake, svc, id := newFixture(t, toolOK(map[string]any{"ok": true}))
		// 直接改台账行工具名为不存在的工具（模拟注册表漂移）
		led.mu.Lock()
		led.rows[len(led.rows)-1].ToolName = "no_such_tool"
		led.mu.Unlock()
		_, err := svc.ConfirmToolCall(ctx, "convD", "user-1", id, "admin", "tester")
		if !errors.Is(err, ErrChatConfirmDenied) {
			t.Fatalf("工具下线应拒绝，got %v", err)
		}
		if row, _ := led.rowByID(id); row.Status != repo.ChatToolCallDenied {
			t.Errorf("工具下线行应记 denied，got %s", row.Status)
		}
		if fake.count() != 0 {
			t.Errorf("工具下线不应执行 Dispatch")
		}
	})
}

// ---------------- 确认卡的另一面：拒绝（deny 端点，方案 §2.11「拒绝同理记 denied」） ----------------

// TestDenyToolCall 拒绝路径（前端确认卡「拒绝」按钮 → POST .../tools/:callId/deny，
// 与 confirm 同构：三键定位、无请求体）：pending 行拒绝 → 行记 denied（confirmed_at
// 落）＋ 回执消息（assistant ＋ denied 终态 tool.result 事件）落库 ＋ Dispatch 零调用；
// 已执行行 / 重复拒绝被拒（400 语义，非 404）；跨用户拒绝一律 404。
func TestDenyToolCall(t *testing.T) {
	ctx := context.Background()

	t.Run("pending行拒绝_行记denied且回执落库", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convN", "user-1")
		installWriteGateLedger(t, store, led)
		fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convN", "user-1", "update_project", `{"project_id":3,"name":"x"}`)

		row, err := svc.DenyToolCall(ctx, "convN", "user-1", id)
		if err != nil {
			t.Fatalf("拒绝失败: %v", err)
		}
		if row.Status != repo.ChatToolCallDenied || row.ConfirmedAt == nil {
			t.Fatalf("台账行应记 denied 且带 confirmed_at: %+v", row)
		}
		if !strings.Contains(row.ResultText, "拒绝") {
			t.Errorf("result_text 应带拒绝原因: %q", row.ResultText)
		}
		if fake.count() != 0 {
			t.Errorf("拒绝不应触发 Dispatch，实际 %d 次", fake.count())
		}
		if stored, _ := led.rowByID(id); stored.Status != repo.ChatToolCallDenied {
			t.Errorf("台账存储行应同步记 denied: %+v", stored)
		}
		// 回执消息：assistant 角色 ＋ denied 终态 tool.result 事件（前端刷新按它回放成已拒绝只读态）
		if len(store.persisted) == 0 {
			t.Fatalf("拒绝回执消息应落库")
		}
		receipt := store.persisted[len(store.persisted)-1]
		if receipt.Role != "assistant" || receipt.ConversationID != "convN" {
			t.Errorf("回执消息角色/归属不符: %+v", receipt)
		}
		if !strings.Contains(receipt.Content, "确认被拒绝") {
			t.Errorf("回执正文应说明被拒绝: %q", receipt.Content)
		}
		var events []ChatStreamEvent
		if err := json.Unmarshal(receipt.Events, &events); err != nil {
			t.Fatalf("回执 events 反序列化失败: %v", err)
		}
		if len(events) != 1 || events[0].Type != "tool.result" {
			t.Fatalf("回执 events 应是一条 tool.result: %v", eventTypes(events))
		}
		p := events[0].Payload
		if p["call_id"] != fmtRowID(id) || p["status"] != repo.ChatToolCallDenied {
			t.Errorf("回执事件不符: %v", p)
		}
	})

	t.Run("已执行行与重复拒绝被拒且不改台账", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convN2", "user-1")
		installWriteGateLedger(t, store, led)
		setChatSwitches(t, true, false, false)
		installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convN2", "user-1", "update_project", `{"project_id":3}`)
		// 先正常确认一次（行进 ok 终态），再拒绝 → 状态错误，应映射 400 而非 404
		if _, err := svc.ConfirmToolCall(ctx, "convN2", "user-1", id, "admin", "tester"); err != nil {
			t.Fatalf("首次确认失败: %v", err)
		}
		before, _ := led.rowByID(id)
		_, err := svc.DenyToolCall(ctx, "convN2", "user-1", id)
		if err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Fatalf("已执行行应拒绝，got %v", err)
		}
		if errors.Is(err, repo.ErrNotFound) {
			t.Errorf("状态错误应映射 400，不应是 ErrNotFound（404）")
		}
		if _, err := svc.DenyToolCall(ctx, "convN2", "user-1", id); err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Errorf("重复拒绝应被拒，got %v", err)
		}
		after, _ := led.rowByID(id)
		if after.Status != before.Status || after.ResultText != before.ResultText {
			t.Errorf("被拒的拒绝不应改台账: before=%s/%q after=%s/%q", before.Status, before.ResultText, after.Status, after.ResultText)
		}
	})

	t.Run("跨用户拒绝一律404", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convN3", "user-1")
		installWriteGateLedger(t, store, led)
		installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convN3", "user-1", "update_project", `{"project_id":3}`)
		if _, err := svc.DenyToolCall(ctx, "convN3", "attacker-9", id); !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("跨用户拒绝应 ErrNotFound（handler→404），got %v", err)
		}
		// 会话号不符同样 404（三键定位）
		if _, err := svc.DenyToolCall(ctx, "conv-other", "user-1", id); !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("会话号不符应 ErrNotFound，got %v", err)
		}
	})
}

// TestConfirmDenyClaimMutualExclusion（终审并发加固）：认领（pending_confirm →
// executing 的原子条件更新）是 confirm 路径的互斥点——旧实现「读状态 → 执行」
// 两个并发请求都能通过，同一写工具被 Dispatch 两次（TOCTOU 双执行）。这里按
// 假台账的 claim 语义模拟三个交错：
//
//	(a) 一个请求已认领（执行中）时第二个 confirm 到达 → 400、Dispatch 零调用；
//	(b) 执行中的行被 deny → 400（拒绝抢不过已认领的确认，台账不错序）；
//	(c) deny 先到（行 denied）后 confirm 到达 → 400、Dispatch 零调用。
func TestConfirmDenyClaimMutualExclusion(t *testing.T) {
	ctx := context.Background()

	t.Run("认领后第二个confirm被拒且不执行", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convR1", "user-1")
		installWriteGateLedger(t, store, led)
		setChatSwitches(t, true, false, false)
		fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convR1", "user-1", "update_project", `{"project_id":3}`)

		// 请求 A 原子认领成功（行进 executing，模拟它正在 Dispatch 执行中）
		if _, err := led.ClaimForConfirm(ctx, id, "convR1", "user-1"); err != nil {
			t.Fatalf("请求 A 认领失败: %v", err)
		}
		// 请求 B 的 confirm：认领抢不到行 → 「不在待确认状态」（400 语义），不执行
		_, err := svc.ConfirmToolCall(ctx, "convR1", "user-1", id, "admin", "tester")
		if err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Fatalf("认领后第二个 confirm 应被拒，got %v", err)
		}
		if errors.Is(err, ErrChatConfirmDenied) {
			t.Errorf("并发输家是状态错误（400），不应记 denied")
		}
		if fake.count() != 0 {
			t.Errorf("并发输家不应触发 Dispatch，实际 %d 次", fake.count())
		}
		// 请求 A 正常收尾（executing → ok），台账只有这一次执行
		if err := led.Confirm(ctx, id, "convR1", "user-1", repo.ChatToolCallOK, `{"ok":true}`); err != nil {
			t.Fatalf("请求 A 收尾失败: %v", err)
		}
		if row, _ := led.rowByID(id); row.Status != repo.ChatToolCallOK {
			t.Errorf("台账最终应为 ok: %s", row.Status)
		}
	})

	t.Run("执行中的行拒绝被拒", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convR2", "user-1")
		installWriteGateLedger(t, store, led)
		installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convR2", "user-1", "update_project", `{"project_id":3}`)

		// confirm 已认领（executing），deny 后到：抢不到行 → 400，台账不被改写
		if _, err := led.ClaimForConfirm(ctx, id, "convR2", "user-1"); err != nil {
			t.Fatalf("认领失败: %v", err)
		}
		_, err := svc.DenyToolCall(ctx, "convR2", "user-1", id)
		if err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Fatalf("已认领行的拒绝应被拒，got %v", err)
		}
		if row, _ := led.rowByID(id); row.Status != repo.ChatToolCallExecuting {
			t.Errorf("台账不应被失败的拒绝改写: %s", row.Status)
		}
	})

	t.Run("拒绝先到则后续confirm不执行", func(t *testing.T) {
		led := newWriteGateLedger()
		store := newFakeChatStore()
		store.addConv("convR3", "user-1")
		installWriteGateLedger(t, store, led)
		setChatSwitches(t, true, false, false)
		fake := installDispatchCounter(t, toolOK(map[string]any{"ok": true}))
		svc := NewChatSessionService(chatTestLLMCfg("http://127.0.0.1:1"))
		id := seedPendingRow(t, led, "convR3", "user-1", "update_project", `{"project_id":3}`)

		if _, err := svc.DenyToolCall(ctx, "convR3", "user-1", id); err != nil {
			t.Fatalf("拒绝失败: %v", err)
		}
		_, err := svc.ConfirmToolCall(ctx, "convR3", "user-1", id, "admin", "tester")
		if err == nil || !strings.Contains(err.Error(), "不在待确认状态") {
			t.Fatalf("已拒绝行的确认应被拒，got %v", err)
		}
		if fake.count() != 0 {
			t.Errorf("已拒绝行的确认不应触发 Dispatch，实际 %d 次", fake.count())
		}
	})
}

// TestToolCallEventArgsTruncated SSE 事件契约（方案 §2.7「tool.call args 12KB 截断」）：
// 超限合法 JSON 截断后不再合法，chatSafeJSONArgs 包成 {"_raw"}（_raw 再按 2048 截）；
// 正常大小参数原样不动。台账侧 pending_confirm 行仍存全量 args（confirm 执行依据），
// 已由 TestWriteGatePendingConfirmIntercept 断言，两口径并存不冲突。
func TestToolCallEventArgsTruncated(t *testing.T) {
	led := newWriteGateLedger()
	send, evsOf := captureSend()
	env := &chatRunEnv{
		mcp:       NewMCPService(),
		caller:    newChatCaller("admin", "tester", "user-1", "convArgs"),
		ledger:    led,
		send:      send,
		sendDelta: func(string) error { return nil },
	}
	ctx := context.Background()

	// 超限参数（>12KB 的合法 JSON）
	big := `{"blob":"` + strings.Repeat("a", 20<<10) + `"}`
	env.beginLedgeredCall(ctx, "search_intel", chatToolModuleIntel, big, false)
	var callArgs any
	for _, ev := range evsOf() {
		if ev.Type == "tool.call" {
			callArgs = ev.Payload["args"]
		}
	}
	raw, err := json.Marshal(callArgs)
	if err != nil {
		t.Fatalf("事件 args 序列化失败: %v", err)
	}
	if len(raw) >= len(big) {
		t.Errorf("tool.call 事件 args 应按 12KB 截断（原 %d 字节，实际 %d）", len(big), len(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("截断产生的非法 JSON 应包成合法 JSON，实际解析失败: %v / %.80s", err, raw)
	}
	if _, ok := m["_raw"]; !ok {
		t.Errorf(`截断产生的非法 JSON 应包成 {"_raw"}，got: %.80s`, raw)
	}

	// 正常大小参数原样透传
	env.beginLedgeredCall(ctx, "get_intel", chatToolModuleIntel, `{"vp_id":"VP-2026-000001"}`, false)
	var small map[string]any
	for _, ev := range evsOf() {
		if ev.Type == "tool.call" && ev.Payload["tool"] == "get_intel" {
			b, mErr := json.Marshal(ev.Payload["args"])
			if mErr != nil {
				t.Fatalf("正常参数序列化失败: %v", mErr)
			}
			if err := json.Unmarshal(b, &small); err != nil {
				t.Fatalf("正常大小参数应是合法 JSON 且原样: %v / %s", err, b)
			}
		}
	}
	if v, _ := small["vp_id"].(string); v != "VP-2026-000001" {
		t.Errorf("正常大小参数应原样下发，got %v", small)
	}
}

// ---------------- 分类口径与模块归组的补充断言 ----------------

// TestChatToolClassification 分类口径：写/危险权限点集合来自 ScopeCatalog
// Dangerous 标记（单一事实源）；动态附加工具按域归模块分组。
func TestChatToolClassification(t *testing.T) {
	mcp := NewMCPService()
	cases := []struct {
		tool   string
		yes    bool
		module string
	}{
		{"update_project", true, chatToolModuleRecon},
		{"create_task", true, chatToolModuleRecon},
		{"scan_ports", true, chatToolModuleRecon},
		{"get_domain_info", true, chatToolModuleRecon}, // scans:run（DNS 查询也算发包面）
		{"request_intel_analysis", true, chatToolModuleIntel},
		{"search_intel", false, ""},
		{"list_projects", false, ""},
	}
	for _, c := range cases {
		h, ok := chatFindTool(mcp, c.tool)
		if !ok {
			t.Fatalf("注册表缺工具 %s", c.tool)
		}
		if got := chatToolIsControlled(h); got != c.yes {
			t.Errorf("chatToolIsControlled(%s) = %v, want %v（scopes=%v）", c.tool, got, c.yes, h.Scopes)
		}
		if c.yes {
			if got := chatModuleForTool(h); got != c.module {
				t.Errorf("chatModuleForTool(%s) = %s, want %s", c.tool, got, c.module)
			}
		}
	}
}
