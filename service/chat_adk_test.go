package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/adk"
)

// 对话 adk 工具循环的验收测试（对话模块方案 b3-chat-loop）。
//
// 全部用例离线跑：模型用 httptest 假 OpenAI 服务（标准 SSE 流式响应），仓储用
// chat_adk.go 暴露的窄接缝注入假实现，不需要数据库。跨用户隔离、额度闸、纯文本
// 分叉在 chat_session_service_test.go；本文件聚焦工具循环本体。

// ---------------- 假 OpenAI 服务 ----------------

// fakeChatStep 是假服务的一轮响应：非空 tool 表示这轮返回 tool_calls，
// 否则按 deltas 逐段输出终文。usage 是最后一帧带的 token 用量。
type fakeChatStep struct {
	tool    string
	args    string
	deltas  []string
	usageIn int
	usageOt int
}

type fakeOpenAI struct {
	mu     sync.Mutex
	steps  []fakeChatStep
	reqN   int
	bodies []string // 每次请求的完整 body（断言模型上下文组装用）
}

func (f *fakeOpenAI) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	n := f.reqN
	f.reqN++
	f.bodies = append(f.bodies, string(b))
	var step fakeChatStep
	if n < len(f.steps) {
		step = f.steps[n]
	} else {
		step = f.steps[len(f.steps)-1] // 超出脚本后重复最后一步（MaxIterations 用例靠它连续要工具）
	}
	f.mu.Unlock()

	var req struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(b, &req)

	if !req.Stream {
		// 非流式（旧单轮路径 Generate）：标准 chat.completion。
		content := strings.Join(step.deltas, "")
		writeJSON(w, map[string]any{
			"id": "cmpl-1", "object": "chat.completion", "created": 1, "model": "fake-model",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role": "assistant", "content": content,
				},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": step.usageIn, "completion_tokens": step.usageOt, "total_tokens": step.usageIn + step.usageOt},
		})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flush", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(v map[string]any) {
		bb, _ := json.Marshal(v)
		fmt.Fprintf(w, "data: %s\n\n", bb)
		flusher.Flush()
	}
	if step.tool != "" {
		// 一帧给全 tool_call（增量聚合对单帧等价），再给 finish_reason=tool_calls，
		// 最后一个空 choices 帧带 usage（IncludeUsage 语义）。
		send(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "fake-model",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{
				"role": "assistant",
				"tool_calls": []map[string]any{{
					"index": 0, "id": "call_" + fmt.Sprint(n+1), "type": "function",
					"function": map[string]any{"name": step.tool, "arguments": step.args},
				}},
			}}}})
		send(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "fake-model",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}}})
	} else {
		for _, d := range step.deltas {
			send(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "fake-model",
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{
					"role": "assistant", "content": d,
				}}}})
		}
		send(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "fake-model",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}})
	}
	send(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "fake-model",
		"choices": []map[string]any{},
		"usage":   map[string]any{"prompt_tokens": step.usageIn, "completion_tokens": step.usageOt, "total_tokens": step.usageIn + step.usageOt}})
	fmt.Fprint(w, "data: [DONE]\n\n")
	flusher.Flush()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newFakeChatLLM(t *testing.T, steps ...fakeChatStep) *httptest.Server {
	t.Helper()
	f := &fakeOpenAI{steps: steps}
	ts := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(ts.Close)
	return ts
}

// ---------------- 假仓储 ----------------

type fakeChatStore struct {
	mu      sync.Mutex
	convs   map[string]*repo.ChatConversation // key: conv id（含 UserID 归属）
	msgs    map[string][]repo.ChatMessage
	uploads map[string][]repo.ChatUpload // key: userID（跨用户过滤的仓储语义）
	nextID  int64
	// 调用记录（断言 user_id 原样下传、默认分页参数）
	gotUploadUser string
	gotListUser   string
	gotListQ      string
	gotListPage   int
	gotListSize   int
	attached      []string // "msgID:rowID" 记录台账回填
	persisted     []repo.ChatMessage
}

func newFakeChatStore() *fakeChatStore {
	return &fakeChatStore{
		convs:   map[string]*repo.ChatConversation{},
		msgs:    map[string][]repo.ChatMessage{},
		uploads: map[string][]repo.ChatUpload{},
		nextID:  100,
	}
}

func (f *fakeChatStore) addConv(id, userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.convs[id] = &repo.ChatConversation{ID: id, UserID: userID, Title: "新对话"}
}

func (f *fakeChatStore) ListConversationPage(_ context.Context, userID, q string, page, pageSize int) ([]repo.ChatConversation, int64, error) {
	f.mu.Lock()
	f.gotListUser, f.gotListQ, f.gotListPage, f.gotListSize = userID, q, page, pageSize
	f.mu.Unlock()
	return []repo.ChatConversation{{ID: "c1", UserID: userID, Title: "q:" + q}}, 1, nil
}

func (f *fakeChatStore) CreateConversation(_ context.Context, c *repo.ChatConversation) (*repo.ChatConversation, error) {
	return c, nil
}

func (f *fakeChatStore) GetConversation(_ context.Context, id, userID string) (*repo.ChatConversation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.convs[id]
	// 仓储语义：不存在或归属他人一律 ErrNotFound（跨用户 404）。
	if !ok || c.UserID != userID {
		return nil, repo.ErrNotFound
	}
	return c, nil
}

// 生命周期方法与仓储同语义：会话不存在或归属他人一律 ErrNotFound（跨用户 404）。
func (f *fakeChatStore) own(ctxUserID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.convs[id]
	if !ok || c.UserID != ctxUserID {
		return repo.ErrNotFound
	}
	return nil
}

func (f *fakeChatStore) RenameConversation(_ context.Context, id, userID, title string) error {
	return f.own(userID, id)
}
func (f *fakeChatStore) SetConversationSkill(_ context.Context, id, userID, skillID string) error {
	return f.own(userID, id)
}
func (f *fakeChatStore) SetConversationPinned(_ context.Context, id, userID string, pinned bool) error {
	return f.own(userID, id)
}
func (f *fakeChatStore) DeleteConversation(_ context.Context, id, userID string) error {
	return f.own(userID, id)
}
func (f *fakeChatStore) TouchConversation(_ context.Context, id, model string) error { return nil }

func (f *fakeChatStore) ListMessages(_ context.Context, convID string) ([]repo.ChatMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]repo.ChatMessage, len(f.msgs[convID]))
	copy(out, f.msgs[convID])
	return out, nil
}

func (f *fakeChatStore) AppendMessage(_ context.Context, m *repo.ChatMessage) (*repo.ChatMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	m.ID = f.nextID
	f.msgs[m.ConversationID] = append(f.msgs[m.ConversationID], *m)
	if m.Role == "assistant" {
		f.persisted = append(f.persisted, *m)
	}
	return m, nil
}

func (f *fakeChatStore) GetUploads(_ context.Context, ids []string, userID string) ([]repo.ChatUpload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotUploadUser = userID
	// 仓储语义：只返回当前用户名下的附件，他人的返回空。
	own := f.uploads[userID]
	var out []repo.ChatUpload
	for _, u := range own {
		for _, id := range ids {
			if u.ID == id {
				out = append(out, u)
			}
		}
	}
	return out, nil
}

type fakeChatLedger struct {
	mu       sync.Mutex
	rows     []repo.ChatToolCall
	nextID   int64
	attached map[int64]int64 // rowID -> messageID
	finished int
}

func newFakeChatLedger() *fakeChatLedger {
	return &fakeChatLedger{nextID: 41, attached: map[int64]int64{}}
}

func (f *fakeChatLedger) InsertRunning(_ context.Context, c *repo.ChatToolCall) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	c.ID = f.nextID
	c.Status = repo.ChatToolCallRunning
	f.rows = append(f.rows, *c)
	return nil
}

func (f *fakeChatLedger) Finish(_ context.Context, c *repo.ChatToolCall) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished++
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

func (f *fakeChatLedger) AttachMessages(_ context.Context, messageID int64, ids []int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		f.attached[id] = messageID
	}
	return nil
}

func (f *fakeChatLedger) lastRow() repo.ChatToolCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rows[len(f.rows)-1]
}

// usageCapture 经 LLMUsageInsert 缝捕获用量落行（统一记账 helper 的生产实现走
// repo.Default，无库单测在缝上断言 purpose / 归属列 / token）。
type usageCapture struct {
	mu   sync.Mutex
	rows []repo.LLMUsage
}

func captureLLMUsage(t *testing.T) *usageCapture {
	t.Helper()
	c := &usageCapture{}
	orig := LLMUsageInsert
	LLMUsageInsert = func(_ context.Context, u *repo.LLMUsage) error {
		c.mu.Lock()
		c.rows = append(c.rows, *u)
		c.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { LLMUsageInsert = orig })
	return c
}

func (c *usageCapture) all() []repo.LLMUsage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]repo.LLMUsage(nil), c.rows...)
}

// ---------------- 接缝装配 ----------------

// installChatSeams 替换 chat_adk.go 的仓储接缝并在用例结束后恢复。
func installChatSeams(t *testing.T, store chatSessionStore, ledger chatLedgerStore) {
	t.Helper()
	oS, oL := chatSessionStoreOf, chatLedgerStoreOf
	chatSessionStoreOf = func() chatSessionStore { return store }
	chatLedgerStoreOf = func() chatLedgerStore { return ledger }
	t.Cleanup(func() {
		chatSessionStoreOf, chatLedgerStoreOf = oS, oL
	})
}

// skillUsageCall 记录一次 chatStartSkillUsage 的入参（无库单测断言来源列用）。
type skillUsageCall struct {
	skillID, convID, userID, source, model string
}

// stubChatSkillUsage 把 chatStartSkillUsage 换成参数记录：真实实现连 repo.Default，
// 无库单测不起库；返回捕获切片供断言 skill_usage.source='chat'。
func stubChatSkillUsage(t *testing.T) *[]skillUsageCall {
	t.Helper()
	calls := &[]skillUsageCall{}
	orig := chatStartSkillUsage
	chatStartSkillUsage = func(_ context.Context, skill SentinelSkill, convID, userID, source, model string) string {
		*calls = append(*calls, skillUsageCall{skill.ID, convID, userID, source, model})
		return ""
	}
	t.Cleanup(func() { chatStartSkillUsage = orig })
	return calls
}

func withSupportsTools(t *testing.T, v bool) {
	t.Helper()
	orig := chatSupportsTools
	chatSupportsTools = func(context.Context, config.LLMConfig) bool { return v }
	t.Cleanup(func() { chatSupportsTools = orig })
}

func chatTestLLMCfg(base string) config.LLMConfig {
	return config.LLMConfig{
		BaseURL: base, APIKey: "test-key", APIKeyEnv: "",
		Model: "fake-model", TimeoutSeconds: 10, MaxTokens: 256,
		MaxRetries: 0, PromptCostPer1K: 0.001, CompletionCostPer1K: 0.002,
	}
}

// collectEvents 把 emit 回调收到的事件按序收集；after 参数可在第 n 个事件后让
// emit 返回错误（模拟客户端断开），<=0 表示不断开。
func collectEvents(after int) (func(ev ChatStreamEvent) error, *[]ChatStreamEvent) {
	var mu sync.Mutex
	evs := &[]ChatStreamEvent{}
	return func(ev ChatStreamEvent) error {
		mu.Lock()
		defer mu.Unlock()
		if after > 0 && len(*evs) >= after {
			return errors.New("client gone")
		}
		*evs = append(*evs, ev)
		return nil
	}, evs
}

func eventTypes(evs []ChatStreamEvent) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.Type)
	}
	return out
}

// ---------------- 用例 ----------------

// TestChatAgentLoopFullCycle 验收①：假 OpenAI 先回 load_skill 工具调用、再回终文，
// SSE 事件序列＝skill.loaded→tool.pending→tool.call→tool.result→message.delta*→
// message.done→run.finished；call_id＝台账行 id；persist 后 message_id 回填。
func TestChatAgentLoopFullCycle(t *testing.T) {
	ts := newFakeChatLLM(t,
		fakeChatStep{tool: "load_skill", args: `{"skill_id":"java-deser-audit"}`, usageIn: 10, usageOt: 2},
		fakeChatStep{deltas: []string{"这是", "复述意图后的", "最终回答。"}, usageIn: 20, usageOt: 6},
	)
	store := newFakeChatStore()
	store.addConv("convA", "user-1")
	ledger := newFakeChatLedger()
	usage := captureLLMUsage(t)
	installChatSeams(t, store, ledger)
	withSupportsTools(t, true)
	suCalls := stubChatSkillUsage(t)

	emit, evs := collectEvents(0)
	svc := NewChatSessionService(chatTestLLMCfg(ts.URL))
	msg, err := svc.StreamMessage(context.Background(), "convA", "user-1", "分析一下这个项目的整体安全状况",
		nil, "", emit)
	if err != nil {
		t.Fatalf("StreamMessage 失败: %v", err)
	}

	// 事件序列
	types := eventTypes(*evs)
	want := []string{"skill.loaded", "tool.pending", "tool.call", "tool.result",
		"message.delta", "message.delta", "message.delta", "message.done", "run.finished"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("事件序列不符\n got: %v\nwant: %v", types, want)
	}

	// skill.loaded 带 source=intent（load_skill 的选择原因）；调用来源列不受影响
	sk := (*evs)[0].Payload
	if sk["source"] != SkillSourceIntent {
		t.Errorf("skill.loaded source = %v, want intent", sk["source"])
	}
	if sk["skill"] != "java-deser-audit" {
		t.Errorf("skill.loaded skill = %v", sk["skill"])
	}

	// call_id ＝ 台账行 id（先 INSERT 拿行号再发事件）
	row := ledger.lastRow()
	if row.ID == 0 {
		t.Fatalf("台账行未落库")
	}
	for i, typ := range types {
		if typ == "tool.pending" || typ == "tool.call" || typ == "tool.result" {
			if got := fmt.Sprint((*evs)[i].Payload["call_id"]); got != fmt.Sprint(row.ID) {
				t.Errorf("%s call_id = %v, want 台账行 id %d", typ, got, row.ID)
			}
		}
	}
	if row.Status != repo.ChatToolCallOK {
		t.Errorf("台账行状态 = %s, want ok", row.Status)
	}
	if row.ToolName != "load_skill" || row.Module != chatToolModuleHelper {
		t.Errorf("台账行 tool/module = %s/%s", row.ToolName, row.Module)
	}

	// persist 后 message_id 一条 UPDATE 回填
	if got := ledger.attached[row.ID]; got != msg.ID {
		t.Errorf("台账回填 message_id = %d, want %d", got, msg.ID)
	}
	if len(ledger.attached) != 1 {
		t.Errorf("回填应一条语句一批 id，实际 %d 次", len(ledger.attached))
	}

	// 助手消息含工具事件（刷新可回放）
	if len(store.persisted) != 1 {
		t.Fatalf("助手消息应落库 1 条，实际 %d", len(store.persisted))
	}
	var persisted []ChatStreamEvent
	if err := json.Unmarshal(store.persisted[0].Events, &persisted); err != nil {
		t.Fatalf("events 反序列化失败: %v", err)
	}
	ptypes := eventTypes(persisted)
	// 落库 events 含 skill.loaded 与全部工具事件（message.done / run.finished 在
	// persist 之后发出，沿旧协议不进 message.events——刷新回放以 content 与
	// 工具事件为准，见 runChat 的 persist 段注释）。
	for _, want := range []string{"skill.loaded", "tool.call", "tool.result"} {
		found := false
		for _, got := range ptypes {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("落库 events 缺 %s（实际 %v）", want, ptypes)
		}
	}
	for _, got := range ptypes {
		if got == "message.done" || got == "run.finished" {
			t.Errorf("落库 events 不应含 %s（persist 之后才发，旧协议口径）", got)
		}
	}

	// run.finished 带 quota
	var fin map[string]any
	for _, e := range *evs {
		if e.Type == "run.finished" {
			fin = e.Payload
		}
	}
	if fin == nil || fin["quota"] == nil {
		t.Fatalf("run.finished 缺 quota: %v", fin)
	}

	// 用量记账：purpose=chat、user_id、conversation_id
	rows := usage.all()
	if len(rows) == 0 {
		t.Fatalf("llm_usage 应有记账行")
	}
	u := rows[len(rows)-1]
	if u.Purpose != LLMPurposeChat || u.UserID != "user-1" || u.ConversationID != "convA" {
		t.Errorf("记账归属错误: purpose=%s user=%s conv=%s", u.Purpose, u.UserID, u.ConversationID)
	}
	if u.PromptTokens == 0 || u.CompletionTokens == 0 {
		t.Errorf("记账 token 应非 0: %d/%d", u.PromptTokens, u.CompletionTokens)
	}
	if u.CostUSD <= 0 {
		t.Errorf("记账成本应按单价表计算，got %f", u.CostUSD)
	}

	// 技能正文进了台账结果（模型按清单继续）
	if !strings.Contains(row.ResultText, "readObject") {
		t.Errorf("load_skill 结果应含技能检查清单，got: %.100s", row.ResultText)
	}

	// 意图加载的技能也落调用记录：source 列写调用来源 'chat'（复审建议补齐）
	if len(*suCalls) != 1 {
		t.Fatalf("load_skill 应落一行技能调用记录，实际 %d", len(*suCalls))
	}
	su := (*suCalls)[0]
	if su.source != "chat" || su.skillID != "java-deser-audit" || su.userID != "user-1" || su.convID != "convA" {
		t.Errorf("技能调用记录不符: %+v", su)
	}
}

// TestChatAgentLoopMaxIterations 验收⑥：假服务每轮都回 tool_calls，循环以
// ErrExceedMaxIterations 收尾并给中文错误。
func TestChatAgentLoopMaxIterations(t *testing.T) {
	ts := newFakeChatLLM(t, fakeChatStep{tool: "load_skill", args: `{"skill_id":"java-deser-audit"}`})
	store := newFakeChatStore()
	store.addConv("convB", "user-1")
	installChatSeams(t, store, newFakeChatLedger())
	withSupportsTools(t, true)
	stubChatSkillUsage(t)

	emit, _ := collectEvents(0)
	svc := NewChatSessionService(chatTestLLMCfg(ts.URL))
	_, err := svc.StreamMessage(context.Background(), "convB", "user-1", "一直调用工具", nil, "", emit)
	if err == nil {
		t.Fatalf("应以上限错误收尾")
	}
	if !strings.Contains(err.Error(), "上限") {
		t.Errorf("错误应为中文上限提示，got: %v", err)
	}
	if !errors.Is(err, adk.ErrExceedMaxIterations) {
		t.Errorf("错误应可 errors.Is 到 ErrExceedMaxIterations，got: %v", err)
	}
	// 带工具轮次的错误也要可回放：空内容助手消息＋工具事件落库，finishEvents 以
	// error 状态收尾（复审建议：台账行之外，刷新后工具卡片可回放）。
	if len(store.persisted) != 1 {
		t.Fatalf("错误轮次应落一条助手消息（事件可回放），实际 %d 条", len(store.persisted))
	}
	if store.persisted[0].Content != "" {
		t.Errorf("无内容轮次不应虚构正文: %q", store.persisted[0].Content)
	}
	var pevents []ChatStreamEvent
	if err := json.Unmarshal(store.persisted[0].Events, &pevents); err != nil {
		t.Fatalf("events 反序列化失败: %v", err)
	}
	for _, want := range []string{"skill.loaded", "tool.call", "tool.result"} {
		found := false
		for _, got := range eventTypes(pevents) {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("错误轮次落库 events 缺 %s（实际 %v）", want, eventTypes(pevents))
		}
	}
}

// TestLoadSkillIdempotent 验收⑦：已注入技能时 load_skill 幂等返回提示、不再发
// skill.loaded、不改选。
func TestLoadSkillIdempotent(t *testing.T) {
	store := newFakeChatStore()
	store.addConv("convC", "user-1")
	ledger := newFakeChatLedger()
	installChatSeams(t, store, ledger)

	env := &chatRunEnv{
		caller:    newChatCaller("admin", "tester", "user-1", "convC"),
		ledger:    ledger,
		send:      func(string, map[string]any) error { return nil },
		sendDelta: func(string) error { return nil },
	}
	env.mu.Lock()
	env.loaded = &SentinelSkill{ID: "web-auth-audit", Name: "Web 鉴权与注入", Version: "v1.1"}
	env.mu.Unlock()

	tool := &chatLoadSkillTool{env: env}
	out, err := tool.InvokableRun(context.Background(), `{"skill_id":"java-deser-audit"}`)
	if err != nil {
		t.Fatalf("InvokableRun 失败: %v", err)
	}
	if !strings.Contains(out, "已注入") || !strings.Contains(out, "无需重复加载") {
		t.Errorf("幂等提示不符: %s", out)
	}
	env.mu.Lock()
	loaded := env.loaded.ID
	n := len(ledger.rows)
	env.mu.Unlock()
	if loaded != "web-auth-audit" {
		t.Errorf("已注入技能不应被改选，got %s", loaded)
	}
	if n != 1 {
		t.Errorf("幂等调用也应记台账（调用事实），got %d 行", n)
	}
}

// TestLoadSkillSourceIntentAndLookupFail 覆盖 load_skill 的三个分支事件：
// 成功（source=intent）、已注入幂等、技能不存在。
func TestLoadSkillSourceIntentAndLookupFail(t *testing.T) {
	ledger := newFakeChatLedger()
	var mu sync.Mutex
	var events []ChatStreamEvent
	env := &chatRunEnv{
		caller: newChatCaller("admin", "tester", "user-1", "convD"),
		ledger: ledger,
		send: func(typ string, p map[string]any) error {
			mu.Lock()
			events = append(events, ChatStreamEvent{Type: typ, Payload: p})
			mu.Unlock()
			return nil
		},
		sendDelta: func(string) error { return nil },
	}
	tool := &chatLoadSkillTool{env: env}
	suCalls := stubChatSkillUsage(t)

	if _, err := tool.InvokableRun(context.Background(), `{"skill_id":"no-such-skill"}`); err != nil {
		t.Fatalf("查找失败分支出错: %v", err)
	}
	mu.Lock()
	if len(events) != 3 { // pending/call/result，无 skill.loaded
		t.Fatalf("不存在的技能不应发 skill.loaded，事件: %v", eventTypes(events))
	}
	events = nil
	mu.Unlock()

	if _, err := tool.InvokableRun(context.Background(), `{"skill_id":"java-deser-audit"}`); err != nil {
		t.Fatalf("成功分支出错: %v", err)
	}
	mu.Lock()
	types := eventTypes(events)
	mu.Unlock()
	want := []string{"skill.loaded", "tool.pending", "tool.call", "tool.result"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("load_skill 事件序列 = %v, want %v", types, want)
	}
	mu.Lock()
	src := events[0].Payload["source"]
	mu.Unlock()
	if src != SkillSourceIntent {
		t.Errorf("skill.loaded source = %v, want intent", src)
	}
	// 选择原因走事件 source=intent，调用记录列写 'chat'——两个维度不互相覆盖。
	if len(*suCalls) != 1 || (*suCalls)[0].source != "chat" {
		t.Errorf("load_skill 调用记录应写 source='chat'，got %+v", *suCalls)
	}

	// 已注入后再调：无 skill.loaded、有台账行
	if out, err := tool.InvokableRun(context.Background(), `{"skill_id":"php-unserialize"}`); err != nil ||
		!strings.Contains(out, "无需重复加载") {
		t.Fatalf("幂等分支不符: out=%s err=%v", out, err)
	}
	mu.Lock()
	nSkillLoaded := 0
	for _, e := range events {
		if e.Type == "skill.loaded" {
			nSkillLoaded++
		}
	}
	mu.Unlock()
	if nSkillLoaded != 1 {
		t.Errorf("skill.loaded 只应在首次加载时发一次，实际 %d", nSkillLoaded)
	}
}

// TestRunLedgeredCallTruncation 验收②：args/result 12KB 截断、duration_ms、status。
func TestRunLedgeredCallTruncation(t *testing.T) {
	ledger := newFakeChatLedger()
	env := &chatRunEnv{
		caller:    newChatCaller("admin", "tester", "user-1", "convE"),
		ledger:    ledger,
		send:      func(string, map[string]any) error { return nil },
		sendDelta: func(string) error { return nil },
	}

	bigArgs := `{"q":"` + strings.Repeat("参", 20_000) + `"}`
	bigOut := strings.Repeat("果", 20_000)
	out, err := env.runLedgeredCall(context.Background(), "search_intel", chatToolModuleIntel,
		bigArgs, func() (string, bool) { return bigOut, false })
	if err != nil {
		t.Fatalf("runLedgeredCall 失败: %v", err)
	}
	if len(out) > chatToolPayloadMaxBytes {
		t.Errorf("结果应截到 %d 字节内，got %d", chatToolPayloadMaxBytes, len(out))
	}
	row := ledger.lastRow()
	if row.Status != repo.ChatToolCallOK {
		t.Errorf("status = %s", row.Status)
	}
	if row.DurationMS < 0 {
		t.Errorf("duration_ms 不应为负")
	}
	var argsMap map[string]any
	if err := json.Unmarshal(row.Args, &argsMap); err != nil {
		t.Fatalf("台账 args 应是合法 JSON: %v", err)
	}
	if len(row.ResultText) > chatToolPayloadMaxBytes {
		t.Errorf("台账 result 应截断，got %d", len(row.ResultText))
	}
	if row.ConversationID != "convE" || row.UserID != "user-1" {
		t.Errorf("台账归属错误: %s/%s", row.ConversationID, row.UserID)
	}

	// 失败分支：status=error、error 有摘要、事件带 error
	ledger2 := newFakeChatLedger()
	var lastEvent map[string]any
	env2 := &chatRunEnv{
		caller: env.caller,
		ledger: ledger2,
		send: func(typ string, p map[string]any) error {
			if typ == "tool.result" {
				lastEvent = p
			}
			return nil
		},
		sendDelta: func(string) error { return nil },
	}
	if _, err := env2.runLedgeredCall(context.Background(), "get_intel", chatToolModuleIntel, `{}`,
		func() (string, bool) { return "工具执行失败：数据层未初始化", true }); err != nil {
		t.Fatalf("失败分支出错: %v", err)
	}
	row2 := ledger2.lastRow()
	if row2.Status != repo.ChatToolCallError || row2.Error == "" {
		t.Errorf("失败分支台账不符: status=%s error=%q", row2.Status, row2.Error)
	}
	if lastEvent["status"] != repo.ChatToolCallError {
		t.Errorf("tool.result status = %v", lastEvent["status"])
	}
}

// TestChatToolsetScopeFilter 验收⑤/⑧的对话面部分：viewer 档工具面收缩为只读，
// 受控工具（request_intel_analysis）不进静态目录、写工具不出现。
func TestChatToolsetScopeFilter(t *testing.T) {
	mcp := NewMCPService()
	env := &chatRunEnv{
		caller:    newChatCaller("viewer", "v", "user-v", "convF"),
		send:      func(string, map[string]any) error { return nil },
		sendDelta: func(string) error { return nil },
	}
	tools, allowed := buildChatToolset(context.Background(), mcp, env.caller, env)

	if !allowed["load_skill"] {
		t.Errorf("load_skill 应始终在工具面")
	}
	if allowed["request_intel_analysis"] {
		t.Errorf("受控工具 request_intel_analysis 不应进静态目录（写操作闸门批次动态附加）")
	}
	if allowed["scan_subdomains"] || allowed["scan_vulns"] {
		t.Errorf("viewer 不应见到任何扫描/发包工具")
	}
	if !allowed["search_intel"] {
		t.Errorf("viewer 只读面应含 search_intel（intel:read）")
	}
	// 工具 schema 可转成 eino ToolInfo
	for _, tl := range tools {
		info, err := tl.Info(context.Background())
		if err != nil || info == nil || info.Name == "" {
			t.Fatalf("工具 Info 转换失败: %v", err)
		}
	}
	// admin 面完整（含 load_skill；request_intel_analysis 仍不在目录——受控工具走动态附加）
	envAdmin := &chatRunEnv{caller: newChatCaller("admin", "a", "user-a", "convF")}
	_, allowedAdmin := buildChatToolset(context.Background(), mcp, envAdmin.caller, envAdmin)
	if !allowedAdmin["sentinel_get_commit"] || !allowedAdmin["get_task"] {
		t.Errorf("admin 静态目录应含哨兵与任务工具")
	}
	if allowedAdmin["request_intel_analysis"] {
		t.Errorf("request_intel_analysis 不进静态目录（定案）")
	}
	// 静态目录与注册表一致性：目录里除 load_skill 外都必须是注册表现存工具
	reg := map[string]bool{}
	for _, h := range mcp.toolRegistry() {
		reg[h.Tool.Name] = true
	}
	for _, def := range chatEntryTools {
		if def.Name == "load_skill" {
			continue
		}
		if !reg[def.Name] {
			t.Errorf("目录工具 %s 不在注册表（名称漂移）", def.Name)
		}
	}
	if len(chatEntryTools) != 30 {
		t.Errorf("静态目录应为 30 个（14＋10＋5＋1），实际 %d", len(chatEntryTools))
	}
}

// TestChatBudgetHistoryCompress 验收①的前置：历史工具调用压成一行摘要，
// 且不重放参数与结果。
func TestChatBudgetHistoryCompress(t *testing.T) {
	events, _ := json.Marshal([]ChatStreamEvent{
		{Seq: 1, Type: "tool.call", Payload: map[string]any{"call_id": "7", "tool": "search_intel"}},
		{Seq: 2, Type: "tool.call", Payload: map[string]any{"call_id": "8", "tool": "get_intel"}},
		{Seq: 3, Type: "tool.result", Payload: map[string]any{"call_id": "8"}},
	})
	history := []repo.ChatMessage{
		{ID: 1, Role: "user", Content: "查一下 log4j"},
		{ID: 2, Role: "assistant", Content: "结论。", Events: events},
	}
	msgs := chatBudgetHistory(history, 0)
	if len(msgs) != 2 {
		t.Fatalf("历史应组出 2 条，got %d", len(msgs))
	}
	if !strings.Contains(msgs[1].Content, "[本轮工具调用] search_intel(#7)、get_intel(#8)") {
		t.Errorf("工具历史应压成一行摘要，got: %s", msgs[1].Content)
	}
	// 摘要里没有工具结果正文（不重放）
	if len(msgs[1].Content) > 120 {
		t.Errorf("摘要应保持一行，got 长度 %d", len(msgs[1].Content))
	}
	// excludeID 生效（当前用户消息由调用方追加，不重复）
	if got := chatBudgetHistory(history, 2); len(got) != 1 {
		t.Errorf("excludeID 应排除当前消息，got %d 条", len(got))
	}
}

// TestChatAgentLoopClientGonePersists 验收③（adk 路径）：客户端在终文阶段断开
// （emit 返回 error）后，已生成内容与断开前的工具事件仍落库，台账回填照常，
// 返回 ErrChatClientGone。
func TestChatAgentLoopClientGonePersists(t *testing.T) {
	ts := newFakeChatLLM(t,
		fakeChatStep{tool: "load_skill", args: `{"skill_id":"java-deser-audit"}`, usageIn: 4, usageOt: 1},
		fakeChatStep{deltas: []string{"先复述意图。", "然后展开：", "最后结论。"}, usageIn: 6, usageOt: 3},
	)
	store := newFakeChatStore()
	store.addConv("convH", "user-1")
	ledger := newFakeChatLedger()
	usage := captureLLMUsage(t)
	installChatSeams(t, store, ledger)
	withSupportsTools(t, true)
	stubChatSkillUsage(t)

	// 收到 4 个事件（skill.loaded + pending + call + result）后，第一个 delta 触发断开
	emit, evs := collectEvents(4)
	svc := NewChatSessionService(chatTestLLMCfg(ts.URL))
	msg, err := svc.StreamMessage(context.Background(), "convH", "user-1", "分析一下项目", nil, "", emit)
	if !errors.Is(err, ErrChatClientGone) {
		t.Fatalf("应返回 ErrChatClientGone，got %v", err)
	}
	if len(store.persisted) != 1 {
		t.Fatalf("断开后助手消息仍应落库，实际 %d 条", len(store.persisted))
	}
	if store.persisted[0].Content == "" {
		t.Errorf("断开前已生成的 delta 应落库")
	}
	var persisted []ChatStreamEvent
	if err := json.Unmarshal(store.persisted[0].Events, &persisted); err != nil {
		t.Fatalf("events 反序列化失败: %v", err)
	}
	for _, want := range []string{"skill.loaded", "tool.pending", "tool.call", "tool.result"} {
		found := false
		for _, got := range eventTypes(persisted) {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("断开后落库 events 缺 %s（实际 %v）", want, eventTypes(persisted))
		}
	}
	// 台账行已落库并回填 message_id
	row := ledger.lastRow()
	if row.ID == 0 || ledger.attached[row.ID] != msg.ID {
		t.Errorf("台账行应落库并回填 message_id（row=%d attached=%v msg=%d）",
			row.ID, ledger.attached, msg.ID)
	}
	if row.Status != repo.ChatToolCallOK {
		t.Errorf("断开前完成的工具调用应已回填 ok，got %s", row.Status)
	}
	if len(*evs) != 4 {
		t.Errorf("断开点应在工具事件之后、首个 delta（收到 %d 个事件即拒收后续）", len(*evs))
	}
	// 用量照常落账（断开不算错误）
	if rows := usage.all(); len(rows) != 1 || rows[0].Purpose != LLMPurposeChat {
		t.Errorf("断开后用量仍应落账: %+v", usage.all())
	}
}

// TestRoleChatScopesReadOnlyDefault 验收⑧的服务层对照：viewer/user 只读面、
// operator 附加所属域写、admin 全量、未知角色按只读（放权必须显式）。
// HTTP 层的 403/200 对照由中间件链决定（AuthMiddleware 失败关闭），归路由门禁。
func TestRoleChatScopesReadOnlyDefault(t *testing.T) {
	viewer := roleChatScopes("viewer")
	user := roleChatScopes("user")
	if strings.Join(viewer, ",") != strings.Join(user, ",") {
		t.Errorf("viewer 与 user 的对话工具面应一致（都只读）")
	}
	for _, s := range viewer {
		if strings.HasSuffix(s, ":write") || s == ScopeScansRun || s == ScopeLLMInvoke {
			t.Errorf("viewer 只读面混入 %s", s)
		}
	}
	if !containsStr(viewer, ScopeIntelRead) {
		t.Errorf("只读面应含 intel:read")
	}
	oper := roleChatScopes("operator")
	if !containsStr(oper, ScopeTasksWrite) || !containsStr(oper, ScopeSentinelWrite) {
		t.Errorf("operator 应附加所属域写权限")
	}
	if containsStr(oper, ScopeAssetsWrite) || containsStr(oper, ScopeEnterpriseWrite) {
		t.Errorf("operator 不给治理/企业/资产写（方案 §2.1 定案）")
	}
	admin := roleChatScopes("admin")
	if len(admin) < len(oper) {
		t.Errorf("admin 应为全量 scope")
	}
	if !containsStr(roleChatScopes("nobody"), ScopeAssetsRead) {
		t.Errorf("未知角色按只读处理")
	}
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// TestChatMCPToolInjectsUserIDToDispatch（复审阻断 1）：适配层调用 Dispatch 前必须
// 注入当前平台用户 ID（mcp_tools_intel.go 的跨包合同）——经 chatDispatch 缝捕获
// 到达 Dispatch 的 ctx 与调用主体，逐项断言；同时验证台账三键归属来自同一主体。
func TestChatMCPToolInjectsUserIDToDispatch(t *testing.T) {
	ledger := newFakeChatLedger()
	env := &chatRunEnv{
		mcp:       NewMCPService(),
		caller:    newChatCaller("viewer", "vw", "user-77", "convX"),
		ledger:    ledger,
		send:      func(string, map[string]any) error { return nil },
		sendDelta: func(string) error { return nil },
	}

	orig := chatDispatch
	var gotUID, gotTool string
	var gotCaller Caller
	var gotArgs json.RawMessage
	chatDispatch = func(ctx context.Context, _ *MCPService, caller Caller, name string, args json.RawMessage) *mcpToolResult {
		gotUID = MCPUserIDFromCtx(ctx)
		gotCaller = caller
		gotTool = name
		gotArgs = args
		return toolOK(map[string]any{"ok": true})
	}
	t.Cleanup(func() { chatDispatch = orig })

	tool := &chatMCPTool{env: env, name: "search_intel", module: chatToolModuleIntel}
	out, err := tool.InvokableRun(context.Background(), `{"q":"log4j"}`)
	if err != nil {
		t.Fatalf("InvokableRun 失败: %v", err)
	}
	if gotUID != "user-77" {
		t.Fatalf("Dispatch ctx 缺当前用户身份：MCPUserIDFromCtx=%q, want user-77", gotUID)
	}
	if gotCaller.UserID != "user-77" || gotCaller.SessionID != "convX" || gotCaller.Origin != CallerOriginChat {
		t.Errorf("调用主体不符: %+v", gotCaller)
	}
	if gotTool != "search_intel" || string(gotArgs) != `{"q":"log4j"}` {
		t.Errorf("工具名/参数不符: %s %s", gotTool, gotArgs)
	}
	if !strings.Contains(out, `"ok": true`) {
		t.Errorf("结果文本应回喂模型: %.60s", out)
	}
	// 同一主体的台账行归属
	row := ledger.lastRow()
	if row.UserID != "user-77" || row.ConversationID != "convX" || row.ToolName != "search_intel" {
		t.Errorf("台账归属不符: %+v", row)
	}
}
