package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/schema"
)

// ChatSessionService 负责对话工作台的会话持久化与流式回答。
//
// 与 SentinelChatService 的分工：
//   - SentinelChatService：无状态单轮/多轮调用（POST /api/sentinel/chat，兼容旧
//     前端与脚本），不进工具循环、无额度闸；
//   - 本服务：会话落库 + SSE 流式，是界面主路径。模型能力支持工具调用时走
//     adk 工具循环（chat_adk.go），否则退回纯文本——两条组装路径显式分叉
//     （方案 §2.9：adk 路径绝不先过 normalizeChatMessages，避免静默抹掉工具历史）。
//
// 新旧路径行为演进说明（方案 §2.6 定案）：会话列表升级为置顶优先＋分页＋搜索
// （默认 page_size=100，与旧脚本「最多 100 条」对齐）；POST /api/sentinel/
// conversations/:id/messages 旧路径与新接口共用本服务的 StreamMessage，同样进入
// 工具循环并受每日 token 额度约束——这是有意行为，不是回归。
type ChatSessionService struct {
	fallback config.LLMConfig

	// mcp 是工具循环宿主，构造一次复用（工具注册表无状态）。
	mcp *MCPService
}

func NewChatSessionService(cfg config.LLMConfig) *ChatSessionService {
	return &ChatSessionService{fallback: cfg, mcp: NewMCPService()}
}

// ChatStreamEvent 是推给前端的一条 SSE 事件，形状与前端渲染层一致。
type ChatStreamEvent struct {
	Seq     int            `json:"seq"`
	Type    string         `json:"type"`
	Payload map[string]any `json:"payload"`
}

// ChatEmit 是事件回调；返回 error 表示客户端已断开，应立即停止生成。
type ChatEmit func(ev ChatStreamEvent) error

// chatStartSkillUsage 是 StartSkillUsage 的接缝：技能调用记录走 repo.Default，
// 无库单测替换为 no-op／参数记录（生产路径行为不变）。声明为变量是为了让
// 「skill_usage.source 写调用来源 'chat'」这条契约可以离线断言。
var chatStartSkillUsage = StartSkillUsage

// ChatStreamOptions 是一次流式对话的可选主体信息（登录态里的角色与用户名）。
// 工具面按角色给 scope（roleChatScopes：viewer/user 只读），service 层不 import
// gin，由 handler 显式传入；缺省按最小权限只读处理（放权必须显式）。
type ChatStreamOptions struct {
	Role     string
	Username string
}

// ListConversations 返回当前用户的会话列表（对话独立模块升级版）：
// q 按标题模糊检索、置顶优先（组内 updated_at desc）、分页。
// 默认 page=1、page_size=100，上限 100——旧路径脚本不传参数得到第一页默认行为，
// 响应新增 total/page/page_size 字段（向后兼容），排序升级为置顶优先。
func (s *ChatSessionService) ListConversations(ctx context.Context, userID, q string, page, pageSize int) ([]repo.ChatConversation, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return chatSessionStoreOf().ListConversationPage(ctx, userID, strings.TrimSpace(q), page, pageSize)
}

// chatSessionStoreOf 覆盖了 repo.ChatRepo 的会话读写子集；补上列表方法使接口完整。
// （chatSessionStore 定义在 chat_adk.go，这里追加声明以复用同一接缝。）

// CreateConversation 新建会话；标题留空时用「新对话」，首条消息发出后自动改名。
func (s *ChatSessionService) CreateConversation(ctx context.Context, userID, title, skillID string) (*repo.ChatConversation, error) {
	if strings.TrimSpace(skillID) != "" {
		if _, ok := FindSentinelSkill(skillID); !ok {
			return nil, errors.New("技能不存在或已停用: " + skillID)
		}
	}
	return chatSessionStoreOf().CreateConversation(ctx, &repo.ChatConversation{
		UserID:  userID,
		Title:   strings.TrimSpace(title),
		SkillID: strings.TrimSpace(skillID),
	})
}

// GetConversation 取会话与全部消息。user_id 约束在仓储层（跨用户一律 ErrNotFound，
// handler 映射 404），这里保证 userID 原样下传。
func (s *ChatSessionService) GetConversation(ctx context.Context, id, userID string) (*repo.ChatConversation, []repo.ChatMessage, error) {
	conv, err := chatSessionStoreOf().GetConversation(ctx, id, userID)
	if err != nil {
		return nil, nil, err
	}
	msgs, err := chatSessionStoreOf().ListMessages(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return conv, msgs, nil
}

func (s *ChatSessionService) Rename(ctx context.Context, id, userID, title string) error {
	title = strings.TrimSpace(title)
	if title == "" {
		return errors.New("标题不能为空")
	}
	if len([]rune(title)) > 60 {
		title = string([]rune(title)[:60])
	}
	return chatSessionStoreOf().RenameConversation(ctx, id, userID, title)
}

func (s *ChatSessionService) SetSkill(ctx context.Context, id, userID, skillID string) error {
	if strings.TrimSpace(skillID) != "" {
		if _, ok := FindSentinelSkill(skillID); !ok {
			return errors.New("技能不存在或已停用: " + skillID)
		}
	}
	return chatSessionStoreOf().SetConversationSkill(ctx, id, userID, strings.TrimSpace(skillID))
}

// SetPinned 置顶/取消置顶（会话列表置顶优先排序的数据来源）。
func (s *ChatSessionService) SetPinned(ctx context.Context, id, userID string, pinned bool) error {
	return chatSessionStoreOf().SetConversationPinned(ctx, id, userID, pinned)
}

func (s *ChatSessionService) Delete(ctx context.Context, id, userID string) error {
	return chatSessionStoreOf().DeleteConversation(ctx, id, userID)
}

// ErrChatConfirmDenied 表示确认被复核拒绝（开关已关 / 角色无 scope / 边界不符 /
// 工具下线）：台账行记 denied，handler 映射 403。与「执行了但工具内部报错」
// （台账行记 error、handler 返回 200 带行）区分开。
var ErrChatConfirmDenied = errors.New("确认被拒绝")

// chatConfirmLedgerStore 是 confirm 路径的台账窄接口（repo.ChatToolCallRepo 的子集）。
// 独立于 chatLedgerStore（chat_adk.go，循环内三方法、b3 已冻结形状）：confirm 还
// 需要按行定位与回填两个方法，单独定义避免牵动循环侧接口与既有假实现。
type chatConfirmLedgerStore interface {
	Get(ctx context.Context, id int64, conversationID, userID string) (*repo.ChatToolCall, error)
	// ClaimForConfirm 原子认领（pending_confirm → executing）：执行前置认领，
	// 并发 confirm 只有一个能走到 Dispatch（repo 层带 status 条件的 UPDATE）。
	ClaimForConfirm(ctx context.Context, id int64, conversationID, userID string) (*repo.ChatToolCall, error)
	Confirm(ctx context.Context, id int64, conversationID, userID, status, resultText string) error
	// Deny 原子拒绝（pending_confirm → denied），与认领互斥。
	Deny(ctx context.Context, id int64, conversationID, userID, reason string) error
}

// chatConfirmLedgerStoreOf 是 confirm 台账的数据接缝：默认连真实仓储，无库返回 nil
// （confirm 报「数据层未初始化」）。声明成变量供单测注入假实现。
var chatConfirmLedgerStoreOf = func() chatConfirmLedgerStore {
	if r := repo.Default(); r != nil {
		return r.ChatToolCalls()
	}
	return nil
}

// ConfirmToolCall 确认执行一个待确认的写工具调用（对话模块方案 §2.11）：
//
//  1. 原子认领：行 id ＋ 会话 ＋ 用户三键 + status='pending_confirm' 单条 UPDATE
//     （repo.ClaimForConfirm，pending_confirm → executing）——三键不符 / 跨用户与
//     「已不在待确认状态」都在这一步拦下（分别 404 / 400，见下方并发纪律）；
//  2. 认领成功的行即是待确认行（重复确认 / 已执行 / 已拒绝在认领处即被拒绝）；
//  3. 重新复核：角色 scope → 写工具总闸 → 独立开关（scans:run / llm:invoke）→
//     治理面逐工具总闸（chatWriteGateCheck，与循环附加同一口径）→ 项目边界
//     （chatConfirmProjectBoundary：虚拟 key 下项目维度工具的台账 args 必须带合法
//     project_id）。任一不过：行记 denied、返回 ErrChatConfirmDenied，不执行；
//  4. 执行：不接受任何新参数，按台账行 args 原样经 Dispatch 调用（边界①：防 confirm
//     请求注入参数改写目标；发包类工具的项目种子范围守卫在工具内部，chat 来源不绕过）；
//  5. 回填：台账行更新（status / result_text / confirmed_at 经 repo.Confirm），并把
//     结果作为一条 assistant 角色的工具回执消息追加进会话（随 events 落库，刷新回放
//     一致）。
//
// 返回更新后的台账行。错误语义：repo.ErrNotFound 原样（handler → 404）；
// ErrChatConfirmDenied（复核被拒，handler → 403）；其他中文错误（不在待确认状态等，
// handler → 400）。工具执行本身失败不算本方法的错误：行记 error、回执照常追加、
// 原样返回行，由前端按状态渲染。
//
// 并发纪律：执行前先原子认领（pending_confirm → executing，repo 层带 status 条件
// 的单条 UPDATE）。没有这一步，两个并发 confirm 都能通过「读状态 → 执行」的检查，
// 同一写工具被 Dispatch 两次（TOCTOU 双执行）；认领后输家拿 ErrNotFound，按 Get
// 细分 404 与 400。
func (s *ChatSessionService) ConfirmToolCall(ctx context.Context, convID, userID string, callID int64, role, username string) (*repo.ChatToolCall, error) {
	ledger := chatConfirmLedgerStoreOf()
	if ledger == nil {
		return nil, errors.New("数据层未初始化，无法确认执行")
	}
	row, err := ledger.ClaimForConfirm(ctx, callID, convID, userID)
	if err != nil {
		if !errors.Is(err, repo.ErrNotFound) {
			return nil, err
		}
		// 没抢到行：用 Get 细分「行不存在/跨用户」（404）与「不在待确认状态」（400）。
		if _, gErr := ledger.Get(ctx, callID, convID, userID); gErr != nil {
			return nil, gErr
		}
		return nil, errors.New("该工具调用不在待确认状态（可能已执行、已拒绝或仍在执行中）")
	}

	// 认领成功后的复核、执行与收尾不随请求取消（终审意见）：用户点完确认立刻断开时，
	// 请求 ctx 被取消会让 Dispatch 半途而废、台账行永久停在 executing（不可再确认、
	// 无回执）。这里改用带墙钟上限的独立 ctx（与 runChat persist 的 Background 纪律
	// 同款），已认领的操作一定走完。
	dctx, cancelRun := context.WithTimeout(context.Background(), chatRunTimeout)
	defer cancelRun()

	deny := func(reason string) (*repo.ChatToolCall, error) {
		if cErr := ledger.Confirm(dctx, callID, convID, userID, repo.ChatToolCallDenied, reason); cErr != nil {
			return nil, cErr
		}
		row.Status = repo.ChatToolCallDenied
		row.ResultText = reason
		s.appendToolReceiptMessage(dctx, convID, row, reason, reason)
		return row, fmt.Errorf("%w：%s", ErrChatConfirmDenied, reason)
	}

	h, ok := chatFindTool(s.mcp, row.ToolName)
	if !ok {
		return deny("工具已下线或不存在，无法确认执行")
	}
	caller := newChatCaller(role, username, userID, convID)
	st := chatAssistantSettingsOf(dctx)
	switches, _ := switchMap(dctx)
	if allow, reason := chatWriteGateCheck(caller, h, st, switches); !allow {
		return deny(reason)
	}
	if err := chatConfirmProjectBoundary(h, row.Args); err != nil {
		return deny(err.Error())
	}

	// 执行：ctx 身份照循环口径注入（intel 工具的用户维度分支依赖它）；args 一律
	// 取台账行原值——本方法签名没有参数入口，请求体进不到这里。
	dctx = WithMCPUserID(dctx, userID)
	res := chatDispatch(dctx, s.mcp, caller, row.ToolName, row.Args)
	out, errMsg, isErr := chatToolResultText(res)
	status := repo.ChatToolCallOK
	if isErr {
		status = repo.ChatToolCallError
	}
	if err := ledger.Confirm(dctx, callID, convID, userID, status, chatTruncateBytes(out, chatToolPayloadMaxBytes)); err != nil {
		return nil, err
	}
	row.Status = status
	row.ResultText = chatTruncateBytes(out, chatToolPayloadMaxBytes)
	row.Error = errMsg
	now := time.Now()
	row.ConfirmedAt = &now
	s.appendToolReceiptMessage(dctx, convID, row, out, errMsg)
	return row, nil
}

// DenyToolCall 拒绝一个待确认的写工具调用（对话模块方案 §2.11「拒绝同理记 denied」，
// 前端确认卡的「拒绝」按钮走这里，与 confirm 端点同构：按台账行定位、无请求体）：
//
//  1. 按台账行 id ＋ 会话 ＋ 用户三键定位（repo.Get 口径，任何一键不符都是
//     ErrNotFound——跨用户 404 在拒绝路径上同样成立）；
//  2. 行必须仍处 pending_confirm（已执行 / 已拒绝 / 仍在执行中一律拒绝）；拒绝本身
//     也走原子条件更新（pending_confirm → denied 单条 UPDATE），与并发 confirm 的
//     认领互斥——确认与拒绝同时到达时谁先改到行谁生效，输家按「不在待确认状态」
//     收敛（不会出现「行已执行、台账却记 denied」的错序审计）；
//  3. 行记 denied、拒绝原因随工具回执消息落库（appendToolReceiptMessage，刷新回放一致）。
//
// 拒绝不复核闸门与边界：把「不想执行」的操作拦下来永远安全，会话主人对自己会话
// 里的待确认行始终可拒。返回更新后的台账行；错误语义：repo.ErrNotFound 原样
// （handler → 404），其他中文错误（不在待确认状态等，handler → 400）。
func (s *ChatSessionService) DenyToolCall(ctx context.Context, convID, userID string, callID int64) (*repo.ChatToolCall, error) {
	ledger := chatConfirmLedgerStoreOf()
	if ledger == nil {
		return nil, errors.New("数据层未初始化，无法拒绝执行")
	}
	row, err := ledger.Get(ctx, callID, convID, userID)
	if err != nil {
		return nil, err
	}
	if row.Status != repo.ChatToolCallPendingConfirm {
		return nil, errors.New("该工具调用不在待确认状态（可能已执行、已拒绝或仍在执行中）")
	}
	const reason = "用户在确认卡选择拒绝执行"
	// 收尾不随请求取消（与 ConfirmToolCall 同纪律）：拒绝是收敛操作，行状态一定要落成 denied。
	dctx, cancelRun := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelRun()
	if err := ledger.Deny(dctx, callID, convID, userID, reason); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			// 并发输家：Get 时还是 pending_confirm，条件更新时已被确认/拒绝抢先。
			return nil, errors.New("该工具调用不在待确认状态（可能已执行、已拒绝或仍在执行中）")
		}
		return nil, err
	}
	row.Status = repo.ChatToolCallDenied
	row.ResultText = reason
	// repo.Deny 已在库内落 confirmed_at=now()；返回副本是 Get 的拷贝，这里补齐，
	// 与 confirm 成功路径的返回口径一致（handler 原样序列化给前端）。
	now := time.Now()
	row.ConfirmedAt = &now
	s.appendToolReceiptMessage(dctx, convID, row, reason, reason)
	return row, nil
}

// chatConfirmProjectBoundary 是 confirm 的项目边界复核（方案 §2.11 ②）：chat 虚拟
// key 不绑定资产组（ProjectID=nil），项目维度工具的台账 args 必须显式带合法
// project_id（>0），与工具内部 resolveKeyProject 的拒绝语义一致（mcp_service.go
// 「未绑定资产组的 API key 需要显式传 project_id」）。判定依据＝注册表 InputSchema
// 是否声明 project_id。注意本复核严于工具本体：受控工具里 recheck_assets、
// update_enterprise_settings 在 Dispatch 内走的是 optionalProject 弱语义（可不传），
// 但 confirm 侧只要 InputSchema 声明了 project_id 就一律要求显式合法——方向是
// fail-closed，不会放过工具本体更严的拒绝。
// 这里提前拦是为了把边界拒绝记成 denied；Dispatch 内工具层还会再查一次（双保险）。
func chatConfirmProjectBoundary(h mcpToolHandler, args json.RawMessage) error {
	props, _ := h.Tool.InputSchema["properties"].(map[string]any)
	if _, need := props["project_id"]; !need {
		return nil // 非项目维度工具不查
	}
	var a struct {
		ProjectID *int64 `json:"project_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("参数格式错误，无法复核项目边界: %w", err)
	}
	if a.ProjectID == nil || *a.ProjectID <= 0 {
		return errors.New("未绑定资产组的 API key 需要显式传 project_id")
	}
	return nil
}

// appendToolReceiptMessage 把确认执行（或拒绝）的结果追加为一条 assistant 角色的
// 工具回执消息：events 带与流式 tool.result 同形状的事件（call_id 对齐），前端刷新
// 后按 events 回放，确认卡状态与流式期间看到的一致。落库走 Background：确认请求
// 的 ctx 取消不影响回执落库。失败只打日志——台账行已是权威记录，回执缺失不回滚执行。
func (s *ChatSessionService) appendToolReceiptMessage(ctx context.Context, convID string, row *repo.ChatToolCall, resultText, errMsg string) {
	store := chatSessionStoreOf()
	if store == nil {
		return
	}
	ev := ChatStreamEvent{Seq: 1, Type: "tool.result", Payload: map[string]any{
		"call_id":   strconv.FormatInt(row.ID, 10),
		"tool":      row.ToolName,
		"status":    row.Status,
		"result":    chatTruncateBytes(resultText, chatToolPayloadMaxBytes),
		"error":     errMsg,
		"confirmed": true,
	}}
	eventsJSON, _ := json.Marshal([]ChatStreamEvent{ev})
	var content string
	switch row.Status {
	case repo.ChatToolCallOK:
		content = "已确认执行工具 " + row.ToolName + "，结果如下：\n" + resultText
	case repo.ChatToolCallError:
		content = "已确认执行工具 " + row.ToolName + "，执行失败：" + errMsg
	default: // denied 等复核拒绝
		content = "工具 " + row.ToolName + " 的确认被拒绝：" + errMsg
	}
	if _, err := store.AppendMessage(context.Background(), &repo.ChatMessage{
		ConversationID: convID,
		Role:           "assistant",
		Content:        content,
		Events:         eventsJSON,
	}); err != nil {
		log.Printf("[chat] 确认回执消息落库失败（台账行已更新，不影响执行）: %v", err)
	}
}

// chatMsgs 是事件发送的共享句柄：seq 计数与落库事件收集。adk 工具可能并发执行，
// 全部方法加锁；send 走 events（刷新可回放），sendDelta 只推前端不落库。
type chatMsgs struct {
	mu     sync.Mutex
	seq    int
	events []ChatStreamEvent
	emit   ChatEmit
}

func (m *chatMsgs) send(typ string, payload map[string]any) error {
	m.mu.Lock()
	m.seq++
	ev := ChatStreamEvent{Seq: m.seq, Type: typ, Payload: payload}
	m.events = append(m.events, ev)
	m.mu.Unlock()
	return m.emit(ev)
}

// sendDelta 只推给前端、不落库：一句话几百个 chunk，全存下来会把 message 行撑到
// 几 MB，而历史回放用 content 就够了。工具事件（tool.pending/call/result）与
// skill.loaded 一律走 send。
func (m *chatMsgs) sendDelta(text string) error {
	m.mu.Lock()
	m.seq++
	ev := ChatStreamEvent{Seq: m.seq, Type: "message.delta", Payload: map[string]any{"delta": text}}
	m.mu.Unlock()
	return m.emit(ev)
}

// StreamMessage 是核心：落用户消息 → 按能力分叉（adk 工具循环 / 纯文本）→ 落助手消息。
// 所有中间状态通过 emit 推给前端；即使客户端中途断开，已生成的内容与已发生的
// 工具事件也会落库（persist 语义，见 runChat / runPlainText 里的 persist 段）。
func (s *ChatSessionService) StreamMessage(
	ctx context.Context,
	convID, userID, content string,
	uploadIDs []string,
	skillID string,
	emit ChatEmit,
	opts ...ChatStreamOptions,
) (*repo.ChatMessage, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, errors.New("消息不能为空")
	}

	store := chatSessionStoreOf()
	if store == nil {
		return nil, errors.New("数据层未初始化")
	}
	conv, err := store.GetConversation(ctx, convID, userID)
	if err != nil {
		return nil, err
	}
	var opt ChatStreamOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	// 每日额度闸（方案 §2.1/§2.11）：purpose='chat' 口径、按 user_id 计，东八区日界。
	// 放在会话校验之后、任何落库之前——超额请求不产生用户消息行（入口即拒）。
	// 新旧会话路径共用本方法，同样受闸；单轮 POST /api/sentinel/chat 不经这里
	//（定案：不进工具循环无额度闸）。
	quotaUsed, quotaLimit, quotaErr := checkChatDailyQuota(ctx, userID)
	if quotaErr != nil {
		// 此时技能调用记录尚未开始（额度闸在技能选择之前），直接拒绝即可。
		return nil, quotaErr
	}

	// 技能优先级：本次请求 > 会话绑定 > 消息内容的词信号命中（≥20 分）> 不注入。
	// 没有默认技能：以上都不成立就不注入清单，按通用助手回答；AI 仍可按意图经
	// load_skill 加载（三来源之一）。
	// 取带说明的选中结果：自动选中时 sel.Matched 是命中的信号，随 skill.loaded 事件下发并落库，
	// 前端「已按内容选用」芯片据此展开「为什么选它」。
	sel, hasSkill := ResolveSkillSelectionForMessage(ctx, skillID, conv.SkillID, content)
	skill, skillAuto := sel.Skill, hasSkill && sel.Source == SkillSourceSignal

	// 技能调用记录：先落「运行中」，函数返回时由 defer 回填 tokens / 耗时 / 状态。
	// 放在模型调用之前，模型没配好也能看出「技能选了但没跑起来」，否则这类静默失败会丢样本。
	skillUsageID := ""
	var (
		runStarted = time.Now()
		runStatus  = "finished"
		runErrMsg  string
		runModel   string
		runTokIn   int
		runTokOut  int
	)
	if hasSkill {
		// source='chat' 是调用来源（会话路径恒为 chat），与选择原因（skill.loaded
		// 事件的 source=explicit/signal/intent）是两个维度，不互相覆盖。
		skillUsageID = chatStartSkillUsage(ctx, skill, convID, userID, "chat", "")
		defer func() {
			FinishSkillUsage(skillUsageID, runStatus, runTokIn, runTokOut,
				int(time.Since(runStarted).Milliseconds()), runErrMsg, runModel)
		}()
	}

	// 1) 附件摘要拼进用户消息（原文太大，模型只需要结构和关键片段）
	attachMeta := make([]map[string]any, 0, len(uploadIDs))
	attachText := ""
	if len(uploadIDs) > 0 {
		uploads, err := store.GetUploads(ctx, uploadIDs, userID)
		if err != nil {
			return nil, err
		}
		for _, u := range uploads {
			var files []map[string]any
			_ = json.Unmarshal(u.Files, &files)
			attachMeta = append(attachMeta, map[string]any{
				"id": u.ID, "name": u.Name, "size": u.Size, "kind": u.Kind,
				"summary": u.Summary, "files": files,
			})
			attachText += "\n\n【附件 " + u.Name + "（" + u.Kind + "，" + humanSize(u.Size) + "）】\n" + u.Summary
		}
	}
	fullContent := content + attachText
	if len([]rune(fullContent)) > chatMaxContentRune {
		fullContent = string([]rune(fullContent)[:chatMaxContentRune]) + "\n…（已截断）"
	}

	// 2) 落用户消息（含附件元信息，刷新后还能看到当时上传了什么）
	metaJSON, _ := json.Marshal(attachMeta)
	userMsg, err := store.AppendMessage(ctx, &repo.ChatMessage{
		ConversationID: convID,
		Role:           "user",
		Content:        content,
		Attachments:    metaJSON,
	})
	if err != nil {
		return nil, err
	}

	// 4) 模型配置：对话用途覆盖层压在全局之上（EffectiveLLMConfigFor）。
	cfg := s.fallback
	if loaded := config.Loaded(); loaded != nil {
		cfg = loaded.LLM
	}
	cfg = EffectiveLLMConfigFor(ctx, cfg, LLMPurposeChat)
	runModel = cfg.Model
	if strings.TrimSpace(cfg.EffectiveAPIKey()) == "" {
		runStatus, runErrMsg = "error", "未配置模型密钥"
		return userMsg, ErrLLMNotConfigured
	}

	// 5) 事件通道（带锁：工具并发执行时 seq 不能乱）
	msgs := &chatMsgs{emit: emit}
	// finishEvents 在 persist 之后发 message.done 与 run.finished（quota 为本轮
	// 结束后的当日累计：入口快照 ＋ 本轮 in/out）。
	finishEvents := func(status string, usage map[string]int) {
		_ = msgs.send("message.done", map[string]any{"usage": usage})
		_ = msgs.send("run.finished", map[string]any{
			"status": status, "tokens": usage, "model": cfg.Model,
			"quota": map[string]any{
				"used":  quotaUsed + int64(usage["in"]) + int64(usage["out"]),
				"limit": quotaLimit,
			},
		})
	}

	// skill.loaded / attachment.loaded 两条路径一致，先发。
	if hasSkill {
		if err := msgs.send("skill.loaded", map[string]any{
			"skill": skill.ID, "name": skill.Name, "version": skill.Version, "checks": skill.Checks,
			"auto": skillAuto,
			// 命中的信号（自动选中时非空），解释「为什么选它」；显式指定的是空数组。
			"matched": sel.Matched,
			// 选择原因三来源之一：显式/会话绑定=explicit，词信号=signal；load_skill
			// 按意图加载的走工具适配器（source=intent）。
			"source": sel.Source,
		}); err != nil {
			runStatus, runErrMsg = "error", "客户端已断开"
			return userMsg, ErrChatClientGone
		}
	}
	if len(attachMeta) > 0 {
		names := make([]string, 0, len(attachMeta))
		for _, a := range attachMeta {
			names = append(names, fmt.Sprint(a["name"]))
		}
		if err := msgs.send("attachment.loaded", map[string]any{
			"count": len(attachMeta), "names": names,
		}); err != nil {
			runStatus, runErrMsg = "error", "客户端已断开"
			return userMsg, ErrChatClientGone
		}
	}

	// 6) 能力分叉（方案 §2.9）：supports_tools=false ⇒ 纯文本；true ⇒ adk 工具循环。
	// 未配置密钥在上方已明确报错，与降级是两回事（提示文案前端分开）。
	supportsTools := chatSupportsTools(ctx, cfg)

	// 一轮对话的墙钟上限（方案 §2.9）：request_intel_analysis 同步 120s 级计入一次
	// 工具代次，20 分钟给多代次留足余量。
	runCtx, cancel20 := context.WithTimeout(ctx, chatRunTimeout)
	defer cancel20()

	var (
		assistantMsg *repo.ChatMessage
		runErr       error
	)
	if supportsTools {
		assistantMsg, runErr = s.runChat(runCtx, store, conv, convID, userID, content,
			fullContent, userMsg, sel, hasSkill, opt, cfg, msgs, finishEvents,
			&runStatus, &runErrMsg, &runTokIn, &runTokOut)
	} else {
		assistantMsg, runErr = s.runPlainText(runCtx, store, conv, convID, userID, content,
			fullContent, userMsg, sel, hasSkill, cfg, msgs, finishEvents,
			&runStatus, &runErrMsg, &runTokIn, &runTokOut)
	}

	// 用量记账（purpose='chat'，带 user_id 与 conversation_id）：两分支共用一个口子。
	if runTokIn > 0 || runTokOut > 0 {
		chatRecordLLMUsage(ctx, cfg, cfg.Model, runTokIn, runTokOut, userID, convID)
	}
	return assistantMsg, runErr
}

// ErrChatClientGone 表示客户端在生成中途断开：已生成内容与工具事件已 persist，
// handler 据此不再向断开的连接推 error 事件。
var ErrChatClientGone = errors.New("客户端已断开")

// runChat 是 adk 工具循环路径：组装上下文（工具历史压一行摘要）→ 循环 → persist。
func (s *ChatSessionService) runChat(
	runCtx context.Context,
	store chatSessionStore,
	conv *repo.ChatConversation,
	convID, userID, content, fullContent string,
	userMsg *repo.ChatMessage,
	sel SkillSelection,
	hasSkill bool,
	opt ChatStreamOptions,
	cfg config.LLMConfig,
	msgs *chatMsgs,
	finishEvents func(status string, usage map[string]int),
	runStatus, runErrMsg *string,
	runTokIn, runTokOut *int,
) (*repo.ChatMessage, error) {
	// 工具循环模型关应用层重试：带 tool_calls 的响应 content 为空，retryModel 会把
	// 它当「模型返回空内容」重试吞掉（探测链同款处理）；错误不静默重试（方案 R-M3），
	// 冒泡给前端，由会话级错误气泡带「重试」。
	loopStarted := time.Now()
	loopCfg := cfg
	loopCfg.MaxRetries = -1
	cm, err := llm.NewChatModel(runCtx, loopCfg)
	if err != nil {
		if errors.Is(err, llm.ErrNoKey) {
			*runStatus, *runErrMsg = "error", "未配置模型密钥"
			return userMsg, ErrLLMNotConfigured
		}
		*runStatus, *runErrMsg = "error", "构建模型失败: "+err.Error()
		return userMsg, fmt.Errorf("构建模型失败: %w", err)
	}

	history, err := store.ListMessages(runCtx, convID)
	if err != nil {
		return nil, err
	}

	// 工具面：入口目录 ∩ 注册表 ∩（scope＋总闸）＋ load_skill。
	env := &chatRunEnv{
		mcp:       s.mcp,
		caller:    newChatCaller(opt.Role, opt.Username, userID, convID),
		ledger:    chatLedgerStoreOf(),
		send:      msgs.send,
		sendDelta: msgs.sendDelta,
	}
	if hasSkill {
		// 入口已选中的技能视为「已注入」：load_skill 对它幂等，不会改选或重复下发。
		s := sel.Skill
		env.loaded = &s
	}
	tools, allowed := buildChatToolset(runCtx, s.mcp, env.caller, env)

	runCtx, cancel := context.WithCancel(runCtx)
	defer cancel()
	env.cancel = cancel

	// 系统提示：统一人设（五规则＋模块规则）＋ 已注入技能段 ＋ 入口工具目录（按
	// scope/总闸过滤）＋ 技能目录尾注。用户身份与会话号经 Caller/ctx 传递，不进
	// Instruction 模板变量（方案 R-M4：避免提示词花括号被当占位符）。
	instruction := chatAssistantPersona
	if hasSkill {
		instruction += chatSkillPromptBlock(sel.Skill, sel.Source)
	}
	instruction += renderChatEntryCatalog(allowed)
	// 没有默认技能：本次没选中也要让模型知道有哪些技能，否则被问「你有哪些技能」会答「没有」。
	instruction += skillCatalogFooter(sel.Skill.ID)

	// 上下文按 token 预算组装：历史（工具调用压一行摘要）＋ 本次完整消息。
	// 不过 normalizeChatMessages（R-M8：会静默抹掉工具历史，纯文本路径专用）。
	loopMsgs := chatBudgetHistory(history, userMsg.ID)
	loopMsgs = append(loopMsgs, schema.UserMessage(fullContent))

	res := runChatAgentLoop(runCtx, cm, env, instruction, tools, loopMsgs)

	*runTokIn, *runTokOut = res.usage.in, res.usage.out
	gone := env.isClientGone()
	status := "finished"
	if res.err != nil {
		status = "error"
		*runStatus, *runErrMsg = "error", res.err.Error()
	}
	if gone && res.err == nil {
		// 客户端断开不算运行错误：技能调用记录按 finished 收尾。
		*runStatus = "finished"
	}
	// load_skill 按意图加载技能的调用记录：与入口选中技能同一口径回填（token 记
	// 整轮全额——两者互斥，一轮至多一行，不会虚高汇总）。失败只打日志（FinishSkillUsage
	// 内部 Background，断开后照常回填）。
	env.mu.Lock()
	suID := env.skillUsageID
	env.mu.Unlock()
	if suID != "" {
		FinishSkillUsage(suID, *runStatus, res.usage.in, res.usage.out,
			int(time.Since(loopStarted).Milliseconds()), *runErrMsg, cfg.Model)
	}

	// persist（原 goto persist 语义的循环版）：断开前 events 已随 send 收齐、台账行
	// 已落库；断开后仍把已生成内容与工具事件写入助手消息，刷新可回放。
	// persist 与否的判定（复审建议：四象限写清，避免注释与分支错位误读）：
	//   a) 错误＋无内容＋无事件     → 不落库，错误冒泡（handler 推 error 事件）；
	//   b) 错误＋无内容＋有工具事件 → 落空内容助手消息，工具卡片刷新可回放，
	//      finishEvents 以 error 状态收尾，之后 handler 再推 error 事件；
	//   c) 无错误＋无内容＋无事件   → 「模型没有返回内容」，不落库；
	//   d) 其余（有内容或有事件）   → 落库。
	// a/b 两象限是复审建议补的回放兜底：台账行之外，本轮已发给前端的工具事件
	// 不随内存丢弃。
	if !gone {
		switch {
		case res.err != nil && res.answer == "" && len(msgs.events) == 0:
			return userMsg, res.err
		case res.answer == "" && len(msgs.events) == 0:
			*runStatus, *runErrMsg = "error", "模型没有返回内容"
			return userMsg, errors.New("模型没有返回内容")
		}
	}

	// Background：断开后 persist 不能因请求 ctx 取消而静默失败。
	eventsJSON, _ := json.Marshal(msgs.events)
	usage := res.usage.mapOf()
	usageJSON, _ := json.Marshal(usage)
	assistantMsg, err := store.AppendMessage(context.Background(), &repo.ChatMessage{
		ConversationID: convID,
		Role:           "assistant",
		Content:        res.answer,
		Events:         eventsJSON,
		Usage:          usageJSON,
		Model:          cfg.Model,
	})
	if err != nil {
		return userMsg, err
	}

	// 台账行回填 assistant 消息 id：一条 UPDATE（repo.AttachMessages 内 id = any）。
	env.mu.Lock()
	ids := append([]int64(nil), env.callIDs...)
	env.mu.Unlock()
	if env.ledger != nil && len(ids) > 0 {
		if err := env.ledger.AttachMessages(context.Background(), assistantMsg.ID, ids); err != nil {
			log.Printf("[chat] 台账回填 message_id 失败（不影响对话）: %v", err)
		}
	}

	finishEvents(status, usage)

	// 会话元信息：模型名、首条消息自动命名。
	_ = store.TouchConversation(context.Background(), convID, cfg.Model)
	if strings.TrimSpace(conv.Title) == "" || conv.Title == "新对话" {
		_ = store.RenameConversation(context.Background(), convID, userID, autoTitle(content))
	}

	if gone {
		return assistantMsg, ErrChatClientGone
	}
	if res.err != nil {
		return assistantMsg, res.err
	}
	return assistantMsg, nil
}

// runPlainText 是纯文本路径（supports_tools=false 降级）：normalizeChatMessages ＋
// 直接 Stream，事件流没有任何 tool.*，与降级前行为逐行等价。
// 客户端断开走 goto persist：已生成内容落库（原 :304-316 语义原样保留）。
func (s *ChatSessionService) runPlainText(
	runCtx context.Context,
	store chatSessionStore,
	conv *repo.ChatConversation,
	convID, userID, content, fullContent string,
	userMsg *repo.ChatMessage,
	sel SkillSelection,
	hasSkill bool,
	cfg config.LLMConfig,
	msgs *chatMsgs,
	finishEvents func(status string, usage map[string]int),
	runStatus, runErrMsg *string,
	runTokIn, runTokOut *int,
) (*repo.ChatMessage, error) {
	cm, err := llm.NewChatModel(runCtx, cfg)
	if err != nil {
		if errors.Is(err, llm.ErrNoKey) {
			*runStatus, *runErrMsg = "error", "未配置模型密钥"
			return userMsg, ErrLLMNotConfigured
		}
		*runStatus, *runErrMsg = "error", "构建模型失败: "+err.Error()
		return userMsg, fmt.Errorf("构建模型失败: %w", err)
	}

	history, err := store.ListMessages(runCtx, convID)
	if err != nil {
		return nil, err
	}
	textMsgs := make([]ChatMessage, 0, len(history))
	for _, m := range history {
		if m.ID == userMsg.ID {
			continue
		}
		textMsgs = append(textMsgs, ChatMessage{Role: m.Role, Content: m.Content})
	}
	textMsgs = append(textMsgs, ChatMessage{Role: "user", Content: fullContent})
	textMsgs = normalizeChatMessages(textMsgs)

	// 纯文本路径与 adk 路径共用统一人设；已注入技能段按选中来源标注。
	system := chatAssistantPersona
	if hasSkill {
		system += chatSkillPromptBlock(sel.Skill, sel.Source)
	}
	// 没有默认技能：本次没选中也要让模型知道有哪些技能，否则被问「你有哪些技能」会答「没有」。
	system += skillCatalogFooter(sel.Skill.ID)

	payload := make([]*schema.Message, 0, len(textMsgs)+1)
	payload = append(payload, schema.SystemMessage(system))
	for _, m := range textMsgs {
		if m.Role == "assistant" {
			payload = append(payload, schema.AssistantMessage(m.Content, nil))
		} else {
			payload = append(payload, schema.UserMessage(m.Content))
		}
	}

	stream, err := cm.Stream(runCtx, payload)
	if err != nil {
		classErr := llm.Classify(err)
		*runStatus, *runErrMsg = "error", classErr.Error()
		return userMsg, classErr
	}
	defer stream.Close()

	var answer strings.Builder
	usage := map[string]int{"in": 0, "out": 0}
	streamErr := error(nil)
	clientGone := false
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if runCtx.Err() != nil {
				break
			}
			streamErr = llm.Classify(err)
			break
		}
		if chunk == nil {
			continue
		}
		if chunk.Content != "" {
			answer.WriteString(chunk.Content)
			if err := msgs.sendDelta(chunk.Content); err != nil {
				// 客户端断开：停止生成，但把已生成内容落库（goto persist 语义）。
				streamErr = nil
				clientGone = true
				goto persist
			}
		}
		if chunk.ResponseMeta != nil && chunk.ResponseMeta.Usage != nil {
			usage["in"] = chunk.ResponseMeta.Usage.PromptTokens
			usage["out"] = chunk.ResponseMeta.Usage.CompletionTokens
		}
	}

persist:
	if streamErr != nil && answer.Len() == 0 {
		return userMsg, streamErr
	}
	if answer.Len() == 0 {
		*runStatus, *runErrMsg = "error", "模型没有返回内容"
		return userMsg, errors.New("模型没有返回内容")
	}

	finalAnswer := answer.String()
	status := "finished"
	if streamErr != nil {
		status = "error"
	}
	*runTokIn, *runTokOut = usage["in"], usage["out"]
	if streamErr != nil {
		*runStatus, *runErrMsg = "error", streamErr.Error()
	}
	if clientGone {
		// 断开不算运行错误：技能调用记录按 finished 收尾。
		*runStatus = "finished"
	}

	// 落助手消息（带事件与用量，刷新可回放）。Background：断开后 persist 照常完成。
	eventsJSON, _ := json.Marshal(msgs.events)
	usageJSON, _ := json.Marshal(usage)
	assistantMsg, err := store.AppendMessage(context.Background(), &repo.ChatMessage{
		ConversationID: convID,
		Role:           "assistant",
		Content:        finalAnswer,
		Events:         eventsJSON,
		Usage:          usageJSON,
		Model:          cfg.Model,
	})
	if err != nil {
		return userMsg, err
	}

	finishEvents(status, usage)

	// 会话元信息：模型名、首条消息自动命名。
	_ = store.TouchConversation(context.Background(), convID, cfg.Model)
	if strings.TrimSpace(conv.Title) == "" || conv.Title == "新对话" {
		_ = store.RenameConversation(context.Background(), convID, userID, autoTitle(content))
	}

	if streamErr != nil {
		return assistantMsg, streamErr
	}
	if clientGone {
		return assistantMsg, ErrChatClientGone
	}
	return assistantMsg, nil
}

// ChatMessageHistory 把库里的消息转成前端渲染需要的形状（附带事件）。
func ChatMessageHistory(msgs []repo.ChatMessage) []map[string]any {
	out := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		item := map[string]any{
			"id":         m.ID,
			"role":       m.Role,
			"content":    m.Content,
			"created_at": m.CreatedAt,
			"model":      m.Model,
		}
		var attachments, events []map[string]any
		_ = json.Unmarshal(m.Attachments, &attachments)
		_ = json.Unmarshal(m.Events, &events)
		item["attachments"] = attachments
		item["events"] = events
		var usage map[string]int
		_ = json.Unmarshal(m.Usage, &usage)
		item["usage"] = usage
		out = append(out, item)
	}
	return out
}

func autoTitle(content string) string {
	content = strings.TrimSpace(strings.ReplaceAll(content, "\n", " "))
	if content == "" {
		return "新对话"
	}
	runes := []rune(content)
	if len(runes) > 24 {
		return string(runes[:24]) + "…"
	}
	return content
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
