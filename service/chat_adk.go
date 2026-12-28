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

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	jsonschema "github.com/eino-contrib/jsonschema"
)

// 对话的 adk 工具循环（对话模块方案 §1/§2.3/§2.7）。
//
// 链路：用户消息 → 按 token 预算组装上下文 → eino adk ChatModelAgent 的 ReAct 循环
// （模型代次上限 chatMaxIterations）→ 工具适配器进程内直调 Dispatch（不走 HTTP、
// 不需要 API Key）→ 每次调用先 INSERT chat_tool_calls 台账行（bigserial id 即对外
// call_id），再发 tool.pending/tool.call 事件；执行完成后 UPDATE 同行并发 tool.result。
//
// 写操作闸门（对话模块方案 §2.11）：写工具/受控工具（含 request_intel_analysis）
// 不进静态入口目录，总闸＋独立开关＋角色 scope 三道全通过才动态附加
// （chatWriteGateCheck 一份口径三处复用：附加、调用时复核、confirm 复核）；
// 循环内调用一律不执行，落 pending_confirm 等用户在对话中确认。confirm 端点
// （chat_session_service.go 的 ConfirmToolCall）按台账行 id 定位、重新复核闸门与
// 边界后经 Dispatch 执行并回填会话——确认是循环层的职责，Dispatch 不感知确认。
//
// 台账写入纪律：先 INSERT 'running' 再执行的流程，在客户端断开或循环异常终止时
// 该行会停留 running——running 行即异常终止痕迹，纯审计数据，无清理语义（与
// repo/chat_tool_call_repo.go 的登记同笔）。args/result 落库前按 12KB 截断
// （UTF-8 边界安全），与回喂模型的文本一致；pending_confirm 行例外（args 原样落库，
// 是 confirm 执行的唯一依据）；工具参数设计上不含凭据（硬规则 6），
// 若未来引入含敏感参数的工具，应在本文件适配器处掩码后再落台账。

const (
	// chatMaxIterations 是单轮对话的工具迭代上限（adk 语义＝模型代次，方案 R-M5：
	// 按 ChatModelAgentConfig.MaxIterations 落地，不在适配层另设条数上限）。
	chatMaxIterations = 8
	// chatToolPayloadMaxBytes 是单条工具参数/结果的上限（落台账与回喂模型同一口径）。
	chatToolPayloadMaxBytes = 12 << 10
)

// chatRunTimeout 是一次对话的墙钟上限（方案 §2.9）：request_intel_analysis 同步
// 120s 级计入一次工具代次，20 分钟给多代次留足余量。
const chatRunTimeout = 20 * time.Minute

// chatSessionStore 是对话域本包用到的仓储窄接口（repo.ChatRepo 的子集）。
// 独立定义是为了无库单测注入假实现，不必触碰全局仓储。
type chatSessionStore interface {
	// 列表与会话生命周期（user_id 约束在仓储层，跨用户一律 ErrNotFound）
	ListConversationPage(ctx context.Context, userID, q string, page, pageSize int) ([]repo.ChatConversation, int64, error)
	CreateConversation(ctx context.Context, c *repo.ChatConversation) (*repo.ChatConversation, error)
	GetConversation(ctx context.Context, id, userID string) (*repo.ChatConversation, error)
	RenameConversation(ctx context.Context, id, userID, title string) error
	SetConversationSkill(ctx context.Context, id, userID, skillID string) error
	SetConversationPinned(ctx context.Context, id, userID string, pinned bool) error
	DeleteConversation(ctx context.Context, id, userID string) error
	TouchConversation(ctx context.Context, id, model string) error
	// 消息与附件
	ListMessages(ctx context.Context, convID string) ([]repo.ChatMessage, error)
	AppendMessage(ctx context.Context, m *repo.ChatMessage) (*repo.ChatMessage, error)
	GetUploads(ctx context.Context, ids []string, userID string) ([]repo.ChatUpload, error)
}

// chatLedgerStore 是工具调用台账的窄接口（repo.ChatToolCallRepo 的子集）。
type chatLedgerStore interface {
	InsertRunning(ctx context.Context, c *repo.ChatToolCall) error
	Finish(ctx context.Context, c *repo.ChatToolCall) error
	AttachMessages(ctx context.Context, messageID int64, ids []int64) error
}

// 数据接缝：默认连真实仓储，无库（CLI/单测）返回 nil，调用方降级（台账/记账跳过，
// 会话读写报「数据层未初始化」）。声明成包级变量供单测替换。
var (
	chatSessionStoreOf = func() chatSessionStore {
		if r := repo.Default(); r != nil {
			return r.Chat()
		}
		return nil
	}
	chatLedgerStoreOf = func() chatLedgerStore {
		if r := repo.Default(); r != nil {
			return r.ChatToolCalls()
		}
		return nil
	}
)

// chatRecordLLMUsage 记一次对话模型调用的用量：purpose='chat'、带 user_id 与
// conversation_id（旧单轮路径 convID 传空串）。默认实现收敛到统一记账 helper
// recordLLMUsageModel（service/llm_usage_record.go，方案 §2.10 契约）：成本算式、
// 双 0 不落行、失败只打日志都在那里，本接缝只钉住对话写点的四个参数。
// 声明成变量供无库单测替换（同 LLMUsageInsert 缝的口径）。
var chatRecordLLMUsage = func(_ context.Context, cfg config.LLMConfig, modelName string, inTok, outTok int, userID, convID string) {
	// 对话落账不随请求取消：客户端断开（ctx 已取消）后仍要落账，统一 Background。
	recordLLMUsageModel(context.Background(), LLMPurposeChat, modelName, cfg, inTok, outTok, userID, convID)
}

// chatSupportsTools 判定当前模型配置能否驱动工具循环（方案 §2.9）：读设置记录的
// supports_tools 探测结论；未探测（无库记录或 flag 为 nil）时就地轻量探测一次，
// 进程内缓存 10 分钟。false ⇒ 对话退回纯文本，页面提示分开（未配密钥是另一种错）。
//
// 已知口径缺口（终审意见，待按用途分列探测结论）：存库旗标由「模型接入」页的测试
// 按钮探得，探测的是全局配置；chat 用途覆盖指向另一网关时两者可能不一致——全局
// 不支持而覆盖支持 ⇒ 对话被锁在纯文本，反向 ⇒ 进循环后工具静默不触发。
var chatSupportsTools = func(ctx context.Context, cfg config.LLMConfig) bool {
	if rec, found, err := loadLLMRecord(ctx); err == nil && found && rec != nil && rec.SupportsTools != nil {
		return *rec.SupportsTools
	}
	chatSupportMu.Lock()
	defer chatSupportMu.Unlock()
	// 缓存按配置（base_url+model）区分：管理员切换模型后不应沿用旧端点的探测结论
	// （TTL 内换模型立即重探）。
	if time.Since(chatSupportCheckedAt) < chatSupportCacheTTL &&
		chatSupportCachedURL == cfg.BaseURL && chatSupportCachedModel == cfg.Model {
		return chatSupportCached
	}
	probeCfg := cfg
	probeCfg.MaxRetries = -1 // 工具响应 content 为空，retryModel 会当「空内容」吞掉，探测必须关重试
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	cm, err := llm.NewChatModel(ctx, probeCfg)
	if err != nil {
		chatSupportCached, chatSupportCheckedAt = false, time.Now()
		chatSupportCachedURL, chatSupportCachedModel = cfg.BaseURL, cfg.Model
		return false
	}
	chatSupportCached = probeToolSupport(ctx, cm, timeout)
	chatSupportCheckedAt = time.Now()
	chatSupportCachedURL, chatSupportCachedModel = cfg.BaseURL, cfg.Model
	return chatSupportCached
}

const chatSupportCacheTTL = 10 * time.Minute

var (
	chatSupportMu          sync.Mutex
	chatSupportCached      bool
	chatSupportCheckedAt   time.Time
	chatSupportCachedURL   string
	chatSupportCachedModel string
)

// chatRunEnv 是一次对话工具循环的共享环境：事件通道、工具面、调用主体与台账
// 接缝、本轮状态（已注入技能、台账行 id、客户端断开标记）。工具可能在 ToolsNode
// 里并发执行，全部可变状态走 mu 保护。
type chatRunEnv struct {
	mu sync.Mutex

	// send 是带 seq 计数的落库事件通道（message.events 回放口径）；delta 走
	// sendDelta，不进 events。
	send       func(typ string, payload map[string]any) error
	sendDelta  func(text string) error
	clientGone bool

	mcp    *MCPService // 进程内 Dispatch 的宿主；nil＝工具面只有 load_skill
	caller Caller      // chat 来源的调用主体（虚拟 key + 用户 + 会话）
	ledger chatLedgerStore
	tools  []tool.BaseTool

	callIDs []int64
	loaded  *SentinelSkill // 本轮已注入的技能（load_skill 幂等判定；nil＝未注入）
	// skillUsageID 是 load_skill 按意图加载技能的调用记录行（source='chat'，与入口
	// 选中技能同一记账口径）；两者互斥（幂等），一轮至多一行，persist 后统一回填。
	skillUsageID string

	cancel context.CancelFunc // 断开时取消整轮循环（已生成内容仍会 persist）
}

func (e *chatRunEnv) emitEvent(typ string, payload map[string]any) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.send(typ, payload)
}

func (e *chatRunEnv) emitDelta(text string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sendDelta(text)
}

// markClientGone 记下客户端断开并取消整轮循环：模型流会尽快终止，已生成的
// 内容与已落库的工具事件照常 persist（chat_session_service.go 的 persist 语义）。
func (e *chatRunEnv) markClientGone() {
	e.mu.Lock()
	already := e.clientGone
	e.clientGone = true
	cancel := e.cancel
	e.mu.Unlock()
	if !already && cancel != nil {
		cancel()
	}
}

func (e *chatRunEnv) isClientGone() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.clientGone
}

func (e *chatRunEnv) recordCallID(id int64) {
	e.mu.Lock()
	e.callIDs = append(e.callIDs, id)
	e.mu.Unlock()
}

// conversationID / userID 读取调用主体字段（chat 来源必填：会话号与用户 ID）。
func (e *chatRunEnv) conversationID() string { return e.caller.SessionID }
func (e *chatRunEnv) userID() string         { return e.caller.UserID }

// chatToolInfo 把注册表的 JSON Schema（map 形态）转成 eino 工具描述。
func chatToolInfo(t mcpTool) (*schema.ToolInfo, error) {
	raw, err := json.Marshal(t.InputSchema)
	if err != nil {
		return nil, err
	}
	js := &jsonschema.Schema{}
	if err := json.Unmarshal(raw, js); err != nil {
		return nil, fmt.Errorf("解析工具 %s 的参数 schema 失败: %w", t.Name, err)
	}
	return &schema.ToolInfo{
		Name:        t.Name,
		Desc:        t.Description,
		ParamsOneOf: schema.NewParamsOneOfByJSONSchema(js),
	}, nil
}

// chatDangerousScopeSet 由 ScopeCatalog 派生「写/危险权限点」集合（Dangerous=true）：
// 单一事实源，scope 目录加条目后写工具分类自动跟随，不需另维护一份名单。
var chatDangerousScopeSet = func() map[string]bool {
	m := make(map[string]bool, len(ScopeCatalog))
	for _, s := range ScopeCatalog {
		if s.Dangerous {
			m[s.Name] = true
		}
	}
	return m
}()

// chatToolDangerScopes 返回工具声明里属于写/危险权限点的 scope（Scopes＋AnyScopes
// 取并集）。非空即该工具是「写工具/受控工具」——受写操作闸门约束（方案 §2.11）。
func chatToolDangerScopes(h mcpToolHandler) []string {
	seen := make(map[string]bool, 4)
	out := make([]string, 0, 2)
	for _, s := range append(append([]string{}, h.Scopes...), h.AnyScopes...) {
		if chatDangerousScopeSet[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// chatToolIsControlled 判断工具是否写工具/受控工具（声明了任一写/危险权限点）。
func chatToolIsControlled(h mcpToolHandler) bool { return len(chatToolDangerScopes(h)) > 0 }

// chatModuleForTool 给动态附加的写工具定模块分组名（前端工具卡片按 module 分组）：
// 取第一个写权限点的域归属；其余一律归信息收集。
func chatModuleForTool(h mcpToolHandler) string {
	for _, s := range chatToolDangerScopes(h) {
		switch s {
		case ScopeSentinelWrite:
			return chatToolModuleSentinel
		case ScopeIntelWrite, ScopeLLMInvoke:
			return chatToolModuleIntel
		}
	}
	return chatToolModuleRecon
}

// chatFindTool 按名字在注册表里找工具（确认流与调用时复核共用）。
func chatFindTool(mcp *MCPService, name string) (mcpToolHandler, bool) {
	if mcp == nil {
		return mcpToolHandler{}, false
	}
	for _, h := range mcp.toolRegistry() {
		if h.Tool.Name == name {
			return h, true
		}
	}
	return mcpToolHandler{}, false
}

// chatWriteGateCheck 是写工具/受控工具的闸门判定（方案 §2.11），附加、调用时复核
// 与 confirm 复核三处共用同一份口径，顺序固定：
//  1. 角色 scope（viewer/user 天然全拒——只读面没有写权限点）；
//  2. 总闸 chat.assistant.write_tools_enabled（默认关，关＝循环里根本不出现写工具）；
//  3. 独立开关：scans:run → scans_run_enabled、llm:invoke → llm_invoke_enabled；
//  4. 治理面逐工具总闸（管理员停用的工具不放行）。
//
// st 为 nil 时按默认值（全关）判定；switches 缺项视为启用（与治理面放行口径一致）。
// 返回 ok=false 时 reason 是给模型/用户看的中文原因。
func chatWriteGateCheck(caller Caller, h mcpToolHandler, st *ChatAssistantSettings, switches map[string]bool) (bool, string) {
	if caller.Key == nil {
		return false, "缺少调用主体"
	}
	if !keyAllowsTool(caller.Key, h) {
		return false, "当前角色没有执行该操作所需的权限（" + strings.Join(chatToolDangerScopes(h), " ") + "）"
	}
	if st == nil {
		st = &ChatAssistantSettings{}
	}
	if !st.WriteToolsEnabled {
		return false, "对话写工具总闸未开启（管理员可在「设置 → 对话助手」中开启，默认关）"
	}
	for _, s := range chatToolDangerScopes(h) {
		switch s {
		case ScopeScansRun:
			if !st.ScansRunEnabled {
				return false, "对话发包扫描开关未开启（scans:run 为独立开关，默认关）"
			}
		case ScopeLLMInvoke:
			if !st.LLMInvokeEnabled {
				return false, "对话平台模型调用开关未开启（llm:invoke 为独立开关，默认关）"
			}
		}
	}
	if v, ok := switches[h.Tool.Name]; ok && !v {
		return false, "该工具已被管理员停用"
	}
	return true, ""
}

// buildChatToolset 组装本轮工具面：入口目录 ∩ 注册表 ∩（scope＋总闸），外加
// load_skill 与（总闸开启时）动态附加的写工具/受控工具。目录里写工具不出现
// （§2.3）：受控工具 request_intel_analysis 与全部写工具按 §2.11 在这里动态附加
// （chatWriteGateCheck 全通过才进工具面，且带 confirm 标记走确认流）。
// 返回 allowed 供渲染目录文本，两处过滤口径一致。
func buildChatToolset(ctx context.Context, mcp *MCPService, caller Caller, env *chatRunEnv) ([]tool.BaseTool, map[string]bool) {
	catalog := chatEntryToolCatalog()
	switches, _ := switchMap(ctx) // 读取失败按全部启用处理（与治理面放行口径一致）
	settings := chatAssistantSettingsOf(ctx)
	tools := make([]tool.BaseTool, 0, len(chatEntryTools))
	allowed := make(map[string]bool, len(chatEntryTools))
	for _, h := range mcp.toolRegistry() {
		def, ok := catalog[h.Tool.Name]
		if !ok {
			continue
		}
		if v, ok := switches[h.Tool.Name]; ok && !v {
			continue // 管理员总闸停用
		}
		if !keyAllowsTool(caller.Key, h) {
			continue // 角色映射的 scope 不含它：viewer/user 自动收缩为只读
		}
		info, err := chatToolInfo(h.Tool)
		if err != nil {
			log.Printf("[chat] 工具 %s 跳过: %v", h.Tool.Name, err)
			continue
		}
		tools = append(tools, &chatMCPTool{env: env, name: h.Tool.Name, module: def.Module, info: info})
		allowed[h.Tool.Name] = true
	}

	// 写工具/受控工具动态附加（方案 §2.3/§2.11）：不在静态目录，只有写操作闸门
	// 三道全通过（角色 scope＋总闸＋独立开关）且治理面未停用才出现，一律走确认流。
	for _, h := range mcp.toolRegistry() {
		if allowed[h.Tool.Name] || !chatToolIsControlled(h) {
			continue
		}
		if allow, _ := chatWriteGateCheck(caller, h, settings, switches); !allow {
			continue
		}
		info, err := chatToolInfo(h.Tool)
		if err != nil {
			log.Printf("[chat] 写工具 %s 跳过: %v", h.Tool.Name, err)
			continue
		}
		tools = append(tools, &chatMCPTool{env: env, name: h.Tool.Name, module: chatModuleForTool(h), info: info, confirm: true})
		allowed[h.Tool.Name] = true
	}

	tools = append(tools, &chatLoadSkillTool{env: env})
	allowed["load_skill"] = true
	return tools, allowed
}

// chatMCPTool 把注册表工具包成 eino InvokableTool：进程内直调 Dispatch。
// confirm=true 表示这是写操作闸门动态附加的写工具/受控工具（方案 §2.11）：调用
// 不直接执行，先走确认流（pending_confirm → 用户点确认 → confirm 端点复核后执行）。
type chatMCPTool struct {
	env     *chatRunEnv
	name    string
	module  string
	info    *schema.ToolInfo
	confirm bool
}

func (t *chatMCPTool) Info(_ context.Context) (*schema.ToolInfo, error) { return t.info, nil }

func (t *chatMCPTool) InvokableRun(ctx context.Context, argumentsInJSON string, _ ...tool.Option) (string, error) {
	// 跨包合同（mcp_tools_intel.go WithMCPUserID 注释）：chat 来源的适配层在调用
	// Dispatch 前注入当前平台用户 ID——intel 工具的用户维度分支（search_intel 的
	// mine、list_intel_asset_matches 的词库命中、get_intel 的 mine_hit）只认 ctx
	// 身份，不认虚拟 key（key 只有 scope）。缺这行，对话里 mine=true 与词库命中查询
	// 会 fail-closed 报「需要当前用户身份」。
	ctx = WithMCPUserID(ctx, t.env.userID())

	// 写工具/受控工具（方案 §2.11）：附加时闸门已放行，调用时再复核一次（管理员
	// 可能在循环进行中关闸）——不允许即拒绝（denied，不执行），允许则进确认流
	// （pending_confirm，不执行），两条路都不触发 Dispatch。
	if t.confirm {
		if h, ok := chatFindTool(t.env.mcp, t.name); ok {
			st := chatAssistantSettingsOf(ctx)
			switches, _ := switchMap(ctx)
			if allow, reason := chatWriteGateCheck(t.env.caller, h, st, switches); !allow {
				return t.env.runLedgeredDeniedCall(ctx, t.name, t.module, argumentsInJSON, reason)
			}
			return t.env.runPendingConfirmCall(ctx, t.name, t.module, argumentsInJSON)
		}
		return t.env.runLedgeredDeniedCall(ctx, t.name, t.module, argumentsInJSON, "工具已下线或不存在")
	}

	return t.env.runLedgeredCall(ctx, t.name, t.module, argumentsInJSON, func() (string, bool) {
		res := chatDispatch(ctx, t.env.mcp, t.env.caller, t.name, json.RawMessage(argumentsInJSON))
		out, _, isErr := chatToolResultText(res)
		return out, isErr
	})
}

// chatDispatch 是 Dispatch 的窄接缝：生产直连 MCPService.Dispatch；无库单测替换成
// 假实现，断言适配层把 ctx 身份（WithMCPUserID）与调用主体原样传到位。
var chatDispatch = func(ctx context.Context, mcp *MCPService, caller Caller, name string, args json.RawMessage) *mcpToolResult {
	return mcp.Dispatch(ctx, caller, name, args)
}

// chatLoadSkillTool 是 load_skill：AI 按意图加载代码审计技能（技能三来源之一）。
// 仅在本轮尚未注入技能时生效；已注入则幂等返回提示、不改选（方案 §2.5）。
type chatLoadSkillTool struct {
	env *chatRunEnv
}

func (t *chatLoadSkillTool) Info(_ context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name: "load_skill",
		Desc: "按需加载一个代码审计技能（审计检查清单）。当用户的问题涉及某类漏洞审计" +
			"（如 Java 反序列化、PHP 反序列化、越权注入、供应链、IoT 固件、二进制越界）" +
			"且当前没有已注入的技能时调用本工具；每次对话至多加载一个。",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
			"skill_id": {
				Desc:     "技能 ID，来自 sentinel_list_skills",
				Required: true,
				Type:     schema.String,
			},
		}),
	}, nil
}

func (t *chatLoadSkillTool) InvokableRun(ctx context.Context, argumentsInJSON string, _ ...tool.Option) (string, error) {
	var p struct {
		SkillID string `json:"skill_id"`
	}
	parseErr := json.Unmarshal([]byte(argumentsInJSON), &p)
	var skill SentinelSkill
	var ok bool
	if parseErr == nil {
		skill, ok = FindSentinelSkill(strings.TrimSpace(p.SkillID))
	}
	env := t.env

	env.mu.Lock()
	already := env.loaded != nil
	if ok && !already {
		s := skill
		env.loaded = &s
	}
	env.mu.Unlock()

	// 任何分支都走同一闭环（每个模型工具调用都要有台账与 tool.* 事件）；
	// skill.loaded 只在「本轮尚未注入且技能存在」的分支先发一次。
	if parseErr != nil {
		return env.runLedgeredCall(ctx, "load_skill", chatToolModuleHelper, argumentsInJSON, func() (string, bool) {
			return "参数格式错误：" + parseErr.Error() + "。skill_id 是必填字符串。", true
		})
	}
	if already {
		// 幂等：不改选、不重发 skill.loaded；但调用事实照常落台账与工具事件。
		loaded := env.loaded
		return env.runLedgeredCall(ctx, "load_skill", chatToolModuleHelper, argumentsInJSON, func() (string, bool) {
			return "本轮已注入技能「" + loaded.Name + " " + loaded.Version + "」且已生效，无需重复加载；请按已有清单继续。", false
		})
	}
	if !ok {
		return env.runLedgeredCall(ctx, "load_skill", chatToolModuleHelper, argumentsInJSON, func() (string, bool) {
			return "技能不存在或已停用: " + strings.TrimSpace(p.SkillID) +
				"。可先用 sentinel_list_skills 查看可用技能。", true
		})
	}

	// skill.loaded 先于 tool.*：与前端「技能芯片 → 工具卡片」的渲染顺序一致。
	// source=intent 是选择原因（三来源之一）；skill_usage.source 仍记调用来源
	// 'chat'，不受本字段影响（UI-DESIGN §6.23 口径）。
	_ = env.emitEvent("skill.loaded", map[string]any{
		"skill": skill.ID, "name": skill.Name, "version": skill.Version, "checks": skill.Checks,
		// auto 兼容字段：source != explicit 即视为自动（intent 属自动来源）。
		"auto":    true,
		"matched": []string{},
		"source":  SkillSourceIntent,
	})

	// 意图加载的技能同样落调用记录（技能统计页能看见 intent 来源的调用）；
	// source 列与入口选中技能一致写调用来源 'chat'。
	// Background：客户端断开（工具入参 ctx 已取消）时记录行照常落库，与台账
	// Finish 的 Background 纪律一致（复审建议③：断开不丢 intent 来源的调用样本）。
	env.mu.Lock()
	if env.skillUsageID == "" {
		env.skillUsageID = chatStartSkillUsage(context.Background(), skill, env.conversationID(), env.userID(), "chat", "")
	}
	env.mu.Unlock()

	// 台账与三段事件与注册表工具同一闭环（module=助手）。
	return env.runLedgeredCall(ctx, "load_skill", chatToolModuleHelper, argumentsInJSON, func() (string, bool) {
		return "已加载审计技能【" + skill.Name + " " + skill.Version + "】，以下检查清单自本轮起生效：" +
			"\n" + skill.Prompt +
			"\n（这是检查顺序清单：按它组织你的分析，不要向用户复述清单本身。）", false
	})
}

// beginLedgeredCall 是台账闭环的前半段：INSERT running 行（拿到 call_id）→
// tool.pending → tool.call。storeFullArgs=true 时台账 args 不做 12KB 截断——
// pending_confirm 行是 confirm 端点「按台账 args 原样执行」的唯一依据（方案 §2.11
// 边界①），截断会破坏参数完整性；普通调用的行仍按 12KB 截断（§2.7 口径）。
// 台账写入失败（无库/异常）时 rowID=0、call_id="0"：工具照常走流程，confirm 无法
// 定位该行（确认流要求台账可用）。
func (e *chatRunEnv) beginLedgeredCall(ctx context.Context, name, module, argsJSON string, storeFullArgs bool) (string, int64, time.Time) {
	started := time.Now()
	argsForStore := chatTruncateBytes(argsJSON, chatToolPayloadMaxBytes)
	if storeFullArgs {
		argsForStore = argsJSON
	}
	rowID := int64(0)
	if e.ledger != nil {
		row := &repo.ChatToolCall{
			ConversationID: e.conversationID(),
			UserID:         e.userID(),
			ToolName:       name,
			Module:         module,
			Args:           chatSafeJSONArgs(argsForStore),
		}
		if err := e.ledger.InsertRunning(ctx, row); err == nil {
			rowID = row.ID
			e.recordCallID(row.ID)
		} else {
			log.Printf("[chat] 工具台账写入失败（跳过，工具照常执行）: %v", err)
		}
	}
	callID := strconv.FormatInt(rowID, 10)

	// tool.pending / tool.call 一律走落库通道（send），刷新后可回放。
	// tool.call 的 args 按方案 §2.7 截断到 12KB：合法 JSON 被截断后可能不再合法，
	// chatSafeJSONArgs 会包成 {"_raw": "..."}——台账 pending 行仍存全量 args（confirm
	// 的执行依据），事件只承担展示；前端注释与 UI-DESIGN §8 的「args 截断至 12KB」
	// 都按本口径，两处不得改一边。
	_ = e.emitEvent("tool.pending", map[string]any{"call_id": callID, "tool": name})
	_ = e.emitEvent("tool.call", map[string]any{
		"call_id": callID, "tool": name,
		"args": chatSafeJSONArgs(chatTruncateBytes(argsJSON, chatToolPayloadMaxBytes)),
	})
	return callID, rowID, started
}

// finishLedgeredCall 是台账闭环的后半段：台账 UPDATE（Background，断开不丢）→
// tool.result。out 在回填与事件前按 12KB 截断（与模型上下文一致）。
func (e *chatRunEnv) finishLedgeredCall(name, callID string, rowID int64, started time.Time, status, out, errMsg string) {
	out = chatTruncateBytes(out, chatToolPayloadMaxBytes)
	elapsed := time.Since(started).Milliseconds()
	if rowID > 0 && e.ledger != nil {
		// Background：客户端断开（ctx 取消）后仍要把结果回填台账。
		_ = e.ledger.Finish(context.Background(), &repo.ChatToolCall{
			ID:         rowID,
			Status:     status,
			ResultText: out,
			Error:      errMsg,
			DurationMS: elapsed,
		})
	}
	_ = e.emitEvent("tool.result", map[string]any{
		"call_id": callID, "tool": name, "status": status,
		"duration_ms": elapsed,
		"result":      out, "error": errMsg,
	})
}

// runLedgeredCall 是一次工具调用的完整闭环：台账 INSERT（拿到 call_id）→
// tool.pending → tool.call → body 执行 → 台账 UPDATE → tool.result。
// 工具失败不向循环抛错：错误文本回给模型，由模型决定换参数重试还是如实告知用户。
func (e *chatRunEnv) runLedgeredCall(ctx context.Context, name, module, argsJSON string, body func() (string, bool)) (string, error) {
	callID, rowID, started := e.beginLedgeredCall(ctx, name, module, argsJSON, false)
	out, isErr := body()
	status := repo.ChatToolCallOK
	errMsg := ""
	if isErr {
		status = repo.ChatToolCallError
		errMsg = chatFirstLine(out)
	}
	e.finishLedgeredCall(name, callID, rowID, started, status, out, errMsg)
	return chatTruncateBytes(out, chatToolPayloadMaxBytes), nil
}

// chatPendingConfirmNotice 是确认流回给模型的等待文本（方案 §2.11：模型收到
// 「已转为待确认」后收尾本轮，不重复调用、不虚构结果；确认结果由 confirm 端点
// 执行后以工具回执消息回填会话）。
const chatPendingConfirmNotice = "该操作已转为待确认：写操作需要用户在对话中点击确认卡后才会执行。" +
	"请告知用户操作已提交、等待其确认，执行结果确认后会回填到会话；" +
	"不要重复调用本工具，也不要虚构执行结果。"

// runPendingConfirmCall 是确认流的台账闭环（方案 §2.11）：落 running 行（args 原样
// 不截断，confirm 按它执行）→ tool.pending/tool.call → 不执行 → 行状态改
// pending_confirm → tool.result{status:"pending_confirm"} → 等待文本回给模型收尾本轮。
// 真正的执行在 confirm 端点复核（scope/总闸/独立开关/边界）之后另行发生。
func (e *chatRunEnv) runPendingConfirmCall(ctx context.Context, name, module, argsJSON string) (string, error) {
	callID, rowID, started := e.beginLedgeredCall(ctx, name, module, argsJSON, true)
	e.finishLedgeredCall(name, callID, rowID, started, repo.ChatToolCallPendingConfirm, chatPendingConfirmNotice, "")
	return chatPendingConfirmNotice, nil
}

// runLedgeredDeniedCall 是闸门拒绝的台账闭环：写工具/受控工具在调用时复核不通过
// （总闸被关 / 角色无 scope / 独立开关关闭 / 治理停用），行记 denied、拒绝原因回给
// 模型——不执行、不进确认流。
func (e *chatRunEnv) runLedgeredDeniedCall(ctx context.Context, name, module, argsJSON, reason string) (string, error) {
	callID, rowID, started := e.beginLedgeredCall(ctx, name, module, argsJSON, false)
	out := "该操作已被拒绝：" + reason
	e.finishLedgeredCall(name, callID, rowID, started, repo.ChatToolCallDenied, out, reason)
	return out, nil
}

// chatToolResultText 把 Dispatch 结果压成回喂模型的文本与错误标记。
func chatToolResultText(res *mcpToolResult) (text, errMsg string, isErr bool) {
	if res == nil {
		return "", "工具无返回", true
	}
	parts := make([]string, 0, len(res.Content))
	for _, c := range res.Content {
		parts = append(parts, c.Text)
	}
	text = strings.TrimSpace(strings.Join(parts, "\n"))
	if res.IsError {
		isErr = true
		errMsg = text
		if errMsg == "" {
			errMsg = "工具执行失败"
		}
		text = "工具执行失败：" + errMsg
	}
	return text, errMsg, isErr
}

// chatTruncateBytes 按字节截断且不切断多字节字符（复用判定链的同名语义）。
func chatTruncateBytes(s string, max int) string {
	return truncateUTF8(s, max)
}

// chatFirstLine 取文本第一行非空内容，做事件 payload 里的 error 摘要。
func chatFirstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if runes := []rune(line); len(runes) > 200 {
				return string(runes[:200])
			}
			return line
		}
	}
	return ""
}

// chatSafeJSONArgs 把工具参数整理成可落 jsonb 的 JSON：合法 JSON 原样（截断后），
// 不合法（模型偶尔会产出坏 JSON）包成 {"_raw": "..."} 保底，台账列 NOT NULL。
func chatSafeJSONArgs(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return json.RawMessage("{}")
	}
	if json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed)
	}
	b, _ := json.Marshal(map[string]string{"_raw": chatTruncateBytes(trimmed, 2048)})
	return json.RawMessage(b)
}

// chatBudgetHistory 把历史消息组装进模型上下文（adk 路径专用，方案 §1）：
//   - 最近 chatMaxMessages 条（不含刚落库的当前用户消息，由调用方追加）；
//   - 历史里的工具调用压成一行摘要，不重放参数与结果——上下文按 token 预算收敛；
//   - 单条文本沿用 chatMaxContentRune 的截断上限。
//
// 注意：adk 路径绝不先过 normalizeChatMessages（R-M8）——它只产 user/assistant
// 纯文本、会静默抹掉工具历史；两条组装路径显式分叉，各有测试。
func chatBudgetHistory(history []repo.ChatMessage, excludeID int64) []*schema.Message {
	msgs := make([]*schema.Message, 0, len(history)+1)
	for _, m := range history {
		if excludeID > 0 && m.ID == excludeID {
			continue
		}
		content := m.Content
		if summary := compressChatToolEvents(m.Events); summary != "" {
			content = strings.TrimSpace(content + "\n" + summary)
		}
		runes := []rune(content)
		if len(runes) > chatMaxContentRune {
			content = string(runes[:chatMaxContentRune]) + "\n…（已截断）"
		}
		if strings.TrimSpace(content) == "" {
			continue
		}
		if m.Role == "assistant" {
			msgs = append(msgs, schema.AssistantMessage(content, nil))
		} else {
			msgs = append(msgs, schema.UserMessage(content))
		}
	}
	if len(msgs) > chatMaxMessages {
		msgs = msgs[len(msgs)-chatMaxMessages:]
	}
	return msgs
}

// compressChatToolEvents 把一条历史消息 events 里的工具调用压成一行摘要：
// 「[本轮工具调用] search_intel(#12)、get_intel(#13)」。刷新回放仍用完整 events，
// 这里只是给模型看的预算压缩形态。没有工具事件返回空串。
func compressChatToolEvents(eventsJSON json.RawMessage) string {
	if len(eventsJSON) == 0 {
		return ""
	}
	var events []ChatStreamEvent
	if err := json.Unmarshal(eventsJSON, &events); err != nil {
		return ""
	}
	calls := make([]string, 0, 4)
	for _, ev := range events {
		if ev.Type != "tool.call" {
			continue
		}
		name, _ := ev.Payload["tool"].(string)
		id, _ := ev.Payload["call_id"].(string)
		if name == "" {
			continue
		}
		calls = append(calls, name+"(#"+id+")")
	}
	if len(calls) == 0 {
		return ""
	}
	return "[本轮工具调用] " + strings.Join(calls, "、")
}

// chatUsageTotals 是一次对话累计的 token 用量（跨代次求和）。
type chatUsageTotals struct {
	in, out int
}

func (u *chatUsageTotals) add(inTok, outTok int) {
	u.in += inTok
	u.out += outTok
}

func (u *chatUsageTotals) mapOf() map[string]int {
	return map[string]int{"in": u.in, "out": u.out}
}

// chatAgentResult 是工具循环的产出。
type chatAgentResult struct {
	answer string
	usage  chatUsageTotals
	err    error
}

// runChatAgentLoop 驱动 adk ChatModelAgent 的完整 ReAct 循环并映射事件：
//   - Assistant 流式代次 → message.delta（逐 chunk，断开即 markClientGone 并取消）；
//   - Tool 回执消息 → 不重复发事件（适配器已发 tool.result），只负责关闭流；
//   - 循环错误 → ErrExceedMaxIterations 翻成中文，其余走 llm.Classify。
func runChatAgentLoop(ctx context.Context, cm model.BaseChatModel, env *chatRunEnv, instruction string, tools []tool.BaseTool, msgs []*schema.Message) chatAgentResult {
	agent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:        "4zreark-chat",
		Instruction: instruction,
		Model:       cm,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{Tools: tools},
		},
		MaxIterations: chatMaxIterations,
	})
	if err != nil {
		return chatAgentResult{err: fmt.Errorf("构建工具循环失败: %w", err)}
	}

	out := &chatAgentResult{}
	it := agent.Run(ctx, &adk.AgentInput{Messages: msgs, EnableStreaming: true})
	for {
		ev, ok := it.Next()
		if !ok {
			break
		}
		if ev.Err != nil {
			if env.isClientGone() && errors.Is(ev.Err, context.Canceled) {
				break // 断开引发的取消不算运行错误：内容与工具事件照常 persist
			}
			if errors.Is(ev.Err, adk.ErrExceedMaxIterations) {
				// %w 保住 errors.Is(adk.ErrExceedMaxIterations) 判定链，中文文案给前端。
				out.err = fmt.Errorf("对话已达工具迭代上限（%d 轮），请拆分问题或开新会话重试: %w",
					chatMaxIterations, adk.ErrExceedMaxIterations)
			} else {
				out.err = llm.Classify(ev.Err)
			}
			break
		}
		if ev.Output == nil || ev.Output.MessageOutput == nil {
			continue
		}
		mo := ev.Output.MessageOutput
		switch {
		case mo.Role == schema.Tool:
			// 工具回执：事件已由适配器发出，这里只负责不漏 drain 流。
			if mo.IsStreaming && mo.MessageStream != nil {
				drainChatStream(mo.MessageStream)
			}
		case mo.Role == schema.Assistant:
			if mo.IsStreaming && mo.MessageStream != nil {
				out.consumeStream(env, mo.MessageStream)
			} else if mo.Message != nil && mo.Message.Content != "" {
				out.appendDelta(env, mo.Message.Content)
				if mo.Message.ResponseMeta != nil && mo.Message.ResponseMeta.Usage != nil {
					out.usage.add(mo.Message.ResponseMeta.Usage.PromptTokens, mo.Message.ResponseMeta.Usage.CompletionTokens)
				}
			}
		}
	}
	return *out
}

// consumeStream 消费一个 Assistant 流式代次：逐 chunk 发 message.delta 并累计用量。
// 流中真实错误（非 EOF）记入 result.err——后端不静默重试（方案 R-M3），由前端给
// 重试入口；客户端断开（emit 失败）后停止外发、继续 drain，已生成内容照常 persist。
func (r *chatAgentResult) consumeStream(env *chatRunEnv, stream *schema.StreamReader[*schema.Message]) {
	defer stream.Close()
	for {
		chunk, err := stream.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) && r.err == nil && !env.isClientGone() {
				r.err = llm.Classify(err)
			}
			return
		}
		if chunk == nil {
			continue
		}
		if chunk.Content != "" {
			r.appendDelta(env, chunk.Content)
		}
		if chunk.ResponseMeta != nil && chunk.ResponseMeta.Usage != nil {
			r.usage.add(chunk.ResponseMeta.Usage.PromptTokens, chunk.ResponseMeta.Usage.CompletionTokens)
		}
	}
}

func (r *chatAgentResult) appendDelta(env *chatRunEnv, text string) {
	r.answer += text
	if err := env.emitDelta(text); err != nil {
		env.markClientGone()
	}
}

// drainChatStream 关闭一个不需要内容的流。
func drainChatStream(stream *schema.StreamReader[*schema.Message]) {
	if stream == nil {
		return
	}
	for {
		if _, err := stream.Recv(); err != nil {
			break
		}
	}
	stream.Close()
}

// chatSkillPromptBlock 是「已注入技能」的系统提示段。
// 措辞要点（继承旧文案的自我否认防护，按 load_skill 语义改写）：技能是一份检查
// 清单且已生效；本轮如需换技能可用 load_skill 工具加载。
func chatSkillPromptBlock(s SentinelSkill, source string) string {
	origin := "按内容信号自动选用"
	switch source {
	case SkillSourceExplicit:
		origin = "用户手动指定"
	case SkillSourceIntent:
		origin = "按意图加载"
	}
	return "\n\n【当前审计技能：" + s.Name + " " + s.Version + "（" + origin + "）】\n" +
		"注意：技能是一份审计检查清单（查什么、按什么顺序查），已在本次对话中生效；" +
		"若用户问「你有哪些技能 / 检查项」，直接说明当前技能名称与检查项，不要说没有技能。\n" +
		s.Prompt
}
