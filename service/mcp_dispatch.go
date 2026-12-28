package service

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// Dispatch 是工具调用的统一入口：外部 Agent（MCP JSON-RPC 的 tools/call）与
// 内置助手（对话模块）共用同一注册表与同一治理链——逐工具总闸 → scope 校验 →
// Run → 审计。mcp_service.go 的 callTool 只保留 JSON-RPC 入参解包，治理与审计
// 按调用主体（Caller）分支。

// Caller 是一次工具调用的主体：外部 API Key（apikey）或内置助手（chat）。
type Caller struct {
	Origin    string       // CallerOriginAPIKey | CallerOriginChat
	Key       *repo.APIKey // chat 主体为不落库的虚拟 key（ID=0）；Run 签名不动，仍收 *repo.APIKey
	UserID    string       // chat 来源必填：平台用户 ID；apikey 来源为空
	SessionID string       // chat 来源的会话 ID；apikey 来源为空
}

const (
	CallerOriginAPIKey = "apikey"
	CallerOriginChat   = "chat"
)

// newAPIKeyCaller 把 HTTP 中间件解析出的外部密钥包成调用主体。
func newAPIKeyCaller(key *repo.APIKey) Caller {
	return Caller{Origin: CallerOriginAPIKey, Key: key}
}

// chatCallerNamePrefix 是 chat 虚拟 key 的名字前缀；审计从 key.Name 还原用户名。
const chatCallerNamePrefix = "chat:"

// chatScopeIntelRead：情报只读权限点。scope 常量 ScopeIntelRead（值钉死为
// "intel:read"）已由情报工具组落进 mcp_scopes.go（ScopeCatalog 同条目）；回收本
// 字面量需与 mcp_tools_intel_test.go 的桥接断言（同值校验）同笔删除，单独回收
// 会撞坏该包编译。
const chatScopeIntelRead = "intel:read"

// newChatCaller 构造内置助手的调用主体：不落库的临时虚拟 key，只带角色映射出的
// scope（roleChatScopes），不绑定资产组——项目维度工具必须显式传 project_id
// （统一人设写明「先 list_asset_groups 拿 ID 再传」）。用户身份与会话号放 Caller
// 字段随 ctx 走，不进虚拟 key，也不落 API key 表。
func newChatCaller(role, username, userID, sessionID string) Caller {
	return Caller{
		Origin:    CallerOriginChat,
		Key:       &repo.APIKey{ID: 0, Name: chatCallerNamePrefix + username, Scopes: roleChatScopes(role)},
		UserID:    userID,
		SessionID: sessionID,
	}
}

// roleChatScopes 是对话主体「角色 → scope」的映射（方案 §2.1 定案）：
// viewer/user 只读；operator 附加所属域写权限（治理/企业/资产写不给：破坏面大
// 且对话内确认成本高）；admin 全量——scans:run、llm:invoke 等危险权限点仍受
// chat.assistant.* 独立开关闸（写操作闸门工作包落地）。未知角色按只读处理
// （安全侧默认：对话是个人数据，放权必须显式）。
func roleChatScopes(role string) []string {
	readOnly := []string{
		ScopeAssetsRead, ScopeProjectsRead, ScopeGovernanceRead, ScopeTasksRead,
		ScopeVulnsRead, ScopePOCsRead, ScopeEnterpriseRead, ScopeSentinelRead,
		chatScopeIntelRead,
	}
	switch role {
	case "admin":
		return AllScopes()
	case "operator":
		out := make([]string, 0, len(readOnly)+5)
		out = append(out, readOnly...)
		out = append(out, ScopeProjectsWrite, ScopeTasksWrite, ScopeVulnsWrite, ScopePOCsWrite, ScopeSentinelWrite)
		return out
	default:
		return readOnly
	}
}

// Dispatch 是工具调用唯一入口：逐工具总闸 → scope 校验 → Run → 审计，顺序与
// 抽取前 callTool 的注册表循环逐行一致。分钟级速率配额不在这里扣：HTTP 面在
// api/mcp_handler.go 扣（429 + Retry-After 语义），chat 来源走每日 token 额度
// （对话链路单独结算），两个来源都不占对方的配额桶。
func (s *MCPService) Dispatch(ctx context.Context, caller Caller, toolName string, args json.RawMessage) *mcpToolResult {
	if toolName == "" {
		return toolError("缺少工具名")
	}
	if caller.Key == nil {
		return toolError("缺少 API key 上下文")
	}
	for _, h := range s.toolRegistry() {
		if h.Tool.Name != toolName {
			continue
		}
		if g := mcpGovernance(); g != nil {
			if enabled, err := g.ToolEnabled(ctx, h.Tool.Name); err == nil && !enabled {
				return toolError(ErrMCPToolDisabled.Error())
			}
		}
		for _, scope := range h.Scopes {
			if !hasScope(caller.Key, scope) {
				return toolError("该 API key 缺少 " + scope + " 权限")
			}
		}
		if len(h.AnyScopes) > 0 {
			allowed := false
			for _, scope := range h.AnyScopes {
				if hasScope(caller.Key, scope) {
					allowed = true
					break
				}
			}
			if !allowed {
				return toolError("该 API key 缺少以下任一权限: " + strings.Join(h.AnyScopes, " / "))
			}
		}
		res := h.Run(ctx, caller.Key, args)
		// 审计按来源分支：apikey 维持只记写/扫描类工具（避免读噪音）；
		// chat 读写都记——对话是个人数据，每条调用都要带用户与会话可追溯。
		if caller.Origin == CallerOriginChat || h.Tool.Annotations["readOnlyHint"] != true {
			s.auditToolCall(caller, h.Tool.Name, res)
		}
		return res
	}
	return toolError("未知工具: " + toolName)
}

// mcpAuditSink 是审计落库的接缝（与 mcpGovernance 同款）：测试注入假仓储；
// 无 DB 的单测/降级路径返回 nil，语义为静默跳过。
var mcpAuditSink = func() repo.AuditRepo {
	r := repo.Default()
	if r == nil {
		return nil
	}
	return r.Audits()
}

// auditToolCall 把工具调用落到 operation_logs。来源分支（方案 §2.1 定案）：
//   - apikey：维持基座行为——只记写/扫描类工具（readOnlyHint=false，由 Dispatch
//     过滤），Module=MCP、Action=mcp:<工具名>；
//   - chat：读写都记，Module=对话、Action=chat:<工具名>、Username=用户名、
//     Detail 带 session=<会话ID> scopes=...；对话量受每日 token 额度与工具迭代
//     上限约束，不会刷爆审计表。
//
// 用独立短超时，调用方断开也尽量留下审计。
func (s *MCPService) auditToolCall(caller Caller, toolName string, res *mcpToolResult) {
	a := mcpAuditSink()
	if a == nil || caller.Key == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	status := 1
	if res == nil || res.IsError {
		status = 0
	}
	entry := &models.OperationLog{
		Status:    status,
		CreatedAt: time.Now(),
	}
	if caller.Origin == CallerOriginChat {
		entry.Username = chatCallerUsername(caller)
		entry.Action = "chat:" + toolName
		entry.Module = "对话"
		entry.Target = caller.UserID // 用户 ID 是稳定键（用户名可改），供审计按用户过滤
		entry.Detail = "session=" + caller.SessionID + " scopes=" + strings.Join(caller.Key.Scopes, ",")
		entry.UserAgent = "chat"
	} else {
		// apikey 来源：字段与 Dispatch 抽取前逐字段一致。
		entry.Username = "apikey:" + caller.Key.Name
		entry.Action = "mcp:" + toolName
		entry.Module = "MCP"
		entry.Target = caller.Key.KeyPrefix
		entry.Detail = "scopes=" + strings.Join(caller.Key.Scopes, ",")
		entry.IP = ""
		entry.UserAgent = "mcp"
	}
	_ = a.Add(ctx, entry)
}

// chatCallerUsername 从虚拟 key 名还原用户名（newChatCaller 写入 chat:<用户名>）。
func chatCallerUsername(caller Caller) string {
	return strings.TrimPrefix(caller.Key.Name, chatCallerNamePrefix)
}
