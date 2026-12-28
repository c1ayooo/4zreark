package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// ─── 测试夹具 ────────────────────────────────────────────────────────────────

// fakeAuditRepo 记录审计落库的内容；无 DB 单测用（mcpAuditSink 接缝注入）。
// 全部用例都注入假仓储：db-gate 里同包先跑的集成测试可能已把默认仓储打开，
// 不许把测试断言落到真 operation_logs 上。
type fakeAuditRepo struct {
	logs []*models.OperationLog
}

func (f *fakeAuditRepo) Add(_ context.Context, l *models.OperationLog) error {
	f.logs = append(f.logs, l)
	return nil
}

func (f *fakeAuditRepo) List(context.Context, int) ([]*models.OperationLog, error) { return nil, nil }

func (f *fakeAuditRepo) ListFiltered(context.Context, repo.AuditFilter) ([]*models.OperationLog, int64, error) {
	return nil, 0, nil
}

func stubAuditSink(t *testing.T, f *fakeAuditRepo) {
	t.Helper()
	prev := mcpAuditSink
	mcpAuditSink = func() repo.AuditRepo { return f }
	t.Cleanup(func() { mcpAuditSink = prev })
}

// ─── scope 拒绝：chat 主体与 apikey 同款 ─────────────────────────────────────

// chat 主体缺 scope 的工具被拒，错误文案与外部 API key 逐字同款（统一治理链：
// 主体不同，scope 语义与文案不分支）。Scopes（全满足）与 AnyScopes（任一满足）
// 两条拒绝路径各断言一次；两条拒绝都发生在 Run 之前，不依赖数据层。
func TestMCPDispatchChatCallerScopeRejectedSameMessageAsAPIKey(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})

	// Scopes 全满足语义：create_project 要求 projects:write，viewer 角色没有。
	chat := newChatCaller("viewer", "alice", "user-1", "conv-1")
	chatRes := s.Dispatch(context.Background(), chat, "create_project", json.RawMessage(`{}`))
	if !chatRes.IsError {
		t.Fatal("viewer 角色的 chat 主体调写工具应被拒")
	}
	apikey := newAPIKeyCaller(&repo.APIKey{ID: 9, Scopes: []string{ScopeAssetsRead}})
	apiRes := s.Dispatch(context.Background(), apikey, "create_project", json.RawMessage(`{}`))
	if !apiRes.IsError {
		t.Fatal("缺 projects:write 的 apikey 也应被拒")
	}
	if !strings.Contains(chatRes.Content[0].Text, ScopeProjectsWrite) {
		t.Fatalf("拒绝文案应包含缺失权限点 %s，实际 %s", ScopeProjectsWrite, chatRes.Content[0].Text)
	}
	if chatRes.Content[0].Text != apiRes.Content[0].Text {
		t.Fatalf("chat 与 apikey 的 scope 拒绝文案应同款：chat=%q apikey=%q",
			chatRes.Content[0].Text, apiRes.Content[0].Text)
	}

	// AnyScopes 任一满足语义：get_project 要求 assets:read 或 projects:read 至少一个。
	anyChat := Caller{Origin: CallerOriginChat,
		Key:    &repo.APIKey{ID: 0, Name: "chat:bob", Scopes: []string{ScopeTasksRead}},
		UserID: "u2", SessionID: "conv-2"}
	anyChatRes := s.Dispatch(context.Background(), anyChat, "get_project", json.RawMessage(`{"project_id":1}`))
	anyAPIRes := s.Dispatch(context.Background(),
		newAPIKeyCaller(&repo.APIKey{ID: 10, Scopes: []string{ScopeTasksRead}}),
		"get_project", json.RawMessage(`{"project_id":1}`))
	if !anyChatRes.IsError || !strings.Contains(anyChatRes.Content[0].Text, "缺少以下任一权限") {
		t.Fatalf("chat 主体缺任一权限应被拒，实际 %+v", anyChatRes)
	}
	if anyChatRes.Content[0].Text != anyAPIRes.Content[0].Text {
		t.Fatalf("AnyScopes 拒绝文案应与 apikey 同款：chat=%q apikey=%q",
			anyChatRes.Content[0].Text, anyAPIRes.Content[0].Text)
	}
}

// 入口守卫与抽取前 callTool 同款：空工具名、缺 key 上下文，不进注册表循环。
func TestMCPDispatchEntryGuards(t *testing.T) {
	s := NewMCPService()
	if res := s.Dispatch(context.Background(), newAPIKeyCaller(nil), "", nil); !res.IsError ||
		res.Content[0].Text != "缺少工具名" {
		t.Fatalf("空工具名应拒绝，实际 %+v", res)
	}
	if res := s.Dispatch(context.Background(), newAPIKeyCaller(nil), "get_project", nil); !res.IsError ||
		res.Content[0].Text != "缺少 API key 上下文" {
		t.Fatalf("缺 key 上下文应拒绝，实际 %+v", res)
	}
	if res := s.Dispatch(context.Background(), Caller{Origin: CallerOriginChat}, "no_such_tool", nil); !res.IsError ||
		res.Content[0].Text != "缺少 API key 上下文" {
		t.Fatalf("chat 主体缺 key 也应拒绝，实际 %+v", res)
	}
	// JSON-RPC 侧的薄壳保持原行为：非法 params 先解包失败。
	res := s.callTool(context.Background(), &repo.APIKey{ID: 1}, json.RawMessage(`{`))
	if !res.(*mcpToolResult).IsError || !strings.Contains(res.(*mcpToolResult).Content[0].Text, "解析工具参数失败") {
		t.Fatalf("非法 params 应报解析失败，实际 %v", res)
	}
}

// Dispatch 把 Run 的结果原样返回：admin 角色的 chat 主体（全 scope）过了治理链
// 后 Run 真正执行——用 create_task 空 name 触发工具实现内部的确定性校验错误
// （「name 必填」，排在任何数据层访问之前），证明 scope、项目边界都已放行且
// 结果不经改写透传。该用例不依赖数据库有无。
func TestMCPDispatchChatRunsToolAndReturnsResult(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})

	chat := newChatCaller("admin", "alice", "user-1", "conv-1")
	res := s.Dispatch(context.Background(), chat, "create_task", json.RawMessage(`{"project_id":1}`))
	if !res.IsError || res.Content[0].Text != "name 必填" {
		t.Fatalf("Run 应执行并透传工具的确定性校验错误，实际 %+v", res)
	}
}

// ─── 配额：chat 不占分钟桶 ──────────────────────────────────────────────────

// Dispatch 是纯治理入口，不扣分钟级配额：HTTP 面在 api/mcp_handler.go 扣
// （429 + Retry-After 语义），chat 来源按用户走每日 token 额度。两个来源连续
// Dispatch 都不得触发治理配额计数，否则内置助手与外部密钥会互相打爆对方的桶。
func TestMCPDispatchNeverConsumesMinuteQuota(t *testing.T) {
	s := NewMCPService()
	consumes := 0
	stubGovernance(t, nil, func(int64) (int64, error) {
		consumes++
		return int64(consumes), nil
	})
	stubAuditSink(t, &fakeAuditRepo{})

	for i := 0; i < 100; i++ {
		_ = s.Dispatch(context.Background(), newChatCaller("viewer", "alice", "u1", "c1"),
			"get_project", json.RawMessage(`{"project_id":1}`))
	}
	for i := 0; i < 100; i++ {
		_ = s.Dispatch(context.Background(), newAPIKeyCaller(&repo.APIKey{ID: 1, Scopes: AllScopes()}),
			"get_project", json.RawMessage(`{"project_id":1}`))
	}
	if consumes != 0 {
		t.Fatalf("Dispatch 不应扣分钟桶，实际扣了 %d 次", consumes)
	}
}

// 虚拟主体的 key（ID=0，不落库）不进分钟桶：对话走每日 token 额度单独结算，
// 即使误把虚拟 key 送进 ConsumeCallQuota 也不许污染 0 号共享桶；
// 外部密钥（ID≥1）维持原有分钟配额行为。
func TestMCPConsumeCallQuotaVirtualKeySkipsMinuteBucket(t *testing.T) {
	s := NewMCPService()
	consumes := 0
	stubGovernance(t, nil, func(int64) (int64, error) {
		consumes++
		return int64(consumes), nil
	})

	if err := s.ConsumeCallQuota(context.Background(), newChatCaller("admin", "alice", "u1", "c1").Key); err != nil {
		t.Fatalf("虚拟 key 不应触发分钟配额拒绝: %v", err)
	}
	if consumes != 0 {
		t.Fatalf("虚拟 key 不应扣分钟桶，实际扣了 %d 次", consumes)
	}
	if err := s.ConsumeCallQuota(context.Background(), &repo.APIKey{ID: 1}); err != nil {
		t.Fatalf("外部密钥限额内应放行: %v", err)
	}
	if consumes != 1 {
		t.Fatalf("外部密钥应照常扣分钟桶，实际 %d 次", consumes)
	}
}

// ─── 审计按来源分支 ─────────────────────────────────────────────────────────

// chat 来源读写都记：Module=对话、Action=chat:<工具名>、Username=用户名、
// Target=用户 ID、Detail 带会话号与 scopes；成功/失败状态由 Run 结果决定
// （状态断言用伪造结果直调 auditToolCall，不依赖数据层）。
func TestMCPDispatchChatAuditLogsReadWrite(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	audit := &fakeAuditRepo{}
	stubAuditSink(t, audit)

	// operator 角色：读工具（get_project，AnyScopes 只读）与写工具（create_task，
	// tasks:write）都应各落一行审计。
	chat := newChatCaller("operator", "alice", "user-42", "conv-77")
	_ = s.Dispatch(context.Background(), chat, "get_project", json.RawMessage(`{"project_id":1}`))
	_ = s.Dispatch(context.Background(), chat, "create_task", json.RawMessage(`{"project_id":1}`))
	if len(audit.logs) != 2 {
		t.Fatalf("chat 来源读写都应记审计，实际 %d 行：%v", len(audit.logs), audit.logs)
	}
	byAction := map[string]*models.OperationLog{}
	for _, l := range audit.logs {
		if l.Module != "对话" {
			t.Fatalf("chat 审计 Module 应为「对话」，实际 %q", l.Module)
		}
		if !strings.HasPrefix(l.Action, "chat:") {
			t.Fatalf("chat 审计 Action 应为 chat:<工具名>，实际 %q", l.Action)
		}
		if !strings.Contains(l.Detail, "session=conv-77") {
			t.Fatalf("chat 审计 Detail 应带会话号，实际 %q", l.Detail)
		}
		if !strings.Contains(l.Detail, "scopes=") {
			t.Fatalf("chat 审计 Detail 应带 scopes，实际 %q", l.Detail)
		}
		byAction[l.Action] = l
	}
	read, ok := byAction["chat:get_project"]
	if !ok {
		t.Fatalf("读工具 get_project 也应记审计，实际 %v", audit.logs)
	}
	if read.Username != "alice" {
		t.Fatalf("chat 审计 Username 应为用户名，实际 %q", read.Username)
	}
	if read.Target != "user-42" {
		t.Fatalf("chat 审计 Target 应为用户 ID，实际 %q", read.Target)
	}
	if _, ok := byAction["chat:create_task"]; !ok {
		t.Fatalf("写工具 create_task 应记审计，实际 %v", audit.logs)
	}

	// 状态语义（伪造结果直调，环境无关）：出错/nil 结果记失败，成功记成功。
	audit.logs = nil
	s.auditToolCall(chat, "get_project", &mcpToolResult{IsError: true})
	s.auditToolCall(chat, "get_project", nil)
	s.auditToolCall(chat, "get_project", &mcpToolResult{Content: []mcpContent{{Type: "text", Text: "ok"}}})
	if len(audit.logs) != 3 {
		t.Fatalf("三次直调应各落一行，实际 %d", len(audit.logs))
	}
	if audit.logs[0].Status != 0 || audit.logs[1].Status != 0 || audit.logs[2].Status != 1 {
		t.Fatalf("状态应按结果 isError 记账，实际 %d/%d/%d",
			audit.logs[0].Status, audit.logs[1].Status, audit.logs[2].Status)
	}
}

// apikey 来源维持基座行为：读工具不记（避免噪音），只记写/扫描类工具，
// Module=MCP、Action=mcp:<工具名>、Username=apikey:<名称>、Target=密钥前缀。
func TestMCPDispatchAPIKeyAuditOnlyWrites(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	audit := &fakeAuditRepo{}
	stubAuditSink(t, audit)

	key := &repo.APIKey{ID: 7, Name: "ci-agent", KeyPrefix: "zr_abcd", Scopes: AllScopes()}
	caller := newAPIKeyCaller(key)
	// 读工具：即便 Run 执行了也不记审计。
	_ = s.Dispatch(context.Background(), caller, "get_project", json.RawMessage(`{"project_id":1}`))
	if len(audit.logs) != 0 {
		t.Fatalf("apikey 来源读工具不应记审计，实际 %v", audit.logs)
	}
	// 写工具（create_task 空 name，工具实现内部确定性报错，不依赖数据层）：照记。
	_ = s.Dispatch(context.Background(), caller, "create_task", json.RawMessage(`{"project_id":1}`))
	if len(audit.logs) != 1 {
		t.Fatalf("apikey 来源写工具应记一行审计，实际 %d 行", len(audit.logs))
	}
	l := audit.logs[0]
	if l.Module != "MCP" || l.Action != "mcp:create_task" {
		t.Fatalf("apikey 审计应为 Module=MCP、Action=mcp:create_task，实际 %q/%q", l.Module, l.Action)
	}
	if l.Username != "apikey:ci-agent" || l.Target != "zr_abcd" || !strings.Contains(l.Detail, "scopes=") {
		t.Fatalf("apikey 审计字段与 Dispatch 抽取前不一致：%+v", l)
	}
}

// ─── 项目边界 ───────────────────────────────────────────────────────────────

// 项目边界（resolveKeyProject）：chat 虚拟 key 不绑定资产组（ProjectID=nil），
// 项目维度工具必须显式传合法 project_id——不传、传 0、传负数都被拒且报中文
// 错误（发生在触碰数据层之前）；显式传合法 ID 则放行进工具实现。
func TestMCPDispatchChatVirtualKeyProjectBoundary(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	chat := newChatCaller("admin", "alice", "user-1", "conv-1")

	for name, args := range map[string]string{
		"不传project_id": `{}`,
		"传0":           `{"project_id":0}`,
		"传负数":          `{"project_id":-3}`,
	} {
		res := s.Dispatch(context.Background(), chat, "get_project", json.RawMessage(args))
		if !res.IsError || !strings.Contains(res.Content[0].Text, "未绑定资产组的 API key 需要显式传 project_id") {
			t.Fatalf("%s 应被项目边界拒绝且报中文错误，实际 %+v", name, res)
		}
	}

	// 显式传合法 ID：边界放行（无 DB 时报数据层错误，有库时可能是成功或不存在，
	// 两种情况都不出现边界拒绝文案）。
	res := s.Dispatch(context.Background(), chat, "get_project", json.RawMessage(`{"project_id":1}`))
	if strings.Contains(res.Content[0].Text, "需要显式传 project_id") {
		t.Fatalf("显式传 project_id 应过项目边界进工具实现，实际 %+v", res)
	}
}

// 虚拟 key 跑 requireGlobalKey：ProjectID=nil 全通过（与「全部资产组」的外部 key
// 同语义），绑定资产组的 key 仍被拒——chat 来源不改变既有边界语义。
func TestMCPDispatchChatCallerRequireGlobalKey(t *testing.T) {
	// 直接断言：虚拟 key（ID=0、不绑定）过 requireGlobalKey。
	if err := requireGlobalKey(newChatCaller("viewer", "alice", "u1", "c1").Key); err != nil {
		t.Fatalf("chat 虚拟 key 应通过 requireGlobalKey: %v", err)
	}
	// 对照：绑定资产组的 key 仍被拒。
	bound := int64(3)
	if err := requireGlobalKey(&repo.APIKey{ID: 5, ProjectID: &bound}); err == nil ||
		!strings.Contains(err.Error(), "全部资产组") {
		t.Fatalf("绑定资产组的 key 应被 requireGlobalKey 拒绝，实际 %v", err)
	}

	// 经工具断言：list_vulnerabilities 内部 requireGlobalKey 放行虚拟 key 后进工具
	// 实现（结果里不出现「全部资产组」边界文案；有无数据库均成立）。
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	chat := newChatCaller("viewer", "alice", "u1", "c1") // viewer 含 vulns:read
	res := s.Dispatch(context.Background(), chat, "list_vulnerabilities", json.RawMessage(`{}`))
	if res == nil || strings.Contains(res.Content[0].Text, "全部资产组") {
		t.Fatalf("chat 虚拟 key 应过 requireGlobalKey 进工具实现，实际 %+v", res)
	}
}

// roleChatScopes 的角色映射定案：viewer/user 只读；operator 附加所属域写
// （不给治理/企业/资产写与 scans:run/llm:invoke）；admin 全量；未知角色回落只读。
func TestRoleChatScopesMapping(t *testing.T) {
	ro := roleChatScopes("viewer")
	roKey := &repo.APIKey{Scopes: ro}
	for _, scope := range []string{ScopeAssetsRead, ScopeProjectsRead, ScopeGovernanceRead,
		ScopeTasksRead, ScopeVulnsRead, ScopePOCsRead, ScopeEnterpriseRead, ScopeSentinelRead, chatScopeIntelRead} {
		if !hasScope(roKey, scope) {
			t.Fatalf("viewer 角色应含只读权限 %s，实际 %v", scope, ro)
		}
	}
	for _, scope := range []string{ScopeAssetsWrite, ScopeProjectsWrite, ScopeTasksWrite,
		ScopeVulnsWrite, ScopePOCsWrite, ScopeSentinelWrite, ScopeEnterpriseWrite,
		ScopeGovernanceWrite, ScopeScansRun, ScopeLLMInvoke} {
		if hasScope(roKey, scope) {
			t.Fatalf("viewer 角色不应含写权限 %s，实际 %v", scope, ro)
		}
	}

	if strings.Join(roleChatScopes("user"), " ") != strings.Join(ro, " ") {
		t.Fatalf("user 与 viewer 的只读集应一致：%v vs %v", roleChatScopes("user"), ro)
	}
	if strings.Join(roleChatScopes("hacker"), " ") != strings.Join(ro, " ") {
		t.Fatalf("未知角色应回落只读集，实际 %v", roleChatScopes("hacker"))
	}

	opKey := &repo.APIKey{Scopes: roleChatScopes("operator")}
	for _, scope := range []string{ScopeProjectsWrite, ScopeTasksWrite, ScopeVulnsWrite, ScopePOCsWrite, ScopeSentinelWrite} {
		if !hasScope(opKey, scope) {
			t.Fatalf("operator 角色应含所属域写权限 %s，实际 %v", scope, opKey.Scopes)
		}
	}
	for _, scope := range []string{ScopeAssetsWrite, ScopeGovernanceWrite, ScopeEnterpriseWrite, ScopeScansRun, ScopeLLMInvoke} {
		if hasScope(opKey, scope) {
			t.Fatalf("operator 角色不应含 %s（破坏面大且对话内确认成本高），实际 %v", scope, opKey.Scopes)
		}
	}

	if strings.Join(roleChatScopes("admin"), " ") != strings.Join(AllScopes(), " ") {
		t.Fatalf("admin 角色应为全量权限，实际 %v", roleChatScopes("admin"))
	}

	// 虚拟 key 的 scope 必须全部在白名单目录里（与 tools/list 的 scope 校验同源）；
	// intel:read 是唯一例外——ScopeIntelRead 常量与目录条目由情报工具组工作包落进
	// mcp_scopes.go（方案 §2.2 钉死同值），落地前字面量先于目录存在。
	catalog := make(map[string]bool, len(ScopeCatalog))
	for _, s := range ScopeCatalog {
		catalog[s.Name] = true
	}
	for _, role := range []string{"viewer", "user", "operator", "admin"} {
		for _, scope := range roleChatScopes(role) {
			if !catalog[scope] && scope != chatScopeIntelRead {
				t.Fatalf("角色 %s 映射出了白名单外的权限点 %s", role, scope)
			}
		}
	}
}
