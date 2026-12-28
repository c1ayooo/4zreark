package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
)

func TestMCPInitializeNegotiatesProtocol(t *testing.T) {
	s := NewMCPService()
	key := &repo.APIKey{ID: 1}
	req := &RPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2025-03-26"}`),
	}
	resp, err := s.Handle(context.Background(), req, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	m, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("initialize 结果类型不对: %T", resp.Result)
	}
	if m["protocolVersion"] != "2025-03-26" {
		t.Fatalf("应回显客户端支持的版本，实际 %v", m["protocolVersion"])
	}
	if string(resp.ID) != "1" {
		t.Fatalf("ID 未透传: %s", resp.ID)
	}

	// 不认识的版本回落到服务端最新版本。
	req.Params = json.RawMessage(`{"protocolVersion":"1999-01-01"}`)
	resp, _ = s.Handle(context.Background(), req, key)
	if resp.Result.(map[string]any)["protocolVersion"] != mcpProtocolVersions[0] {
		t.Fatalf("未知版本应回落到 %s", mcpProtocolVersions[0])
	}
}

func TestMCPToolsListIsWellFormed(t *testing.T) {
	s := NewMCPService()
	// tools/list 现在按 key 权限过滤：只读 key 只能看到自己有权调用的工具，
	// 数量断言改在「全权限 key」上对齐注册表；过滤语义见 TestMCPToolsListFilteredByScopes。
	fullKey := &repo.APIKey{ID: 1, Scopes: AllScopes()}
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"abc"`),
		Method:  "tools/list",
	}, fullKey)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	result := resp.Result.(map[string]any)
	tools, _ := result["tools"].([]mcpTool)
	reg := s.toolRegistry()
	if len(tools) != len(reg) {
		t.Fatalf("tools/list 数量 %d 与注册表 %d 不一致", len(tools), len(reg))
	}
	if len(tools) < 60 {
		t.Fatalf("工具数量 = %d，扩展后应覆盖 60+", len(tools))
	}

	// 只读 key 的 tools/list 是全量集合的真子集，且只含授权工具。
	roResp, _ := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`"ro"`), Method: "tools/list",
	}, &repo.APIKey{ID: 2, Scopes: []string{ScopeAssetsRead}})
	roTools, _ := roResp.Result.(map[string]any)["tools"].([]mcpTool)
	if len(roTools) == 0 || len(roTools) >= len(reg) {
		t.Fatalf("只读 key 应看到非空真子集，实际 %d/%d", len(roTools), len(reg))
	}
	for _, tool := range roTools {
		for _, h := range reg {
			if h.Tool.Name == tool.Name && !keyAllowsTool(&repo.APIKey{ID: 2, Scopes: []string{ScopeAssetsRead}}, h) {
				t.Fatalf("只读 key 不应看到工具 %s", tool.Name)
			}
		}
	}

	names := make(map[string]bool, len(reg))
	for _, h := range reg {
		if h.Tool.Name == "" {
			t.Fatal("存在空工具名")
		}
		if names[h.Tool.Name] {
			t.Fatalf("工具名重复: %s", h.Tool.Name)
		}
		names[h.Tool.Name] = true
		if len(h.Scopes) == 0 && len(h.AnyScopes) == 0 {
			t.Fatalf("工具 %s 没有声明 scope", h.Tool.Name)
		}
		if h.Run == nil {
			t.Fatalf("工具 %s 没有实现", h.Tool.Name)
		}
		for _, sc := range h.Scopes {
			if !scopeSet[sc] {
				t.Fatalf("工具 %s 声明了未知 scope %s", h.Tool.Name, sc)
			}
		}
		for _, sc := range h.AnyScopes {
			if !scopeSet[sc] {
				t.Fatalf("工具 %s 声明了未知 scope %s", h.Tool.Name, sc)
			}
		}
		if h.Tool.Annotations == nil {
			t.Fatalf("工具 %s 缺少 annotations", h.Tool.Name)
		}
		if h.Tool.InputSchema["type"] != "object" {
			t.Fatalf("工具 %s 的 inputSchema 必须是 object", h.Tool.Name)
		}
	}

	for _, want := range []string{
		"list_assets", "create_project", "create_seed", "list_plans", "execute_run",
		"create_task", "start_task", "get_task_results", "scan_ports", "scan_subdomains",
		"scan_fingerprint", "scan_vulns", "scan_nuclei", "list_vulnerabilities", "list_pocs",
	} {
		if !names[want] {
			t.Fatalf("缺少工具: %s", want)
		}
	}
}

// mcpInstructionCount 从 instructions 里取「当前可用工具 N 个」的 N；没有返回 -1。
var mcpInstructionCount = regexp.MustCompile(`当前可用工具 (\d+) 个`)

func mcpInitInstructions(t *testing.T, s *MCPService, key *repo.APIKey) string {
	t.Helper()
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2025-06-18"}`),
	}, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	m, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("initialize 结果类型不对: %T", resp.Result)
	}
	text, _ := m["instructions"].(string)
	if text == "" {
		t.Fatal("instructions 不应为空")
	}
	return text
}

// initialize 的 instructions 按这把 key 可见的工具集（visibleTools 同一过滤语义）
// 生成：≤600 字、指向完整指南 /api/mcp/skill.md、域摘要里的工具数与 visibleTools
// 一致；viewer 等只读档不含任何写工具；同一可见集逐字节一致。
func TestMCPInitializeInstructionsFollowKey(t *testing.T) {
	s := NewMCPService()
	ctx := context.Background()

	adminKey := &repo.APIKey{ID: 1, Scopes: AllScopes()}
	admin := mcpInitInstructions(t, s, adminKey)
	if n := utf8.RuneCountInString(admin); n > 600 {
		t.Fatalf("全量 key 的 instructions 应 ≤600 字，实际 %d 字：%s", n, admin)
	}
	for _, want := range []string{"/api/mcp/skill.md", "威胁情报", "project_id"} {
		if !strings.Contains(admin, want) {
			t.Errorf("instructions 应包含 %q，实际：%s", want, admin)
		}
	}
	if got := mcpInstructionCount.FindStringSubmatch(admin); got == nil || got[1] != strconv.Itoa(len(s.visibleTools(ctx, adminKey))) {
		t.Errorf("instructions 声明的工具数应与 visibleTools 一致（%d），实际：%s", len(s.visibleTools(ctx, adminKey)), admin)
	}

	// viewer 档（只读 scope，含 intel:read）：可见集不含写工具，instructions 里
	// 不出现任何写工具名；情报只读 5 工具可见，威胁情报域仍在摘要里。
	viewerKey := &repo.APIKey{ID: 2, Scopes: []string{
		ScopeAssetsRead, ScopeProjectsRead, ScopeGovernanceRead, ScopeTasksRead,
		ScopeVulnsRead, ScopePOCsRead, ScopeEnterpriseRead, ScopeSentinelRead, ScopeIntelRead,
	}}
	view := mcpInitInstructions(t, s, viewerKey)
	if n := utf8.RuneCountInString(view); n > 600 {
		t.Fatalf("viewer 的 instructions 应 ≤600 字，实际 %d 字：%s", n, view)
	}
	for _, h := range s.toolRegistry() {
		if skillReadOnly(&h) {
			continue
		}
		if strings.Contains(view, h.Tool.Name) {
			t.Errorf("viewer 的 instructions 不应出现写工具 %s，实际：%s", h.Tool.Name, view)
		}
	}
	if !strings.Contains(view, "威胁情报") {
		t.Errorf("viewer 可见情报只读工具，instructions 应含威胁情报域：%s", view)
	}
	if got := mcpInstructionCount.FindStringSubmatch(view); got == nil || got[1] != strconv.Itoa(len(s.visibleTools(ctx, viewerKey))) {
		t.Errorf("viewer 的 instructions 工具数应与 visibleTools 一致（%d），实际：%s", len(s.visibleTools(ctx, viewerKey)), view)
	}
	viewN, _ := strconv.Atoi(mcpInstructionCount.FindStringSubmatch(view)[1])
	adminN, _ := strconv.Atoi(mcpInstructionCount.FindStringSubmatch(admin)[1])
	if viewN >= adminN {
		t.Errorf("viewer 可见工具数 %d 应小于全量 key 的 %d", viewN, adminN)
	}

	// 无任何 scope 的 key：可见集为空，摘要降级但仍指向完整指南。
	none := mcpInitInstructions(t, s, &repo.APIKey{ID: 3})
	if !strings.Contains(none, "/api/mcp/skill.md") {
		t.Errorf("空可见集的 instructions 仍应指向完整指南：%s", none)
	}
	if utf8.RuneCountInString(none) > 600 {
		t.Errorf("空可见集的 instructions 应 ≤600 字：%s", none)
	}

	// 同一可见集两次握手文案逐字节一致（instructions 无随机性，客户端提示词才稳定）。
	if again := mcpInitInstructions(t, s, adminKey); again != admin {
		t.Errorf("同一 key 的 instructions 应逐字节一致：\n首次：%s\n再次：%s", admin, again)
	}
}

// 威胁情报域进 SKILL.md：五个只读情报工具进「只读入口」，request_intel_analysis
// 按主权限点 intel:write 归入本域「写工具」（方案 §2.4：按 skillHomeScope 自动归域）；
// 正文一变，ETag（api/mcp_handler.go SkillDoc 对正文的 SHA-256 截取，测试镜像同一
// 推导）随之变化——这里用真注册表拿掉 intel 工具前后对比验证内容→ETag 耦合。
func TestMCPSkillDocIntelDomainAndETagFollowsContent(t *testing.T) {
	s := NewMCPService()
	doc := s.GenerateSkillDoc()

	sec := skillSection(doc, skillFindSubHeading(t, doc, "威胁情报"))
	reads := skillLine(sec, "- 只读入口：")
	for _, name := range []string{
		"search_intel", "get_intel", "list_intel_pocs", "list_intel_asset_matches", "get_intel_stats",
	} {
		if !strings.Contains(reads, "`"+name+"`") {
			t.Errorf("威胁情报域只读入口应含 `%s`，实际：%s", name, reads)
		}
	}
	writes := skillLine(sec, "- 写工具：")
	if !strings.Contains(writes, "`request_intel_analysis`") {
		t.Errorf("request_intel_analysis 应归入威胁情报域的写工具行，实际：%s", writes)
	}
	if !strings.Contains(firstLines(doc, 5), "威胁情报") {
		t.Error("frontmatter 的能力域应含威胁情报")
	}
	// 域描述写明统一实体口径与「PoC 按文本」的边界（方案 §2.2 口径）。
	for _, want := range []string{"vp_id", "按文本"} {
		if !strings.Contains(sec, want) {
			t.Errorf("威胁情报域描述应含 %q，实际：%s", want, sec)
		}
	}

	// ETag 随内容变化：同一注册表去掉 intel 工具后，正文与 ETag 一起变。
	etag := func(doc string) string {
		sum := sha256.Sum256([]byte(doc))
		return hex.EncodeToString(sum[:16])
	}
	reg := s.toolRegistry()
	trimmed := make([]mcpToolHandler, 0, len(reg))
	for _, h := range reg {
		if slices.Contains([]string{ScopeIntelRead, ScopeIntelWrite}, skillHomeScope(&h)) {
			continue
		}
		trimmed = append(trimmed, h)
	}
	if len(trimmed) == len(reg) {
		t.Fatal("注册表里应有 intel 工具，否则本用例没有比对对象")
	}
	noIntel := renderSkillDoc(trimmed)
	if noIntel == doc {
		t.Fatal("去掉 intel 工具后正文应变化")
	}
	if etag(noIntel) == etag(doc) {
		t.Error("正文变化后 ETag 不应相同（ETag = 正文 SHA-256 截取）")
	}
}

func TestMCPUnknownMethodAndNotification(t *testing.T) {
	s := NewMCPService()
	key := &repo.APIKey{ID: 1}

	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "resources/list",
	}, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("未知方法应返回 -32601，实际 %+v", resp.Error)
	}

	resp, err = s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	}, key)
	if err != nil || resp != nil {
		t.Fatalf("通知不应产生响应: resp=%v err=%v", resp, err)
	}
}

func TestResolveKeyProject(t *testing.T) {
	bound := int64(7)
	key := &repo.APIKey{ID: 1, ProjectID: &bound}

	got, err := resolveKeyProject(key, nil)
	if err != nil || got != 7 {
		t.Fatalf("绑定 key 缺省应返回 7，实际 %d/%v", got, err)
	}
	other := int64(8)
	if _, err := resolveKeyProject(key, &other); err == nil {
		t.Fatal("绑定 key 访问其它资产组应报错")
	}
	if _, err := resolveKeyProject(key, &bound); err != nil {
		t.Fatalf("绑定 key 访问自身资产组应放行: %v", err)
	}

	global := &repo.APIKey{ID: 2}
	if _, err := resolveKeyProject(global, nil); err == nil {
		t.Fatal("未绑定 key 缺省应要求 project_id")
	}
	if got, err := resolveKeyProject(global, &other); err != nil || got != 8 {
		t.Fatalf("未绑定 key 应放行显式资产组，实际 %d/%v", got, err)
	}
}

func TestMCPToolCallRejectsUnknownTool(t *testing.T) {
	s := NewMCPService()
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("3"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"drop_database","arguments":{}}`),
	}, &repo.APIKey{ID: 1, Scopes: []string{ScopeAssetsRead}})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	res, ok := resp.Result.(*mcpToolResult)
	if !ok || !res.IsError {
		t.Fatalf("未知工具应返回 isError，实际 %#v", resp.Result)
	}
}

func TestValidateScopes(t *testing.T) {
	got, err := ValidateScopes(nil)
	if err != nil || len(got) != 1 || got[0] != ScopeAssetsRead {
		t.Fatalf("空 scopes 应回落到 assets:read，实际 %v/%v", got, err)
	}
	got, err = ValidateScopes([]string{" tasks:read ", "tasks:read", "assets:read"})
	if err != nil || len(got) != 2 || got[0] != "tasks:read" {
		t.Fatalf("去重/trim 结果不对: %v/%v", got, err)
	}
	if _, err := ValidateScopes([]string{"root"}); err == nil {
		t.Fatal("未知 scope 应报错")
	}
	if len(AllScopes()) != len(ScopeCatalog) {
		t.Fatal("AllScopes 与 ScopeCatalog 数量不一致")
	}
}

func TestMCPToolScopeEnforcement(t *testing.T) {
	s := NewMCPService()
	key := &repo.APIKey{ID: 1, Scopes: []string{ScopeAssetsRead}}

	call := func(name string, args map[string]any) *mcpToolResult {
		params, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
		resp, err := s.Handle(context.Background(), &RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
		}, key)
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
		return resp.Result.(*mcpToolResult)
	}

	if res := call("create_project", map[string]any{}); !res.IsError || !strings.Contains(res.Content[0].Text, ScopeProjectsWrite) {
		t.Fatalf("缺少 projects:write 时应拒绝，实际 %+v", res)
	}
	if res := call("scan_ports", map[string]any{"target": "127.0.0.1"}); !res.IsError || !strings.Contains(res.Content[0].Text, ScopeScansRun) {
		t.Fatalf("缺少 scans:run 时应拒绝，实际 %+v", res)
	}
	if res := call("list_vulnerabilities", map[string]any{}); !res.IsError || !strings.Contains(res.Content[0].Text, ScopeVulnsRead) {
		t.Fatalf("缺少 vulns:read 时应拒绝，实际 %+v", res)
	}

	// 有权限但绑定了项目：漏洞工具仍应拒绝。
	bound := int64(1)
	key.ProjectID = &bound
	key.Scopes = []string{ScopeVulnsRead}
	if res := call("list_vulnerabilities", map[string]any{}); !res.IsError || !strings.Contains(res.Content[0].Text, "全部资产组") {
		t.Fatalf("绑定资产组的 key 调漏洞工具应拒绝，实际 %+v", res)
	}
}

// 企业域工具的权限与边界：读工具要 enterprise:read，写工具要 enterprise:write；
// 采集上限是全局配置，项目绑定的 key 连写权限有了也不能改。
// 这些断言都落在触碰数据层之前（权限门/参数校验），不依赖数据库；
// 上限热更新本体由 TestCollectorLimitsHotReload 在 collector 层覆盖。
func TestMCPEnterpriseToolScopes(t *testing.T) {
	s := NewMCPService()
	call := func(scopes []string, projectID *int64, name string, args map[string]any) *mcpToolResult {
		key := &repo.APIKey{ID: 1, Scopes: scopes, ProjectID: projectID}
		params, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
		resp, err := s.Handle(context.Background(), &RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
		}, key)
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
		return resp.Result.(*mcpToolResult)
	}

	if res := call([]string{ScopeAssetsRead}, nil, "get_enterprise_settings", map[string]any{}); !res.IsError || !strings.Contains(res.Content[0].Text, ScopeEnterpriseRead) {
		t.Fatalf("缺少 enterprise:read 时应拒绝，实际 %+v", res)
	}
	if res := call([]string{ScopeEnterpriseRead}, nil, "enterprise_discover", map[string]any{"ext_id": "x", "name": "x"}); !res.IsError || !strings.Contains(res.Content[0].Text, ScopeEnterpriseWrite) {
		t.Fatalf("缺少 enterprise:write 时深度采集应拒绝，实际 %+v", res)
	}

	// 项目绑定的 key：即使有写权限也改不了全局上限（requireGlobalKey 在读写库之前拦截）
	bound := int64(1)
	if res := call([]string{ScopeEnterpriseWrite}, &bound, "update_enterprise_settings", map[string]any{"max_depth": int64(9)}); !res.IsError || !strings.Contains(res.Content[0].Text, "全部资产组") {
		t.Fatalf("绑定资产组的 key 调整全局上限应拒绝，实际 %+v", res)
	}
	// 全项目 key + 写权限但一个参数都没给：参数校验应拒绝
	if res := call([]string{ScopeEnterpriseWrite}, nil, "update_enterprise_settings", map[string]any{}); !res.IsError || !strings.Contains(res.Content[0].Text, "至少提供") {
		t.Fatalf("空参数应被拒绝，实际 %+v", res)
	}
}
