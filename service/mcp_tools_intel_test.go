package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// mcp_tools_intel_test.go —— 情报工具组（b2-intel-tools）的注册面、参数白名单、
// 统一实体口径与受控研判用例。离线单测不依赖数据库（无 DB 时 repo.Default() 为 nil，
// 参数校验全部发生在触碰数据层之前）；带库用例（TestMCPIntelSearchEntitiesOnlyPG）
// 缺 ZRE_PG_PASSWORD 时自动跳过（AGENTS §6.4）。

// mcpIntelNames 是六个工具的注册名（方案 §2.2 定案）。
var mcpIntelNames = []string{
	"search_intel", "get_intel", "list_intel_pocs",
	"list_intel_asset_matches", "get_intel_stats", "request_intel_analysis",
}

// ─── 注册面与治理面（验收①④⑤） ─────────────────────────────────────────────

// 六个工具全部挂进注册表；scope 挂法正确（5 读 ＋ 1 受控写）；
// 含 intel:write 的工具只有 request_intel_analysis——统一实体面不提供任何
// 修改成熟度或验真状态的工具（AGENTS 硬规则 5：T4 只能由验证流水线写入）。
func TestMCPIntelToolsRegistered(t *testing.T) {
	byName := mcpRegistryByName(t)
	for _, name := range mcpIntelNames {
		h, ok := byName[name]
		if !ok {
			t.Fatalf("注册表缺少情报工具 %s", name)
		}
		if h.Run == nil || len(h.Tool.Description) < 40 {
			t.Fatalf("%s 缺少实现或描述过短（要面向外部 agent 写清用途）", name)
		}
	}
	readNames := []string{"search_intel", "get_intel", "list_intel_pocs", "list_intel_asset_matches", "get_intel_stats"}
	for _, name := range readNames {
		h := byName[name]
		if h.Tool.Annotations["readOnlyHint"] != true {
			t.Fatalf("%s 必须标注 readOnlyHint=true", name)
		}
		if len(h.Scopes) != 1 || h.Scopes[0] != ScopeIntelRead {
			t.Fatalf("%s 应只要求 intel:read，实际 %v", name, h.Scopes)
		}
	}
	h := byName["request_intel_analysis"]
	if h.Tool.Annotations["readOnlyHint"] == true {
		t.Fatal("request_intel_analysis 是写/受控工具，不得标 readOnlyHint=true")
	}
	if len(h.Scopes) != 2 || h.Scopes[0] != ScopeIntelWrite || h.Scopes[1] != ScopeLLMInvoke {
		t.Fatalf("request_intel_analysis 应同时要求 intel:write 与 llm:invoke，实际 %v", h.Scopes)
	}

	// 注册表断言（验收⑤）：Scopes 含 intel:write 的工具只有 request_intel_analysis。
	intelWriteTools := []string{}
	for _, reg := range NewMCPService().toolRegistry() {
		for _, sc := range reg.Scopes {
			if sc == ScopeIntelWrite {
				intelWriteTools = append(intelWriteTools, reg.Tool.Name)
			}
		}
	}
	if len(intelWriteTools) != 1 || intelWriteTools[0] != "request_intel_analysis" {
		t.Fatalf("含 intel:write 的工具应只有 request_intel_analysis，实际 %v", intelWriteTools)
	}
}

// 治理页（mcp_governance_service.go 不改即生效，验收④）：ToolMetas 与治理
// Overview 都要出现 intel 组；Write 标记与注解同口径（研判工具记写、读工具不记）。
func TestMCPIntelToolsInGovernanceMetas(t *testing.T) {
	s := NewMCPService()
	metas := s.ToolMetas()
	byName := map[string]MCPToolMeta{}
	for _, m := range metas {
		byName[m.Name] = m
	}
	for _, name := range mcpIntelNames {
		m, ok := byName[name]
		if !ok {
			t.Fatalf("ToolMetas 缺少情报工具 %s（治理页会看不到）", name)
		}
		if want := name == "request_intel_analysis"; m.Write != want {
			t.Fatalf("%s 的治理页 Write 标记应为 %v", name, want)
		}
	}
	// 治理 Overview 走同一条 ToolMetas 链，无 DB 时也应完整列出（nil 仓储语义为放行）。
	if _, ok := byName["search_intel"]; !ok {
		t.Fatal("ToolMetas 应含 search_intel")
	}
	got, _, err := NewMCPGovernanceService().Overview(context.Background())
	if err != nil {
		t.Fatalf("治理 Overview: %v", err)
	}
	govNames := map[string]bool{}
	for _, g := range got {
		govNames[g.Name] = true
	}
	for _, name := range mcpIntelNames {
		if !govNames[name] {
			t.Fatalf("治理页 Overview 缺少情报工具 %s", name)
		}
	}
}

// scope 目录：intel:read / intel:write 进白名单目录（Group=威胁情报），
// AllScopes 含两者；b1 的 chat 主体字面量桥接（chatScopeIntelRead）与常量同值——
// 漂移会让对话主体悄悄失去只读情报面。
func TestMCPIntelScopesInCatalog(t *testing.T) {
	if chatScopeIntelRead != ScopeIntelRead {
		t.Fatalf("mcp_dispatch.go 的桥接字面量 %q 与 ScopeIntelRead %q 不一致", chatScopeIntelRead, ScopeIntelRead)
	}
	catalog := map[string]ScopeInfo{}
	groups := map[string][]string{}
	for _, info := range ScopeCatalog {
		catalog[info.Name] = info
		groups[info.Group] = append(groups[info.Group], info.Name)
	}
	for _, sc := range []string{ScopeIntelRead, ScopeIntelWrite} {
		info, ok := catalog[sc]
		if !ok {
			t.Fatalf("ScopeCatalog 缺少 %s", sc)
		}
		if info.Group != "威胁情报" {
			t.Fatalf("%s 的分组应为「威胁情报」，实际 %q", sc, info.Group)
		}
	}
	if !hasScope(&repo.APIKey{Scopes: AllScopes()}, ScopeIntelRead) ||
		!hasScope(&repo.APIKey{Scopes: AllScopes()}, ScopeIntelWrite) {
		t.Fatal("AllScopes 应含 intel:read 与 intel:write")
	}
	// roleChatScopes 的 viewer 档必须含 intel:read（对话只读面＝平台 MCP 只读面）。
	if !hasScope(&repo.APIKey{Scopes: roleChatScopes("viewer")}, ScopeIntelRead) {
		t.Fatal("viewer 档对话主体应含 intel:read")
	}
	if hasScope(&repo.APIKey{Scopes: roleChatScopes("viewer")}, ScopeIntelWrite) {
		t.Fatal("viewer 档对话主体不应含 intel:write")
	}
}

// ─── tools/list 可见性（验收①：viewer 档看不到 request_intel_analysis） ─────

func mcpIntelListVisibleTools(t *testing.T, key *repo.APIKey) map[string]bool {
	t.Helper()
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list",
	}, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	raw, _ := json.Marshal(resp.Result.(map[string]any)["tools"])
	var tools []mcpTool
	if err := json.Unmarshal(raw, &tools); err != nil {
		t.Fatalf("解析 tools: %v", err)
	}
	out := map[string]bool{}
	for _, tool := range tools {
		out[tool.Name] = true
	}
	return out
}

func TestMCPIntelToolsListVisibility(t *testing.T) {
	admin := mcpIntelListVisibleTools(t, &repo.APIKey{ID: 1, Scopes: AllScopes()})
	for _, name := range mcpIntelNames {
		if !admin[name] {
			t.Fatalf("全权限 key 的 tools/list 应出现 %s", name)
		}
	}

	// viewer 档（roleChatScopes("viewer") 的 scope 集，即对话 viewer/user 档）：
	// 五个只读情报工具可见，request_intel_analysis 必须不可见。
	viewer := mcpIntelListVisibleTools(t, &repo.APIKey{ID: 2, Scopes: roleChatScopes("viewer")})
	for _, name := range mcpIntelNames {
		if name == "request_intel_analysis" {
			continue
		}
		if !viewer[name] {
			t.Fatalf("viewer 档应看到只读情报工具 %s", name)
		}
	}
	if viewer["request_intel_analysis"] {
		t.Fatal("viewer 档不应看到 request_intel_analysis（缺 intel:write / llm:invoke）")
	}

	// 只有 intel:write、没有 llm:invoke 的 key 同样不可见（Scopes 全满足语义）。
	writeOnly := mcpIntelListVisibleTools(t, &repo.APIKey{ID: 3, Scopes: []string{ScopeIntelRead, ScopeIntelWrite}})
	if writeOnly["request_intel_analysis"] {
		t.Fatal("缺 llm:invoke 的 key 不应看到 request_intel_analysis")
	}
	if !writeOnly["search_intel"] {
		t.Fatal("intel:read key 应看到 search_intel")
	}
}

// scope 拒绝专门用例：viewer 档经 Dispatch 直调受控工具被拒，拒绝发生在
// Run 之前（不触碰数据层、不落审计），文案指明缺失的权限点。
func TestMCPIntelAnalyzeScopeRejected(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	audit := &fakeAuditRepo{}
	stubAuditSink(t, audit)
	called := 0
	prev := mcpIntelAnalyzer
	mcpIntelAnalyzer = func(context.Context, string) (*IntelAnalysisResult, error) {
		called++
		return &IntelAnalysisResult{VPID: "VP-X"}, nil
	}
	t.Cleanup(func() { mcpIntelAnalyzer = prev })

	// viewer 档 chat 主体：缺 intel:write，拒绝且不进实现。
	viewer := newChatCaller("viewer", "alice", "u1", "c1")
	res := s.Dispatch(context.Background(), viewer, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError || !strings.Contains(res.Content[0].Text, ScopeIntelWrite) {
		t.Fatalf("viewer 档调 request_intel_analysis 应被 scope 拒绝并指明 %s，实际 %+v", ScopeIntelWrite, res)
	}
	// 只有 intel:write、缺 llm:invoke：同样拒绝。
	wOnly := Caller{Origin: CallerOriginChat, Key: &repo.APIKey{ID: 0, Scopes: []string{ScopeIntelRead, ScopeIntelWrite}}, UserID: "u1"}
	res = s.Dispatch(context.Background(), wOnly, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError || !strings.Contains(res.Content[0].Text, ScopeLLMInvoke) {
		t.Fatalf("缺 llm:invoke 应被拒绝并指明 %s，实际 %+v", ScopeLLMInvoke, res)
	}
	// 只有 llm:invoke、缺 intel:write：同样拒绝（外部分析型 key 常见形态）。
	lOnly := Caller{Origin: CallerOriginChat, Key: &repo.APIKey{ID: 0, Scopes: []string{ScopeIntelRead, ScopeLLMInvoke}}, UserID: "u1"}
	res = s.Dispatch(context.Background(), lOnly, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError || !strings.Contains(res.Content[0].Text, ScopeIntelWrite) {
		t.Fatalf("缺 intel:write 应被拒绝并指明 %s，实际 %+v", ScopeIntelWrite, res)
	}
	if called != 0 {
		t.Fatalf("scope 拒绝不得进入工具实现，实际调了 %d 次", called)
	}
	if len(audit.logs) != 0 {
		t.Fatalf("scope 拒绝不应落审计（拒绝发生在 Run/审计之前），实际 %v", audit.logs)
	}
}

// ─── 参数白名单与统一实体口径（验收②） ──────────────────────────────────────

// search_intel 的过滤器纯函数：白名单、分页上限、tier 翻译、mine 身份约束、
// EntitiesOnly 恒真。
func TestMCPIntelSearchFilter(t *testing.T) {
	t.Run("白名单拒绝", func(t *testing.T) {
		cases := []struct{ name, args, want string }{
			{"severity 中文档位", `{"severity":"高危"}`, "severity 只能是"},
			{"maturity 越界", `{"maturity":"T9"}`, "maturity 只能是"},
			{"sort 注入", `{"sort":"urgency; DROP TABLE vuln_intel"}`, "sort 只能是"},
			{"tier 未知", `{"tier":"kev"}`, "tier 只能是"},
			{"year 非四位", `{"year":"20x4"}`, "year 只能是四位年份"},
			{"page_size 超上限", `{"page_size":51}`, "page_size 最大 50"},
		}
		for _, c := range cases {
			var a mcpIntelSearchArgs
			if err := json.Unmarshal([]byte(c.args), &a); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			_, _, err := mcpIntelSearchFilter(a, "u1")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s 应拒绝并含 %q，实际 %v", c.name, c.want, err)
			}
		}
	})

	t.Run("分页归一与默认值", func(t *testing.T) {
		f, _, err := mcpIntelSearchFilter(mcpIntelSearchArgs{}, "u1")
		if err != nil {
			t.Fatalf("空参数应放行: %v", err)
		}
		if f.Page != 1 || f.PageSize != 10 {
			t.Fatalf("默认分页应为 1/10，实际 %d/%d", f.Page, f.PageSize)
		}
		f, _, err = mcpIntelSearchFilter(mcpIntelSearchArgs{Page: 0, PageSize: 50}, "u1")
		if err != nil || f.PageSize != 50 {
			t.Fatalf("page_size=50 应放行，实际 %v %d", err, f.PageSize)
		}
	})

	t.Run("统一实体口径恒开", func(t *testing.T) {
		for _, raw := range []string{`{}`, `{"q":"CVE-2026-1234"}`, `{"tier":"t4"}`, `{"mine":true}`} {
			var a mcpIntelSearchArgs
			_ = json.Unmarshal([]byte(raw), &a)
			f, _, err := mcpIntelSearchFilter(a, "u1")
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			if !f.EntitiesOnly {
				t.Fatalf("%s 的过滤器必须带 EntitiesOnly=true（被吸收的源记录不进工具面）", raw)
			}
		}
	})

	t.Run("tier 翻译与显式 maturity 优先", func(t *testing.T) {
		cases := []struct {
			tier             string
			maturity, minMat string
			hunting          bool
		}{
			{"t4", "T4", "", false},
			{"t2t4", "", "T2", false},
			{"t0", "T0", "", false},
			{"hunting", "", "", true},
			{"all", "", "", false},
		}
		for _, c := range cases {
			f, hunting, err := mcpIntelSearchFilter(mcpIntelSearchArgs{Tier: c.tier}, "u1")
			if err != nil {
				t.Fatalf("tier=%s: %v", c.tier, err)
			}
			if f.Maturity != c.maturity || f.MinMaturity != c.minMat || hunting != c.hunting {
				t.Fatalf("tier=%s 翻译错：got maturity=%q min=%q hunting=%v", c.tier, f.Maturity, f.MinMaturity, hunting)
			}
		}
		// 显式 maturity 覆盖 tier 翻译（与 HTTP 列表同口径）。
		f, hunting, _ := mcpIntelSearchFilter(mcpIntelSearchArgs{Tier: "t4", Maturity: "T1"}, "u1")
		if f.Maturity != "T1" || f.MinMaturity != "" || hunting {
			t.Fatalf("显式 maturity 应优先于 tier，实际 %+v hunting=%v", f, hunting)
		}
	})

	t.Run("mine 需要用户身份", func(t *testing.T) {
		if _, _, err := mcpIntelSearchFilter(mcpIntelSearchArgs{Mine: true}, ""); err == nil ||
			!strings.Contains(err.Error(), "用户身份") {
			t.Fatalf("mine=true 且无用户身份应明确报错，实际 %v", err)
		}
		f, _, err := mcpIntelSearchFilter(mcpIntelSearchArgs{Mine: true}, "user-a")
		if err != nil || f.MineOfUser != "user-a" {
			t.Fatalf("mine=true 应按当前用户过滤，实际 %v %+v", err, f)
		}
		// 换一个用户 → 过滤跟着换（身份只来自 ctx，参数里没有 user_id 可伪造）。
		f2, _, _ := mcpIntelSearchFilter(mcpIntelSearchArgs{Mine: true}, "user-b")
		if f2.MineOfUser != "user-b" || f2.MineOfUser == f.MineOfUser {
			t.Fatalf("不同用户的 mine 过滤应指向各自 user_id，实际 %q vs %q", f2.MineOfUser, f.MineOfUser)
		}
	})
}

// 工具入口的校验顺序：白名单拒绝发生在触碰数据层之前（无 DB 也能给出确定错误）；
// 合法参数在无 DB 时落到「数据层未初始化」——证明校验已放行。
// （若环境里恰好有默认仓储——带库门禁先跑了别的用例——则退化为只断言「非白名单错误」。）
func TestMCPIntelToolValidationBeforeDB(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	key := &repo.APIKey{ID: 1, Scopes: []string{ScopeIntelRead}}

	cases := []struct{ tool, args, want string }{
		{"search_intel", `{"severity":"严重"}`, "severity 只能是"},
		{"search_intel", `{"page_size":500}`, "page_size 最大 50"},
		{"search_intel", `{"mine":true}`, "用户身份"},
		{"get_intel", `{}`, "缺少 vp_id"},
		{"list_intel_pocs", `{}`, "缺少 vp_id"},
		{"list_intel_pocs", `{"vp_id":"VP-1","kind":"exe"}`, "kind 只能是"},
		{"list_intel_pocs", `{"vp_id":"VP-1","purpose":"build"}`, "purpose 只能是"},
		{"list_intel_pocs", `{"vp_id":"VP-1","audit_state":"ok"}`, "audit_state 只能是"},
		{"list_intel_pocs", `{"vp_id":"VP-1","page_size":99}`, "page_size 最大 50"},
	}
	for _, c := range cases {
		res := s.Dispatch(context.Background(), newAPIKeyCaller(key), c.tool, json.RawMessage(c.args))
		if !res.IsError || !strings.Contains(res.Content[0].Text, c.want) {
			t.Fatalf("%s(%s) 应拒绝并含 %q，实际 %+v", c.tool, c.args, c.want, res)
		}
	}

	// 合法参数：无 DB 时按「数据层未初始化」报错（校验已放行）；有 DB 时可能是
	// 查询结果或其它业务错误，但绝不出现白名单拒绝文案。身份经 ctx 注入
	//（list_intel_asset_matches 的用户维度分支需要）。
	valid := []struct{ tool, args string }{
		{"search_intel", `{"q":"test","severity":"high","tier":"t2t4","sort":"urgency"}`},
		{"get_intel", `{"vp_id":"VP-2026-000001"}`},
		{"list_intel_pocs", `{"vp_id":"VP-2026-000001","kind":"script","include_content":true}`},
		{"list_intel_asset_matches", `{"page_size":20}`},
		{"get_intel_stats", `{}`},
	}
	vctx := WithMCPUserID(context.Background(), "user-a")
	for _, c := range valid {
		res := s.Dispatch(vctx, newAPIKeyCaller(key), c.tool, json.RawMessage(c.args))
		if res == nil || res.Content == nil {
			t.Fatalf("%s 应返回结果", c.tool)
		}
		msg := res.Content[0].Text
		if !res.IsError {
			continue // 有真数据时成功也合法
		}
		for _, banned := range []string{"只能是", "page_size 最大"} {
			if strings.Contains(msg, banned) {
				t.Fatalf("%s(%s) 合法参数不应被白名单拒绝，实际 %q", c.tool, c.args, msg)
			}
		}
		if repo.Default() == nil && !strings.Contains(msg, "数据层未初始化") {
			t.Fatalf("无 DB 时 %s 应报数据层未初始化（校验放行），实际 %q", c.tool, msg)
		}
	}
}

// 命中记录是用户私有数据（AGENTS 硬规则 7）：身份只经 ctx 注入，工具 schema
// 不得暴露任何 user_id 形参；无身份时按用户维度的分支明确拒绝。
func TestMCPIntelMatchesUserIdentityFromContext(t *testing.T) {
	for _, h := range NewMCPService().intelTools() {
		props, _ := h.Tool.InputSchema["properties"].(map[string]any)
		for p := range props {
			if strings.Contains(strings.ToLower(p), "user_id") {
				t.Fatalf("%s 的 schema 暴露了 %s 参数（用户身份必须只来自 ctx）", h.Tool.Name, p)
			}
		}
	}

	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	key := &repo.APIKey{ID: 1, Scopes: []string{ScopeIntelRead}}

	// 无身份（外部 API key）：查「当前用户词库命中」明确拒绝。
	res := s.Dispatch(context.Background(), newAPIKeyCaller(key), "list_intel_asset_matches", json.RawMessage(`{}`))
	if !res.IsError || !strings.Contains(res.Content[0].Text, "用户身份") {
		t.Fatalf("无用户身份查词库命中应明确报错，实际 %+v", res)
	}
	// 有身份（对话主体注入 ctx）：校验放行（无 DB → 数据层错误）。
	ctx := WithMCPUserID(context.Background(), "user-a")
	res = s.Dispatch(ctx, newAPIKeyCaller(key), "list_intel_asset_matches", json.RawMessage(`{}`))
	if !res.IsError || strings.Contains(res.Content[0].Text, "用户身份") {
		t.Fatalf("ctx 注入身份后不应再报用户身份错误，实际 %+v", res)
	}
	// 传 vp_id 的分支不要求身份（个人命中＋系统级资产命中）。
	res = s.Dispatch(context.Background(), newAPIKeyCaller(key), "list_intel_asset_matches", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError || strings.Contains(res.Content[0].Text, "用户身份") {
		t.Fatalf("带 vp_id 查命中不需要用户身份，实际 %+v", res)
	}
}

// ─── PoC 正文：按文本截断，无执行入口（验收②④） ────────────────────────────

// 快照正文读取：>12KB 截断且不切断多字节字符；目录快照列清单；路径穿越拒绝；
// 文件缺失按业务态提示。全程只读文件，没有任何执行语义。
func TestMCPIntelSnapshotContent(t *testing.T) {
	tmp := t.TempDir()
	prevWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prevWd) }) // 顺序执行阶段内恢复现场（并行用例在其后恢复调度）

	root, err := filepath.Abs(mcpIntelArchiveRoot)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	dir := filepath.Join(root, "snap1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// 正文：12KB 边界横跨一个三字节汉字，截断必须落在字符边界上。
	branch := strings.Repeat("好", (mcpIntelContentMaxBytes-2)/3) + "ABCDEF" + strings.Repeat("尾", 100)
	if err := os.WriteFile(filepath.Join(dir, "poc.yaml"), []byte(branch), 0o644); err != nil {
		t.Fatalf("写夹具失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("step1"), 0o644); err != nil {
		t.Fatalf("写夹具失败: %v", err)
	}
	snap := &repo.IntelPocSnapshotRow{StoragePath: mcpIntelArchiveRoot + "/snap1", PocID: 7}

	// 目录快照省略 path → 文件清单。
	_, _, files, err := intelSnapshotContent(mcpIntelArchiveRoot, snap, "")
	if err != nil {
		t.Fatalf("目录清单: %v", err)
	}
	if len(files) != 2 || !slices.Contains(files, "poc.yaml") {
		t.Fatalf("目录快照应列文件清单，实际 %v", files)
	}

	// 单文件：截断到 12KB 且不切断 UTF-8 字符。
	text, truncated, _, err := intelSnapshotContent(mcpIntelArchiveRoot, snap, "poc.yaml")
	if err != nil {
		t.Fatalf("读正文: %v", err)
	}
	if !truncated {
		t.Fatalf(">12KB 的正文应标记截断")
	}
	if len(text) > mcpIntelContentMaxBytes {
		t.Fatalf("正文应截到 %d 字节内，实际 %d", mcpIntelContentMaxBytes, len(text))
	}
	if !strings.HasPrefix(branch, text) {
		t.Fatal("截断正文应是原文前缀（按文本处理，不改写内容）")
	}
	for _, r := range text {
		if r == 0xFFFD {
			t.Fatal("截断不得产生残缺字符（UTF-8 边界）")
		}
	}

	// 小文件原样通过。
	text, truncated, _, err = intelSnapshotContent(mcpIntelArchiveRoot, snap, "readme.txt")
	if err != nil || truncated || text != "step1" {
		t.Fatalf("小文件应原样返回，实际 %q truncated=%v err=%v", text, truncated, err)
	}

	// 路径穿越拒绝（硬规则 2）。
	if _, _, _, err := intelSnapshotContent(mcpIntelArchiveRoot, snap, "../outside.yaml"); err == nil ||
		!strings.Contains(err.Error(), "path 不合法") {
		t.Fatalf("越出快照目录的 path 应拒绝，实际 %v", err)
	}
	// 越出归档根目录的 storage_path 在解析时拒绝。
	bad := &repo.IntelPocSnapshotRow{StoragePath: "/etc/passwd"}
	if _, _, _, err := intelSnapshotContent(mcpIntelArchiveRoot, bad, ""); err == nil ||
		!strings.Contains(err.Error(), "路径不合法") {
		t.Fatalf("绝对路径快照应拒绝，实际 %v", err)
	}
	// 文件缺失按业务态提示。
	gone := &repo.IntelPocSnapshotRow{StoragePath: mcpIntelArchiveRoot + "/nope.yaml"}
	_, _, _, err = intelSnapshotContent(mcpIntelArchiveRoot, gone, "")
	if err == nil || !strings.Contains(err.Error(), "缺失") {
		t.Fatalf("缺失快照应报业务态提示，实际 %v", err)
	}
}

// 注册表口径的「无执行入口」：情报工具组里只有五个只读工具（PoC 内容只经文本
// 返回）；情报域没有任何以「执行」为语义的工具名。扫描域的即时执行工具
// （如 execute_run）不属情报面，不受此断言约束。
func TestMCPIntelNoPoCExecutionEntry(t *testing.T) {
	for _, h := range NewMCPService().intelTools() {
		name := strings.ToLower(h.Tool.Name)
		if h.Tool.Name == "request_intel_analysis" {
			continue // 受控写工具：双 scope ＋ 双闸管控（另见验收③用例）
		}
		if h.Tool.Annotations["readOnlyHint"] != true {
			t.Fatalf("%s 必须是只读工具", h.Tool.Name)
		}
		if strings.Contains(name, "exec") || strings.Contains(name, "run_") || strings.Contains(name, "_run") {
			t.Fatalf("情报域不应存在执行类工具名 %s", h.Tool.Name)
		}
	}
}

// ─── request_intel_analysis：默认关的研判总闸（验收③） ──────────────────────

// 服务默认开关（service/intel_module_settings.go:40）：intel.analysis.enabled
// 缺键即 false——这是「危险能力默认关」的静态事实。
func TestMCPIntelAnalysisSettingDefaultsOff(t *testing.T) {
	settings := IntelModuleSettings(map[string]string{})
	if settings["analysis"] != "false" {
		t.Fatalf("intel.analysis.enabled 缺键时应为 false，实际 %q", settings["analysis"])
	}
}

// 研判总闸关（enabled=false）时经真实 IntelReportService.Analyze 的闸门返回
// 含「未开启」的中文业务错误——只替换设置来源（loadSettings 接缝），
// 闸门本体走生产代码。
func TestMCPIntelAnalyzeDisabledBusinessError(t *testing.T) {
	svc := NewIntelAnalysisService()
	svc.loadSettings = func(context.Context) (map[string]string, error) {
		// 与缺键时 IntelModuleSettings 补默认完全一致的开关态：关。
		return map[string]string{"intel.analysis.enabled": "false"}, nil
	}
	prev := mcpIntelAnalyzer
	mcpIntelAnalyzer = svc.Analyze
	t.Cleanup(func() { mcpIntelAnalyzer = prev })

	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	admin := newChatCaller("admin", "alice", "u1", "c1") // AllScopes：双 scope 都有
	res := s.Dispatch(context.Background(), admin, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError {
		t.Fatalf("总闸关闭应返回业务错误，实际 %+v", res)
	}
	msg := res.Content[0].Text
	if !strings.Contains(msg, "未开启") {
		t.Fatalf("错误应含「未开启」，实际 %q", msg)
	}
	if !strings.Contains(msg, "intel.analysis.enabled") {
		t.Fatalf("错误应指明设置键 intel.analysis.enabled，实际 %q", msg)
	}
}

// 设置读取失败不冒充「未开启」（证据先于结论）：接线错误原样透传。
func TestMCPIntelAnalyzeSettingsReadError(t *testing.T) {
	svc := NewIntelAnalysisService()
	svc.loadSettings = func(context.Context) (map[string]string, error) {
		return nil, errors.New("数据库未就绪")
	}
	prev := mcpIntelAnalyzer
	mcpIntelAnalyzer = svc.Analyze
	t.Cleanup(func() { mcpIntelAnalyzer = prev })

	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	res := s.Dispatch(context.Background(), newChatCaller("admin", "a", "u", "c"),
		"request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if !res.IsError || strings.Contains(res.Content[0].Text, "未开启") {
		t.Fatalf("设置读取失败应原样透传而不是报未开启，实际 %+v", res)
	}
}

// 成功路径：结果带 AI 标识与用途另账说明；超长报告按文本截断到 12KB。
func TestMCPIntelAnalyzeSuccessShape(t *testing.T) {
	prev := mcpIntelAnalyzer
	mcpIntelAnalyzer = func(_ context.Context, vpID string) (*IntelAnalysisResult, error) {
		return &IntelAnalysisResult{
			VPID:         vpID,
			ReportMD:     strings.Repeat("研判", mcpIntelContentMaxBytes/2+50), // >12KB
			QualityScore: 88,
			PoisonRisk:   10,
			SummaryZh:    "一句话摘要",
			Usage:        repo.LLMUsageSummary{Calls: 1, PromptTokens: 100, CompletionTokens: 200, CostUSD: 0.01},
		}, nil
	}
	t.Cleanup(func() { mcpIntelAnalyzer = prev })

	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	admin := newChatCaller("admin", "alice", "u1", "c1")
	res := s.Dispatch(context.Background(), admin, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-2026-000001"}`))
	if res.IsError {
		t.Fatalf("成功路径不应报错，实际 %+v", res)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("结果应为 JSON: %v", err)
	}
	if out["ai_generated"] != true {
		t.Fatal("结果必须带 ai_generated=true（AI 标识，AGENTS 硬规则 5）")
	}
	report, _ := out["report_md"].(string)
	if len(report) > mcpIntelContentMaxBytes {
		t.Fatalf("report_md 应截到 %d 字节内，实际 %d", mcpIntelContentMaxBytes, len(report))
	}
	if out["truncated"] != true {
		t.Fatal("超长报告应标记 truncated=true")
	}
	note, _ := out["quota_note"].(string)
	if !strings.Contains(note, "intel_report") {
		t.Fatalf("返回体应附用量口径说明（另账 intel_report），实际 %q", note)
	}
	if out["quality_score"] != float64(88) || out["poison_risk"] != float64(10) {
		t.Fatalf("质量分/投毒风险应透传，实际 %v/%v", out["quality_score"], out["poison_risk"])
	}
}

// 实体不存在 / 未归并：发生在研判之前，不消耗模型调用（解析在接缝默认实现内）。
func TestMCPIntelAnalyzeEntityGates(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	admin := newChatCaller("admin", "a", "u", "c")

	// 缺 vp_id：工具入口参数校验，发生在触碰数据层之前。
	if res := s.Dispatch(context.Background(), admin, "request_intel_analysis", json.RawMessage(`{}`)); !res.IsError ||
		!strings.Contains(res.Content[0].Text, "缺少 vp_id") {
		t.Fatalf("缺 vp_id 应拒绝，实际 %+v", res)
	}

	// 接缝默认实现（未注入任何桩）：无 DB 时在实体解析处报数据层错误——
	// 证明解析先于研判；有 DB 时该分支替换为「实体不存在 / 未归并」业务错误
	//（带库用例 TestMCPIntelSearchEntitiesOnlyPG 尾部核对）。
	if repo.Default() == nil {
		if res := s.Dispatch(context.Background(), admin, "request_intel_analysis", json.RawMessage(`{"vp_id":"VP-X"}`)); !res.IsError ||
			!strings.Contains(res.Content[0].Text, "数据层未初始化") {
			t.Fatalf("无 DB 时实体解析应报数据层错误，实际 %+v", res)
		}
	}

	// 解析失败绝不放行研判：给接缝注入一个「一调就执行」的桩，
	// 若实体解析被跳过（直接研判），桩会被调用。
	called := 0
	prev := mcpIntelAnalyzer
	mcpIntelAnalyzer = func(_ context.Context, ref string) (*IntelAnalysisResult, error) {
		called++
		return &IntelAnalysisResult{VPID: ref}, nil
	}
	t.Cleanup(func() { mcpIntelAnalyzer = prev })
	_ = s.Dispatch(context.Background(), admin, "request_intel_analysis", json.RawMessage(`{}`))
	if called != 0 {
		t.Fatal("缺 vp_id 不应进入研判")
	}
}

// ─── 带库用例（缺 ZRE_PG_PASSWORD 跳过，AGENTS §6.4） ────────────────────────

// 统一实体口径的带库回归：夹具造「一个统一实体 ＋ 一条被吸收的源记录」，
// search_intel 只能看到实体；get_intel 按 vp_id 与源 unique_key 都能取到同一实体
// 且别名表齐全；默认设置下 request_intel_analysis 返回「未开启」业务错误。
// 全程自建自清，不碰共享库里的真实实体。
func TestMCPIntelSearchEntitiesOnlyPG(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 开关夹具：把研判总闸显式置回 false（无论共享库当前值是什么），结束还原。
	const analysisKey = "intel.analysis.enabled"
	before, err := r.Intels().GetSettings(ctx)
	if err != nil {
		t.Fatalf("读设置失败: %v", err)
	}
	prevVal, hadPrev := before[analysisKey]
	if err := r.Intels().SetSetting(ctx, analysisKey, "false"); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		if hadPrev {
			_ = r.Intels().SetSetting(cctx, analysisKey, prevVal)
			return
		}
		_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_settings WHERE key = $1`, analysisKey)
	})

	// ---- 夹具：统一实体（vp_id 非空）＋ 被吸收形态的源记录（vp_id 空）。
	// 上次异常退出留下的同段陈旧夹具先清一遍（按 unique_key 段 ＋ 一小时阈值选出，
	// 与 intel_hunt_pg_test.go 同款；刚建的夹具绝不能在这里删）。
	stale, err := r.Pool().Query(ctx, `SELECT id FROM vuln_intel
		WHERE (unique_key LIKE 'cve:CVE-2099-9%' OR unique_key LIKE 'mcpinteltag:%')
		AND created_at < now() - interval '1 hour'`)
	if err != nil {
		t.Fatalf("查陈旧夹具失败: %v", err)
	}
	var staleIDs []int64
	for stale.Next() {
		var id int64
		if err := stale.Scan(&id); err != nil {
			t.Fatalf("读陈旧夹具失败: %v", err)
		}
		staleIDs = append(staleIDs, id)
	}
	stale.Close()
	purgeIntelRows(ctx, r, staleIDs)

	tag := time.Now().UnixNano() % 1000000
	keyword := fmt.Sprintf("zz mcp 情报夹具 %d", tag)
	cve := fmt.Sprintf("CVE-2099-9%06d", tag*10)
	merge := NewIntelMergeService()
	entity, err := merge.EnsureCVEEntity(ctx, cve, EntitySeed{
		Title: keyword + " 实体", Severity: "critical", Source: "sentinel", SourceName: "代码审计哨兵",
	})
	if err != nil {
		t.Fatalf("建实体夹具失败: %v", err)
	}
	if entity.VPID == "" {
		t.Fatalf("夹具实体应有 vp_id，实际 %+v", entity)
	}
	absorbedKey := fmt.Sprintf("mcpinteltag:%d", tag)
	if _, err := r.Intels().UpsertIntel(ctx, repo.IntelUpsert{
		UniqueKey: absorbedKey, Title: keyword + " 源记录", Severity: "medium",
		Source: "mcp-test", SourceName: "mcp-test",
	}); err != nil {
		t.Fatalf("建源记录夹具失败: %v", err)
	}
	absorbed, err := r.Intels().GetByUniqueKey(ctx, absorbedKey)
	if err != nil {
		t.Fatalf("读源记录夹具失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		purgeIntelRows(cctx, r, []int64{entity.ID, absorbed.ID})
	})

	// ---- 工具调用（真实注册表、真实仓储）。
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	stubAuditSink(t, &fakeAuditRepo{})
	key := &repo.APIKey{ID: 1, Scopes: []string{ScopeIntelRead}}
	call := func(tool, args string) map[string]any {
		t.Helper()
		res := s.Dispatch(ctx, newAPIKeyCaller(key), tool, json.RawMessage(args))
		if res.IsError {
			t.Fatalf("%s(%s) 不应报错: %s", tool, args, res.Content[0].Text)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatalf("%s 结果应为 JSON: %v", tool, err)
		}
		return out
	}

	// search：EntitiesOnly——源记录（vp_id 空）绝不出现，实体出现且 total=1。
	out := call("search_intel", fmt.Sprintf(`{"q":%q}`, keyword))
	items, _ := out["items"].([]any)
	if out["total"] != float64(1) || len(items) != 1 {
		t.Fatalf("统一实体口径：应只返回 1 个实体，实际 total=%v items=%d", out["total"], len(items))
	}
	first, _ := items[0].(map[string]any)
	if first["vp_id"] != entity.VPID {
		t.Fatalf("返回的实体 vp_id 不符，实际 %v", first["vp_id"])
	}
	if first["unique_key"] == absorbedKey {
		t.Fatal("被吸收的源记录不应出现在统一实体列表")
	}
	if first["severity"] != "critical" {
		t.Fatalf("severity 投影不符，实际 %v", first["severity"])
	}

	// search mine=true：该用户没有任何命中 → 空列表（命中过滤按用户身份生效；
	// 身份经 WithMCPUserID 注入——无身份的外部 key 路径会明确报错，离线用例已锁）。
	mineRes := s.Dispatch(WithMCPUserID(ctx, "mcp-intel-pg-user"), newAPIKeyCaller(key), "search_intel",
		json.RawMessage(fmt.Sprintf(`{"q":%q,"mine":true}`, keyword)))
	if mineRes.IsError {
		t.Fatalf("带身份的 mine 检索不应报错: %s", mineRes.Content[0].Text)
	}
	var mineOut map[string]any
	if err := json.Unmarshal([]byte(mineRes.Content[0].Text), &mineOut); err != nil {
		t.Fatalf("mine 结果应为 JSON: %v", err)
	}
	if mineOut["total"] != float64(0) {
		t.Fatalf("无命中用户的 mine 检索应为空，实际 total=%v", mineOut["total"])
	}

	// get_intel：vp_id 与源 unique_key 都能取到，别名含 CVE。
	byVP := call("get_intel", fmt.Sprintf(`{"vp_id":%q}`, entity.VPID))
	byKey := call("get_intel", fmt.Sprintf(`{"vp_id":%q}`, entity.UniqueKey))
	entVP, _ := byVP["entity"].(map[string]any)
	entKey, _ := byKey["entity"].(map[string]any)
	if entVP["vp_id"] != entity.VPID || entKey["vp_id"] != entity.VPID {
		t.Fatalf("get_intel 两种引用应取到同一实体，实际 %v / %v", entVP["vp_id"], entKey["vp_id"])
	}
	aliases, _ := byVP["aliases"].([]any)
	sawCVE := false
	for _, a := range aliases {
		am, _ := a.(map[string]any)
		if am["id_type"] == "cve" && am["id_value"] == cve {
			sawCVE = true
		}
	}
	if !sawCVE {
		t.Fatalf("别名表应含 CVE 编号 %s，实际 %v", cve, aliases)
	}

	// 源记录（vp_id 空）按统一实体口径拒绝详情。
	res := s.Dispatch(ctx, newAPIKeyCaller(key), "get_intel", json.RawMessage(fmt.Sprintf(`{"vp_id":%q}`, absorbedKey)))
	if !res.IsError || !strings.Contains(res.Content[0].Text, "尚未归并") {
		t.Fatalf("未归并源记录应明确拒绝，实际 %+v", res)
	}

	// list_intel_pocs：实体暂无载体 → 空列表但形状完整。
	out = call("list_intel_pocs", fmt.Sprintf(`{"vp_id":%q}`, entity.VPID))
	if out["total"] != float64(0) {
		t.Fatalf("新实体应无载体，实际 total=%v", out["total"])
	}

	// 命中记录：带 vp_id 的分支可查（无命中 → 空）。
	out = call("list_intel_asset_matches", fmt.Sprintf(`{"vp_id":%q}`, entity.VPID))
	if _, ok := out["status"].(map[string]any); !ok {
		t.Fatalf("命中查询应附 status 状态卡，实际 %v", out)
	}

	// 态势：字段齐全且总数至少包含夹具实体。
	out = call("get_intel_stats", `{}`)
	if t2, _ := out["total"].(float64); t2 < 1 {
		t.Fatalf("态势 total 应 ≥1，实际 %v", out["total"])
	}
	if _, ok := out["maturity_dist"].(map[string]any); !ok {
		t.Fatalf("态势应含 maturity_dist，实际 %v", out)
	}

	// request_intel_analysis：不存在的引用先于总闸被挡（实体解析在研判之前，
	// 不消耗模型调用）。
	wKey := &repo.APIKey{ID: 2, Scopes: []string{ScopeIntelRead, ScopeIntelWrite, ScopeLLMInvoke}}
	res = s.Dispatch(ctx, newAPIKeyCaller(wKey), "request_intel_analysis",
		json.RawMessage(`{"vp_id":"VP-2099-999999"}`))
	if !res.IsError || !strings.Contains(res.Content[0].Text, "情报实体不存在") {
		t.Fatalf("不存在的引用应先被实体解析挡住，实际 %+v", res)
	}
	// 总闸显式 false → 含「未开启」的中文业务错误（真实 Analyze 闸门，非桩）。
	res = s.Dispatch(ctx, newAPIKeyCaller(wKey), "request_intel_analysis",
		json.RawMessage(fmt.Sprintf(`{"vp_id":%q}`, entity.VPID)))
	if !res.IsError || !strings.Contains(res.Content[0].Text, "未开启") {
		t.Fatalf("研判总闸关闭应返回含「未开启」的业务错误，实际 %+v", res)
	}
}
