package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// P5 聚合工具（鸟瞰 / 多维检索 / 企业画像 / 资产组 / 策略）的注册面与边界：
// 工具名与 ARL-Next 同名、全部只读、只挂读 scope；范围参数的密钥边界在触碰数据层之前收口。
// 这些断言都不依赖数据库（无 DB 时 repo.Default() 为 nil）。

func mcpCall(t *testing.T, key *repo.APIKey, name string, args map[string]any) *mcpToolResult {
	t.Helper()
	s := NewMCPService()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
	}, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	res, ok := resp.Result.(*mcpToolResult)
	if !ok {
		t.Fatalf("tools/call 应返回 mcpToolResult，实际 %T", resp.Result)
	}
	return res
}

func mcpRegistryByName(t *testing.T) map[string]mcpToolHandler {
	t.Helper()
	reg := NewMCPService().toolRegistry()
	out := make(map[string]mcpToolHandler, len(reg))
	for _, h := range reg {
		out[h.Tool.Name] = h
	}
	return out
}

// writeScopeSet 是全部写/执行类权限点；聚合工具一个都不许声明。
var writeScopeSet = map[string]bool{
	ScopeAssetsWrite: true, ScopeProjectsWrite: true, ScopeGovernanceWrite: true,
	ScopeTasksWrite: true, ScopeScansRun: true, ScopeVulnsWrite: true, ScopePOCsWrite: true,
	ScopeEnterpriseWrite: true, ScopeSentinelWrite: true, ScopeLLMInvoke: true,
}

func TestMCPAggregateToolsRegisteredReadOnly(t *testing.T) {
	byName := mcpRegistryByName(t)
	// 工具名与 ARL-Next mcp-server/server.py 同名（契约 §6 P5）。
	for _, name := range []string{
		"get_attack_surface_summary", "search_assets", "get_enterprise_profile",
		"list_asset_groups", "list_policies",
	} {
		h, ok := byName[name]
		if !ok {
			t.Fatalf("注册表缺少聚合工具 %s", name)
		}
		if h.Tool.Annotations["readOnlyHint"] != true {
			t.Fatalf("%s 必须标注 readOnlyHint=true", name)
		}
		if h.Run == nil || len(h.Tool.Description) < 40 {
			t.Fatalf("%s 缺少实现或描述过短（要面向外部 agent 写清用途）", name)
		}
		if len(h.Scopes) == 0 && len(h.AnyScopes) == 0 {
			t.Fatalf("%s 没有声明 scope", name)
		}
		for _, sc := range append(append([]string{}, h.Scopes...), h.AnyScopes...) {
			if writeScopeSet[sc] {
				t.Fatalf("%s 是只读工具，不应声明写权限 %s", name, sc)
			}
		}
	}

	// 治理面元数据同样纳入（总闸按工具名启停、治理页按 Write 分组），五个都是读工具。
	metas := NewMCPService().ToolMetas()
	seen := map[string]bool{}
	for _, m := range metas {
		switch m.Name {
		case "get_attack_surface_summary", "search_assets", "get_enterprise_profile", "list_asset_groups", "list_policies":
			seen[m.Name] = true
			if m.Write {
				t.Fatalf("%s 在治理面应归为读工具", m.Name)
			}
		}
	}
	if len(seen) != 5 {
		t.Fatalf("治理面元数据应覆盖 5 个聚合工具，实际 %v", seen)
	}

	// search_assets 与 list_assets 是同一实现的多维检索入口：参数 schema 完全一致。
	la, sa := byName["list_assets"], byName["search_assets"]
	if got, want := jsonText(t, la.Tool.InputSchema), jsonText(t, sa.Tool.InputSchema); got != want {
		t.Fatalf("list_assets 与 search_assets 的入参 schema 应一致\nlist_assets: %s\nsearch_assets: %s", got, want)
	}
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestMCPAssetSearchKindEnum(t *testing.T) {
	byName := mcpRegistryByName(t)
	for _, name := range []string{"list_assets", "search_assets"} {
		props, _ := byName[name].Tool.InputSchema["properties"].(map[string]any)
		kind, _ := props["kind"].(map[string]any)
		enum, _ := kind["enum"].([]string)
		want := []string{"site", "domain", "ip", "record", "service", "cert", "fileleak", "cip", "statfinger", "wih"}
		if strings.Join(enum, ",") != strings.Join(want, ",") {
			t.Fatalf("%s kind 枚举 = %v，期望 %v（既有四档在前、顺序不变）", name, enum, want)
		}
		if kind["default"] != "site" {
			t.Fatalf("%s kind 默认值应保持 site", name)
		}
		// 既有参数一个不少（兼容旧调用方）。
		for _, p := range []string{"project_id", "q", "catalog", "view", "site_group", "sort", "page", "page_size"} {
			if _, ok := props[p]; !ok {
				t.Fatalf("%s 缺少既有参数 %s", name, p)
			}
		}
	}
	if _, ok := assetDimensionKinds["site"]; ok {
		t.Fatal("site 不应被划入维度 kind（既有四档必须走原路径）")
	}
}

func TestMCPSurfaceScopeResolution(t *testing.T) {
	bound := int64(7)
	other := int64(8)
	group := int64(3)
	global := &repo.APIKey{ID: 1, Scopes: AllScopes()}
	boundKey := &repo.APIKey{ID: 2, ProjectID: &bound, Scopes: AllScopes()}

	// project 档：绑定 key 缺省落到自己的项目；显式只能是自己。
	if sc, tier, err := parseSurfaceScope(boundKey, mcpSurfaceArgs{}); err != nil || tier != "project" || sc.ProjectID != 7 {
		t.Fatalf("绑定 key 默认档应落到资产组 7，实际 %+v/%s/%v", sc, tier, err)
	}
	if _, _, err := parseSurfaceScope(boundKey, mcpSurfaceArgs{ProjectID: &other}); err == nil {
		t.Fatal("绑定 key 不能查其它资产组")
	}
	// 未绑定 key：project 档必须显式 project_id（不把缺省放大成全库）。
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{}); err == nil || !strings.Contains(err.Error(), "project_id") {
		t.Fatalf("全资产组 key 在 project 档缺 project_id 应报错，实际 %v", err)
	}
	if sc, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ProjectID: &other}); err != nil || sc.ProjectID != 8 || sc.All || sc.GroupTier {
		t.Fatalf("全资产组 key 显式资产组应放行，实际 %+v/%v", sc, err)
	}
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ProjectID: &other, GroupID: &group}); err == nil {
		t.Fatal("project 档不应接受 group_id")
	}

	// all 档：仅「全部项目」的 key（P2 全库档在 MCP 侧的对应物）。
	if sc, tier, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "all"}); err != nil || tier != "all" || !sc.All {
		t.Fatalf("全资产组 key 的 all 档应放行，实际 %+v/%s/%v", sc, tier, err)
	}
	if _, _, err := parseSurfaceScope(boundKey, mcpSurfaceArgs{ScopeTier: "all"}); err == nil || !strings.Contains(err.Error(), "全部资产组") {
		t.Fatalf("绑定 key 的 all 档应拒绝，实际 %v", err)
	}
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "all", ProjectID: &other}); err == nil {
		t.Fatal("all 档与 project_id 互斥")
	}

	// group 档：仅「全部项目」的 key，且必须带 group_id。
	if sc, tier, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "group", GroupID: &group}); err != nil ||
		tier != "group" || !sc.GroupTier || sc.GroupID != 3 || sc.All {
		t.Fatalf("全资产组 key 的 group 档应放行，实际 %+v/%s/%v", sc, tier, err)
	}
	if _, _, err := parseSurfaceScope(boundKey, mcpSurfaceArgs{ScopeTier: "group", GroupID: &group}); err == nil || !strings.Contains(err.Error(), "全部资产组") {
		t.Fatalf("绑定 key 的 group 档应拒绝，实际 %v", err)
	}
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "group"}); err == nil || !strings.Contains(err.Error(), "group_id") {
		t.Fatalf("group 档缺 group_id 应报错，实际 %v", err)
	}
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "group", GroupID: &group, ProjectID: &other}); err == nil {
		t.Fatal("group 档与 project_id 互斥")
	}

	// 非法档位与非法 ID。
	for _, tier := range []string{"managed", "mine", "everything"} {
		if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: tier}); err == nil {
			t.Fatalf("scope_tier=%s 应被拒绝", tier)
		}
	}
	zero := int64(0)
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ProjectID: &zero}); err == nil {
		t.Fatal("project_id=0 应被拒绝")
	}
	if _, _, err := parseSurfaceScope(global, mcpSurfaceArgs{ScopeTier: "group", GroupID: &zero}); err == nil {
		t.Fatal("group_id=0 应被拒绝")
	}
}

// 读权限点与 HTTP 同口径，不用「任一」外扩：assets:read 是未指定 scope 时的默认回落，
// 任何读工具把它放进「任一」都等于对全部 key 开放。
func TestMCPAggregateScopeEnforcement(t *testing.T) {
	denied := func(key *repo.APIKey, name string, args map[string]any, want string) {
		t.Helper()
		if res := mcpCall(t, key, name, args); !res.IsError || !strings.Contains(res.Content[0].Text, want) {
			t.Fatalf("%s 对 scopes=%v 应报含 %q 的权限错误，实际 %+v", name, key.Scopes, want, res)
		}
	}
	passed := func(key *repo.APIKey, name string, args map[string]any) {
		t.Helper()
		if res := mcpCall(t, key, name, args); res.IsError && strings.Contains(res.Content[0].Text, "权限") {
			t.Fatalf("%s 对 scopes=%v 不应报权限错误: %+v", name, key.Scopes, res)
		}
	}

	// 缺读权限：在进入实现之前就被注册表的 scope 校验拒绝。
	ro := &repo.APIKey{ID: 3, Scopes: []string{ScopeEnterpriseRead}}
	for _, name := range []string{"get_attack_surface_summary", "search_assets"} {
		denied(ro, name, map[string]any{}, "缺少 assets:read 权限")
	}
	denied(ro, "list_asset_groups", map[string]any{}, "缺少以下任一权限")
	// 企业画像只认 enterprise:read（与 enterprise_search 同口径）：持有它的 key 放行到参数校验
	// （两个参数都没给 → 参数错误，而不是权限错误）。
	if res := mcpCall(t, ro, "get_enterprise_profile", map[string]any{"project_id": 1}); !res.IsError || !strings.Contains(res.Content[0].Text, "keyword") {
		t.Fatalf("get_enterprise_profile 参数校验文案不对: %+v", res)
	}
	// 只持 assets:read（默认回落）或 projects:read 的 key 读不到企业实体 / ICP 备案 / 数字资产。
	for _, sc := range []string{ScopeAssetsRead, ScopeProjectsRead} {
		denied(&repo.APIKey{ID: 4, Scopes: []string{sc}}, "get_enterprise_profile",
			map[string]any{"project_id": 1, "keyword": "腾讯"}, "缺少 enterprise:read 权限")
	}

	// 鸟瞰只认 assets:read：projects:read（「项目采集状态等扩展信息」）不单独放行资产维度聚合。
	denied(&repo.APIKey{ID: 5, Scopes: []string{ScopeProjectsRead}}, "get_attack_surface_summary",
		map[string]any{"project_id": 1}, "缺少 assets:read 权限")
	// list_asset_groups 仍是「任一」：projects:read 单独可见资产组与集团。
	passed(&repo.APIKey{ID: 6, Scopes: []string{ScopeProjectsRead}}, "list_asset_groups", map[string]any{})

	// 策略＝任务模板，与 HTTP /tasks/templates 同口径只认 tasks:read；资产 / 项目的读权限拿不到。
	for _, sc := range []string{ScopeAssetsRead, ScopeProjectsRead} {
		denied(&repo.APIKey{ID: 7, Scopes: []string{sc}}, "list_policies", map[string]any{}, "缺少 tasks:read 权限")
	}
	passed(&repo.APIKey{ID: 8, Scopes: []string{ScopeTasksRead}}, "list_policies", map[string]any{})

	// tools/list 与 tools/call 同一把尺：只持 assets:read 的 key 看不到企业画像与策略。
	s := NewMCPService()
	seen := map[string]bool{}
	for _, h := range s.toolRegistry() {
		if s.toolVisibleTo(context.Background(), &repo.APIKey{ID: 9, Scopes: []string{ScopeAssetsRead}}, h) {
			seen[h.Tool.Name] = true
		}
	}
	for name, want := range map[string]bool{
		"get_attack_surface_summary": true, "search_assets": true, "list_asset_groups": true,
		"get_enterprise_profile": false, "list_policies": false,
	} {
		if seen[name] != want {
			t.Errorf("assets:read 的 key 在 tools/list 看到 %s = %v，应为 %v", name, seen[name], want)
		}
	}
}

func TestMCPAttackSurfaceSummaryGatesBeforeDB(t *testing.T) {
	global := &repo.APIKey{ID: 1, Scopes: AllScopes()}
	bound := int64(7)
	boundKey := &repo.APIKey{ID: 2, ProjectID: &bound, Scopes: AllScopes()}

	// 范围/参数错误先于数据层：无 DB 时这些调用也应得到各自的明确文案。
	cases := []struct {
		key  *repo.APIKey
		args map[string]any
		want string
	}{
		{global, map[string]any{}, "project_id"},
		{global, map[string]any{"scope_tier": "all", "project_id": 3}, "互斥"},
		{global, map[string]any{"scope_tier": "group"}, "group_id"},
		{global, map[string]any{"scope_tier": "managed"}, "scope_tier"},
		{boundKey, map[string]any{"scope_tier": "all"}, "全部资产组"},
		{boundKey, map[string]any{"scope_tier": "group", "group_id": 3}, "全部资产组"},
	}
	for _, c := range cases {
		res := mcpCall(t, c.key, "get_attack_surface_summary", c.args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, c.want) {
			t.Fatalf("args=%v 应报含 %q 的错误，实际 %+v", c.args, c.want, res)
		}
	}
	// 参数合法、越过了范围校验：无 DB 时落在数据层未初始化（证明边界判定在数据访问之前完成）。
	res := mcpCall(t, boundKey, "get_attack_surface_summary", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("绑定 key 默认档应走到数据层，实际 %+v", res)
	}
	res = mcpCall(t, global, "get_attack_surface_summary", map[string]any{"scope_tier": "all"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("全资产组 key 的 all 档应走到数据层，实际 %+v", res)
	}
}

// 治理面覆盖：聚合工具与其它工具走同一注册表，工具总闸停用后 tools/list 消失、
// tools/call 被拒且文案注明是管理员停用（与权限缺失可区分）。速率配额在 HTTP 层
// 对每个 tools/call 扣减、与工具名无关（api/mcp_handler.go），无需逐工具接线。
func TestMCPAggregateToolsUnderGovernanceSwitch(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, map[string]bool{"get_attack_surface_summary": false, "list_policies": false}, nil)
	key := &repo.APIKey{ID: 1, Scopes: AllScopes()}

	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list",
	}, key)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	raw := jsonText(t, resp.Result.(map[string]any)["tools"])
	for _, off := range []string{`"get_attack_surface_summary"`, `"list_policies"`} {
		if strings.Contains(raw, off) {
			t.Fatalf("总闸停用的 %s 不应出现在 tools/list", off)
		}
	}
	if !strings.Contains(raw, `"search_assets"`) || !strings.Contains(raw, `"list_asset_groups"`) {
		t.Fatal("未停用的聚合工具应仍在 tools/list 中")
	}

	for _, name := range []string{"get_attack_surface_summary", "list_policies", "search_assets"} {
		params := jsonText(t, map[string]any{"name": name, "arguments": map[string]any{}})
		resp, _ := s.Handle(context.Background(), &RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/call", Params: json.RawMessage(params),
		}, key)
		res := resp.Result.(*mcpToolResult)
		if name == "search_assets" {
			// 未停用的工具：参数校验照常（全项目 key 缺 project_id），不是停用文案。
			if !res.IsError || strings.Contains(res.Content[0].Text, "管理员停用") {
				t.Fatalf("未停用的 %s 不应报停用: %+v", name, res)
			}
			continue
		}
		if !res.IsError || !strings.Contains(res.Content[0].Text, ErrMCPToolDisabled.Error()) {
			t.Fatalf("停用的 %s 调用应返回 isError 且注明管理员停用，实际 %+v", name, res)
		}
	}
}

func TestMCPSearchAssetsKeepsLegacyKinds(t *testing.T) {
	global := &repo.APIKey{ID: 1, Scopes: []string{ScopeAssetsRead}}
	// 既有四档：全项目 key 缺 project_id 的拒绝文案不变（避免一次调用扫全库）。
	for _, kind := range []string{"", "site", "domain", "ip", "record"} {
		res := mcpCall(t, global, "list_assets", map[string]any{"kind": kind})
		if !res.IsError || !strings.Contains(res.Content[0].Text, "未绑定资产组的 API key 需要显式传 project_id") {
			t.Fatalf("kind=%q 的既有拒绝文案变了: %+v", kind, res)
		}
	}
	// 维度 kind：同样要求 project_id，且走维度路径（无 DB 时是数据层未初始化）。
	res := mcpCall(t, global, "list_assets", map[string]any{"kind": "statfinger"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "未绑定资产组的 API key 需要显式传 project_id") {
		t.Fatalf("维度 kind 缺 project_id 应报错: %+v", res)
	}
	res = mcpCall(t, global, "search_assets", map[string]any{"kind": "statfinger", "project_id": 3})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("search_assets 的维度 kind 应走到维度仓储: %+v", res)
	}
}

func TestMCPEnterpriseProfileArgs(t *testing.T) {
	// 企业画像只认 enterprise:read（与 enterprise_search 同口径），用例里的 key 都带它。
	global := &repo.APIKey{ID: 1, Scopes: []string{ScopeEnterpriseRead}}
	// keyword 与 enterprise_id 必须二选一。
	for _, args := range []map[string]any{
		{"project_id": 1},
		{"project_id": 1, "keyword": "腾讯", "enterprise_id": 3},
		{"project_id": 1, "keyword": "  "},
	} {
		if res := mcpCall(t, global, "get_enterprise_profile", args); !res.IsError || !strings.Contains(res.Content[0].Text, "keyword") {
			t.Fatalf("args=%v 应报 keyword/enterprise_id 二选一，实际 %+v", args, res)
		}
	}
	// keyword 检索：全项目 key 缺 project_id 应报错（与其它按项目的工具一致）。
	if res := mcpCall(t, global, "get_enterprise_profile", map[string]any{"keyword": "腾讯"}); !res.IsError || !strings.Contains(res.Content[0].Text, "project_id") {
		t.Fatalf("全资产组 key 做 keyword 检索缺 project_id 应报错: %+v", res)
	}
	// 按 enterprise_id 取画像由 id 定位：全项目 key 不必传 project_id，直接走到数据层
	// （无 DB 时是数据层未初始化）；显式传了非法 project_id 仍在参数层被拒。
	if res := mcpCall(t, global, "get_enterprise_profile", map[string]any{"enterprise_id": 3}); !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("enterprise_id 模式不应强制 project_id: %+v", res)
	}
	if res := mcpCall(t, global, "get_enterprise_profile", map[string]any{"enterprise_id": 3, "project_id": 0}); !res.IsError || !strings.Contains(res.Content[0].Text, "project_id 非法") {
		t.Fatalf("enterprise_id 模式的非法 project_id 应被拒: %+v", res)
	}
	if res := mcpCall(t, global, "get_enterprise_profile", map[string]any{"enterprise_id": 0}); !res.IsError || !strings.Contains(res.Content[0].Text, "enterprise_id 非法") {
		t.Fatalf("非法 enterprise_id 应被拒: %+v", res)
	}
	// 绑定项目的 key 借 enterprise_id 探别的项目：project_id 不一致在参数层被拒。
	bound := int64(7)
	other := int64(8)
	boundKey := &repo.APIKey{ID: 5, ProjectID: &bound, Scopes: []string{ScopeEnterpriseRead}}
	if res := mcpCall(t, boundKey, "get_enterprise_profile", map[string]any{"enterprise_id": 3, "project_id": other}); !res.IsError || !strings.Contains(res.Content[0].Text, "只能访问资产组") {
		t.Fatalf("绑定 key 传别的 project_id 应被拒: %+v", res)
	}
}

func TestMCPPolicySummary(t *testing.T) {
	mk := func(scanTypes []string, skipCDN *bool, mutate func(*models.TaskConfig)) *models.TaskTemplate {
		c := models.TaskConfig{ScanTypes: scanTypes, SkipCDN: skipCDN}
		if mutate != nil {
			mutate(&c)
		}
		return &models.TaskTemplate{
			ID: oid.NewObjectID(), Name: "常规探测", Type: models.TaskTypeCustom, IsPublic: true, Config: c,
		}
	}
	on, off := true, false

	// 预设档反查：模块集 + 跳过 CDN 与策略页 presetOf 同一判定。
	if got := mcpPolicyPresetOf(mk([]string{"crawler", "port_scan", "subdomain", "fingerprint"}, &on, nil).Config); got != "fast" {
		t.Fatalf("fast 预设识别失败: %s", got)
	}
	if got := mcpPolicyPresetOf(mk(mcpPolicyPresetModules["normal"], &on, nil).Config); got != "normal" {
		t.Fatalf("normal 预设识别失败: %s", got)
	}
	if got := mcpPolicyPresetOf(mk(mcpPolicyPresetModules["deep"], &off, nil).Config); got != "deep" {
		t.Fatalf("deep 预设识别失败: %s", got)
	}
	if got := mcpPolicyPresetOf(mk(mcpPolicyPresetModules["deep"], &on, nil).Config); got != "custom" {
		t.Fatalf("deep 模块集但未关「跳过 CDN」应算自定义: %s", got)
	}
	if got := mcpPolicyPresetOf(mk([]string{"subdomain", "vuln_scan"}, nil, nil).Config); got != "custom" {
		t.Fatalf("自定义组合应为 custom: %s", got)
	}

	// 能力摘要：模块芯片、漏洞开关（含别名）、危险能力标记。
	tpl := mk([]string{"subdomain", "vuln", "exposure_scan", "port_poc", "bruteforce"}, nil, func(c *models.TaskConfig) {
		c.FofaKey = "fofa-secret"
		c.HunterKey = "hunter-secret"
		c.SecurityTrailsKey = "st-secret"
		c.SubdomainWordlist = []string{"a", "b"}
		c.PassWordlist = []string{"p"}
		// 平台建任务时盖的章：按项目派生的 UA 种子与全局误报黑名单快照，不回给外部 agent。
		c.UASeed = "ua-seed-leak"
		c.DenyTemplateIDs = []string{"deny-me"}
	})
	item := mcpPolicySummary(tpl)
	if item.Preset != "custom" || len(item.Modules) != 5 {
		t.Fatalf("摘要基础字段不符: %+v", item)
	}
	if item.Modules[0].Key != "subdomain" || item.Modules[0].Label != "子域" || item.Modules[1].Label != "漏洞扫描" {
		t.Fatalf("模块芯片的中文短词不符: %+v", item.Modules)
	}
	if !item.Vuln.VulnScan || !item.Vuln.ExposureScan || !item.Vuln.GogoPOC || !item.Vuln.WeakCred {
		t.Fatalf("漏洞相关开关应全部识别为开启: %+v", item.Vuln)
	}
	if !item.HasVulnModules || !item.HasDangerousModules {
		t.Fatalf("含漏洞模块 / 危险能力标记应为真: %+v", item)
	}
	// 凭据不回显（硬规则 6）：密钥与词表被剔除，其余配置保留。
	if item.Config.FofaKey != "" || item.Config.HunterKey != "" || item.Config.SecurityTrailsKey != "" ||
		item.Config.QuakeKey != "" || item.Config.ZoomeyeKey != "" || item.Config.ShodanKey != "" {
		t.Fatalf("策略配置回显了测绘引擎密钥: %+v", item.Config)
	}
	if item.Config.SubdomainWordlist != nil || item.Config.PassWordlist != nil {
		t.Fatalf("策略配置不应携带物化词表")
	}
	if item.Config.UASeed != "" || item.Config.DenyTemplateIDs != nil {
		t.Fatalf("策略配置不应回显平台盖章字段 ua_seed / deny_template_ids: %+v", item.Config)
	}
	raw := jsonText(t, item)
	for _, leak := range []string{"fofa-secret", "hunter-secret", "st-secret", "ua-seed-leak", "deny-me"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("策略摘要泄露了 %s", leak)
		}
	}
	// 纯信息收集策略：无漏洞标记。
	safe := mcpPolicySummary(mk(mcpPolicyPresetModules["fast"], &on, nil))
	if safe.HasVulnModules || safe.HasDangerousModules || safe.Vuln.VulnScan {
		t.Fatalf("快速侦查预设不应带漏洞标记: %+v", safe)
	}
}

func TestMCPAggregateHelpers(t *testing.T) {
	if page, size := normalizeMCPPage(0, 0, 20, 100); page != 1 || size != 20 {
		t.Fatalf("分页缺省不符: %d/%d", page, size)
	}
	if page, size := normalizeMCPPage(-3, 500, 20, 100); page != 1 || size != 100 {
		t.Fatalf("分页越界应截断: %d/%d", page, size)
	}
	items := []int{1, 2, 3, 4, 5}
	if got := pageSlice(items, 2, 2); len(got) != 2 || got[0] != 3 || got[1] != 4 {
		t.Fatalf("pageSlice 第 2 页不符: %v", got)
	}
	if got := pageSlice(items, 9, 2); len(got) != 0 {
		t.Fatalf("pageSlice 越界应为空: %v", got)
	}
	if got := pageSlice([]int{}, 1, 2); got == nil || len(got) != 0 {
		t.Fatalf("空清单分页应返回非 nil 空切片（JSON 为 []）: %#v", got)
	}
	if !containsFold("Nginx-Test", "NGINX") || containsFold("abc", "z") {
		t.Fatal("containsFold 不符")
	}
	if mcpPolicyModuleLabel("Vuln_Scan") != "漏洞扫描" || mcpPolicyModuleLabel("unknown_mod") != "unknown_mod" {
		t.Fatal("模块短词映射不符")
	}
}
