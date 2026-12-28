package test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// P5 MCP 聚合工具的端到端验收（打真实 PG，缺 ZRE_PG_PASSWORD 跳过）：经 MCPService.Handle
// 走完整的 tools/call 链（scope 校验 → 工具总闸 → 实现 → 序列化），五个工具各验一遍
// 返回形态与密钥边界，重点压「绑定项目的 key 不越界」与「凭据不回显」。

type mcpEnvelope struct {
	Result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// mcpAggregateCall 发一次 tools/call，返回 (结构化结果, 错误文案, 是否出错)。
func mcpAggregateCall(t *testing.T, mcp *service.MCPService, key *repo.APIKey, name string, args map[string]any) (map[string]any, string, bool) {
	t.Helper()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := mcp.Handle(ctx, &service.RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`"1"`), Method: "tools/call", Params: params,
	}, key)
	if err != nil {
		t.Fatalf("%s: Handle: %v", name, err)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("%s: marshal resp: %v", name, err)
	}
	var env mcpEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("%s: 解码响应失败: %v\n%s", name, err, raw)
	}
	if env.Error != nil {
		t.Fatalf("%s: JSON-RPC 错误 %d %s", name, env.Error.Code, env.Error.Message)
	}
	text := ""
	if len(env.Result.Content) > 0 {
		text = env.Result.Content[0].Text
	}
	if env.Result.IsError {
		return nil, text, true
	}
	out := map[string]any{}
	if err := json.Unmarshal(env.Result.StructuredContent, &out); err != nil {
		t.Fatalf("%s: structuredContent 不是对象: %v\n%s", name, err, env.Result.StructuredContent)
	}
	return out, text, false
}

// mcpAggregateOK 要求调用成功并返回结构化结果。
func mcpAggregateOK(t *testing.T, mcp *service.MCPService, key *repo.APIKey, name string, args map[string]any) map[string]any {
	t.Helper()
	out, text, isErr := mcpAggregateCall(t, mcp, key, name, args)
	if isErr {
		t.Fatalf("%s 应成功，实际报错: %s", name, text)
	}
	return out
}

// mcpAggregateErr 要求调用失败且文案含 want。
func mcpAggregateErr(t *testing.T, mcp *service.MCPService, key *repo.APIKey, name string, args map[string]any, want string) {
	t.Helper()
	_, text, isErr := mcpAggregateCall(t, mcp, key, name, args)
	if !isErr || !strings.Contains(text, want) {
		t.Fatalf("%s 应报含 %q 的错误，实际 isErr=%v text=%q", name, want, isErr, text)
	}
}

func dig(t *testing.T, m map[string]any, path ...string) any {
	t.Helper()
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("路径 %v 处不是对象: %#v", path, cur)
		}
		cur = mm[p]
	}
	return cur
}

func listOf(t *testing.T, m map[string]any, path ...string) []any {
	t.Helper()
	v := dig(t, m, path...)
	list, ok := v.([]any)
	if !ok {
		t.Fatalf("路径 %v 不是数组: %#v", path, v)
	}
	return list
}

func TestMCPAggregateTools(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	marker := fmt.Sprintf("mcpagg-%d", time.Now().UnixNano())
	unit := "聚合测试企业-" + marker
	ws := "000000000000000000000000"

	// 清场。import_batches / digital_assets 不随项目级联删除，要先按项目清掉；
	// 企业实体、备案快照（随 icp_queries 级联）、站点与指纹命中随后由项目删除带走。
	cleanup := func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `DELETE FROM import_batches WHERE project_id IN (SELECT id FROM projects WHERE code LIKE $1)`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM digital_assets WHERE project_id IN (SELECT id FROM projects WHERE code LIKE $1)`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM task_templates WHERE name LIKE $1`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM icp_queries WHERE query LIKE $1`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM fingerprint_hits WHERE rule_id IN (SELECT id FROM fingerprint_rules WHERE name LIKE $1)`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM fingerprint_rules WHERE name LIKE $1`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM projects WHERE code LIKE $1`, marker+"%")
		_, _ = r.Pool().Exec(bg, `DELETE FROM project_groups WHERE name LIKE $1`, marker+"%")
	}
	cleanup()
	t.Cleanup(cleanup)

	// ---- 夹具 ----
	group, err := r.ProjectGroups().Create(ctx, ws, marker+"-集团", "聚合测试")
	if err != nil {
		t.Fatalf("建集团失败: %v", err)
	}
	var projectID, otherID int64
	for i, id := range []*int64{&projectID, &otherID} {
		code := fmt.Sprintf("%s-p%d", marker, i+1)
		if err := r.Pool().QueryRow(ctx, `INSERT INTO projects (code, name, workspace_id) VALUES ($1,$1,$2) RETURNING id`, code, ws).Scan(id); err != nil {
			t.Fatalf("建资产组失败: %v", err)
		}
	}
	if err := r.ProjectGroups().SetProjectGroup(ctx, ws, projectID, group.ID); err != nil {
		t.Fatalf("资产组入集团失败: %v", err)
	}

	host := "www-" + marker + ".test"
	var siteID int64
	if err := r.Pool().QueryRow(ctx, `
INSERT INTO sites (project_id, site_key, host, port, protocol, value, ip, http_status, state, discovery_type)
VALUES ($1,$2,$3,443,'https','https://'||$3,'203.0.113.77',200,'reachable','scan') RETURNING id`,
		projectID, host, host).Scan(&siteID); err != nil {
		t.Fatalf("建站点失败: %v", err)
	}
	if _, err := r.Pool().Exec(ctx, `INSERT INTO site_endpoints (site_id, scheme, host, port, service, product) VALUES ($1,'https',$2,443,'https','nginx'),($1,'tcp',$2,8080,'ssh','')`,
		siteID, host); err != nil {
		t.Fatalf("建入口失败: %v", err)
	}
	ruleID := oid.NewObjectID().Hex()
	if _, err := r.Pool().Exec(ctx, `INSERT INTO fingerprint_rules (id, name, category) VALUES ($1,$2,'Web')`, ruleID, marker+"-nginx"); err != nil {
		t.Fatalf("建指纹规则失败: %v", err)
	}
	if _, err := r.Pool().Exec(ctx, `INSERT INTO fingerprint_hits (site_id, rule_id) VALUES ($1,$2)`, siteID, ruleID); err != nil {
		t.Fatalf("建指纹命中失败: %v", err)
	}

	ent, err := r.Enterprises().Upsert(ctx, projectID, repo.EnterpriseInput{
		Name: unit, LegalPerson: "张三", Source: "manual", Status: "verified",
		ICPNumbers: []string{"京ICP备12345678号"},
		Domains:    []repo.EnterpriseDomain{{Domain: host, ICP: "京ICP备12345678号"}},
	})
	if err != nil {
		t.Fatalf("建企业失败: %v", err)
	}
	appName := "聚合测试应用-" + marker
	if _, _, err := r.Digital().InsertBatch(ctx, projectID, "digital", []repo.DigitalAssetInput{
		{Kind: "app", Name: appName, Company: unit, Source: "test"},
	}, nil, "tester"); err != nil {
		t.Fatalf("建数字资产失败: %v", err)
	}
	queryID := oid.NewObjectID().Hex()
	if _, err := r.Pool().Exec(ctx, `INSERT INTO icp_queries (id, project_id, query, status) VALUES ($1,$2,$3,'done')`, queryID, projectID, unit); err != nil {
		t.Fatalf("建备案查询失败: %v", err)
	}
	if _, err := r.InsertICPFilings(ctx, queryID, projectID, []repo.ICPFilingInput{
		{Domain: host, MainLicence: "京ICP备12345678号", ServiceLicence: "京ICP备12345678号-1", UnitName: unit},
	}); err != nil {
		t.Fatalf("建备案快照失败: %v", err)
	}
	tplID := oid.NewObjectID().Hex()
	if _, err := r.Pool().Exec(ctx, `
INSERT INTO task_templates (id, name, description, type, config, is_public)
VALUES ($1, $2, '聚合测试策略', 'custom',
        '{"scan_types":["subdomain","port_scan","fingerprint","crawler","vuln_scan"],"port_scan_mode":"quick","skip_cdn":true,"fofa_key":"fofa-leak-marker","subdomain_wordlist":["w"]}'::jsonb,
        true)`, tplID, marker+"-策略"); err != nil {
		t.Fatalf("建策略失败: %v", err)
	}

	mcp := service.NewMCPService()
	global := &repo.APIKey{ID: 1, Name: "agg-global", Scopes: service.AllScopes()}
	// 绑定项目的 key：读权限点与 HTTP 同口径（鸟瞰 assets:read / 企业画像 enterprise:read / 策略 tasks:read）。
	bound := &repo.APIKey{ID: 2, Name: "agg-bound", ProjectID: &projectID, Scopes: []string{
		service.ScopeAssetsRead, service.ScopeEnterpriseRead, service.ScopeTasksRead,
	}}
	otherBound := &repo.APIKey{ID: 3, Name: "agg-other", ProjectID: &otherID, Scopes: service.AllScopes()}

	// ---- get_attack_surface_summary ----
	out := mcpAggregateOK(t, mcp, bound, "get_attack_surface_summary", map[string]any{})
	if dig(t, out, "scope", "tier") != "project" || dig(t, out, "scope", "project_id") != float64(projectID) {
		t.Fatalf("绑定 key 的默认档应落到自己的资产组: %#v", out["scope"])
	}
	if dig(t, out, "counts", "sites") != float64(1) || dig(t, out, "counts", "endpoints") != float64(2) {
		t.Fatalf("资产计数不符: %#v", out["counts"])
	}
	fps := listOf(t, out, "top_fingerprints")
	if len(fps) != 1 || dig(t, fps[0].(map[string]any), "name") != marker+"-nginx" || dig(t, fps[0].(map[string]any), "site_count") != float64(1) {
		t.Fatalf("指纹 TOP 不符: %#v", out["top_fingerprints"])
	}
	ports := listOf(t, out, "top_ports")
	if len(ports) != 2 || dig(t, ports[0].(map[string]any), "port") != float64(443) ||
		dig(t, ports[1].(map[string]any), "non_standard") != true {
		t.Fatalf("端口 TOP 不符: %#v", out["top_ports"])
	}
	svc := listOf(t, out, "top_services")
	if len(svc) != 2 || dig(t, svc[0].(map[string]any), "service") != "https" || dig(t, svc[1].(map[string]any), "service") != "ssh" {
		t.Fatalf("服务 TOP 不符: %#v", out["top_services"])
	}
	if out["vulns"] != nil || !strings.Contains(fmt.Sprint(out["vulns_note"]), "全部资产组") {
		t.Fatalf("绑定 key 不应拿到漏洞摘要: %#v", out["vulns"])
	}
	if _, ok := out["errors"]; ok {
		t.Fatalf("不应有失败段: %#v", out["errors"])
	}

	out = mcpAggregateOK(t, mcp, global, "get_attack_surface_summary", map[string]any{"scope_tier": "all", "top_n": 3})
	if dig(t, out, "scope", "tier") != "all" || dig(t, out, "top_n") != float64(3) {
		t.Fatalf("all 档入参未生效: %#v", out["scope"])
	}
	if out["vulns"] == nil {
		t.Fatalf("全资产组 key 持有 vulns:read 时应返回漏洞摘要: %#v", out)
	}
	if len(listOf(t, out, "top_ports")) > 3 {
		t.Fatalf("top_n=3 应截断端口列表: %#v", out["top_ports"])
	}

	// 全项目 key 但没有 vulns:read：摘要照常，漏洞段为 null 并带提示。
	roGlobal := &repo.APIKey{ID: 4, Name: "agg-ro", Scopes: []string{service.ScopeAssetsRead}}
	out = mcpAggregateOK(t, mcp, roGlobal, "get_attack_surface_summary", map[string]any{"scope_tier": "all"})
	if out["vulns"] != nil || !strings.Contains(fmt.Sprint(out["vulns_note"]), "vulns:read") {
		t.Fatalf("缺 vulns:read 时的漏洞段处理不符: %#v", out["vulns_note"])
	}
	// 只持 projects:read（「项目采集状态等扩展信息」）的 key 拿不到资产维度的指纹 / 端口 / C 段聚合。
	projOnly := &repo.APIKey{ID: 5, Name: "agg-proj", Scopes: []string{service.ScopeProjectsRead}}
	mcpAggregateErr(t, mcp, projOnly, "get_attack_surface_summary", map[string]any{"project_id": projectID}, "缺少 assets:read 权限")

	out = mcpAggregateOK(t, mcp, global, "get_attack_surface_summary", map[string]any{"scope_tier": "group", "group_id": group.ID})
	if dig(t, out, "scope", "tier") != "group" || dig(t, out, "scope", "group_id") != float64(group.ID) || dig(t, out, "counts", "sites") != float64(1) {
		t.Fatalf("group 档不符: %#v", out["scope"])
	}
	mcpAggregateErr(t, mcp, global, "get_attack_surface_summary", map[string]any{"scope_tier": "group", "group_id": 999999999}, "集团不存在")
	mcpAggregateErr(t, mcp, bound, "get_attack_surface_summary", map[string]any{"scope_tier": "all"}, "全部资产组")
	mcpAggregateErr(t, mcp, bound, "get_attack_surface_summary", map[string]any{"scope_tier": "group", "group_id": group.ID}, "全部资产组")

	// ---- get_enterprise_profile ----
	out = mcpAggregateOK(t, mcp, global, "get_enterprise_profile", map[string]any{"project_id": projectID, "keyword": marker})
	ents := listOf(t, out, "enterprises", "items")
	if len(ents) != 1 || dig(t, ents[0].(map[string]any), "icp_filing_count") != float64(1) {
		t.Fatalf("企业检索不符: %#v", out["enterprises"])
	}
	if dig(t, ents[0].(map[string]any), "enterprise", "id") != float64(ent.ID) {
		t.Fatalf("企业检索结果的 id 不符: %#v", ents[0])
	}

	out = mcpAggregateOK(t, mcp, bound, "get_enterprise_profile", map[string]any{"enterprise_id": ent.ID})
	if dig(t, out, "enterprise", "name") != unit {
		t.Fatalf("企业画像的实体不符: %#v", out["enterprise"])
	}
	filings := listOf(t, out, "icp_filings", "items")
	if len(filings) != 1 || dig(t, out, "icp_filings", "total") != float64(1) || dig(t, filings[0].(map[string]any), "domain") != host {
		t.Fatalf("关联备案不符: %#v", out["icp_filings"])
	}
	apps := listOf(t, out, "digital_assets", "items")
	if len(apps) != 1 || dig(t, apps[0].(map[string]any), "name") != appName || dig(t, out, "digital_assets", "total") != float64(1) {
		t.Fatalf("数字资产不符: %#v", out["digital_assets"])
	}
	// 绑定在别的项目上的 key：越权按不存在处理。
	mcpAggregateErr(t, mcp, otherBound, "get_enterprise_profile", map[string]any{"enterprise_id": ent.ID}, "授权范围")
	// 全项目 key 按 enterprise_id 取画像不必传 project_id；显式传了别的项目同样按不存在处理。
	mcpAggregateOK(t, mcp, global, "get_enterprise_profile", map[string]any{"enterprise_id": ent.ID})
	mcpAggregateErr(t, mcp, global, "get_enterprise_profile", map[string]any{"enterprise_id": ent.ID, "project_id": otherID}, "授权范围")
	mcpAggregateErr(t, mcp, global, "get_enterprise_profile", map[string]any{"project_id": projectID, "keyword": marker, "enterprise_id": ent.ID}, "只能提供一个")
	// 企业数据只认 enterprise:read：只持 assets:read（未指定 scope 时的默认回落）或 projects:read 的 key
	// 读不到企业实体、ICP 备案与数字资产，绑定在同一项目上也不行。
	for _, sc := range []string{service.ScopeAssetsRead, service.ScopeProjectsRead} {
		assetsOnly := &repo.APIKey{ID: 6, Name: "agg-assets-only", ProjectID: &projectID, Scopes: []string{sc}}
		mcpAggregateErr(t, mcp, assetsOnly, "get_enterprise_profile", map[string]any{"keyword": marker}, "缺少 enterprise:read 权限")
		mcpAggregateErr(t, mcp, assetsOnly, "get_enterprise_profile", map[string]any{"enterprise_id": ent.ID}, "缺少 enterprise:read 权限")
	}

	// ---- search_assets / list_assets（同一实现）----
	for _, name := range []string{"search_assets", "list_assets"} {
		out = mcpAggregateOK(t, mcp, bound, name, map[string]any{"kind": "statfinger"})
		rows := listOf(t, out, "items")
		if dig(t, out, "kind") != "statfinger" || len(rows) != 1 ||
			dig(t, rows[0].(map[string]any), "rule_name") != marker+"-nginx" || dig(t, out, "total") != float64(1) {
			t.Fatalf("%s 的 statfinger 维度不符: %#v", name, out)
		}
		// 既有 kind 仍走原路径（AssetPage 带 kind/catalog/scope_tier 字段）。
		out = mcpAggregateOK(t, mcp, bound, name, map[string]any{"kind": "site", "q": "host=\"" + host + "\""})
		if dig(t, out, "kind") != "site" || dig(t, out, "scope_tier") != "project" || dig(t, out, "total") != float64(1) {
			t.Fatalf("%s 的既有 site 维度行为变了: %#v", name, out)
		}
		out = mcpAggregateOK(t, mcp, bound, name, map[string]any{"kind": "service", "service": "ssh"})
		if dig(t, out, "total") != float64(1) {
			t.Fatalf("%s 的 service 维度筛选不符: %#v", name, out)
		}
	}

	// ---- list_asset_groups ----
	out = mcpAggregateOK(t, mcp, global, "list_asset_groups", map[string]any{"keyword": marker})
	projects := listOf(t, out, "projects", "items")
	if len(projects) != 2 || dig(t, out, "projects", "total") != float64(2) {
		t.Fatalf("资产组列表不符: %#v", out["projects"])
	}
	var inGroup bool
	for _, p := range projects {
		row := p.(map[string]any)
		if dig(t, row, "id") == float64(projectID) {
			inGroup = true
			if dig(t, row, "group_name") != group.Name || dig(t, row, "asset_count") != float64(1) || dig(t, row, "group_id") != float64(group.ID) {
				t.Fatalf("资产组的集团归属/计数不符: %#v", row)
			}
		}
	}
	if !inGroup {
		t.Fatalf("资产组列表缺少入集团的资产组: %#v", projects)
	}
	groups := listOf(t, out, "groups", "items")
	if len(groups) != 1 || dig(t, groups[0].(map[string]any), "name") != group.Name || dig(t, groups[0].(map[string]any), "project_count") != float64(1) {
		t.Fatalf("集团列表不符: %#v", out["groups"])
	}
	out = mcpAggregateOK(t, mcp, bound, "list_asset_groups", map[string]any{})
	if len(listOf(t, out, "projects", "items")) != 1 || len(listOf(t, out, "groups", "items")) != 0 || dig(t, out, "projects", "total") != float64(1) {
		t.Fatalf("绑定 key 应只看到自己的资产组、不返回集团: %#v", out)
	}
	// 集团超过仓储单页上限（100）时按页取全量：再建 120 个更新的集团，把上面的集团挤出第一页
	//（列表按 id 降序），按它的名字仍然要能检索到；groups.total 是 keyword 过滤后的数量。
	const extraGroups = 120
	for i := 0; i < extraGroups; i++ {
		if _, err := r.ProjectGroups().Create(ctx, ws, fmt.Sprintf("%s-g-%03d", marker, i), "分页夹具"); err != nil {
			t.Fatalf("建分页夹具集团失败: %v", err)
		}
	}
	out = mcpAggregateOK(t, mcp, global, "list_asset_groups", map[string]any{"keyword": marker + "-集团"})
	groups = listOf(t, out, "groups", "items")
	if len(groups) != 1 || dig(t, groups[0].(map[string]any), "name") != group.Name ||
		dig(t, groups[0].(map[string]any), "project_count") != float64(1) ||
		dig(t, out, "groups", "total") != float64(1) || dig(t, out, "groups", "truncated") != false {
		t.Fatalf("第一页之外的集团应仍能按 keyword 检索到，total 应为过滤后的 1: %#v", out["groups"])
	}
	out = mcpAggregateOK(t, mcp, global, "list_asset_groups", map[string]any{"keyword": marker})
	if got := len(listOf(t, out, "groups", "items")); got != extraGroups+1 || dig(t, out, "groups", "total") != float64(extraGroups+1) {
		t.Fatalf("groups.total 应与过滤后的 items 对得上（%d 个），实际 %d / %v", extraGroups+1, got, out["groups"])
	}

	// ---- list_policies ----
	out = mcpAggregateOK(t, mcp, bound, "list_policies", map[string]any{"keyword": marker})
	pols := listOf(t, out, "items")
	if len(pols) != 1 || dig(t, out, "total") != float64(1) {
		t.Fatalf("策略列表不符: %#v", out)
	}
	pol := pols[0].(map[string]any)
	if dig(t, pol, "id") != tplID || dig(t, pol, "preset") != "custom" || dig(t, pol, "has_vuln_modules") != true ||
		dig(t, pol, "has_dangerous_modules") != true || dig(t, pol, "vuln", "vuln_scan") != true || dig(t, pol, "vuln", "weak_cred") != false {
		t.Fatalf("策略能力摘要不符: %#v", pol)
	}
	mods := listOf(t, pol, "modules")
	if len(mods) != 5 || dig(t, mods[0].(map[string]any), "label") != "子域" || dig(t, mods[4].(map[string]any), "label") != "漏洞扫描" {
		t.Fatalf("模块芯片不符: %#v", mods)
	}
	if dig(t, pol, "config", "port_scan_mode") != "quick" {
		t.Fatalf("策略配置未透传: %#v", dig(t, pol, "config"))
	}
	// 凭据不回显：响应全文不得出现模板里的密钥。
	_, text, _ := mcpAggregateCall(t, mcp, bound, "list_policies", map[string]any{"keyword": marker})
	if strings.Contains(text, "fofa-leak-marker") {
		t.Fatalf("策略列表回显了测绘引擎密钥: %s", text)
	}
	// 策略＝任务模板（含非公开的），只认 tasks:read：资产 / 项目的读权限拿不到。
	for _, sc := range []string{service.ScopeAssetsRead, service.ScopeProjectsRead} {
		ro := &repo.APIKey{ID: 7, Name: "agg-policy-ro", Scopes: []string{sc}}
		mcpAggregateErr(t, mcp, ro, "list_policies", map[string]any{"keyword": marker}, "缺少 tasks:read 权限")
	}

	// ---- tools/list：按 scope 过滤，与 tools/call 同一把尺 ----
	listedNames := func(key *repo.APIKey) map[string]bool {
		t.Helper()
		resp, err := mcp.Handle(ctx, &service.RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage(`"2"`), Method: "tools/list",
		}, key)
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		raw, err := json.Marshal(resp.Result)
		if err != nil {
			t.Fatalf("marshal tools/list: %v", err)
		}
		var listed struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnly bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(raw, &listed); err != nil {
			t.Fatalf("解码 tools/list 失败: %v", err)
		}
		seen := map[string]bool{}
		for _, tl := range listed.Tools {
			seen[tl.Name] = true
		}
		return seen
	}
	// 只读 assets:read 的 key：看得到鸟瞰 / 检索 / 资产组，看不到企业画像与策略。
	aggTools := []string{"get_attack_surface_summary", "search_assets", "list_asset_groups", "get_enterprise_profile", "list_policies"}
	seen := listedNames(roGlobal)
	for _, want := range aggTools[:3] {
		if !seen[want] {
			t.Fatalf("assets:read 的 key 在 tools/list 中看不到 %s", want)
		}
	}
	for _, hidden := range aggTools[3:] {
		if seen[hidden] {
			t.Fatalf("assets:read 的 key 不应在 tools/list 中看到 %s", hidden)
		}
	}
	// 补上 enterprise:read 与 tasks:read 才齐：五个聚合工具全部可见。
	withAll := &repo.APIKey{ID: 8, Name: "agg-full", Scopes: []string{
		service.ScopeAssetsRead, service.ScopeEnterpriseRead, service.ScopeTasksRead,
	}}
	seen = listedNames(withAll)
	for _, want := range aggTools {
		if !seen[want] {
			t.Fatalf("补齐读权限点的 key 在 tools/list 中看不到 %s", want)
		}
	}
}
