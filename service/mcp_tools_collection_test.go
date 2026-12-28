package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 采集目标与巡航工具组的单测。全部落在触碰数据层之前（scope 门 / 参数校验），
// 或断言「已到达正确的下游 service」：治理域无库报「数据层未初始化」
//（GovernanceService.stores），巡航域无库报「数据库未就绪」（CruiseService.store）
// ——两段文案不同，正好用来证明调用链走对了服务。

func callCollectionTool(t *testing.T, scopes []string, projectID *int64, name string, args map[string]any) *mcpToolResult {
	t.Helper()
	s := NewMCPService()
	key := &repo.APIKey{ID: 1, Scopes: scopes, ProjectID: projectID}
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatalf("序列化参数: %v", err)
	}
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
	}, key)
	if err != nil {
		t.Fatalf("Handle(%s): %v", name, err)
	}
	return resp.Result.(*mcpToolResult)
}

// 五个新工具都在注册表里，scope 声明与目录一致；list_seeds 标废弃、kind 枚举补 cert。
func TestMCPCollectionToolsRegistered(t *testing.T) {
	s := NewMCPService()
	reg := map[string]mcpToolHandler{}
	for _, h := range s.toolRegistry() {
		reg[h.Tool.Name] = h
	}

	for name, wantScopes := range map[string][2][]string{
		"list_collection_targets": {nil, []string{ScopeGovernanceRead, ScopeEnterpriseRead, ScopeAssetsRead}},
		"collect_seeds":           {{ScopeGovernanceWrite}, nil},
		"set_seed_enabled":        {{ScopeGovernanceWrite}, nil},
		"list_cruises":            {{ScopeGovernanceRead}, nil},
		"upsert_cruise":           {{ScopeGovernanceWrite}, nil},
	} {
		h, ok := reg[name]
		if !ok {
			t.Fatalf("缺少工具 %s", name)
		}
		if len(h.Scopes) == 0 && len(h.AnyScopes) == 0 {
			t.Fatalf("%s 未声明 scope", name)
		}
		if got, want := h.Scopes, wantScopes[0]; len(got) != len(want) {
			t.Fatalf("%s Scopes = %v，期望 %v", name, got, want)
		}
		if want := wantScopes[1]; want != nil {
			if len(h.AnyScopes) != len(want) {
				t.Fatalf("%s AnyScopes = %v，期望 %v", name, h.AnyScopes, want)
			}
			for _, sc := range want {
				if !scopeSet[sc] {
					t.Fatalf("%s 的 AnyScopes 含目录外 scope %s", name, sc)
				}
			}
		}
	}

	// list_seeds 保留但标废弃，指向新工具。
	ls := reg["list_seeds"]
	if !strings.Contains(ls.Tool.Description, "已废弃") || !strings.Contains(ls.Tool.Description, "list_collection_targets") {
		t.Fatalf("list_seeds 应标废弃并指向 list_collection_targets，实际 %s", ls.Tool.Description)
	}
	// kind 枚举对齐后端七类种子（cert 之前缺失）。
	for _, name := range []string{"preview_seed", "create_seed"} {
		raw, _ := json.Marshal(reg[name].Tool.InputSchema["properties"])
		if !strings.Contains(string(raw), `"cert"`) {
			t.Fatalf("%s 的 kind 枚举应含 cert，实际 %s", name, string(raw))
		}
	}
}

// 合并表按 key 可读来源放行：AnyScopes 拦无关 key；指定 src 时缺对应读权限要拒；
// 通过权限门后断言已到达仓储接缝（无库报数据层未初始化）。
func TestMCPListCollectionTargetsScopes(t *testing.T) {
	// 无任何相关读权限：AnyScopes 门直接拒。
	res := callCollectionTool(t, []string{ScopeTasksRead}, nil, "list_collection_targets", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "任一权限") {
		t.Fatalf("无相关读权限应被 AnyScopes 拒绝，实际 %+v", res)
	}

	// 只有 assets:read：读种子（governance:read 域）要拒，读发现候选放行到数据层。
	assetsOnly := []string{ScopeAssetsRead}
	res = callCollectionTool(t, assetsOnly, nil, "list_collection_targets", map[string]any{"src": "seed"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "缺少读取 seed 来源的权限") {
		t.Fatalf("缺 governance:read 读 seed 来源应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, assetsOnly, nil, "list_collection_targets", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("assets:read 读合并表应通过权限门到达数据层，实际 %+v", res)
	}

	// 只有 governance:read：读发现候选要拒。
	res = callCollectionTool(t, []string{ScopeGovernanceRead}, nil, "list_collection_targets", map[string]any{"src": "discovery"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "缺少读取 discovery 来源的权限") {
		t.Fatalf("缺 assets:read 读 discovery 来源应拒绝，实际 %+v", res)
	}

	// 项目边界沿用 optionalProject。
	bound := int64(7)
	other := int64(8)
	res = callCollectionTool(t, []string{ScopeGovernanceRead}, &bound, "list_collection_targets", map[string]any{"project_id": other})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "只能访问资产组 7") {
		t.Fatalf("绑定 key 越界访问应拒绝，实际 %+v", res)
	}
}

// collectionTargetReadableSrcs 的来源推导：全权限三段齐全，单权限只留对应段。
func TestCollectionTargetReadableSrcs(t *testing.T) {
	full := collectionTargetReadableSrcs(&repo.APIKey{Scopes: AllScopes()})
	if len(full) != 3 || full[0] != repo.TargetSrcSeed || full[1] != repo.TargetSrcEnterprise || full[2] != repo.TargetSrcDiscovery {
		t.Fatalf("全权限应推出三段来源，实际 %v", full)
	}
	only := collectionTargetReadableSrcs(&repo.APIKey{Scopes: []string{ScopeAssetsRead}})
	if len(only) != 1 || only[0] != repo.TargetSrcDiscovery {
		t.Fatalf("仅 assets:read 应只推出 discovery，实际 %v", only)
	}
	if got := collectionTargetReadableSrcs(&repo.APIKey{}); len(got) != 0 {
		t.Fatalf("无读权限应推出空，实际 %v", got)
	}
}

// collect_seeds：写权限门、项目边界；无库时到达 SeedCollectionService 后由其报错。
func TestMCPCollectSeedsGates(t *testing.T) {
	res := callCollectionTool(t, []string{ScopeAssetsRead}, nil, "collect_seeds", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "governance:write") {
		t.Fatalf("缺少 governance:write 应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, []string{ScopeGovernanceWrite}, nil, "collect_seeds", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "显式传 project_id") {
		t.Fatalf("未绑定 key 不传 project_id 应拒绝，实际 %+v", res)
	}
	bound := int64(7)
	res = callCollectionTool(t, []string{ScopeGovernanceWrite}, &bound, "collect_seeds", map[string]any{"project_id": 8})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "只能访问资产组 7") {
		t.Fatalf("绑定 key 越界应拒绝，实际 %+v", res)
	}
}

// set_seed_enabled：写权限门、enabled 必显式传、种子归属校验走 seedFor→治理服务。
func TestMCPSetSeedEnabledGates(t *testing.T) {
	res := callCollectionTool(t, []string{ScopeAssetsRead}, nil, "set_seed_enabled", map[string]any{"seed_id": 1, "enabled": true})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "governance:write") {
		t.Fatalf("缺少 governance:write 应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, []string{ScopeGovernanceWrite}, nil, "set_seed_enabled", map[string]any{"seed_id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "显式传 enabled") {
		t.Fatalf("缺 enabled 应拒绝，实际 %+v", res)
	}
	// 归属校验经由治理服务（无库报「数据层未初始化」），证明调用链走对了 service。
	res = callCollectionTool(t, []string{ScopeGovernanceWrite}, nil, "set_seed_enabled", map[string]any{"seed_id": 1, "enabled": false})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据层未初始化") {
		t.Fatalf("应到达治理服务再被无库拦下，实际 %+v", res)
	}
}

// list_cruises：读权限门、项目边界、到达巡航服务（无库报「数据库未就绪」）。
func TestMCPListCruisesGates(t *testing.T) {
	res := callCollectionTool(t, []string{ScopeAssetsRead}, nil, "list_cruises", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "governance:read") {
		t.Fatalf("缺少 governance:read 应拒绝，实际 %+v", res)
	}
	bound := int64(7)
	res = callCollectionTool(t, []string{ScopeGovernanceRead}, &bound, "list_cruises", map[string]any{"project_id": 8})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "只能访问资产组 7") {
		t.Fatalf("绑定 key 越界应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, AllScopes(), nil, "list_cruises", map[string]any{"project_id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据库未就绪") {
		t.Fatalf("应到达巡航服务再被无库拦下，实际 %+v", res)
	}
}

// upsert_cruise：写权限门；vuln_scan / bruteforce / full（含 custom scan_types 命中
// 与执行器别名写法）要求 scans:run；更新路径先过归属校验到达巡航服务；
// 新建路径的必填参数校验。
func TestMCPUpsertCruiseGates(t *testing.T) {
	write := []string{ScopeGovernanceWrite}
	writeAndScan := []string{ScopeGovernanceWrite, ScopeScansRun}

	res := callCollectionTool(t, []string{ScopeAssetsRead}, nil, "upsert_cruise", map[string]any{})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "governance:write") {
		t.Fatalf("缺少 governance:write 应拒绝，实际 %+v", res)
	}

	// 危险能力：task_type 命中要 scans:run。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{"task_type": "vuln_scan"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("vuln_scan 巡航缺 scans:run 应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{"task_type": "bruteforce"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("bruteforce 巡航缺 scans:run 应拒绝，实际 %+v", res)
	}
	// full 是全量预设：执行器固定开漏洞扫描，缺 scans:run 同样拒绝（不能只认
	// vuln_scan / bruteforce，否则 governance:write 的 key 可以绕闸建周期漏洞扫描）。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{"task_type": "full"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("full 巡航缺 scans:run 应拒绝，实际 %+v", res)
	}
	// custom 组合：config.scan_types 里含 vuln_scan 同样要 scans:run。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{
		"task_type": "custom",
		"config":    map[string]any{"scan_types": []string{"port_scan", "vuln_scan"}},
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("custom 含 vuln_scan 缺 scans:run 应拒绝，实际 %+v", res)
	}
	// scan_types 用执行器认得的别名写法（applyScanTypes 小写归一 + 别名映射）
	// 不能绕过判定。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{
		"task_type": "custom",
		"config":    map[string]any{"scan_types": []string{"port_scan", "weak_pwd"}},
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("custom 含 weak_pwd（弱口令别名）缺 scans:run 应拒绝，实际 %+v", res)
	}
	// 普通采集巡航不要求 scans:run：过了必填参数后到达巡航服务（无库报「数据库未就绪」）。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{
		"task_type": "port_scan", "project_id": 1,
		"name": "nightly", "cron_expr": "0 2 * * *",
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据库未就绪") {
		t.Fatalf("port_scan 巡航应到达巡航服务，实际 %+v", res)
	}

	// 新建必填参数：name / cron_expr / project_id。
	res = callCollectionTool(t, writeAndScan, nil, "upsert_cruise", map[string]any{"project_id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "需要 name") {
		t.Fatalf("缺 name 应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, writeAndScan, nil, "upsert_cruise", map[string]any{"name": " nightly", "cron_expr": ""})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "需要 cron_expr") {
		t.Fatalf("缺 cron_expr 应拒绝，实际 %+v", res)
	}
	res = callCollectionTool(t, writeAndScan, nil, "upsert_cruise", map[string]any{"name": "nightly", "cron_expr": "0 2 * * *"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "显式传 project_id") {
		t.Fatalf("未绑定 key 新建缺 project_id 应拒绝，实际 %+v", res)
	}

	// 更新路径：带 cruise_id 即走归属校验→巡航服务；权限只到 governance:write 即可
	//（非危险任务类型不要求 scans:run）。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{"cruise_id": "6512f9d0aaaaaaaaaaaaaaaa"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "数据库未就绪") {
		t.Fatalf("更新应到达巡航服务，实际 %+v", res)
	}
	// 更新请求自身把 task_type 改成危险类型：第一段闸（按请求值）在触碰数据层之前拒绝。
	res = callCollectionTool(t, write, nil, "upsert_cruise", map[string]any{
		"cruise_id": "6512f9d0aaaaaaaaaaaaaaaa", "task_type": "full",
	})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "scans:run") {
		t.Fatalf("更新为 full 巡航缺 scans:run 应拒绝，实际 %+v", res)
	}
}

// cruiseTouchesDangerousScan 的判定表：任务类型与 scan_types 两条路径。
// full 是全量预设（执行器固定开 VulnScan，task_executor.go:911 的 TaskTypeFull
// 分支），必须与 vuln_scan / bruteforce 同判；scan_types 按
// pipeline.ModuleSetFromScanTypes 的归一化与别名拼写比对。
func TestCruiseTouchesDangerousScan(t *testing.T) {
	cases := []struct {
		taskType models.TaskType
		config   models.TaskConfig
		want     bool
	}{
		{models.TaskTypeVulnScan, models.TaskConfig{}, true},
		{models.TaskTypeBruteforce, models.TaskConfig{}, true},
		{models.TaskTypeFull, models.TaskConfig{}, true},
		{models.TaskTypePortScan, models.TaskConfig{}, false},
		{models.TaskTypeCollection, models.TaskConfig{}, false},
		{models.TaskTypeCustom, models.TaskConfig{ScanTypes: []string{"port_scan", "vuln_scan"}}, true},
		{models.TaskTypeCustom, models.TaskConfig{ScanTypes: []string{"port_scan", "bruteforce"}}, true},
		{models.TaskTypeCustom, models.TaskConfig{ScanTypes: []string{"port_scan", "crawler"}}, false},
		// 执行器认得的别名 / 大小写归一不能绕过判定。
		{models.TaskTypePortScan, models.TaskConfig{ScanTypes: []string{"vuln"}}, true},
		{models.TaskTypePortScan, models.TaskConfig{ScanTypes: []string{"weak_pwd"}}, true},
		{models.TaskTypePortScan, models.TaskConfig{ScanTypes: []string{" VULN_SCAN "}}, true},
		{models.TaskTypePortScan, models.TaskConfig{ScanTypes: []string{"gogo_poc"}}, true},
		// scan_types 里的 "full" 不是流水线模块名（ModuleSetFromScanTypes 忽略未知值），
		// 不会产生任何扫描，不算危险。
		{models.TaskTypeCustom, models.TaskConfig{ScanTypes: []string{"port_scan", "full"}}, false},
		{"", models.TaskConfig{}, false},
	}
	for i, c := range cases {
		if got := cruiseTouchesDangerousScan(c.taskType, c.config); got != c.want {
			t.Fatalf("用例 %d（task_type=%s scan_types=%v）：期望 %v 实际 %v", i, c.taskType, c.config.ScanTypes, c.want, got)
		}
	}
}

// cruiseUpdateTouchesDangerous 按更新后的完整状态判定：未传字段沿用既有巡航值
// ——只传 cruise_id（+enabled）的启停对既存危险巡航同样要 scans:run。
func TestCruiseUpdateTouchesDangerous(t *testing.T) {
	full := "full"
	portScan := "port_scan"
	safeConfig := models.TaskConfig{ScanTypes: []string{"port_scan"}}
	dangerConfig := models.TaskConfig{ScanTypes: []string{"port_scan", "vuln_scan"}}

	cases := []struct {
		name        string
		current     models.CruiseTask
		reqTaskType *string
		reqConfig   *models.TaskConfig
		want        bool
	}{
		{
			// 终审发现的绕过：只传 cruise_id + enabled 启用既存漏洞扫描巡航。
			name:    "既存 vuln_scan 且请求不带 task_type/config",
			current: models.CruiseTask{TaskType: models.TaskTypeVulnScan},
			want:    true,
		},
		{
			name:    "既存 custom 带危险 scan_types 且请求不带字段",
			current: models.CruiseTask{TaskType: models.TaskTypeCustom, Config: dangerConfig},
			want:    true,
		},
		{
			name:        "普通巡航更新为 full",
			current:     models.CruiseTask{TaskType: models.TaskTypePortScan},
			reqTaskType: &full,
			want:        true,
		},
		{
			name:      "只换 config：config 整体替换，task_type 仍是 vuln_scan",
			current:   models.CruiseTask{TaskType: models.TaskTypeVulnScan, Config: dangerConfig},
			reqConfig: &safeConfig,
			want:      true,
		},
		{
			name:      "普通巡航的 config 夹带危险 scan_types",
			current:   models.CruiseTask{TaskType: models.TaskTypePortScan},
			reqConfig: &dangerConfig,
			want:      true,
		},
		{
			// 降级放行：请求把危险巡航改成非危险类型，不需要 scans:run。
			name:        "既存 vuln_scan 降级为 port_scan",
			current:     models.CruiseTask{TaskType: models.TaskTypeVulnScan},
			reqTaskType: &portScan,
			want:        false,
		},
		{
			name:    "普通巡航只改启停",
			current: models.CruiseTask{TaskType: models.TaskTypeCrawler},
			want:    false,
		},
	}
	for _, c := range cases {
		cur := c.current
		if got := cruiseUpdateTouchesDangerous(&cur, c.reqTaskType, c.reqConfig); got != c.want {
			t.Fatalf("用例 %s：期望 %v 实际 %v", c.name, c.want, got)
		}
	}
	if cruiseUpdateTouchesDangerous(nil, nil, nil) {
		t.Fatalf("current 为 nil 应返回 false，不 panic")
	}
}

// 巡航返回统一过掩码：凭据不回显（AGENTS 硬规则 6 的专项用例）。
func TestMaskCruiseForMCP(t *testing.T) {
	c := &models.CruiseTask{}
	c.Digital.Password = "p@ssw0rd-secret-value"
	c.Digital.Cookie = "session=abcdef123456; path=/"
	maskCruiseForMCP(c)
	if strings.Contains(c.Digital.Password, "secret-value") || c.Digital.Password == "p@ssw0rd-secret-value" {
		t.Fatalf("password 未按掩码返回: %q", c.Digital.Password)
	}
	if strings.Contains(c.Digital.Cookie, "abcdef123456") {
		t.Fatalf("cookie 未按掩码返回: %q", c.Digital.Cookie)
	}
	if c.Digital.Password != "p@ss****alue" {
		t.Fatalf("掩码口径应只留头尾 4 位，实际 %q", c.Digital.Password)
	}

	short := &models.CruiseTask{}
	short.Digital.Password = "abc"
	short.Digital.Cookie = ""
	maskCruiseForMCP(short)
	if short.Digital.Password != "****" || short.Digital.Cookie != "" {
		t.Fatalf("短值应整体打码、空值保持为空，实际 %q / %q", short.Digital.Password, short.Digital.Cookie)
	}

	maskCruiseForMCP(nil) // 不应 panic
}
