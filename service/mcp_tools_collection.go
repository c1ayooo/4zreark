package service

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// collectionTools 是采集目标与巡航的工具组（信息收集模块重设计 D 环节）：
//   - 采集目标三件事：list_collection_targets（合并表：种子 / 企业候选 / 发现候选）、
//     collect_seeds（触发采集）、set_seed_enabled（停用/启用）——替代逐表散查；
//   - 巡航两件事：list_cruises（查询）、upsert_cruise（新建/编辑合一）。
//
// 权限口径（scope 只取 mcp_scopes.go 目录既有值）：
//   - 种子域沿用 governance:read / governance:write（与既有 list_seeds / create_seed 一致）；
//   - 巡航并入治理域：巡航与种子/监控计划同属采集调度，HTTP 侧的 cruise:write 是
//     RBAC 角色权限码，MCP 的 scope 是密钥级白名单，不再另开一档（决策登记在
//     docs/contracts/collection-mcp.md）；
//   - 合并表是唯一用「任一权限」的工具：它按 key 实际持有的读权限过滤来源
//     （governance:read→种子、enterprise:read→企业候选、assets:read→发现候选），
//     可见性扩大不外扩数据，与 HTTP 侧 RequireAnyPermission 的意图一致；
//   - 巡航会把调度带向真实扫描：task_type 为 vuln_scan / bruteforce / full
//     （full 是全量预设，执行器固定开漏洞扫描），或 config.scan_types 命中
//     危险模块时，额外要求 scans:run——漏洞扫描与弱口令是危险能力（AGENTS
//     硬规则 4），密钥必须显式授权；新建按请求值判定，更新/启用按更新后的
//     完整状态判定（只传 cruise_id + enabled 的启停同样过闸）。
//
// 项目边界沿用 resolveKeyProject / optionalProject / ensureProjectAllowed；
// 数字资产巡航凭据只写不回显，返回前统一过 maskCruiseForMCP。
func (s *MCPService) collectionTools() []mcpToolHandler {
	projectIDProp := map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略"}

	return []mcpToolHandler{
		{
			Tool: mcpTool{
				Name:  "list_collection_targets",
				Title: "列出采集目标",
				Description: "采集目标合并表（只读）：七类采集种子（src=seed）＋企业候选域名（src=enterprise）＋被动发现候选（src=discovery）一次列出，" +
					"等价于页面「采集目标」。按 key 实际持有的读权限返回来源：governance:read→种子、enterprise:read→企业候选、assets:read→发现候选，" +
					"缺哪段权限就省哪段来源。src=seed 的行可用 collect_seeds / set_seed_enabled 继续；" +
					"状态口径：seed 用 enabled/disabled，discovery 用 pending/accepted/rejected，enterprise 用 candidate/imported/rejected。",
				InputSchema: inputSchema(map[string]any{
					"project_id": projectIDProp,
					"src": map[string]any{
						"type": "string", "enum": []string{"seed", "enterprise", "discovery"},
						"description": "只看某个来源；留空返回全部有权读取的来源",
					},
					"status":  map[string]any{"type": "string", "description": "按状态过滤，取值见各 src 的状态口径"},
					"keyword": map[string]any{"type": "string", "description": "按值（域名/IP/公司名等）包含匹配"},
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 50, "description": "返回条数上限"},
				}),
				Annotations: readOnlyAnnotations(),
			},
			AnyScopes: []string{ScopeGovernanceRead, ScopeEnterpriseRead, ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listCollectionTargets(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "collect_seeds",
				Title: "触发种子采集",
				Description: "把资产组的采集种子加入收集队列（异步执行，数据随后落库）。只对 domain / company / cert 三类种子生效；" +
					"已停用、无收集能力或已在队列中的种子会跳过并在 skipped 里给出原因。seed_ids 省略 = 该资产组全部可用种子。",
				InputSchema: inputSchema(map[string]any{
					"project_id": projectIDProp,
					"seed_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "种子 ID 列表；省略 = 全部可用种子"},
				}),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeGovernanceWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.collectSeeds(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "set_seed_enabled",
				Title:       "停用/启用种子",
				Description: "启用或停用采集种子。停用后不再参与采集与计划展开（计划保留，重新启用即恢复原定节奏）。",
				InputSchema: inputSchema(map[string]any{
					"seed_id": map[string]any{"type": "integer", "minimum": 1},
					"enabled": map[string]any{"type": "boolean", "description": "true=启用，false=停用；必传，避免误触"},
				}, "seed_id", "enabled"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeGovernanceWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.setSeedEnabled(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "list_cruises",
				Title: "列出巡航",
				Description: "列出巡航任务（到点自动对资产组目标发起采集/扫描的周期调度）。返回名称、归属资产组、cron、启停状态与最近执行摘要；" +
					"数字资产巡航的凭据只回掩码。search 按名称/描述模糊匹配；project_id 过滤单个资产组的巡航。",
				InputSchema: inputSchema(map[string]any{
					"project_id": projectIDProp,
					"search":     map[string]any{"type": "string", "description": "按名称/描述模糊匹配"},
					"page":       map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size":  map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
				}),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeGovernanceRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listCruises(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "upsert_cruise",
				Title: "新建/更新巡航",
				Description: "新建或更新巡航任务：传 cruise_id 即更新（未传字段保持不变），不传即新建。可设名称、归属资产组、调度周期" +
					"（cron_expr，5 段 cron）、时区、目标来源（static 固定目标需 targets / project 用资产组资产）、目标类型" +
					"（domain/ip/url/cidr/digital_assets）、任务类型 task_type、通知开关与 enabled 启停；新建默认停用，传 enabled=true 立即启用。" +
					"task_type 为 vuln_scan / bruteforce / full（或 config.scan_types 命中漏洞扫描 / 弱口令 / PoC 模块）时额外要求 scans:run——漏洞扫描与弱口令是危险能力；" +
					"更新/启用按更新后的完整状态判定，只传 cruise_id + enabled 的启停同样过闸。" +
					"数字资产巡航（kind=digital_assets）的凭据只写不回显，响应里是掩码。",
				InputSchema: inputSchema(map[string]any{
					"cruise_id":  map[string]any{"type": "string", "description": "巡航 ID（list_cruises 返回的 id）；传了走更新，不传走新建"},
					"project_id": projectIDProp,
					"name":       map[string]any{"type": "string", "description": "巡航名称；新建必填"},
					"cron_expr":  map[string]any{"type": "string", "description": "5 段 cron 表达式（分 时 日 月 周），如 \"0 2 * * *\"；新建必填"},
					"timezone":   map[string]any{"type": "string", "default": "Asia/Shanghai"},
					"kind":       map[string]any{"type": "string", "enum": []string{"scan", "digital_assets", "enterprise_deep"}, "description": "巡航类型；留空为 scan（创建后不可改）"},
					"target_source": map[string]any{
						"type": "string", "enum": []string{"static", "project"},
						"description": "static=固定目标列表（需 targets）；project=资产组资产即目标；留空为 static",
					},
					"targets":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "static 模式的目标列表"},
					"target_type":        map[string]any{"type": "string", "enum": []string{"domain", "ip", "url", "cidr", "digital_assets"}, "description": "static 模式的目标类型；留空为 domain"},
					"task_type":          map[string]any{"type": "string", "description": "扫描巡航的任务类型（port_scan/subdomain/fingerprint/crawler/dir_scan/vuln_scan/bruteforce/full/collection 等），scan 巡航必填"},
					"config":             map[string]any{"type": "object", "description": "任务配置（与任务模板的 config 同构，可含 scan_types）"},
					"digital":            map[string]any{"type": "object", "description": "数字资产巡航配置（kind=digital_assets）；凭据只写不回显"},
					"description":        map[string]any{"type": "string"},
					"notify_on_complete": map[string]any{"type": "boolean", "description": "巡航完成后通知"},
					"notify_on_vuln":     map[string]any{"type": "boolean", "description": "发现漏洞时通知"},
					"notify_channels":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "通知渠道名列表"},
					"tags":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"enabled":            map[string]any{"type": "boolean", "description": "启停；新建默认停用"},
				}),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeGovernanceWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.upsertCruise(ctx, key, args)
			},
		},
	}
}

// collectionTargetReadableSrcs 算出调用方可读的合并表来源：按 key 实际持有的读权限
// 逐段放行，缺哪段就少哪段数据，而不是整表拒绝。
func collectionTargetReadableSrcs(key *repo.APIKey) []repo.CollectionTargetSrc {
	out := make([]repo.CollectionTargetSrc, 0, 3)
	if hasScope(key, ScopeGovernanceRead) {
		out = append(out, repo.TargetSrcSeed)
	}
	if hasScope(key, ScopeEnterpriseRead) {
		out = append(out, repo.TargetSrcEnterprise)
	}
	if hasScope(key, ScopeAssetsRead) {
		out = append(out, repo.TargetSrcDiscovery)
	}
	return out
}

func (s *MCPService) listCollectionTargets(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64 `json:"project_id"`
		Src       string `json:"src"`
		Status    string `json:"status"`
		Keyword   string `json:"keyword"`
		Limit     int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := optionalProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}

	allowed := collectionTargetReadableSrcs(key)
	src := repo.CollectionTargetSrc(strings.TrimSpace(args.Src))
	if src != "" {
		readable := false
		for _, a := range allowed {
			if a == src {
				readable = true
				break
			}
		}
		if !readable {
			return toolError("该 API key 缺少读取 " + string(src) + " 来源的权限（需要 governance:read / enterprise:read / assets:read 之一）")
		}
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}

	store := repo.NewCollectionRepo()
	if store == nil {
		return toolError("数据层未初始化")
	}
	fetch := func(src string) ([]*repo.CollectionTarget, int64, error) {
		return store.ListTargets(ctx, repo.CollectionTargetFilter{
			ProjectID: projectID, Src: src, Status: args.Status, Keyword: args.Keyword,
			Page: 1, PageSize: 100,
		})
	}

	var (
		items []*repo.CollectionTarget
		total int64
	)
	switch {
	case src != "":
		items, total, err = fetch(string(src))
		if err != nil {
			return toolError("读取采集目标失败: " + err.Error())
		}
	case len(allowed) == 3:
		// 三段来源都可读：一次查询拿全量，避免归并排序。
		items, total, err = fetch("")
		if err != nil {
			return toolError("读取采集目标失败: " + err.Error())
		}
	default:
		// 只有一部分来源可读：逐段取再按创建时间归并；每段最多 100 条，
		// 对 Agent 消费一页目标清单足够。
		for _, a := range allowed {
			part, partTotal, err := fetch(string(a))
			if err != nil {
				return toolError("读取采集目标失败: " + err.Error())
			}
			items = append(items, part...)
			total += partTotal
		}
		sort.SliceStable(items, func(i, j int) bool {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		})
		if len(items) > limit {
			items = items[:limit]
		}
	}
	if items == nil {
		items = []*repo.CollectionTarget{}
	}
	srcs := make([]string, 0, len(allowed))
	for _, a := range allowed {
		srcs = append(srcs, string(a))
	}
	return toolOK(map[string]any{
		"items": items, "total": total, "limit": limit,
		"sources": srcs, // 本次实际包含的来源；key 缺某段读权限时这里会变短
	})
}

func (s *MCPService) collectSeeds(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64  `json:"project_id"`
		SeedIDs   []int64 `json:"seed_ids"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	all := len(args.SeedIDs) == 0
	enqueued, skipped, err := s.seedCollect.Enqueue(ctx, projectID, args.SeedIDs, all)
	if err != nil {
		return toolError("触发采集失败: " + err.Error())
	}
	return toolOK(map[string]any{
		"project_id": projectID,
		"enqueued":   enqueued,
		"skipped":    skipped,
		"note":       "采集异步执行，数据落地需要时间；可用 list_collection_targets 与任务列表观察进展",
	})
}

func (s *MCPService) setSeedEnabled(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SeedID  int64 `json:"seed_id"`
		Enabled *bool `json:"enabled"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.Enabled == nil {
		return toolError("需要显式传 enabled（true=启用 / false=停用）")
	}
	if _, err := s.seedFor(ctx, key, args.SeedID); err != nil {
		return toolError(err.Error())
	}
	if err := s.governance.SetSeedEnabled(ctx, args.SeedID, *args.Enabled); err != nil {
		return toolError("启停种子失败: " + err.Error())
	}
	return toolOK(map[string]any{"seed_id": args.SeedID, "enabled": *args.Enabled})
}

func (s *MCPService) listCruises(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64 `json:"project_id"`
		Search    string `json:"search"`
		Page      int    `json:"page"`
		PageSize  int    `json:"page_size"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := optionalProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	page := args.Page
	if page < 1 {
		page = 1
	}
	pageSize := args.PageSize
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}

	var (
		items []models.CruiseTask
		total int64
	)
	if projectID > 0 {
		items, total, err = s.cruise.ListCruisesByProject(projectID, page, pageSize, args.Search)
	} else {
		// 零值 workspace = 不过滤工作区，与 HTTP 不带 X-Workspace-ID 的行为一致。
		items, total, err = s.cruise.ListCruises(oid.ObjectID{}, page, pageSize, args.Search)
	}
	if err != nil {
		return toolError("读取巡航失败: " + err.Error())
	}
	for i := range items {
		maskCruiseForMCP(&items[i])
	}
	return toolOK(map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
	})
}

// dangerousScanModule 判断 scan_types 里的一个模块名是否执行器会认成
// 「漏洞扫描 / 弱口令 / gogo PoC」这三类危险能力。scan_types 对所有流水线
// 任务类型生效（task_executor.go 的 applyScanTypes 无差别覆盖模块开关），
// 按 pipeline.ModuleSetFromScanTypes 的归一化（小写、去首尾空白）与别名
// 拼写比对——别让 "vuln" / "weak_pwd" 这类执行器认得的写法绕过判定；
// gogo_poc / port_poc 会把 gogo 内置 PoC 命中写成漏洞结果，同属 AGENTS
// 硬规则 4 的危险能力。
func dangerousScanModule(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vuln_scan", "vulnscan", "vuln",
		"bruteforce", "weak_pwd", "weakpwd", "weak_cred",
		"gogo_poc", "port_poc":
		return true
	}
	return false
}

// cruiseTouchesDangerousScan 判断巡航是否会调度到危险扫描能力（AGENTS 硬规则 4）：
// 任务类型本身命中，或 config.scan_types 命中都算。full 是全量预设，执行器
// 固定开 VulnScan（task_executor.go 的 TaskTypeFull 分支），与前端
// CruiseEditDialog 的 VULN_TASK_TYPES 同口径，不能只认 vuln_scan / bruteforce。
func cruiseTouchesDangerousScan(taskType models.TaskType, config models.TaskConfig) bool {
	switch taskType {
	case models.TaskTypeVulnScan, models.TaskTypeBruteforce, models.TaskTypeFull:
		return true
	}
	for _, t := range config.ScanTypes {
		if dangerousScanModule(t) {
			return true
		}
	}
	return false
}

// cruiseUpdateTouchesDangerous 按更新后的完整状态判定危险能力闸：task_type /
// config 未随请求给出时沿用既有巡航值（UpdateCruise 是字段级覆盖，未传即保留）。
// 只传 cruise_id（+enabled）的更新与启停因此同样过闸——否则 governance:write
// 的 key 可以把既存的漏洞扫描巡航翻成启用。
func cruiseUpdateTouchesDangerous(current *models.CruiseTask, reqTaskType *string, reqConfig *models.TaskConfig) bool {
	if current == nil {
		return false
	}
	taskType := current.TaskType
	if reqTaskType != nil {
		taskType = models.TaskType(strings.TrimSpace(*reqTaskType))
	}
	cfg := current.Config
	if reqConfig != nil {
		cfg = *reqConfig
	}
	return cruiseTouchesDangerousScan(taskType, cfg)
}

// cruiseDangerousScanMessage 危险能力闸（新建与更新两段）的统一拒绝文案。
func cruiseDangerousScanMessage() string {
	return "巡航会调度漏洞扫描 / 弱口令 / PoC（task_type 为 vuln_scan / bruteforce / full，或 config.scan_types 命中）属危险能力，该 API key 需要 scans:run 权限"
}

// maskCruiseForMCP 与 api 包 maskCruiseDigital 同语义：数字资产会话凭据只回掩码，
// 解密后的明文不出服务层（AGENTS 硬规则 6）。
func maskCruiseForMCP(c *models.CruiseTask) {
	if c == nil {
		return
	}
	c.Digital.Password = maskSecret(c.Digital.Password)
	c.Digital.Cookie = maskSecret(c.Digital.Cookie)
}

func (s *MCPService) upsertCruise(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		CruiseID         string                      `json:"cruise_id"`
		ProjectID        *int64                      `json:"project_id"`
		Name             *string                     `json:"name"`
		CronExpr         *string                     `json:"cron_expr"`
		Timezone         *string                     `json:"timezone"`
		Kind             *string                     `json:"kind"`
		TargetSource     *string                     `json:"target_source"`
		Targets          []string                    `json:"targets"`
		TargetType       *string                     `json:"target_type"`
		TaskType         *string                     `json:"task_type"`
		Config           *models.TaskConfig          `json:"config"`
		Digital          *models.DigitalCruiseConfig `json:"digital"`
		Description      *string                     `json:"description"`
		NotifyOnComplete *bool                       `json:"notify_on_complete"`
		NotifyOnVuln     *bool                       `json:"notify_on_vuln"`
		NotifyChannels   []string                    `json:"notify_channels"`
		Tags             []string                    `json:"tags"`
		Enabled          *bool                       `json:"enabled"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}

	// 危险能力闸先于项目边界（新建段，按请求值判定）：漏洞扫描 / 弱口令 / 全量
	// 预设的巡航要求密钥显式持有 scans:run。
	taskType := models.TaskType(strings.TrimSpace(derefOr(args.TaskType, "")))
	cfg := models.TaskConfig{}
	if args.Config != nil {
		cfg = *args.Config
	}
	if cruiseTouchesDangerousScan(taskType, cfg) && !hasScope(key, ScopeScansRun) {
		return toolError(cruiseDangerousScanMessage())
	}

	// 更新路径：先取现有巡航做归属校验（不存在时按不存在报，不泄露其它资产组的巡航）。
	if args.CruiseID != "" {
		current, err := s.cruise.GetCruise(args.CruiseID)
		if err != nil {
			if errors.Is(err, repo.ErrNotFound) {
				return toolError("巡航不存在或不在该 API key 的授权范围内")
			}
			return toolError("读取巡航失败: " + err.Error())
		}
		if err := ensureProjectAllowed(key, current.ProjectID); err != nil {
			return toolError(err.Error())
		}
		// 危险能力闸更新段：按「本次请求落库后的完整状态」判定，先于任何写库与
		// 启停动作——只传 cruise_id（+enabled）也要过闸，否则 governance:write 的
		// key 可以把既存漏洞扫描巡航翻成启用。
		if cruiseUpdateTouchesDangerous(current, args.TaskType, args.Config) && !hasScope(key, ScopeScansRun) {
			return toolError(cruiseDangerousScanMessage())
		}
		if args.ProjectID != nil && *args.ProjectID > 0 {
			if _, err := resolveKeyProject(key, args.ProjectID); err != nil {
				return toolError(err.Error())
			}
		}
		req := models.CruiseTaskUpdateRequest{
			Name:             args.Name,
			Description:      args.Description,
			ProjectID:        args.ProjectID,
			TargetSource:     args.TargetSource,
			CronExpr:         args.CronExpr,
			Timezone:         args.Timezone,
			Targets:          args.Targets,
			TargetType:       args.TargetType,
			Config:           args.Config,
			Digital:          args.Digital,
			NotifyOnComplete: args.NotifyOnComplete,
			NotifyOnVuln:     args.NotifyOnVuln,
			NotifyChannels:   args.NotifyChannels,
			Tags:             args.Tags,
		}
		if args.TaskType != nil {
			t := models.TaskType(strings.TrimSpace(*args.TaskType))
			req.TaskType = &t
		}
		if err := s.cruise.UpdateCruise(args.CruiseID, &req); err != nil {
			return toolError("更新巡航失败: " + err.Error())
		}
		enabled := current.Status == models.CruiseStatusEnabled
		if args.Enabled != nil {
			if err := applyCruiseEnabled(s.cruise, args.CruiseID, *args.Enabled); err != nil {
				return toolError("启停巡航失败: " + err.Error())
			}
			enabled = *args.Enabled
		}
		final, err := s.cruise.GetCruise(args.CruiseID)
		if err != nil {
			return toolError("读取巡航失败: " + err.Error())
		}
		maskCruiseForMCP(final)
		return toolOK(map[string]any{"cruise": final, "updated": true, "enabled": enabled})
	}

	// 新建路径：名称与 cron 必填，项目边界按 resolveKeyProject（绑定 key 固定自己的资产组）。
	name := strings.TrimSpace(derefOr(args.Name, ""))
	if name == "" {
		return toolError("新建巡航需要 name")
	}
	cronExpr := strings.TrimSpace(derefOr(args.CronExpr, ""))
	if cronExpr == "" {
		return toolError("新建巡航需要 cron_expr（5 段 cron，如 \"0 2 * * *\"）")
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	if projectID <= 0 {
		return toolError("新建巡航需要 project_id")
	}
	// MCP 创建的巡航不挂用户与工作区（API key 没有这两维），zero oid 落库为空。
	req := models.CruiseTaskCreateRequest{
		Name:             name,
		Description:      derefOr(args.Description, ""),
		ProjectID:        projectID,
		Kind:             derefOr(args.Kind, ""),
		TargetSource:     derefOr(args.TargetSource, ""),
		CronExpr:         cronExpr,
		Timezone:         derefOr(args.Timezone, ""),
		Targets:          args.Targets,
		TargetType:       derefOr(args.TargetType, ""),
		TaskType:         taskType,
		NotifyOnComplete: boolVal(args.NotifyOnComplete),
		NotifyOnVuln:     boolVal(args.NotifyOnVuln),
		NotifyChannels:   args.NotifyChannels,
		Tags:             args.Tags,
	}
	if args.Config != nil {
		req.Config = *args.Config
	}
	if args.Digital != nil {
		req.Digital = *args.Digital
	}
	cruise, err := s.cruise.CreateCruise(&req, oid.ObjectID{}, oid.ObjectID{})
	if err != nil {
		return toolError("创建巡航失败: " + err.Error())
	}
	if args.Enabled != nil && *args.Enabled {
		if err := s.cruise.EnableCruise(cruise.ID.Hex()); err != nil {
			return toolError("启用巡航失败: " + err.Error())
		}
		final, err := s.cruise.GetCruise(cruise.ID.Hex())
		if err != nil {
			return toolError("读取巡航失败: " + err.Error())
		}
		cruise = final
	}
	maskCruiseForMCP(cruise)
	return toolOK(map[string]any{"cruise": cruise, "created": true})
}

// applyCruiseEnabled 把 enabled 布尔落成巡航的启停动作。
func applyCruiseEnabled(svc *CruiseService, cruiseID string, enabled bool) error {
	if enabled {
		return svc.EnableCruise(cruiseID)
	}
	return svc.DisableCruise(cruiseID)
}

func derefOr[T any](p *T, fallback T) T {
	if p == nil {
		return fallback
	}
	return *p
}

func boolVal(p *bool) bool {
	return p != nil && *p
}
