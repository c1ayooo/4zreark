package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// aggregateTools 是 P5 Agent 面的聚合工具（docs/contracts/arl-baseline.md §6 P5），
// 工具名与 ARL-Next mcp-server/server.py 的同名工具对齐：外部 agent 按
// 「鸟瞰（get_attack_surface_summary）→ 定向搜（search_assets）→ 画像（get_enterprise_profile）」
// 一次走通。五个工具全部只读：不发包、不写库；经 toolRegistry 注册后自动纳入
// 工具总闸（mcp_tool_switches）与分钟级速率配额，与其它工具同一治理面。
//
// 权限口径：
//   - 项目绑定沿用 resolveKeyProject / ensureProjectAllowed：绑定项目的 key 只看自己的项目；
//   - 跨项目档（集团 / 全库）沿用 MCP 既有的 requireGlobalKey——API key 没有 JWT 角色，
//     P2 在 HTTP 层按 admin/operator 收口的全库档，在 MCP 侧的对应物就是「全部项目」的 key；
//   - 集团档的可见性复用 P2 集团层既有判定（ProjectGroupService.Get），不另造；
//   - 漏洞摘要沿用漏洞域工具的口径（仅「全部项目」的 key 且持有 vulns:read）；
//   - 读权限点与 HTTP 同一份数据的口径对齐，不用「任一」把读权限外扩（assets:read 是
//     未指定 scope 时的默认回落，任何「任一」里有它就等于对全部 key 开放）：
//     鸟瞰 = assets:read（/assets/dimensions/* 同为 asset:read），企业画像 = enterprise:read
//     （与 enterprise_search 同口径；/enterprise-entities* 为 digital:read），策略 = tasks:read
//     （/tasks/templates 为 task:read；ListTaskTemplates 不按 is_public 过滤，下发的是全部模板）。
func (s *MCPService) aggregateTools() []mcpToolHandler {
	return []mcpToolHandler{
		{
			Tool: mcpTool{
				Name:  "get_attack_surface_summary",
				Title: "攻击面鸟瞰",
				Description: "攻击面鸟瞰（只读，不发包）：一次调用返回一个范围的资产计数与各维度 TOP——TOP 指纹（资产页签「指纹统计」同口径）、TOP 端口（按 scheme+port 聚合站点数，标记非标端口）、TOP 服务（已识别的服务名）、WIH 接口候选分类 TOP（按响应 Content-Type 归类）、TOP C 段（/24）、漏洞摘要（按严重度计数）。" +
					"范围用 scope_tier 选择：project（默认，按 project_id）/ group（集团旗下全部资产组，需 group_id）/ all（全库，仅「全部资产组」的 key）。" +
					"返回：scope、top_n、counts{sites,reachable,lost,new_within_7d,domains,ips,endpoints,records}、top_fingerprints[{rule_id,name,category,site_count,last_seen}]、" +
					"top_ports[{scheme,port,site_count,non_standard}]、top_services[{service,site_count}]、top_wih_classes[{class,label,count,verified_count}] 与 wih_total/wih_verified、" +
					"top_c_segments[{cidr,ip_count,host_count,last_seen}]、vulns{by_severity,open_by_severity,total,open}、errors（某段查询失败时列出段名——缺段不等于零）、notes（口径说明）。" +
					"vulns 仅当 key 为「全部资产组」且持有 vulns:read 时返回，否则为 null 并附 vulns_note。建议作为侦察第一步：先鸟瞰，再用 search_assets 定向检索。",
				InputSchema: inputSchema(map[string]any{
					"scope_tier": map[string]any{
						"type": "string", "enum": []string{mcpScopeTierProject, mcpScopeTierGroup, mcpScopeTierAll},
						"default":     mcpScopeTierProject,
						"description": "范围档：project=单个资产组（按 project_id）；group=集团旗下全部资产组（需 group_id）；all=全库（仅「全部资产组」的 key）。三者互斥",
					},
					"project_id": map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID，scope_tier=project 时使用；绑定资产组的 key 可省略"},
					"group_id":   map[string]any{"type": "integer", "minimum": 1, "description": "集团 ID（来自 list_asset_groups），scope_tier=group 时必填"},
					"top_n": map[string]any{
						"type": "integer", "minimum": 1, "maximum": 50, "default": 10,
						"description": "各 TOP 列表的条数上限，默认 10，最大 50",
					},
				}),
				Annotations: readOnlyAnnotations(),
			},
			// projects:read 的语义是「项目采集状态等扩展信息」，不单独放行资产维度的
			// 指纹 / 端口 / 服务 / WIH / C 段聚合。
			Scopes: []string{ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.attackSurfaceSummary(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "search_assets",
				Title:       "多维资产检索",
				Description: "按资产组（project_id）分页检索资产，一次调用只查一个维度 kind：" + strings.Join(assetSearchKindEnum, "/") + "。" + assetSearchKindNote + " 参数与返回同 list_assets（list_assets 是同一实现的兼容入口，两者可互换）。",
				InputSchema: assetSearchInputSchema(),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listAssets(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "get_enterprise_profile",
				Title: "企业画像",
				Description: "企业画像（只读，不发包、不触发采集）：把企业实体、关联的 ICP 备案快照与数字资产（APP/小程序/公众号等）聚合在一起。两种用法：" +
					"① keyword=企业名/统一社会信用代码/法人关键词 → 分页返回匹配的企业列表 enterprises{items,total,page,page_size}，每条带 icp_filing_count 与 digital_count，用来挑目标；" +
					"② enterprise_id=（来自①）→ 返回单个企业画像：enterprise（工商与采集信息）、icp_filings{items,total,page,page_size}（主办单位=企业名，或备案号/备案域名命中的备案快照，按域名排序）、digital_assets{items,total,page,page_size,truncated}（company=企业名的数字资产）。" +
					"page/page_size 对②的两个子列表同时生效。绑定资产组的 key 只能查自己资产组；未绑定的 key 做①时必须传 project_id，做②时可省略（传了则必须与企业归属一致）。",
				InputSchema: inputSchema(map[string]any{
					"project_id":    map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略。keyword 检索时未绑定的 key 必填；按 enterprise_id 取画像时可省略"},
					"keyword":       map[string]any{"type": "string", "description": "企业检索关键词（匹配企业名/统一社会信用代码/法人）"},
					"enterprise_id": map[string]any{"type": "integer", "minimum": 1, "description": "企业实体 ID（keyword 检索结果的 id），传它即返回单个企业画像"},
					"page":          map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size":     map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
				}),
				Annotations: readOnlyAnnotations(),
			},
			// 企业画像下发企业实体（法人、备案号、域名）、ICP 备案快照与数字资产，
			// 与 enterprise_search 同口径只认 enterprise:read。
			Scopes: []string{ScopeEnterpriseRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.enterpriseProfile(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "list_asset_groups",
				Title: "资产组与集团列表",
				Description: "列出资产组与集团（project_groups），带计数（只读）。返回 groups{items[{id,name,description,project_count}],total,truncated} 与 " +
					"projects{items[{id,code,name,region,group_id,group_name,collection_paused,asset_count,record_count,lost_count,seed_count,updated_at}],total,page,page_size}。" +
					"page/page_size 翻资产组列表（集团整份返回，一次最多取 1000 个，超出时 truncated=true）；keyword 对资产组的名称/编码与集团的名称/描述做模糊匹配，groups.total 是过滤后的数量。" +
					"绑定资产组的 key 只返回自己的资产组、不返回集团。拿到 project_id / group_id 后可传给 get_attack_surface_summary 或 search_assets。",
				InputSchema: inputSchema(map[string]any{
					"keyword":   map[string]any{"type": "string", "description": "模糊匹配资产组名称/编码或集团名称/描述"},
					"page":      map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
				}),
				Annotations: readOnlyAnnotations(),
			},
			AnyScopes: []string{ScopeAssetsRead, ScopeProjectsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listAssetGroups(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "list_policies",
				Title: "策略列表",
				Description: "分页列出策略（界面「策略」＝任务模板 task_templates）与能力摘要（只读）。每条返回 id、name、description、type、is_public、preset（fast/normal/deep/custom 预设档）、" +
					"modules[{key,label}]（启用的模块芯片）、has_vuln_modules（含漏洞扫描/暴露面探测，与策略页「含漏洞模块」同口径）、has_dangerous_modules（漏洞扫描/暴露面/端口 PoC/弱口令任一开启）、" +
					"vuln{vuln_scan,exposure_scan,gogo_poc,weak_cred,poc_ids,poc_tags,severity_filter}（漏洞相关开关状态）、config（可直接传给 create_task 的任务配置，已剔除测绘引擎密钥、物化词表与平台盖章字段 ua_seed / deny_template_ids——这两项 create_task 会按平台当前值重新盖章）、updated_at。" +
					"keyword 按名称/描述模糊匹配。策略是下发任务的模板：选中后把 type 与 config 原样传给 create_task。",
				InputSchema: inputSchema(map[string]any{
					"keyword":   map[string]any{"type": "string", "description": "模糊匹配策略名称/描述"},
					"page":      map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
				}),
				Annotations: readOnlyAnnotations(),
			},
			// 策略＝任务模板，与 HTTP /tasks/templates 同口径只认 tasks:read：
			// 模板没有项目维度，下发的是全部模板（含非公开的），不能凭资产 / 项目的读权限拿到。
			Scopes: []string{ScopeTasksRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listPolicies(ctx, key, args)
			},
		},
	}
}

// ---------------------------------------------------------------- 公共：范围与分页

const (
	mcpScopeTierProject = "project"
	mcpScopeTierGroup   = "group"
	mcpScopeTierAll     = "all"
	// mcpSurfaceTopNMax 是鸟瞰各 TOP 列表的行数上限（与入参 maximum、仓储上限三处一致）。
	mcpSurfaceTopNMax = 50
	// mcpSurfaceTimeout 是一次鸟瞰的总时长上限：全库档下每段是一次全表聚合，
	// 宁可让慢段超时进 errors，也不让一次调用占住连接到 HTTP 超时。
	mcpSurfaceTimeout = 25 * time.Second
	// mcpAggregateTimeout 是其余聚合工具的单次上限（都是按项目的小查询）。
	mcpAggregateTimeout = 15 * time.Second
)

// normalizeMCPPage 归一分页：page<1→1，page_size 缺省 def、越界截到 max。
func normalizeMCPPage(page, pageSize, def, max int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = def
	}
	if pageSize > max {
		pageSize = max
	}
	return page, pageSize
}

// mcpSurfaceArgs 是 get_attack_surface_summary 的入参。
type mcpSurfaceArgs struct {
	ProjectID *int64 `json:"project_id"`
	GroupID   *int64 `json:"group_id"`
	ScopeTier string `json:"scope_tier"`
	TopN      int    `json:"top_n"`
}

// errSurfaceTierGlobal 是绑定项目的 key 请求跨项目档时的统一文案。
func errSurfaceTierGlobal(tier string) error {
	return fmt.Errorf("scope_tier=%s 跨资产组，只对「全部资产组」的 API key 开放；绑定资产组的 key 只能按 scope_tier=project 查自己的资产组", tier)
}

// parseSurfaceScope 把鸟瞰入参收口成 repo.ExportScope（P2 导出侧同一范围结构）。
// 只做参数与密钥边界的判定，不碰数据库；集团存在性另由 ensureSurfaceGroup 校验。
//
// all 档的权限判定不另造：P2 的全库档在 HTTP 层按 JWT 角色（admin/operator）收口
// （api/assets_handler.go roleAllowsAllScope），API key 没有角色，MCP 侧既有的对应物就是
// requireGlobalKey——「全部项目」的 key 由管理员签发，等价于全库授权。
func parseSurfaceScope(key *repo.APIKey, args mcpSurfaceArgs) (repo.ExportScope, string, error) {
	tier := strings.ToLower(strings.TrimSpace(args.ScopeTier))
	if tier == "" {
		tier = mcpScopeTierProject
	}
	switch tier {
	case mcpScopeTierProject, mcpScopeTierGroup, mcpScopeTierAll:
	default:
		return repo.ExportScope{}, "", errors.New("scope_tier 只支持 project / group / all")
	}
	if args.ProjectID != nil && *args.ProjectID <= 0 {
		return repo.ExportScope{}, "", errors.New("project_id 非法")
	}
	if args.GroupID != nil && *args.GroupID <= 0 {
		return repo.ExportScope{}, "", errors.New("group_id 非法")
	}
	hasProject := args.ProjectID != nil
	hasGroup := args.GroupID != nil

	switch tier {
	case mcpScopeTierAll:
		if err := requireGlobalKey(key); err != nil {
			return repo.ExportScope{}, "", errSurfaceTierGlobal(tier)
		}
		if hasProject || hasGroup {
			return repo.ExportScope{}, "", errors.New("scope_tier=all 是全库档，不要再传 project_id / group_id（档位互斥）")
		}
		return repo.ExportScope{All: true}, tier, nil
	case mcpScopeTierGroup:
		if err := requireGlobalKey(key); err != nil {
			return repo.ExportScope{}, "", errSurfaceTierGlobal(tier)
		}
		if !hasGroup {
			return repo.ExportScope{}, "", errors.New("scope_tier=group 需要 group_id（来自 list_asset_groups）")
		}
		if hasProject {
			return repo.ExportScope{}, "", errors.New("scope_tier=group 时不要传 project_id（档位互斥）")
		}
		return repo.ExportScope{GroupID: *args.GroupID, GroupTier: true}, tier, nil
	default: // project
		if hasGroup {
			return repo.ExportScope{}, "", errors.New("group_id 只在 scope_tier=group 时使用")
		}
		projectID, err := resolveKeyProject(key, args.ProjectID)
		if err != nil {
			return repo.ExportScope{}, "", err
		}
		return repo.ExportScope{ProjectID: projectID}, tier, nil
	}
}

// ensureSurfaceGroup 集团档的可见性校验：复用 P2 集团层既有判定
// （ProjectGroupService.Get——workspace 空值回退零 oid，不存在/跨工作区同形 ErrGroupNotFound）。
func (s *MCPService) ensureSurfaceGroup(ctx context.Context, groupID int64) error {
	if _, err := NewProjectGroupService().Get(ctx, "", groupID); err != nil {
		if errors.Is(err, ErrGroupNotFound) || errors.Is(err, repo.ErrNotFound) {
			return errors.New("集团不存在")
		}
		return err
	}
	return nil
}

// ---------------------------------------------------------------- get_attack_surface_summary

// wihClassLabels 是 WIH 分类的中文标签（分类规则见 repo.wihClassSQL）。
var wihClassLabels = map[string]string{
	"json":       "JSON 响应",
	"javascript": "JavaScript",
	"html":       "HTML 页面",
	"xml":        "XML",
	"css":        "CSS",
	"text":       "纯文本",
	"other":      "其它类型",
	"unknown":    "无 Content-Type",
}

// surfaceNotes 是随鸟瞰一起下发的口径说明，让 agent 不把口径差读成数据缺失。
var surfaceNotes = []string{
	"top_fingerprints 与资产页签「指纹统计」同口径（按实际命中统计，未命中的规则不出现）",
	"top_ports / top_services 来自站点入口表（site_endpoints）；服务只统计已做服务识别的入口，未识别的入口只进端口不进服务",
	"top_wih_classes 按响应 Content-Type 归类；verified 表示探测确认可用（2xx/3xx 且未命中软 404）",
	"top_c_segments 只聚合 IPv4，按 /24 切分；host_count 是该段内的站点行数",
	"漏洞按任务的归属资产组统计（漏洞表无资产组列，经 task 关联）；open = 未修复/未忽略/非误报",
}

func (s *MCPService) attackSurfaceSummary(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args mcpSurfaceArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	scope, tier, err := parseSurfaceScope(key, args)
	if err != nil {
		return toolError(err.Error())
	}
	if repo.Default() == nil {
		return toolError("数据层未初始化")
	}
	if tier == mcpScopeTierGroup {
		if err := s.ensureSurfaceGroup(ctx, scope.GroupID); err != nil {
			return toolError(err.Error())
		}
	}
	topN := args.TopN
	if topN < 1 || topN > mcpSurfaceTopNMax {
		topN = 10
	}

	// 漏洞段沿用漏洞域工具的口径：仅「全部项目」的 key 且持有 vulns:read。
	withVulns := key.ProjectID == nil && hasScope(key, ScopeVulnsRead)
	ctx, cancel := context.WithTimeout(ctx, mcpSurfaceTimeout)
	defer cancel()
	sum, err := repo.NewAssetSurfaceRepo().Summary(ctx, scope, topN, withVulns)
	if err != nil {
		return toolError("攻击面聚合失败: " + err.Error())
	}

	wih := make([]map[string]any, 0, len(sum.TopWIHClasses))
	for _, r := range sum.TopWIHClasses {
		wih = append(wih, map[string]any{
			"class": r.Class, "label": wihClassLabels[r.Class], "count": r.Count, "verified_count": r.VerifiedCount,
		})
	}
	out := map[string]any{
		"scope":            map[string]any{"tier": tier, "project_id": scope.ProjectID, "group_id": scope.GroupID},
		"top_n":            topN,
		"counts":           sum.Counts,
		"top_fingerprints": sum.TopFingerprints,
		"top_ports":        sum.TopPorts,
		"top_services":     sum.TopServices,
		"top_wih_classes":  wih,
		"wih_total":        sum.WIHTotal,
		"wih_verified":     sum.WIHVerified,
		"top_c_segments":   sum.TopCSegments,
		"notes":            surfaceNotes,
	}
	if withVulns {
		// 漏洞段查询失败时仓储不填映射（失败由 errors.vulns 标记），这里补成空对象，
		// 让响应形状稳定、不出现 null。
		bySev, openBySev := sum.VulnsBySeverity, sum.VulnOpenBySeverity
		if bySev == nil {
			bySev = map[string]int64{}
		}
		if openBySev == nil {
			openBySev = map[string]int64{}
		}
		out["vulns"] = map[string]any{
			"by_severity": bySev, "open_by_severity": openBySev,
			"total": sum.VulnTotal, "open": sum.VulnOpen,
		}
	} else {
		out["vulns"] = nil
		if key.ProjectID != nil {
			out["vulns_note"] = "漏洞摘要仅对「全部资产组」的 API key 开放（与 list_vulnerabilities 同口径）"
		} else {
			out["vulns_note"] = "漏洞摘要需要 vulns:read 权限"
		}
	}
	if len(sum.Errors) > 0 {
		out["errors"] = sum.Errors
	}
	return toolOK(out)
}

// ---------------------------------------------------------------- get_enterprise_profile

// mcpEnterpriseProfileArgs 是 get_enterprise_profile 的入参。
type mcpEnterpriseProfileArgs struct {
	ProjectID    *int64 `json:"project_id"`
	Keyword      string `json:"keyword"`
	EnterpriseID *int64 `json:"enterprise_id"`
	Page         int    `json:"page"`
	PageSize     int    `json:"page_size"`
}

// mcpDigitalAssetsMax 是单个企业画像一次最多取回的数字资产行数（名单按 company 精确对齐，
// 通常几十行；超过即截断并在响应里标记，不静默丢）。
const mcpDigitalAssetsMax = 500

// enterpriseICPFilter 由企业实体推导关联备案的检索条件（主办单位 / 备案号 / 备案域名）。
func enterpriseICPFilter(ent *repo.EnterpriseEntity) repo.EnterpriseICPFilter {
	domains := make([]string, 0, len(ent.Domains))
	for _, d := range ent.Domains {
		domains = append(domains, d.Domain)
	}
	return repo.EnterpriseICPFilter{
		ProjectID: ent.ProjectID, UnitName: ent.Name, Licences: ent.ICPNumbers, Domains: domains,
	}
}

// pageSlice 对一份已在内存里的清单做分页切片。
func pageSlice[T any](items []T, page, pageSize int) []T {
	start := (page - 1) * pageSize
	if start >= len(items) {
		return []T{}
	}
	end := start + pageSize
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}

func (s *MCPService) enterpriseProfile(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args mcpEnterpriseProfileArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	keyword := strings.TrimSpace(args.Keyword)
	if (keyword == "") == (args.EnterpriseID == nil) {
		return toolError("keyword 与 enterprise_id 必须且只能提供一个：先按 keyword 检索企业，再按 enterprise_id 取画像")
	}
	page, pageSize := normalizeMCPPage(args.Page, args.PageSize, 10, 50)
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()

	if args.EnterpriseID != nil {
		if *args.EnterpriseID <= 0 {
			return toolError("enterprise_id 非法")
		}
		if args.ProjectID != nil && *args.ProjectID <= 0 {
			return toolError("project_id 非法")
		}
		// 单企业画像由 enterprise_id 定位，全项目 key 不必再传 project_id；绑定项目的 key
		// 仍走 resolveKeyProject——不能借 enterprise_id 探别的项目。
		if key.ProjectID != nil {
			if _, err := resolveKeyProject(key, args.ProjectID); err != nil {
				return toolError(err.Error())
			}
		}
		if repo.Default() == nil {
			return toolError("数据层未初始化")
		}
		return s.enterpriseProfileOne(ctx, key, *args.EnterpriseID, args.ProjectID, page, pageSize)
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	if repo.Default() == nil {
		return toolError("数据层未初始化")
	}
	return s.enterpriseProfileSearch(ctx, projectID, keyword, page, pageSize)
}

// enterpriseProfileOne 单企业画像：实体 + 关联备案快照（分页）+ 对齐的数字资产（分页）。
// wantProject 是调用方显式传入的 project_id（可空）：传了就必须与企业归属一致。
func (s *MCPService) enterpriseProfileOne(ctx context.Context, key *repo.APIKey, enterpriseID int64, wantProject *int64, page, pageSize int) *mcpToolResult {
	ent, err := s.enterprise.Get(ctx, enterpriseID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return toolError("企业不存在或不在该 API key 的授权范围内")
		}
		return toolError("读取企业失败: " + err.Error())
	}
	// 越权按不存在处理，不泄露其它项目里是否有这家企业。
	if err := ensureProjectAllowed(key, ent.ProjectID); err != nil {
		return toolError("企业不存在或不在该 API key 的授权范围内")
	}
	if wantProject != nil && *wantProject != ent.ProjectID {
		return toolError("企业不存在或不在该 API key 的授权范围内")
	}
	r := repo.Default()
	filings, filingTotal, err := r.ListEnterpriseICPFilings(ctx, enterpriseICPFilter(ent), page, pageSize)
	if err != nil {
		return toolError("查询关联备案失败: " + err.Error())
	}
	digital, err := s.enterprise.AlignedAssets(ctx, ent.ProjectID, ent.Name)
	if err != nil {
		return toolError("查询数字资产失败: " + err.Error())
	}
	truncated := false
	if len(digital) > mcpDigitalAssetsMax {
		digital = digital[:mcpDigitalAssetsMax]
		truncated = true
	}
	return toolOK(map[string]any{
		"enterprise": ent,
		"icp_filings": map[string]any{
			"items": filings, "total": filingTotal, "page": page, "page_size": pageSize,
		},
		"digital_assets": map[string]any{
			"items": pageSlice(digital, page, pageSize), "total": len(digital),
			"page": page, "page_size": pageSize, "truncated": truncated,
		},
	})
}

// enterpriseProfileSearch 企业检索：按关键词分页列出企业实体，每条带关联备案数
// （已有的 digital_count 随实体返回）。需要备案/数字资产明细时拿 id 再取单个画像。
func (s *MCPService) enterpriseProfileSearch(ctx context.Context, projectID int64, keyword string, page, pageSize int) *mcpToolResult {
	items, total, err := s.enterprise.List(ctx, repo.EnterpriseFilter{
		ProjectID: projectID, Query: keyword, Page: page, PageSize: pageSize,
	})
	if err != nil {
		return toolError("检索企业失败: " + err.Error())
	}
	// 关联备案数整页一次批量统计：逐条 count(*) 是 N+1（单页最多 50 条走不了索引的
	// 统计查询）。统计失败时全部置 null（未知），不写成 0 冒充「没有备案」。
	filters := make([]repo.EnterpriseICPFilter, len(items))
	for i, it := range items {
		filters[i] = enterpriseICPFilter(it)
	}
	counts, err := repo.Default().CountEnterpriseICPFilings(ctx, projectID, filters)
	rows := make([]map[string]any, 0, len(items))
	for i, it := range items {
		filingCount := any(nil)
		if err == nil {
			filingCount = counts[i]
		}
		rows = append(rows, map[string]any{"enterprise": it, "icp_filing_count": filingCount})
	}
	return toolOK(map[string]any{
		"enterprises": map[string]any{"items": rows, "total": total, "page": page, "page_size": pageSize},
	})
}

// ---------------------------------------------------------------- list_asset_groups

// mcpAssetGroupsArgs 是 list_asset_groups 的入参。
type mcpAssetGroupsArgs struct {
	Keyword  string `json:"keyword"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// assetGroupProjectRow 是资产组（项目）在列表里的投影：只留鸟瞰需要的字段。
func assetGroupProjectRow(p *repo.Project, groupName string) map[string]any {
	return map[string]any{
		"id": p.ID, "code": p.Code, "name": p.Name, "region": p.Region,
		"group_id": p.GroupID, "group_name": groupName, "collection_paused": p.Paused,
		"asset_count": p.AssetCount, "record_count": p.RecordCount,
		"lost_count": p.LostCount, "seed_count": p.SeedCount, "updated_at": p.UpdatedAt,
	}
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// mcpAssetGroupPageSize 与仓储单页上限一致（repo.projectGroupRepo.List 的 pageSize ≤ 100）。
const mcpAssetGroupPageSize = 100

// mcpAssetGroupsMax 是一次 list_asset_groups 最多取回的集团数。集团按页取全量：keyword
// 过滤在内存里做，只取第一页会让第 100 个之后的集团永远匹配不到、资产组的 group_name
// 也映射不到它们。集团是人工归集的少量数据，硬上限只为不让异常大的库占满一次调用
// （15s 超时），触到时在响应里标 truncated，不静默丢。
const mcpAssetGroupsMax = 1000

// listAllAssetGroups 按页取回全部集团。truncated 表示触到 mcpAssetGroupsMax、可能还有
// 没取回的集团。
func listAllAssetGroups(ctx context.Context) (groups []*repo.ProjectGroup, truncated bool, err error) {
	svc := NewProjectGroupService()
	for {
		items, _, err := svc.List(ctx, "", len(groups)/mcpAssetGroupPageSize+1, mcpAssetGroupPageSize)
		if err != nil {
			return nil, false, err
		}
		groups = append(groups, items...)
		if len(items) < mcpAssetGroupPageSize {
			return groups, false, nil
		}
		if len(groups) >= mcpAssetGroupsMax {
			return groups, true, nil
		}
	}
}

func (s *MCPService) listAssetGroups(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args mcpAssetGroupsArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	keyword := strings.TrimSpace(args.Keyword)
	page, pageSize := normalizeMCPPage(args.Page, args.PageSize, 20, 100)
	if repo.Default() == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()

	// 绑定项目的 key：只看自己的资产组。集团是跨项目的归集视图，不对其开放。
	if key.ProjectID != nil {
		p, err := s.assets.GetProject(ctx, *key.ProjectID)
		if err != nil {
			if errors.Is(err, repo.ErrNotFound) {
				return toolError("资产组不存在或不在该 API key 的授权范围内")
			}
			return toolError("读取资产组失败: " + err.Error())
		}
		rows := []map[string]any{}
		if keyword == "" || containsFold(p.Name, keyword) || containsFold(p.Code, keyword) {
			rows = append(rows, assetGroupProjectRow(p, ""))
		}
		return toolOK(map[string]any{
			"groups": map[string]any{"items": []any{}, "total": 0},
			"projects": map[string]any{
				"items": rows, "total": len(rows), "page": 1, "page_size": pageSize,
			},
			"note": "绑定资产组的 API key 只返回自己的资产组；集团与全库范围只对「全部资产组」的 key 开放",
		})
	}

	groups, groupsTruncated, err := listAllAssetGroups(ctx)
	if err != nil {
		return toolError("读取集团列表失败: " + err.Error())
	}
	projects, err := s.assets.ListProjects(ctx)
	if err != nil {
		return toolError("读取资产组列表失败: " + err.Error())
	}
	groupName := make(map[int64]string, len(groups))
	groupItems := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		// 先登记再过滤：资产组的 group_name 要能映射到没被 keyword 选中的集团。
		groupName[g.ID] = g.Name
		if keyword != "" && !containsFold(g.Name, keyword) && !containsFold(g.Description, keyword) {
			continue
		}
		groupItems = append(groupItems, map[string]any{
			"id": g.ID, "name": g.Name, "description": g.Description,
			"project_count": g.ProjectCount, "updated_at": g.UpdatedAt,
		})
	}
	projRows := make([]map[string]any, 0, len(projects))
	for _, p := range projects {
		if keyword != "" && !containsFold(p.Name, keyword) && !containsFold(p.Code, keyword) {
			continue
		}
		projRows = append(projRows, assetGroupProjectRow(p, groupName[p.GroupID]))
	}
	// total 与 items 同口径：都是 keyword 过滤后的数量（之前 total 用的是未过滤的集团总数）。
	return toolOK(map[string]any{
		"groups": map[string]any{
			"items": groupItems, "total": len(groupItems), "truncated": groupsTruncated,
		},
		"projects": map[string]any{
			"items": pageSlice(projRows, page, pageSize), "total": len(projRows),
			"page": page, "page_size": pageSize,
		},
	})
}

// ---------------------------------------------------------------- list_policies

// mcpPoliciesArgs 是 list_policies 的入参。
type mcpPoliciesArgs struct {
	Keyword  string `json:"keyword"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// mcpPolicyModule 是一枚模块芯片：scan_types 里的一项 + 中文短词。
type mcpPolicyModule struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// mcpPolicyVuln 是漏洞相关开关状态（硬规则 4 的危险能力一目了然）。
type mcpPolicyVuln struct {
	VulnScan       bool     `json:"vuln_scan"`
	ExposureScan   bool     `json:"exposure_scan"`
	GogoPOC        bool     `json:"gogo_poc"`
	WeakCred       bool     `json:"weak_cred"`
	PocIDs         []string `json:"poc_ids"`
	PocTags        []string `json:"poc_tags"`
	SeverityFilter []string `json:"severity_filter"`
}

// mcpPolicyItem 是一条策略的能力摘要。Config 已剔除凭据与词表，可原样回传 create_task。
type mcpPolicyItem struct {
	ID                  string            `json:"id"`
	Name                string            `json:"name"`
	Description         string            `json:"description"`
	Type                string            `json:"type"`
	IsPublic            bool              `json:"is_public"`
	Preset              string            `json:"preset"`
	Modules             []mcpPolicyModule `json:"modules"`
	HasVulnModules      bool              `json:"has_vuln_modules"`
	HasDangerousModules bool              `json:"has_dangerous_modules"`
	Vuln                mcpPolicyVuln     `json:"vuln"`
	Config              models.TaskConfig `json:"config"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

// mcpPolicyModuleLabels 是模块芯片的中文短词，与策略页 MODULE_LABELS 同词
// （frontend/src/pages/policies/PolicyPage.tsx），另补流水线里可勾选的其余模块。
var mcpPolicyModuleLabels = map[string]string{
	"subdomain":      "子域",
	"takeover":       "接管",
	"http_probe":     "探活",
	"port_scan":      "端口",
	"fingerprint":    "指纹",
	"crawler":        "爬虫",
	"js_audit":       "JS 审计",
	"api_probe":      "JS 接口",
	"dir_scan":       "目录",
	"sensitive":      "敏感信息",
	"file_leak":      "文件泄露",
	"vhost":          "虚拟主机",
	"service_detect": "服务识别",
	"exposure_scan":  "暴露面",
	"clue_hunt":      "存量线索",
	"vuln_scan":      "漏洞扫描",
	"gogo_poc":       "端口 PoC",
	"weak_pwd":       "弱口令",
}

// mcpPolicyModuleAliases 把 scan_types 的历史别名归到标准模块名（与流水线
// service/pipeline/module_set.go 认的别名同一张表），芯片上别名与标准名同词。
var mcpPolicyModuleAliases = map[string]string{
	"probe": "http_probe", "portscan": "port_scan", "port": "port_scan",
	"vulnscan": "vuln_scan", "vuln": "vuln_scan",
	"dirscan": "dir_scan", "directory": "dir_scan", "fileleak": "file_leak",
	"findvhost": "vhost", "wih": "api_probe",
	"js_secret": "js_audit", "jsaudit": "js_audit",
	"port_poc": "gogo_poc",
	"weakpwd":  "weak_pwd", "weak_cred": "weak_pwd", "bruteforce": "weak_pwd",
}

func mcpPolicyModuleLabel(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	if canonical, ok := mcpPolicyModuleAliases[k]; ok {
		k = canonical
	}
	if label, ok := mcpPolicyModuleLabels[k]; ok {
		return label
	}
	return key
}

// mcpPolicyPresetModules 是三档预设的模块集（与策略页 PRESET_MODULES 同一张表）。
var mcpPolicyPresetModules = map[string][]string{
	"fast":   {"subdomain", "port_scan", "fingerprint", "crawler"},
	"normal": {"subdomain", "port_scan", "fingerprint", "crawler", "service_detect", "file_leak"},
	"deep": {"subdomain", "takeover", "port_scan", "fingerprint", "crawler", "service_detect",
		"dir_scan", "file_leak", "exposure_scan", "clue_hunt", "vhost"},
}

// mcpPolicyPresetSigs 预先算好三档预设的模块签名（小写、排序、逗号拼接）。
var mcpPolicyPresetSigs = func() map[string]string {
	out := make(map[string]string, len(mcpPolicyPresetModules))
	for id, mods := range mcpPolicyPresetModules {
		out[id] = mcpScanTypeSignature(mods)
	}
	return out
}()

func mcpScanTypeSignature(mods []string) string {
	norm := make([]string, 0, len(mods))
	for _, m := range mods {
		if m = strings.ToLower(strings.TrimSpace(m)); m != "" {
			norm = append(norm, m)
		}
	}
	sort.Strings(norm)
	return strings.Join(norm, ",")
}

// mcpPolicyPresetOf 按模块集 + 跳过 CDN 反查预设档（与策略页 presetOf 同一判定）：
// 自定义组合返回 custom。
func mcpPolicyPresetOf(c models.TaskConfig) string {
	sig := mcpScanTypeSignature(c.ScanTypes)
	for _, id := range []string{"fast", "normal", "deep"} {
		if sig != mcpPolicyPresetSigs[id] {
			continue
		}
		if id == "deep" {
			if c.SkipCDN != nil && !*c.SkipCDN {
				return id
			}
		} else if c.SkipCDN == nil || *c.SkipCDN {
			return id
		}
	}
	return "custom"
}

// mcpConfigHasScanType 按 scan_types 原始成员判定（不含别名归并）。
func mcpConfigHasScanType(c models.TaskConfig, name string) bool {
	for _, t := range c.ScanTypes {
		if strings.EqualFold(strings.TrimSpace(t), name) {
			return true
		}
	}
	return false
}

// sanitizePolicyConfig 剔除不该回给外部 agent 的配置：测绘引擎密钥（硬规则 6：
// 凭据不回显）、物化词表（体积大且由派单时重新物化），以及平台在建任务时盖的章
// （ua_seed 是按项目派生的 UA 会话种子、deny_template_ids 是全局生效的误报黑名单快照）——
// 这两项 create_task 会按平台当前值重新盖章（TaskService.CreateTask），回传它们既泄露
// 内部派生值，又会让一份过期的黑名单快照跟着 agent 的调用走。其余字段原样保留，
// 保证 agent 能把 config 直接回传 create_task。
func sanitizePolicyConfig(c models.TaskConfig) models.TaskConfig {
	c.FofaKey, c.HunterKey, c.QuakeKey = "", "", ""
	c.ZoomeyeKey, c.ShodanKey, c.SecurityTrailsKey = "", "", ""
	c.SubdomainWordlist, c.DirWordlist = nil, nil
	c.UserWordlist, c.PassWordlist = nil, nil
	c.LearnedSubdomainWords, c.LearnedPaths = nil, nil
	c.DenyTemplateIDs = nil
	c.UASeed = ""
	if c.POCIDs == nil {
		c.POCIDs = []string{}
	}
	if c.POCTags == nil {
		c.POCTags = []string{}
	}
	if c.SeverityFilter == nil {
		c.SeverityFilter = []string{}
	}
	return c
}

// mcpPolicySummary 把一条任务模板投影成策略能力摘要。
func mcpPolicySummary(t *models.TaskTemplate) mcpPolicyItem {
	// 三个危险开关走流水线同一张别名表（vuln_scan / vuln、gogo_poc / port_poc、
	// weak_pwd / bruteforce…），依赖补全只会加子上游模块，不会凭空置位这三项。
	ms := pipeline.ModuleSetFromScanTypes(t.Config.ScanTypes)
	cfg := sanitizePolicyConfig(t.Config)
	vuln := mcpPolicyVuln{
		VulnScan:       ms.VulnScan,
		ExposureScan:   mcpConfigHasScanType(t.Config, "exposure_scan"),
		GogoPOC:        ms.GogoPOC,
		WeakCred:       ms.WeakCred,
		PocIDs:         cfg.POCIDs,
		PocTags:        cfg.POCTags,
		SeverityFilter: cfg.SeverityFilter,
	}
	modules := make([]mcpPolicyModule, 0, len(t.Config.ScanTypes))
	for _, m := range t.Config.ScanTypes {
		modules = append(modules, mcpPolicyModule{Key: m, Label: mcpPolicyModuleLabel(m)})
	}
	return mcpPolicyItem{
		ID: t.ID.Hex(), Name: t.Name, Description: t.Description, Type: string(t.Type), IsPublic: t.IsPublic,
		Preset:              mcpPolicyPresetOf(t.Config),
		Modules:             modules,
		HasVulnModules:      vuln.VulnScan || vuln.ExposureScan,
		HasDangerousModules: vuln.VulnScan || vuln.ExposureScan || vuln.GogoPOC || vuln.WeakCred,
		Vuln:                vuln,
		Config:              cfg,
		UpdatedAt:           t.UpdatedAt,
	}
}

func (s *MCPService) listPolicies(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args mcpPoliciesArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	keyword := strings.TrimSpace(args.Keyword)
	page, pageSize := normalizeMCPPage(args.Page, args.PageSize, 20, 50)

	// 模板没有项目维度（策略是下发模板，不是项目数据），对绑定项目的 key 同样可读：
	// 它们随后要用策略下发自己项目的任务。workspace 传空＝全部工作区，与 MCP 无租户概念一致。
	all, err := s.tasks.ListTaskTemplates("", nil)
	if err != nil {
		return toolError("读取策略列表失败: " + err.Error())
	}
	items := make([]mcpPolicyItem, 0, len(all))
	for _, t := range all {
		if keyword != "" && !containsFold(t.Name, keyword) && !containsFold(t.Description, keyword) {
			continue
		}
		items = append(items, mcpPolicySummary(t))
	}
	return toolOK(map[string]any{
		"items": pageSlice(items, page, pageSize), "total": len(items),
		"page": page, "page_size": pageSize,
	})
}
