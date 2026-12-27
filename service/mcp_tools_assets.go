package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// assetTools 是资产域工具：查询、导入、人工验证、真实探测与失联治理。
func (s *MCPService) assetTools() []mcpToolHandler {
	return []mcpToolHandler{
		{
			Tool: mcpTool{
				Name:        "list_projects",
				Title:       "列出可访问资产组",
				Description: "列出当前 API key 可访问的资产组。绑定资产组的 key 只会返回该资产组；未绑定的 key 返回全部资产组。",
				InputSchema: inputSchema(map[string]any{}),
				Annotations: readOnlyAnnotations(),
			},
			AnyScopes: []string{ScopeAssetsRead, ScopeProjectsRead},
			Run: func(ctx context.Context, key *repo.APIKey, _ json.RawMessage) *mcpToolResult {
				return s.listProjects(ctx, key)
			},
		},
		{
			Tool: mcpTool{
				Name:        "get_project",
				Title:       "资产组详情",
				Description: "读取资产组资料与资产计数（资产数、原始记录数、失联数、种子数等）。绑定资产组的 key 可省略 project_id。",
				InputSchema: inputSchema(map[string]any{
					"project_id": map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略"},
				}),
				Annotations: readOnlyAnnotations(),
			},
			AnyScopes: []string{ScopeAssetsRead, ScopeProjectsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.getProject(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "list_assets",
				Title:       "查询资产组资产",
				Description: "按资产组分页查询归并后的资产。kind 选择粒度（" + strings.Join(assetSearchKindEnum, "/") + "），catalog 选择是否只看已确认资产，view 切换线索/接口/爬虫/失联视图，q 支持平台 DSL 查询（记录级字段 url/method/content_type/source/is_interface 在站点粒度按「带此类记录」过滤）。" + assetSearchKindNote + " P5 起与 search_assets 为同一实现，两者可互换。",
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
				Name:        "get_asset",
				Title:       "资产详情",
				Description: "读取单个站点的完整证据链：站点属性、全部入口、验证历史、指纹命中、原始记录、变更事件、关系边与命中该站点的漏洞摘要。site_id 来自 list_assets 的返回。",
				InputSchema: inputSchema(map[string]any{
					"site_id": map[string]any{"type": "integer", "minimum": 1, "description": "站点 ID（sites.id）"},
				}, "site_id"),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.getAsset(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "list_asset_routes",
				Title:       "站点路由",
				Description: "读取某个站点已采集的 URL 路由（方法、路径、状态码、首次/最近发现时间）。",
				InputSchema: inputSchema(map[string]any{
					"site_id": map[string]any{"type": "integer", "minimum": 1, "description": "站点 ID（sites.id）"},
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
				}, "site_id"),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listAssetRoutes(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "list_events",
				Title:       "变更时间线",
				Description: "读取资产变更事件（首次发现、属性变化、验证结果等）。绑定资产组的 key 只能看到该资产组的事件。",
				InputSchema: inputSchema(map[string]any{
					"project_id": map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略；全资产组 key 省略表示全部"},
					"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
				}),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeAssetsRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.listEvents(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "import_assets",
				Title:       "导入资产",
				Description: "把一批原始记录写入资产组并归并到站点。写操作，会新增/更新资产与事件。records 每条至少包含 host，可选 port、protocol、value、status_code、title、ip、evidence。",
				InputSchema: inputSchema(map[string]any{
					"project_id": map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略"},
					"source":     map[string]any{"type": "string", "description": "来源标识，默认 api", "default": "api"},
					"records": map[string]any{
						"type": "array", "minItems": 1, "maxItems": 5000,
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"host":        map[string]any{"type": "string"},
								"port":        map[string]any{"type": "integer"},
								"protocol":    map[string]any{"type": "string"},
								"value":       map[string]any{"type": "string"},
								"status_code": map[string]any{"type": "integer"},
								"title":       map[string]any{"type": "string"},
								"ip":          map[string]any{"type": "string"},
								"evidence":    map[string]any{"type": "object"},
							},
							"required": []string{"host"},
						},
					},
				}, "records"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeAssetsWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.importAssets(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "verify_asset",
				Title:       "人工验证资产",
				Description: "写入一次人工验证结论（可达/不可达、状态码、原因），不发起网络请求。",
				InputSchema: inputSchema(map[string]any{
					"site_id":     map[string]any{"type": "integer", "minimum": 1},
					"reachable":   map[string]any{"type": "boolean", "description": "是否可达"},
					"status_code": map[string]any{"type": "integer", "description": "观测到的 HTTP 状态码"},
					"reason":      map[string]any{"type": "string", "description": "验证原因/备注"},
				}, "site_id", "reachable"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeAssetsWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.verifyAsset(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "probe_asset",
				Title:       "真实探测资产",
				Description: "对站点发起真实 HTTP 探测，写回连通性、验证历史、指纹与事件。会产生网络流量。",
				InputSchema: inputSchema(map[string]any{
					"site_id": map[string]any{"type": "integer", "minimum": 1},
				}, "site_id"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeAssetsWrite, ScopeScansRun},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.probeAsset(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "protect_asset",
				Title:       "设置资产保护期",
				Description: "给站点设置人工删除保护期，期间不会被自动归档。",
				InputSchema: inputSchema(map[string]any{
					"site_id": map[string]any{"type": "integer", "minimum": 1},
					"days":    map[string]any{"type": "integer", "minimum": 1, "maximum": 3650, "default": 90},
				}, "site_id"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeAssetsWrite},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.protectAsset(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "archive_lost",
				Title:       "归档失联资产",
				Description: "复核失联站点并归档仍不可达的资产。会发起真实探测；仅「全部资产组」的 key 可用。建议先 dry_run=true 预演。",
				InputSchema: inputSchema(map[string]any{
					"days":    map[string]any{"type": "integer", "minimum": 1, "default": 30},
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 5000, "default": 100},
					"dry_run": map[string]any{"type": "boolean", "default": false},
				}),
				Annotations: writeAnnotations(true),
			},
			Scopes: []string{ScopeAssetsWrite, ScopeScansRun},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.archiveLost(ctx, key, args)
			},
		},
		{
			Tool: mcpTool{
				Name:        "recheck_assets",
				Title:       "批量复核资产",
				Description: "对指定站点批量重新探测并更新验证状态。会发起真实网络请求。",
				InputSchema: inputSchema(map[string]any{
					"site_ids": map[string]any{
						"type": "array", "minItems": 1, "maxItems": 500,
						"items": map[string]any{"type": "integer", "minimum": 1},
					},
				}, "site_ids"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeAssetsWrite, ScopeScansRun},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.recheckAssets(ctx, key, args)
			},
		},
	}
}

func (s *MCPService) listProjects(ctx context.Context, key *repo.APIKey) *mcpToolResult {
	if key.ProjectID != nil {
		p, err := s.assets.GetProject(ctx, *key.ProjectID)
		if err != nil {
			return toolError("读取资产组失败: " + err.Error())
		}
		return toolOK(map[string]any{"items": []*repo.Project{p}, "total": 1})
	}
	items, err := s.assets.ListProjects(ctx)
	if err != nil {
		return toolError("读取资产组列表失败: " + err.Error())
	}
	return toolOK(map[string]any{"items": items, "total": len(items)})
}

func (s *MCPService) getProject(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64 `json:"project_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	p, err := s.assets.GetProject(ctx, projectID)
	if errors.Is(err, repo.ErrNotFound) {
		return toolError("资产组不存在或不在该 API key 的授权范围内")
	}
	if err != nil {
		return toolError("读取资产组失败: " + err.Error())
	}
	return toolOK(p)
}

// assetSearchKindEnum 是 list_assets / search_assets 的 kind 全集：前四档走既有
// AssetService.ListAssets（行为与 P5 之前完全一致），后六档走 P2 资产维度页签的同款
// 仓储方法（repo.AssetDimensionsRepo）。扩展只增不改：既有调用方传原参数结果不变。
var assetSearchKindEnum = []string{"site", "domain", "ip", "record", "service", "cert", "fileleak", "cip", "statfinger", "wih"}

// assetDimensionKinds 是走维度仓储的 kind → 中文名。这些维度按资产组（project_id）查看，
// 不跨项目（与 P2 维度端点同一口径），所以绑定项目的 key 固定自己的项目、未绑定的 key 必须传 project_id。
var assetDimensionKinds = map[string]string{
	"service":    "服务",
	"cert":       "证书",
	"fileleak":   "文件泄露",
	"cip":        "C 段",
	"statfinger": "指纹统计",
	"wih":        "WIH",
}

// assetSearchKindNote 是新增 kind 的参数口径，两个工具的描述共用。
const assetSearchKindNote = "kind=site/domain/ip/record 时 q 为平台 DSL，可用 catalog/view/site_group/sort；" +
	"kind=service/cert/fileleak/cip/statfinger/wih 时 q 为模糊关键字（不解析 DSL），catalog/view/site_group/sort 被忽略，" +
	"改用各维度自己的筛选参数：service→service/product/version，cert→org/expiring_days，fileleak→severity/file_type，wih→verified，cip→cidr，statfinger→category/enabled。" +
	"返回 items/total/page/page_size/kind（维度档 page_size 上限 100）。"

// assetSearchArgs 是 list_assets / search_assets 的入参。前九个字段是 list_assets 的既有参数，
// 原样保留；其后是 P5 为维度 kind 补的筛选参数（只对对应 kind 生效，其余 kind 忽略）。
type assetSearchArgs struct {
	ProjectID *int64 `json:"project_id"`
	Q         string `json:"q"`
	Kind      string `json:"kind"`
	Catalog   string `json:"catalog"`
	View      string `json:"view"`
	SiteGroup *bool  `json:"site_group"`
	Sort      string `json:"sort"`
	Page      int    `json:"page"`
	PageSize  int    `json:"page_size"`

	// 维度筛选（P5）
	Service      string `json:"service"`
	Product      string `json:"product"`
	Version      string `json:"version"`
	Org          string `json:"org"`
	ExpiringDays int    `json:"expiring_days"`
	Severity     string `json:"severity"`
	FileType     string `json:"file_type"`
	CIDR         string `json:"cidr"`
	Category     string `json:"category"`
	Verified     *bool  `json:"verified"`
	Enabled      *bool  `json:"enabled"`
}

// assetSearchInputSchema 是 list_assets 与 search_assets 共用的入参 schema（同一实现，同一份参数）。
func assetSearchInputSchema() map[string]any {
	return inputSchema(map[string]any{
		"project_id":    map[string]any{"type": "integer", "minimum": 1, "description": "资产组 ID；绑定资产组的 key 可省略"},
		"q":             map[string]any{"type": "string", "description": "查询串：site/domain/ip/record 为平台 DSL（如 host=\"example.com\"、status_code=\"200\"、app=\"nginx\"、source=\"katana\"、is_interface=\"true\"、method=\"POST\"）；维度 kind 为模糊关键字"},
		"kind":          map[string]any{"type": "string", "enum": assetSearchKindEnum, "default": "site", "description": "资产粒度；record=原始记录（不归并）；service/cert/fileleak/cip/statfinger/wih 为资产维度页签的同款数据"},
		"catalog":       map[string]any{"type": "string", "enum": []string{"all", "verified", "candidates"}, "default": "all", "description": "是否只看已确认资产（仅 site/domain/ip/record）"},
		"view":          map[string]any{"type": "string", "enum": []string{"", "clues", "candidates", "lost", "interfaces", "crawler"}, "description": "视图：线索/候选/失联/接口候选/爬虫发现，留空为全部（仅 site/domain/ip/record）"},
		"site_group":    map[string]any{"type": "boolean", "default": true, "description": "true=按站点归并；false=展开到入口（仅 kind=site）"},
		"sort":          map[string]any{"type": "string", "enum": []string{"first_seen", "risk"}, "description": "排序：first_seen（默认）或 risk（仅 site/domain/ip/record）"},
		"page":          map[string]any{"type": "integer", "minimum": 1, "default": 1},
		"page_size":     map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "每页条数；维度 kind 上限 100"},
		"service":       map[string]any{"type": "string", "description": "kind=service：按服务名精确筛选（如 http、ssh、mysql）"},
		"product":       map[string]any{"type": "string", "description": "kind=service：按产品名精确筛选（如 nginx）"},
		"version":       map[string]any{"type": "string", "description": "kind=service：按版本精确筛选"},
		"org":           map[string]any{"type": "string", "description": "kind=cert：证书组织模糊筛选"},
		"expiring_days": map[string]any{"type": "integer", "minimum": 1, "description": "kind=cert：只看 N 天内到期的证书"},
		"severity":      map[string]any{"type": "string", "description": "kind=fileleak：按严重度筛选（如 high/medium/low）"},
		"file_type":     map[string]any{"type": "string", "description": "kind=fileleak：按文件类型筛选（如 backup、log、sql）"},
		"cidr":          map[string]any{"type": "string", "description": "kind=cip：C 段前缀（如 1.2.3.）"},
		"category":      map[string]any{"type": "string", "description": "kind=statfinger：按指纹分类筛选"},
		"verified":      map[string]any{"type": "boolean", "description": "kind=wih：true=只看已验证的接口候选，false=只看未验证"},
		"enabled":       map[string]any{"type": "boolean", "description": "kind=statfinger：按指纹规则启停筛选"},
	})
}

// listDimensionAssets 维度 kind 的检索：与 /api/assets/dimensions/* 端点同一组仓储方法，
// 返回同一行结构，只是入口换成 MCP。维度口径不跨项目，所以必须落到单个 project_id。
func (s *MCPService) listDimensionAssets(ctx context.Context, projectID int64, kind string, args assetSearchArgs) *mcpToolResult {
	label := assetDimensionKinds[kind]
	if projectID <= 0 {
		return toolError("kind=" + kind + " 按资产组查看，需要 project_id（维度口径不跨资产组）")
	}
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	page, pageSize := normalizeMCPPage(args.Page, args.PageSize, 20, 100)
	q := repo.DimensionQuery{
		ProjectID: projectID, Q: args.Q, Page: page, PageSize: pageSize,
		Service: args.Service, Product: args.Product, Version: args.Version,
		Org: args.Org, ExpiringDays: args.ExpiringDays,
		Severity: args.Severity, Kind: args.FileType,
		CIDR: args.CIDR, Category: args.Category,
	}
	if kind == "wih" {
		q.Verified = args.Verified
	}
	if kind == "statfinger" {
		q.Enabled = args.Enabled
	}

	dims := r.AssetDimensions()
	var (
		items any
		total int64
		err   error
	)
	switch kind {
	case "service":
		items, total, err = dims.ListServices(ctx, q)
	case "cert":
		items, total, err = dims.ListCerts(ctx, q)
	case "fileleak":
		items, total, err = dims.ListFileLeaks(ctx, q)
	case "wih":
		items, total, err = dims.ListWIH(ctx, q)
	case "cip":
		items, total, err = dims.ListCIP(ctx, q)
	case "statfinger":
		items, total, err = dims.ListFingerprintStats(ctx, q)
	}
	if err != nil {
		return toolError("查询" + label + "维度失败: " + err.Error())
	}
	return toolOK(map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize, "kind": kind,
	})
}

func (s *MCPService) listAssets(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args assetSearchArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	// P5 多维增强：维度 kind 走 P2 维度仓储；其余 kind 原路不变。
	if _, ok := assetDimensionKinds[args.Kind]; ok {
		return s.listDimensionAssets(ctx, projectID, args.Kind, args)
	}

	siteGroup := true
	if args.SiteGroup != nil {
		siteGroup = *args.SiteGroup
	}
	pageSize := args.PageSize
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}
	page := args.Page
	if page <= 0 {
		page = 1
	}

	pageResult, err := s.assets.ListAssets(ctx, repo.AssetQuery{
		ProjectID: projectID,
		Q:         args.Q,
		Kind:      args.Kind,
		Catalog:   args.Catalog,
		View:      args.View,
		SiteGroup: siteGroup,
		Sort:      args.Sort,
		Page:      page,
		PageSize:  pageSize,
	})
	if err != nil {
		if errors.Is(err, repo.ErrDSLSyntax) {
			return toolError("查询语法错误: " + err.Error())
		}
		return toolError("查询资产失败: " + err.Error())
	}
	return toolOK(pageResult)
}

func (s *MCPService) getAsset(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteID int64 `json:"site_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.SiteID <= 0 {
		return toolError("site_id 必填")
	}
	if err := ensureSiteAllowed(ctx, key, args.SiteID); err != nil {
		return toolError(err.Error())
	}
	detail, err := s.assets.GetAssetDetail(ctx, args.SiteID)
	if errors.Is(err, repo.ErrNotFound) {
		return toolError("资产不存在或不在该 API key 的授权范围内")
	}
	if err != nil {
		return toolError("读取资产详情失败: " + err.Error())
	}
	return toolOK(detail)
}

func (s *MCPService) listAssetRoutes(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteID int64 `json:"site_id"`
		Limit  int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.SiteID <= 0 {
		return toolError("site_id 必填")
	}
	if err := ensureSiteAllowed(ctx, key, args.SiteID); err != nil {
		return toolError(err.Error())
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	routes, err := s.assets.ListSiteRoutes(args.SiteID, limit)
	if err != nil {
		return toolError("读取站点路由失败: " + err.Error())
	}
	return toolOK(map[string]any{"items": routes, "total": len(routes), "limit": limit})
}

func (s *MCPService) listEvents(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64 `json:"project_id"`
		Limit     int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := optionalProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	if args.Limit <= 0 {
		args.Limit = 50
	}
	rows, err := s.assets.RecentEventsByProject(ctx, projectID, args.Limit)
	if err != nil {
		return toolError("读取变更事件失败: " + err.Error())
	}
	return toolOK(map[string]any{"items": rows, "total": len(rows), "limit": args.Limit})
}

func (s *MCPService) importAssets(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		ProjectID *int64           `json:"project_id"`
		Source    string           `json:"source"`
		Records   []repo.RawRecord `json:"records"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	projectID, err := resolveKeyProject(key, args.ProjectID)
	if err != nil {
		return toolError(err.Error())
	}
	if args.Source == "" {
		args.Source = "api"
	}
	res, err := s.assets.Ingest(ctx, projectID, args.Source, args.Records)
	if err != nil {
		return toolError("导入失败: " + err.Error())
	}
	return toolOK(res)
}

func (s *MCPService) verifyAsset(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteID     int64  `json:"site_id"`
		Reachable  bool   `json:"reachable"`
		StatusCode int    `json:"status_code"`
		Reason     string `json:"reason"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.SiteID <= 0 {
		return toolError("site_id 必填")
	}
	if err := ensureSiteAllowed(ctx, key, args.SiteID); err != nil {
		return toolError(err.Error())
	}
	if err := s.assets.VerifySite(ctx, args.SiteID, args.Reachable, args.StatusCode, args.Reason); err != nil {
		return toolError("写入验证结论失败: " + err.Error())
	}
	return toolOK(map[string]any{"site_id": args.SiteID, "reachable": args.Reachable, "status_code": args.StatusCode})
}

func (s *MCPService) probeAsset(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteID int64 `json:"site_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.SiteID <= 0 {
		return toolError("site_id 必填")
	}
	if err := ensureSiteAllowed(ctx, key, args.SiteID); err != nil {
		return toolError(err.Error())
	}
	report, err := NewVerifyService().ProbeSite(ctx, args.SiteID)
	if errors.Is(err, repo.ErrNotFound) {
		return toolError("资产不存在或不在该 API key 的授权范围内")
	}
	if err != nil {
		return toolError("探测失败: " + err.Error())
	}
	return toolOK(report)
}

func (s *MCPService) protectAsset(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteID int64 `json:"site_id"`
		Days   int   `json:"days"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.SiteID <= 0 {
		return toolError("site_id 必填")
	}
	if err := ensureSiteAllowed(ctx, key, args.SiteID); err != nil {
		return toolError(err.Error())
	}
	if err := NewCleanupService().ProtectSite(ctx, args.SiteID, args.Days); err != nil {
		return toolError("设置保护期失败: " + err.Error())
	}
	if args.Days <= 0 {
		args.Days = 90
	}
	return toolOK(map[string]any{"site_id": args.SiteID, "protected_days": args.Days})
}

func (s *MCPService) archiveLost(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	if err := requireGlobalKey(key); err != nil {
		return toolError(err.Error())
	}
	var args struct {
		Days   int  `json:"days"`
		Limit  int  `json:"limit"`
		DryRun bool `json:"dry_run"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if args.Days <= 0 {
		args.Days = 30
	}
	if args.Limit <= 0 {
		args.Limit = 100
	}
	report, err := NewCleanupService().ArchiveLost(ctx, args.Days, args.Limit, args.DryRun, "apikey:"+key.Name, "mcp")
	if err != nil {
		return toolError("归档失败: " + err.Error())
	}
	return toolOK(report)
}

func (s *MCPService) recheckAssets(ctx context.Context, key *repo.APIKey, raw json.RawMessage) *mcpToolResult {
	var args struct {
		SiteIDs []int64 `json:"site_ids"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if len(args.SiteIDs) == 0 {
		return toolError("site_ids 不能为空")
	}
	if err := ensureSitesAllowed(ctx, key, args.SiteIDs); err != nil {
		return toolError(err.Error())
	}
	report, err := NewVerificationOpsService().Recheck(ctx, args.SiteIDs, "apikey:"+key.Name, "mcp")
	if err != nil {
		return toolError("批量复核失败: " + err.Error())
	}
	return toolOK(report)
}
