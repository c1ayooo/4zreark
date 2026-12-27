package repo

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

// 攻击面鸟瞰聚合（P5 MCP 工具 get_attack_surface_summary，docs/contracts/arl-baseline.md §6）。
//
// 为什么不直接调 P2 维度页签的 List* 方法（repo/asset_dimensions_repo.go）：那些方法是
// 「单项目 × 分页列表」，端口与 WIH 没有按值聚合的入口，集团/全库档还要跨项目合并；
// 在这里对同一份数据源做 GROUP BY，一条语句出一个维度的 TOP-N，行数由 LIMIT 收口。
//
// 口径逐维对齐 P2（数据源与表达式照抄，不另起一套）：
//
//	指纹统计  fingerprint_hits ⋈ sites ⋈ fingerprint_rules 按规则聚合——视图
//	          asset_fingerprint_stats（repo/asset_dimensions_repo.go ensureDimSchema）
//	          的同一份表达式；主键 (site_id, rule_id) ⇒ count(*) 即命中站点数。
//	          视图按 project_id 分组，集团/全库档要跨项目求和，所以这里直接查基表。
//	端口/服务  site_endpoints.service / product / version（migration_site_endpoints_service.sql）；
//	          服务维度只统计已识别行（service <> ''），与 ListServices 同一口径。
//	WIH       scan_results type='url' 且 source='wih'（task_executor.go WihResult 分支），
//	          项目过滤经 task 关联（ListWIH 同款）。分类＝响应 Content-Type 归一：
//	          本仓 WIH 记录没有 ARL 的敏感信息类别字段，Content-Type 族是能稳定判定
//	          「这条接口候选是什么」的唯一现成维度。
//	C 段      sites.ip 按 /24 聚合、只算 IPv4——视图 asset_cip_stats 的同一份表达式。
//	漏洞      vulnerabilities 经 task 关联（与 VulnFilter.ProjectID 同口径），
//	          「未关闭」= status NOT IN (fixed, ignored, false_positive)（dashboard_repo.go 同款）。
//
// 范围条件复用 P2 导出侧的 ExportScope.scopeConds（repo/multi_export_repo.go）：
// project 档按项目、group 档按集团旗下项目集合、all 档不加项目条件；group 档缺 GroupID
// 按空集处理（宁窄勿宽）。密钥/角色收口在 service 层，仓储只做一次「空范围」防御。
//
// 单段失败不拖垮整份鸟瞰（P2 画像同款容错，repo/asset_profile_repo.go）：失败的段记进
// Errors，其余段照常返回——全库档下 scan_results / raw_records 的聚合并发写多时可能超时，
// 不该让指纹和端口这些便宜的段一起陪葬。

// SurfaceCounts 是范围内的资产计数。
type SurfaceCounts struct {
	Sites      int64 `json:"sites"`
	Reachable  int64 `json:"reachable"`
	Lost       int64 `json:"lost"`
	NewWithin7 int64 `json:"new_within_7d"`
	Domains    int64 `json:"domains"`
	IPs        int64 `json:"ips"`
	Endpoints  int64 `json:"endpoints"`
	Records    int64 `json:"records"`
}

// SurfaceFingerprintRow 指纹统计 TOP 的一行：一条指纹规则在范围内的命中站点数。
type SurfaceFingerprintRow struct {
	RuleID    string     `json:"rule_id"`
	Name      string     `json:"name"`
	Category  string     `json:"category"`
	SiteCount int64      `json:"site_count"`
	LastSeen  *time.Time `json:"last_seen"`
}

// SurfacePortRow 端口 TOP 的一行：按 (scheme, port) 聚合的站点数。
// NonStandard 标记非 80/443 的端口（ARL 鸟瞰里的「非标端口」）。
type SurfacePortRow struct {
	Scheme      string `json:"scheme"`
	Port        int    `json:"port"`
	SiteCount   int64  `json:"site_count"`
	NonStandard bool   `json:"non_standard"`
}

// SurfaceServiceRow 服务 TOP 的一行：一种已识别服务（协议名）覆盖的站点数。
type SurfaceServiceRow struct {
	Service   string `json:"service"`
	SiteCount int64  `json:"site_count"`
}

// SurfaceWIHRow WIH 分类 TOP 的一行：一类响应（Content-Type 族）的接口候选数。
type SurfaceWIHRow struct {
	Class         string `json:"class"`
	Count         int64  `json:"count"`
	VerifiedCount int64  `json:"verified_count"`
}

// SurfaceSummary 是一次鸟瞰聚合的结果。Vulns* 在未请求漏洞段时为零值
// （是否请求由调用方按密钥权限决定，仓储不读密钥）。
type SurfaceSummary struct {
	Counts             SurfaceCounts           `json:"counts"`
	TopFingerprints    []SurfaceFingerprintRow `json:"top_fingerprints"`
	TopPorts           []SurfacePortRow        `json:"top_ports"`
	TopServices        []SurfaceServiceRow     `json:"top_services"`
	TopWIHClasses      []SurfaceWIHRow         `json:"top_wih_classes"`
	WIHTotal           int64                   `json:"wih_total"`
	WIHVerified        int64                   `json:"wih_verified"`
	TopCSegments       []*CIPDimensionRow      `json:"top_c_segments"`
	VulnsBySeverity    map[string]int64        `json:"vulns_by_severity,omitempty"`
	VulnOpenBySeverity map[string]int64        `json:"vuln_open_by_severity,omitempty"`
	VulnTotal          int64                   `json:"vuln_total"`
	VulnOpen           int64                   `json:"vuln_open"`
	// Errors 记录失败的分段名 → 文案；有键表示对应段的数据缺失，不是零。
	Errors map[string]string `json:"errors,omitempty"`
}

// AssetSurfaceRepo 攻击面鸟瞰聚合仓储。构造无副作用（不解析 Default()），
// 每次查询时取当前默认连接池，与 MultiExportRepo 同一形态。
type AssetSurfaceRepo struct{ r *Repo }

// NewAssetSurfaceRepo 鸟瞰聚合仓储。
func NewAssetSurfaceRepo() *AssetSurfaceRepo { return &AssetSurfaceRepo{} }

func (a *AssetSurfaceRepo) ready() error {
	r := Default()
	if a == nil || r == nil {
		return errUninitialized()
	}
	a.r = r
	return nil
}

// surfaceTopNMax 是各 TOP 列表的行数硬上限（与工具入参 top_n 的 maximum 一致）。
const surfaceTopNMax = 50

// surfaceTopN 归一 top_n：越界回落 10。
func surfaceTopN(n int) int {
	if n < 1 || n > surfaceTopNMax {
		return 10
	}
	return n
}

// wihClassSQL 把 WIH 记录的响应 Content-Type 归成族：先切掉 charset 参数再小写。
// 顺序有意义（application/javascript 含 "javascript"，text/javascript 也是）。
const wihClassSQL = `CASE
	     WHEN ct = '' THEN 'unknown'
	     WHEN ct LIKE 'application/json%' OR ct LIKE '%+json%' THEN 'json'
	     WHEN ct LIKE '%javascript%' OR ct LIKE '%ecmascript%' THEN 'javascript'
	     WHEN ct LIKE 'text/html%' THEN 'html'
	     WHEN ct LIKE 'text/xml%' OR ct LIKE 'application/xml%' THEN 'xml'
	     WHEN ct LIKE 'text/css%' THEN 'css'
	     WHEN ct LIKE 'text/plain%' THEN 'text'
	     ELSE 'other' END`

// vulnOpenSQL 是「未关闭漏洞」的判定，与 dashboard_repo.go Stats 同一表达式。
const vulnOpenSQL = `v.status NOT IN ('fixed','ignored','false_positive')`

// Summary 聚合一个范围内的攻击面鸟瞰。topN 是各 TOP 列表的行数上限（1..50）；
// withVulns 为 true 时才查漏洞段（调用方已判定密钥有 vulns:read）。
//
// 防御：project 档三个范围标志全空（ProjectID<=0 且非 group/all）时拒绝查询——
// ExportScope 对这种入参不加项目条件（HTTP 侧默认档本就全量），鸟瞰工具不能因此
// 把「忘传 project_id」放大成全库聚合。
func (a *AssetSurfaceRepo) Summary(ctx context.Context, sc ExportScope, topN int, withVulns bool) (*SurfaceSummary, error) {
	if err := a.ready(); err != nil {
		return nil, err
	}
	if sc.Managed {
		// managed 档的站点类维度要另拼 s.state='reachable'、结果类维度保留项目约束，
		// 鸟瞰工具未开放该档；仓储在这里挡住，避免调用方误传后退化成全库。
		return nil, errors.New("攻击面鸟瞰不支持 managed 档")
	}
	if !sc.All && !sc.GroupTier && sc.GroupID <= 0 && sc.ProjectID <= 0 {
		return nil, errors.New("攻击面鸟瞰缺少范围条件（project_id / group_id / scope_tier=all）")
	}
	if sc.GroupTier && sc.GroupID <= 0 {
		// 与 scopeConds 同一口径：宁窄勿宽，返回空集而不是报错。
		return &SurfaceSummary{
			TopFingerprints: []SurfaceFingerprintRow{}, TopPorts: []SurfacePortRow{},
			TopServices: []SurfaceServiceRow{}, TopWIHClasses: []SurfaceWIHRow{},
			TopCSegments: []*CIPDimensionRow{},
		}, nil
	}
	sc.Q = "" // 鸟瞰不做关键字过滤
	topN = surfaceTopN(topN)
	out := &SurfaceSummary{
		TopFingerprints: []SurfaceFingerprintRow{}, TopPorts: []SurfacePortRow{},
		TopServices: []SurfaceServiceRow{}, TopWIHClasses: []SurfaceWIHRow{},
		TopCSegments: []*CIPDimensionRow{},
	}

	// 维度列（site_endpoints.service 等）在未跑迁移的库上可能缺失：与 P2 维度查询
	// 同一道幂等自检兜底（sync.Once，迁移先行的库零开销）。
	if err := (&assetDimensionsRepo{r: a.r}).ensureDimSchema(ctx); err != nil {
		return nil, err
	}

	// 逐段执行：单段失败只记日志与 Errors，不拖垮其它段。
	run := func(name string, fn func() error) {
		if err := fn(); err != nil {
			log.Printf("[AssetSurface] 鸟瞰段 %s 查询失败: %v", name, err)
			if out.Errors == nil {
				out.Errors = map[string]string{}
			}
			out.Errors[name] = "该段查询失败"
		}
	}

	run("counts", func() error { return a.surfaceCounts(ctx, sc, out) })
	run("fingerprints", func() error { return a.surfaceFingerprints(ctx, sc, topN, out) })
	run("ports", func() error { return a.surfacePorts(ctx, sc, topN, out) })
	run("services", func() error { return a.surfaceServices(ctx, sc, topN, out) })
	run("wih", func() error { return a.surfaceWIH(ctx, sc, topN, out) })
	run("c_segments", func() error { return a.surfaceCSegments(ctx, sc, topN, out) })
	if withVulns {
		run("vulns", func() error { return a.surfaceVulns(ctx, sc, out) })
	}
	return out, nil
}

// surfaceCounts 资产计数：站点行、可达/失联/近 7 天新增、去重主机与 IP、入口数、原始记录数。
func (a *AssetSurfaceRepo) surfaceCounts(ctx context.Context, sc ExportScope, out *SurfaceSummary) error {
	conds, args := sc.scopeConds("s.project_id", "")
	err := a.r.pool.QueryRow(ctx, `
	SELECT count(*),
	       count(*) FILTER (WHERE s.state = 'reachable'),
	       count(*) FILTER (WHERE s.state = 'lost'),
	       count(*) FILTER (WHERE s.first_seen >= now() - interval '7 days'),
	       count(DISTINCT s.host),
	       count(DISTINCT s.ip)
	  FROM sites s
	 WHERE `+whereAll(conds), args...).
		Scan(&out.Counts.Sites, &out.Counts.Reachable, &out.Counts.Lost, &out.Counts.NewWithin7,
			&out.Counts.Domains, &out.Counts.IPs)
	if err != nil {
		return fmt.Errorf("统计站点失败: %w", err)
	}

	conds, args = sc.scopeConds("s.project_id", "")
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM site_endpoints e JOIN sites s ON s.id = e.site_id WHERE `+whereAll(conds),
		args...).Scan(&out.Counts.Endpoints); err != nil {
		return fmt.Errorf("统计入口失败: %w", err)
	}

	conds, args = sc.scopeConds("r.project_id", "")
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM raw_records r WHERE `+whereAll(conds), args...).Scan(&out.Counts.Records); err != nil {
		return fmt.Errorf("统计原始记录失败: %w", err)
	}
	return nil
}

// surfaceFingerprints 指纹统计 TOP-N：视图 asset_fingerprint_stats 的同一份表达式
// 加范围谓词（视图按 project_id 分组，跨项目档要合并，所以直接查基表）。
func (a *AssetSurfaceRepo) surfaceFingerprints(ctx context.Context, sc ExportScope, topN int, out *SurfaceSummary) error {
	conds, args := sc.scopeConds("s.project_id", "")
	args = append(args, topN)
	rows, err := a.r.pool.Query(ctx, `
	SELECT fr.id, fr.name, coalesce(fr.category, ''), count(*) AS site_count, max(fh.observed_at)
	  FROM fingerprint_hits fh
	  JOIN sites s ON s.id = fh.site_id
	  JOIN fingerprint_rules fr ON fr.id = fh.rule_id
	 WHERE `+whereAll(conds)+`
	 GROUP BY fr.id, fr.name, fr.category
	 ORDER BY site_count DESC, fr.name
	 LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return fmt.Errorf("指纹统计聚合失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r SurfaceFingerprintRow
		if err := rows.Scan(&r.RuleID, &r.Name, &r.Category, &r.SiteCount, &r.LastSeen); err != nil {
			return fmt.Errorf("指纹统计读行失败: %w", err)
		}
		out.TopFingerprints = append(out.TopFingerprints, r)
	}
	return rows.Err()
}

// surfacePorts 端口 TOP-N：site_endpoints 按 (scheme, port) 聚合站点数。
func (a *AssetSurfaceRepo) surfacePorts(ctx context.Context, sc ExportScope, topN int, out *SurfaceSummary) error {
	conds, args := sc.scopeConds("s.project_id", "")
	args = append(args, topN)
	rows, err := a.r.pool.Query(ctx, `
	SELECT e.scheme, e.port, count(DISTINCT e.site_id) AS site_count
	  FROM site_endpoints e
	  JOIN sites s ON s.id = e.site_id
	 WHERE `+whereAll(conds)+`
	 GROUP BY e.scheme, e.port
	 ORDER BY site_count DESC, e.port, e.scheme
	 LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return fmt.Errorf("端口聚合失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r SurfacePortRow
		if err := rows.Scan(&r.Scheme, &r.Port, &r.SiteCount); err != nil {
			return fmt.Errorf("端口读行失败: %w", err)
		}
		r.NonStandard = r.Port != 80 && r.Port != 443
		out.TopPorts = append(out.TopPorts, r)
	}
	return rows.Err()
}

// surfaceServices 服务 TOP-N：site_endpoints 按已识别服务名聚合站点数（ListServices 同口径）。
func (a *AssetSurfaceRepo) surfaceServices(ctx context.Context, sc ExportScope, topN int, out *SurfaceSummary) error {
	conds, args := sc.scopeConds("s.project_id", "")
	conds = append(conds, "e.service <> ''")
	args = append(args, topN)
	rows, err := a.r.pool.Query(ctx, `
	SELECT e.service, count(DISTINCT e.site_id) AS site_count
	  FROM site_endpoints e
	  JOIN sites s ON s.id = e.site_id
	 WHERE `+whereAll(conds)+`
	 GROUP BY e.service
	 ORDER BY site_count DESC, e.service
	 LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return fmt.Errorf("服务聚合失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r SurfaceServiceRow
		if err := rows.Scan(&r.Service, &r.SiteCount); err != nil {
			return fmt.Errorf("服务读行失败: %w", err)
		}
		out.TopServices = append(out.TopServices, r)
	}
	return rows.Err()
}

// surfaceWIH WIH 分类：按响应 Content-Type 族聚合接口候选数与已验证数。
// 分类总数是个位数，所以不设 LIMIT，取全量后在内存里截到 topN，顺带得到总数。
func (a *AssetSurfaceRepo) surfaceWIH(ctx context.Context, sc ExportScope, topN int, out *SurfaceSummary) error {
	where, args := sc.scanScopeWhere()
	rows, err := a.r.pool.Query(ctx, `
	WITH classified AS (
	  SELECT lower(split_part(coalesce(r.data->>'content_type', ''), ';', 1)) AS ct,
	         coalesce(r.data->>'verified', 'false') = 'true' AS verified
	    FROM scan_results r
	   WHERE `+where+` AND r.type = 'url' AND r.source = 'wih')
	SELECT `+wihClassSQL+` AS class, count(*), count(*) FILTER (WHERE verified)
	  FROM classified
	 GROUP BY 1
	 ORDER BY 2 DESC, 1`, args...)
	if err != nil {
		return fmt.Errorf("WIH 分类聚合失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r SurfaceWIHRow
		if err := rows.Scan(&r.Class, &r.Count, &r.VerifiedCount); err != nil {
			return fmt.Errorf("WIH 分类读行失败: %w", err)
		}
		out.WIHTotal += r.Count
		out.WIHVerified += r.VerifiedCount
		if len(out.TopWIHClasses) < topN {
			out.TopWIHClasses = append(out.TopWIHClasses, r)
		}
	}
	return rows.Err()
}

// surfaceCSegments C 段 TOP-N：视图 asset_cip_stats 的同一份表达式加范围谓词。
// host_count 沿用视图口径＝站点行数（本项目站点按 host 归并，一行 = 项目 × host）。
func (a *AssetSurfaceRepo) surfaceCSegments(ctx context.Context, sc ExportScope, topN int, out *SurfaceSummary) error {
	conds, args := sc.scopeConds("s.project_id", "")
	conds = append(conds, "s.ip IS NOT NULL", "family(s.ip) = 4")
	args = append(args, topN)
	rows, err := a.r.pool.Query(ctx, `
	SELECT set_masklen(network(s.ip), 24)::text AS cidr,
	       count(DISTINCT s.ip) AS ip_count,
	       count(*) AS host_count,
	       max(s.last_seen) AS last_seen
	  FROM sites s
	 WHERE `+whereAll(conds)+`
	 GROUP BY 1
	 ORDER BY ip_count DESC, cidr
	 LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return fmt.Errorf("C 段聚合失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		r := &CIPDimensionRow{}
		if err := rows.Scan(&r.CIDR, &r.IPCount, &r.HostCount, &r.LastSeen); err != nil {
			return fmt.Errorf("C 段读行失败: %w", err)
		}
		out.TopCSegments = append(out.TopCSegments, r)
	}
	return rows.Err()
}

// surfaceVulns 漏洞摘要：按严重度计数（全部 / 未关闭）。漏洞表没有 project_id，
// 范围经 task 关联（ExportScope.vulnScopeWhere，与 VulnFilter.ProjectID 同口径）。
func (a *AssetSurfaceRepo) surfaceVulns(ctx context.Context, sc ExportScope, out *SurfaceSummary) error {
	where, args := sc.vulnScopeWhere()
	rows, err := a.r.pool.Query(ctx, `
	SELECT coalesce(nullif(lower(v.severity), ''), 'unknown'), count(*), count(*) FILTER (WHERE `+vulnOpenSQL+`)
	  FROM vulnerabilities v
	 WHERE `+where+`
	 GROUP BY 1
	 ORDER BY 2 DESC, 1`, args...)
	if err != nil {
		return fmt.Errorf("漏洞摘要聚合失败: %w", err)
	}
	defer rows.Close()
	out.VulnsBySeverity = map[string]int64{}
	out.VulnOpenBySeverity = map[string]int64{}
	for rows.Next() {
		var sev string
		var n, openN int64
		if err := rows.Scan(&sev, &n, &openN); err != nil {
			return fmt.Errorf("漏洞摘要读行失败: %w", err)
		}
		out.VulnsBySeverity[sev] = n
		out.VulnOpenBySeverity[sev] = openN
		out.VulnTotal += n
		out.VulnOpen += openN
	}
	return rows.Err()
}
