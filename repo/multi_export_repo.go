package repo

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

// MultiExportRepo 多工作表 XLSX 导出（/api/exports/*）的只读查询。
// 只做 count + 分页 select，单表行上限（5 万，契约 §6 P2）由 service 层遍历时截断，
// 仓储不设语义上限；调用方按页搬运，任何时刻单页最多 500 行在内存里。
//
// 各维度数据源与口径（与任务详情 / 资产列表的既有口径一致，不另起一套）：
//
//	站点     sites——任务档走 task_assets.go 的 taskSiteWhere 关联口径（「本次任务资产」同源）；
//	         资产档走 AssetRepo.ListAssets（含四档范围），不在这里重复实现
//	子域     scan_results type=subdomain（任务详情「子域名」页签同源）；
//	         资产档走 ListAssets kind=domain（域名粒度读模型）
//	IP       scan_results 派生 ip 列聚合（result_repo.go deriveColumns 落的列）；
//	         资产档走 ListAssets kind=ip
//	服务     scan_results type=service（任务「Web服务」页签同源）/ site_endpoints
//	         （资产「服务」页签读模型；契约 P2 计划给该表加 service/product/version 三列，
//	         落地后在本查询补列即可）
//	证书     sites.cert_org / cert_not_after（指纹扫描顺带采集；未采集过的环境整表为空 → 跳过）
//	文件泄露 scan_results type=fileleak（任务详情「文件泄露」页签同源）
//	WIH      scan_results source='wih'——执行器把 WIH 探测结论落成 source=wih 的 URL 结果
//	         （service/task_executor.go 的 WihResult 分支），本口径即任务详情 WIH 维度
//	漏洞     vulnerabilities——任务档按 task_id；项目/集团档经 task 关联，与
//	         VulnFilter.ProjectID 同一口径（repo/vuln_repo.go）
type MultiExportRepo struct{ r *Repo }

// NewMultiExportRepo 导出仓储。构造无副作用（不解析 Default()），
// 每次查询时取当前默认连接池，重复构造等价。
func NewMultiExportRepo() *MultiExportRepo { return &MultiExportRepo{} }

func (m *MultiExportRepo) ready() error {
	r := Default()
	if m == nil || r == nil {
		return errUninitialized()
	}
	m.r = r
	return nil
}

// ExportScope 是导出维度的范围条件——repo.AssetQuery 四档范围在导出侧的映射。
// group 档集团旗下项目集合、all 档不加项目条件与 appendScopeWhere 一致；
// managed 档与列表的差别见 Managed 字段注释（结果/漏洞维度保留项目约束，
// 不随列表口径放开成跨项目）。
type ExportScope struct {
	// ProjectID 是 project 档（默认档）的项目 ID，>0 才过滤；managed 档在
	// 结果/漏洞维度也用它保留项目约束（见 Managed 注释）。
	ProjectID int64
	// GroupID 是 group 档的集团 ID，>0 时覆盖 ProjectID（集团只归集不授权，
	// 契约 §8；集团存在性由 service 层经 ProjectGroups().Get 收口）。
	GroupID int64
	// GroupTier 表示请求档位是 group（ScopeTier=group）。GroupID<=0 时
	// scopeConds 按空集（1=0）处理，与 appendScopeWhere 的「宁窄勿宽」兜底
	// 同一口径——直连仓储的调用方（MCP 等）不给它静默放大成 project/all。
	GroupTier bool
	// Managed 是 managed 档（纳管＝已确认资产）。sites 类维度（端点/证书）
	// 按纳管判定 s.state='reachable' 收窄、不按项目收窄（与列表同权限
	// asset:read，口径见 api/assets_handler.go ListAssets 的收口注释）；
	// 扫描结果与漏洞没有逐行纳管态，该档在这两类维度保留项目约束
	// （ProjectID>0 按项目过滤，否则空集）——这两类是泄露文件与漏洞记录，
	// 不能因档位名相同就放开成跨项目全量。
	Managed bool
	// All 是 all 档（跨项目全量）。角色收口在 api 层，仓储不做兜底。
	All bool
	// Q 是与列表同参的查询串：站点类维度按 host、结果类维度按 host/url、
	// 漏洞按 target 做 ILIKE。这里不做 DSL 解析——DSL 只在 ListAssets 生效。
	Q string
}

// scopeConds 把范围条件拼成 (conds, args)。projectCol 是项目列的完整引用
// （如 "s.project_id"），taskCol 是任务列（如 "r.task_id"），两者必传其一（空串跳过）。
func (sc ExportScope) scopeConds(projectCol, taskCol string) ([]string, []any) {
	if sc.GroupTier && sc.GroupID <= 0 {
		// group 档缺 GroupID：按空集处理，绝不静默放大（appendScopeWhere 同一口径）。
		return []string{"1=0"}, nil
	}
	var conds []string
	var args []any
	add := func(expr string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(expr, len(args)))
	}
	switch {
	case projectCol != "":
		switch {
		case sc.GroupID > 0:
			add(projectCol+" IN (SELECT id FROM projects WHERE group_id = $%d)", sc.GroupID)
		case sc.All || sc.Managed:
			// all：不加项目条件；managed：sites 类维度由调用方单独拼纳管判定
			// （s.state='reachable'），与列表同权限开放跨项目（收口注释见
			// api/assets_handler.go ListAssets）。
		case sc.ProjectID > 0:
			add(projectCol+" = $%d", sc.ProjectID)
		}
	case taskCol != "":
		switch {
		case sc.GroupID > 0:
			add(taskCol+" IN (SELECT id FROM tasks WHERE project_id IN "+
				"(SELECT id FROM projects WHERE group_id = $%d))", sc.GroupID)
		case sc.Managed:
			// 结果/漏洞维度没有逐行纳管态，managed 档保留项目约束：
			// 有项目按项目收窄，无项目按空集——绝不退化为跨项目全量。
			if sc.ProjectID > 0 {
				add(taskCol+" IN (SELECT id FROM tasks WHERE project_id = $%d)", sc.ProjectID)
			} else {
				conds = append(conds, "1=0")
			}
		case sc.All:
			// all 档：不加项目条件（角色收口在 api 层）。
		case sc.ProjectID > 0:
			add(taskCol+" IN (SELECT id FROM tasks WHERE project_id = $%d)", sc.ProjectID)
		}
	}
	return conds, args
}

// likeConds 把 q 的 ILIKE 条件追加进 (conds, args)。cols 里的列任一命中即算。
func (sc ExportScope) likeConds(conds []string, args []any, cols ...string) ([]string, []any) {
	q := strings.TrimSpace(sc.Q)
	if q == "" {
		return conds, args
	}
	args = append(args, likePattern(q))
	n := len(args)
	parts := make([]string, 0, len(cols))
	for _, col := range cols {
		parts = append(parts, fmt.Sprintf("%s ILIKE $%d", col, n))
	}
	conds = append(conds, "("+strings.Join(parts, " OR ")+")")
	return conds, args
}

// whereAll 用 AND 把条件片接起来；空片返回恒真条件，保证 SQL 语法完整。
func whereAll(parts []string) string {
	if len(parts) == 0 {
		return "1=1"
	}
	return strings.Join(parts, " AND ")
}

// exportPage 归一分页参数：页码从 1 起，页大小上限 500（与列表服务层硬上限一致）。
func exportPage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 500 {
		pageSize = 500
	}
	return page, pageSize
}

// ---------------------------------------------------------------- 行投影

// ExportSubdomainRow 是子域维度一行（scan_results type=subdomain）。
type ExportSubdomainRow struct {
	Subdomain  string
	Domain     string
	IPs        string
	CDN        string // 空串＝非 CDN；非空＝CDN 供应商（未知供应商落「是」）
	Title      string
	StatusCode string
	Alive      string // 原样 true/false，展示层翻译
	WebServer  string
	CreatedAt  time.Time
}

// ExportIPRow 是 IP 维度一行（任务档：scan_results 派生 ip 列聚合）。
type ExportIPRow struct {
	IP       string
	Hits     int64
	LastSeen time.Time
}

// ExportServiceRow 是服务维度一行（scan_results type=service）。
type ExportServiceRow struct {
	Host       string
	IP         string
	Port       string
	URL        string
	Title      string
	Service    string
	Server     string
	Version    string
	Banner     string
	StatusCode string
	Tech       string
	CreatedAt  time.Time
}

// ExportCertRow 是证书维度一行（sites 证书富化列）。
type ExportCertRow struct {
	Host         string
	CertOrg      string
	CertNotAfter *time.Time
	LastSeen     time.Time
}

// ExportLeakRow 是文件泄露维度一行（scan_results type=fileleak）。
type ExportLeakRow struct {
	Target     string
	URL        string
	Name       string
	Kind       string
	Severity   string
	StatusCode string
	Length     string
	Source     string
	CreatedAt  time.Time
}

// ExportWIHRow 是 WIH 维度一行（scan_results source='wih'）。
type ExportWIHRow struct {
	URL         string
	Method      string
	StatusCode  string
	ContentType string
	Server      string
	Verified    string
	CreatedAt   time.Time
}

// ExportVulnRow 是漏洞维度一行（vulnerabilities）。
type ExportVulnRow struct {
	Name       string
	Severity   string
	Status     string
	Target     string
	Type       string
	TemplateID string
	CreatedAt  time.Time
}

// ExportEndpointRow 是服务/入口维度一行（site_endpoints，资产档）。
type ExportEndpointRow struct {
	Host       string
	Scheme     string
	Port       int
	StatusCode int
	LastSeen   time.Time
}

// dataTexts 把 jsonb 数组列安全地摊平成逗号串：非数组（脏数据）按空数组处理，
// 不让一条坏行打断整张导出表。
const dataTextsExpr = `coalesce((SELECT string_agg(v, ',') FROM jsonb_array_elements_text(
	CASE WHEN jsonb_typeof(data->'%s') = 'array' THEN data->'%s' ELSE '[]'::jsonb END) v), '')`

// ---------------------------------------------------------------- 任务档

// ExportTaskSubdomains 分页取任务的子域结果。
func (m *MultiExportRepo) ExportTaskSubdomains(ctx context.Context, taskID string, page, pageSize int) ([]ExportSubdomainRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	typ := string(models.ResultTypeSubdomain)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results WHERE task_id = $1 AND type = $2`,
		taskID, typ).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计子域维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(data->>'subdomain', ''),
		       coalesce(data->>'domain', ''),
		       `+fmt.Sprintf(dataTextsExpr, "ips", "ips")+`,
		       CASE WHEN data->>'cdn' = 'true'
		            THEN coalesce(nullif(data->>'cdn_provider', ''), '是')
		            ELSE '' END,
		       coalesce(data->>'title', ''),
		       coalesce(data->>'status_code', ''),
		       coalesce(data->>'is_alive', ''),
		       coalesce(data->>'web_server', ''),
		       created_at
		  FROM scan_results
		 WHERE task_id = $1 AND type = $2
		 ORDER BY created_at DESC, id
		 LIMIT $3 OFFSET $4`,
		taskID, typ, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询子域维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportSubdomainRow, 0, pageSize)
	for rows.Next() {
		var it ExportSubdomainRow
		if err := rows.Scan(&it.Subdomain, &it.Domain, &it.IPs, &it.CDN, &it.Title,
			&it.StatusCode, &it.Alive, &it.WebServer, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描子域维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskIPs 分页取任务结果的去重 IP（派生 ip 列聚合，端口/服务/站点识别都带 ip）。
func (m *MultiExportRepo) ExportTaskIPs(ctx context.Context, taskID string, page, pageSize int) ([]ExportIPRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT ip FROM scan_results WHERE task_id = $1 AND ip IS NOT NULL GROUP BY ip) t`,
		taskID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计 IP 维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT ip::text, count(*), max(created_at)
		  FROM scan_results
		 WHERE task_id = $1 AND ip IS NOT NULL
		 GROUP BY ip
		 ORDER BY count(*) DESC, ip
		 LIMIT $2 OFFSET $3`,
		taskID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询 IP 维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportIPRow, 0, pageSize)
	for rows.Next() {
		var it ExportIPRow
		if err := rows.Scan(&it.IP, &it.Hits, &it.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("扫描 IP 维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskServices 分页取任务的 Web 服务 / 非 HTTP 服务指纹结果。
func (m *MultiExportRepo) ExportTaskServices(ctx context.Context, taskID string, page, pageSize int) ([]ExportServiceRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	typ := string(models.ResultTypeService)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results WHERE task_id = $1 AND type = $2`,
		taskID, typ).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计服务维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(data->>'host', ''),
		       coalesce(data->>'ip', ''),
		       coalesce(data->>'port', ''),
		       coalesce(data->>'url', ''),
		       coalesce(data->>'title', ''),
		       coalesce(data->>'service', ''),
		       coalesce(data->>'server', ''),
		       coalesce(data->>'version', ''),
		       coalesce(data->>'banner', ''),
		       coalesce(data->>'status_code', ''),
		       `+fmt.Sprintf(dataTextsExpr, "technologies", "technologies")+`,
		       created_at
		  FROM scan_results
		 WHERE task_id = $1 AND type = $2
		 ORDER BY created_at DESC, id
		 LIMIT $3 OFFSET $4`,
		taskID, typ, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询服务维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportServiceRow, 0, pageSize)
	for rows.Next() {
		var it ExportServiceRow
		if err := rows.Scan(&it.Host, &it.IP, &it.Port, &it.URL, &it.Title, &it.Service,
			&it.Server, &it.Version, &it.Banner, &it.StatusCode, &it.Tech, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描服务维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskCerts 分页取任务关联站点里采集到证书信息的行（未采集为空的行不进表，
// 整表为空时该工作表整体跳过）。
func (m *MultiExportRepo) ExportTaskCerts(ctx context.Context, taskID string, page, pageSize int) ([]ExportCertRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	where := "(" + taskSiteWhere + ") AND (s.cert_org IS NOT NULL AND s.cert_org <> '' OR s.cert_not_after IS NOT NULL)"

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM sites s WHERE `+where, taskID, "", "%").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计证书维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT s.host, coalesce(s.cert_org, ''), s.cert_not_after, s.last_seen
		  FROM sites s
		 WHERE `+where+`
		 ORDER BY s.last_seen DESC, s.id DESC
		 LIMIT $4 OFFSET $5`,
		taskID, "", "%", pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询证书维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportCertRow, 0, pageSize)
	for rows.Next() {
		var it ExportCertRow
		if err := rows.Scan(&it.Host, &it.CertOrg, &it.CertNotAfter, &it.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("扫描证书维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskLeaks 分页取任务的文件泄露结果。
func (m *MultiExportRepo) ExportTaskLeaks(ctx context.Context, taskID string, page, pageSize int) ([]ExportLeakRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	typ := string(models.ResultTypeFileLeak)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results WHERE task_id = $1 AND type = $2`,
		taskID, typ).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计文件泄露维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(data->>'target', ''),
		       coalesce(nullif(data->>'url', ''), coalesce(url, '')),
		       coalesce(data->>'name', ''),
		       coalesce(data->>'kind', ''),
		       coalesce(data->>'severity', ''),
		       coalesce(data->>'status_code', ''),
		       coalesce(data->>'length', ''),
		       coalesce(source, ''),
		       created_at
		  FROM scan_results
		 WHERE task_id = $1 AND type = $2
		 ORDER BY created_at DESC, id
		 LIMIT $3 OFFSET $4`,
		taskID, typ, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询文件泄露维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportLeakRow, 0, pageSize)
	for rows.Next() {
		var it ExportLeakRow
		if err := rows.Scan(&it.Target, &it.URL, &it.Name, &it.Kind, &it.Severity,
			&it.StatusCode, &it.Length, &it.Source, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描文件泄露维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskWIH 分页取任务的 WIH 探测结论（source=wih 的 URL 结果，
// 写入口径见 task_executor.go 的 WihResult 分支）。
func (m *MultiExportRepo) ExportTaskWIH(ctx context.Context, taskID string, page, pageSize int) ([]ExportWIHRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results WHERE task_id = $1 AND source = 'wih'`,
		taskID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计 WIH 维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(nullif(data->>'url', ''), coalesce(url, '')),
		       coalesce(data->>'method', ''),
		       coalesce(data->>'status_code', ''),
		       coalesce(data->>'content_type', ''),
		       coalesce(data->>'server', ''),
		       coalesce(data->>'verified', ''),
		       created_at
		  FROM scan_results
		 WHERE task_id = $1 AND source = 'wih'
		 ORDER BY created_at DESC, id
		 LIMIT $2 OFFSET $3`,
		taskID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询 WIH 维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportWIHRow, 0, pageSize)
	for rows.Next() {
		var it ExportWIHRow
		if err := rows.Scan(&it.URL, &it.Method, &it.StatusCode, &it.ContentType,
			&it.Server, &it.Verified, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描 WIH 维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportTaskVulns 分页取任务的漏洞记录。
func (m *MultiExportRepo) ExportTaskVulns(ctx context.Context, taskID string, page, pageSize int) ([]ExportVulnRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities WHERE task_id = $1`, taskID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计漏洞维度失败: %w", err)
	}
	rows, err := m.r.pool.Query(ctx, `
		SELECT name, severity, status, target, type, template_id, created_at
		  FROM vulnerabilities
		 WHERE task_id = $1
		 ORDER BY created_at DESC, id
		 LIMIT $2 OFFSET $3`,
		taskID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询漏洞维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportVulnRow, 0, pageSize)
	for rows.Next() {
		var it ExportVulnRow
		if err := rows.Scan(&it.Name, &it.Severity, &it.Status, &it.Target, &it.Type,
			&it.TemplateID, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描漏洞维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------- 资产档（四档范围）

// ExportProjectEndpoints 分页取范围内站点的全部入口（site_endpoints，
// 资产「服务」页签读模型）。managed 档按纳管口径收窄到已确认站点。
func (m *MultiExportRepo) ExportProjectEndpoints(ctx context.Context, sc ExportScope, page, pageSize int) ([]ExportEndpointRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)

	conds, args := sc.scopeConds("s.project_id", "")
	if sc.Managed {
		conds = append(conds, "s.state = 'reachable'")
	}
	conds, args = sc.likeConds(conds, args, "s.host")
	where := whereAll(conds)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM site_endpoints e JOIN sites s ON s.id = e.site_id WHERE `+where,
		args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计服务维度失败: %w", err)
	}
	qargs := append(args, pageSize, (page-1)*pageSize)
	rows, err := m.r.pool.Query(ctx, `
		SELECT s.host, e.scheme, e.port, coalesce(e.status_code, 0), e.last_seen_at
		  FROM site_endpoints e
		  JOIN sites s ON s.id = e.site_id
		 WHERE `+where+`
		 ORDER BY s.host, e.port, e.id
		 LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(qargs)-1, len(qargs)),
		qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询服务维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportEndpointRow, 0, pageSize)
	for rows.Next() {
		var it ExportEndpointRow
		if err := rows.Scan(&it.Host, &it.Scheme, &it.Port, &it.StatusCode, &it.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("扫描服务维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportProjectCerts 分页取范围内采集到证书信息的站点。
func (m *MultiExportRepo) ExportProjectCerts(ctx context.Context, sc ExportScope, page, pageSize int) ([]ExportCertRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)

	conds, args := sc.scopeConds("s.project_id", "")
	if sc.Managed {
		conds = append(conds, "s.state = 'reachable'")
	}
	conds = append(conds, "(s.cert_org IS NOT NULL AND s.cert_org <> '' OR s.cert_not_after IS NOT NULL)")
	conds, args = sc.likeConds(conds, args, "s.host")
	where := whereAll(conds)

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM sites s WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计证书维度失败: %w", err)
	}
	qargs := append(args, pageSize, (page-1)*pageSize)
	rows, err := m.r.pool.Query(ctx, `
		SELECT s.host, coalesce(s.cert_org, ''), s.cert_not_after, s.last_seen
		  FROM sites s
		 WHERE `+where+`
		 ORDER BY s.last_seen DESC, s.id DESC
		 LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(qargs)-1, len(qargs)),
		qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询证书维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportCertRow, 0, pageSize)
	for rows.Next() {
		var it ExportCertRow
		if err := rows.Scan(&it.Host, &it.CertOrg, &it.CertNotAfter, &it.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("扫描证书维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// scanScopeWhere 是结果类维度（scan_results，别名 r）的范围条件。
func (sc ExportScope) scanScopeWhere() (string, []any) {
	conds, args := sc.scopeConds("", "r.task_id")
	conds, args = sc.likeConds(conds, args, "r.host", "r.url")
	return whereAll(conds), args
}

// vulnScopeWhere 是漏洞维度（vulnerabilities，别名 v）的范围条件：经 task 关联。
func (sc ExportScope) vulnScopeWhere() (string, []any) {
	conds, args := sc.scopeConds("", "v.task_id")
	conds, args = sc.likeConds(conds, args, "v.target")
	return whereAll(conds), args
}

// ExportProjectLeaks 分页取项目范围（经 task 关联）内的文件泄露结果。
func (m *MultiExportRepo) ExportProjectLeaks(ctx context.Context, sc ExportScope, page, pageSize int) ([]ExportLeakRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	where, args := sc.scanScopeWhere()
	where += " AND r.type = '" + string(models.ResultTypeFileLeak) + "'"

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results r WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计文件泄露维度失败: %w", err)
	}
	qargs := append(args, pageSize, (page-1)*pageSize)
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(data->>'target', ''),
		       coalesce(nullif(data->>'url', ''), coalesce(r.url, '')),
		       coalesce(data->>'name', ''),
		       coalesce(data->>'kind', ''),
		       coalesce(data->>'severity', ''),
		       coalesce(data->>'status_code', ''),
		       coalesce(data->>'length', ''),
		       coalesce(r.source, ''),
		       r.created_at
		  FROM scan_results r
		 WHERE `+where+`
		 ORDER BY r.created_at DESC, r.id
		 LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(qargs)-1, len(qargs)),
		qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询文件泄露维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportLeakRow, 0, pageSize)
	for rows.Next() {
		var it ExportLeakRow
		if err := rows.Scan(&it.Target, &it.URL, &it.Name, &it.Kind, &it.Severity,
			&it.StatusCode, &it.Length, &it.Source, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描文件泄露维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportProjectWIH 分页取项目范围（经 task 关联）内的 WIH 探测结论。
func (m *MultiExportRepo) ExportProjectWIH(ctx context.Context, sc ExportScope, page, pageSize int) ([]ExportWIHRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	where, args := sc.scanScopeWhere()
	where += " AND r.source = 'wih'"

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results r WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计 WIH 维度失败: %w", err)
	}
	qargs := append(args, pageSize, (page-1)*pageSize)
	rows, err := m.r.pool.Query(ctx, `
		SELECT coalesce(nullif(data->>'url', ''), coalesce(r.url, '')),
		       coalesce(data->>'method', ''),
		       coalesce(data->>'status_code', ''),
		       coalesce(data->>'content_type', ''),
		       coalesce(data->>'server', ''),
		       coalesce(data->>'verified', ''),
		       r.created_at
		  FROM scan_results r
		 WHERE `+where+`
		 ORDER BY r.created_at DESC, r.id
		 LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(qargs)-1, len(qargs)),
		qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询 WIH 维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportWIHRow, 0, pageSize)
	for rows.Next() {
		var it ExportWIHRow
		if err := rows.Scan(&it.URL, &it.Method, &it.StatusCode, &it.ContentType,
			&it.Server, &it.Verified, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描 WIH 维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// ExportProjectVulns 分页取项目范围（经 task 关联，与 VulnFilter.ProjectID 同口径）内的漏洞。
func (m *MultiExportRepo) ExportProjectVulns(ctx context.Context, sc ExportScope, page, pageSize int) ([]ExportVulnRow, int64, error) {
	if err := m.ready(); err != nil {
		return nil, 0, err
	}
	page, pageSize = exportPage(page, pageSize)
	where, args := sc.vulnScopeWhere()

	var total int64
	if err := m.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities v WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计漏洞维度失败: %w", err)
	}
	qargs := append(args, pageSize, (page-1)*pageSize)
	rows, err := m.r.pool.Query(ctx, `
		SELECT v.name, v.severity, v.status, v.target, v.type, v.template_id, v.created_at
		  FROM vulnerabilities v
		 WHERE `+where+`
		 ORDER BY v.created_at DESC, v.id
		 LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(qargs)-1, len(qargs)),
		qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询漏洞维度失败: %w", err)
	}
	defer rows.Close()

	out := make([]ExportVulnRow, 0, pageSize)
	for rows.Next() {
		var it ExportVulnRow
		if err := rows.Scan(&it.Name, &it.Severity, &it.Status, &it.Target, &it.Type,
			&it.TemplateID, &it.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("扫描漏洞维度失败: %w", err)
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}
