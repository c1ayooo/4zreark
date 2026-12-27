package repo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// 资产 12 维视图（ARL-Next 基线，docs/contracts/arl-baseline.md §2）的补充维度：
// 服务 / 证书 / 文件泄露 / WIH / C 段 / 指纹统计六个分页查询 + 服务识别结论落库。
//
// 数据源（调研结论，2026-12-27）：
//   service    site_endpoints（service/product/version 三列，migration_site_endpoints_service.sql）
//   cert       sites 的证书富集列——cert_org / cert_sha256（migration_sites_enrich_columns.sql、
//              migration_relation_observations.sql）与 cert_not_after（migration_site_cert_expiry.sql）。
//              证书数据不在 raw_records / scan_results：HTTP 指纹阶段取到 TLS 证书后
//              （service/pipeline/fingerprint_module.go）经 ImportRecords 的站点 upsert
//              （assets_repo.go）并进 sites 行，本维度直接查 sites
//   fileleak   scan_results，type='fileleak'（task_executor.go FileLeakResult 分支）
//   wih        scan_results，type='url' 且 source='wih'（task_executor.go WihResult 分支）；
//              scan_results 没有 project_id，按既有口径经 tasks 关联过滤
//              （project_ops_repo.go 同款 EXISTS）
//   cip        视图 asset_cip_stats（migration_asset_dimension_views.sql）
//   statfinger 视图 asset_fingerprint_stats（同上）
//
// 口径：project_id 必带，维度查询默认不跨项目；分页 page 默认 1、page_size 默认 10 上限 100。

// DimensionQuery 六个维度共用的查询参数；各维度只读自己需要的筛选字段。
type DimensionQuery struct {
	ProjectID int64  // 必带：>0 才查询
	Q         string // 通用模糊检索，各维度落在自己的显示列上
	Page      int
	PageSize  int

	// service 维度
	Service string
	Product string
	Version string
	// cert 维度
	Org          string
	ExpiringDays int // N 天内到期；<=0 不过滤
	// fileleak 维度
	Severity string
	Kind     string
	// wih 维度
	Verified *bool // nil = 不过滤
	// cip 维度
	CIDR string // C 段前缀匹配（如 1.2.3.）
	// statfinger 维度
	Category string
	Enabled  *bool // nil = 不过滤
}

// ServiceDimensionRow 服务维度一行：一个已识别服务的站点入口。
type ServiceDimensionRow struct {
	EndpointID int64     `json:"endpoint_id"`
	SiteID     int64     `json:"site_id"`
	SiteHost   string    `json:"site_host"`
	SiteTitle  string    `json:"site_title"`
	Scheme     string    `json:"scheme"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	StatusCode int       `json:"status_code"`
	Service    string    `json:"service"`
	Product    string    `json:"product"`
	Version    string    `json:"version"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// CertDimensionRow 证书维度一行：一个带证书观测的站点。
type CertDimensionRow struct {
	SiteID       int64      `json:"site_id"`
	Host         string     `json:"host"`
	URL          string     `json:"url"`
	Protocol     string     `json:"protocol"`
	Port         int        `json:"port"`
	HTTPStatus   int        `json:"http_status"`
	CertOrg      string     `json:"cert_org"`
	CertSha256   string     `json:"cert_sha256"`
	CertNotAfter *time.Time `json:"cert_not_after"`
	DaysLeft     int        `json:"days_left"`
	State        string     `json:"state"`
	LastSeen     time.Time  `json:"last_seen"`
}

// FileLeakDimensionRow 文件泄露维度一行：一条备份/敏感文件发现（scan_results）。
type FileLeakDimensionRow struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"task_id"`
	Host       string    `json:"host"`
	URL        string    `json:"url"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Severity   string    `json:"severity"`
	StatusCode int       `json:"status_code"`
	Length     int       `json:"length"`
	Source     string    `json:"source"`
	CreatedAt  time.Time `json:"created_at"`
}

// WIHDimensionRow WIH 维度一行：一条 JS 接口候选探测结论（scan_results，source=wih）。
type WIHDimensionRow struct {
	ID          string    `json:"id"`
	TaskID      string    `json:"task_id"`
	Host        string    `json:"host"`
	URL         string    `json:"url"`
	Method      string    `json:"method"`
	StatusCode  int       `json:"status_code"`
	ContentType string    `json:"content_type"`
	Length      int       `json:"length"`
	Verified    bool      `json:"verified"`
	Server      string    `json:"server"`
	Allow       string    `json:"allow"`
	CreatedAt   time.Time `json:"created_at"`
}

// CIPDimensionRow C 段维度一行：一个 /24 的聚合计数（视图 asset_cip_stats）。
type CIPDimensionRow struct {
	CIDR      string     `json:"cidr"`
	IPCount   int64      `json:"ip_count"`
	HostCount int64      `json:"host_count"`
	LastSeen  *time.Time `json:"last_seen"`
}

// FingerprintStatRow 指纹统计维度一行：一条规则在项目内的命中统计
// （视图 asset_fingerprint_stats）。
type FingerprintStatRow struct {
	RuleID         string     `json:"rule_id"`
	RuleName       string     `json:"rule_name"`
	Category       string     `json:"category"`
	RuleSource     string     `json:"rule_source"`
	Enabled        bool       `json:"enabled"`
	SiteCount      int64      `json:"site_count"`
	LastObservedAt *time.Time `json:"last_observed_at"`
}

// EndpointServiceInput 一次服务识别结论（svcid.Service 的落库形态）。
type EndpointServiceInput struct {
	Host     string // 识别目标 host（站点按 (project, host) 解析）
	Port     int
	Protocol string // http/https/ssh/redis/mysql/...（unknown 不落）
	TLS      bool
	Product  string // 识别源没有产品名时留空，不覆盖库里的旧值
	Version  string
}

// AssetDimensionsRepo 资产补充维度仓储：六维度分页查询 + 服务识别 upsert。
type AssetDimensionsRepo interface {
	// UpsertEndpointService 把一次服务识别结论并进 site_endpoints（按 site+scheme+port 归并）。
	// 站点不存在时静默跳过（返回 false, nil）——服务识别不建站点，避免裸 IP:port 灌成空壳资产。
	UpsertEndpointService(ctx context.Context, projectID int64, in EndpointServiceInput) (bool, error)
	// ListServices 服务维度：site_endpoints 按 service/product/version 筛（只列已识别行）。
	ListServices(ctx context.Context, q DimensionQuery) ([]*ServiceDimensionRow, int64, error)
	// ListCerts 证书维度：sites 的证书观测行。
	ListCerts(ctx context.Context, q DimensionQuery) ([]*CertDimensionRow, int64, error)
	// ListFileLeaks 文件泄露维度：scan_results type=fileleak，按任务关联项目。
	ListFileLeaks(ctx context.Context, q DimensionQuery) ([]*FileLeakDimensionRow, int64, error)
	// ListWIH WIH 维度：scan_results type=url 且 source=wih，按任务关联项目。
	ListWIH(ctx context.Context, q DimensionQuery) ([]*WIHDimensionRow, int64, error)
	// ListCIP C 段维度：视图 asset_cip_stats。
	ListCIP(ctx context.Context, q DimensionQuery) ([]*CIPDimensionRow, int64, error)
	// ListFingerprintStats 指纹统计维度：视图 asset_fingerprint_stats。
	ListFingerprintStats(ctx context.Context, q DimensionQuery) ([]*FingerprintStatRow, int64, error)
}

type assetDimensionsRepo struct{ r *Repo }

// AssetDimensions 返回资产补充维度仓储。
func (r *Repo) AssetDimensions() AssetDimensionsRepo {
	return &assetDimensionsRepo{r: r}
}

// dimSchemaOnce 维护维度列与视图的存在性；失败清掉 once 让下次调用重试。
// 与 apply_all.sh 的 migration_*.sql 同一份定义：迁移先行的库这里是零开销兜底。
var dimSchemaOnce sync.Once

func (r *assetDimensionsRepo) ensureDimSchema(ctx context.Context) error {
	var err error
	dimSchemaOnce.Do(func() {
		_, err = r.r.pool.Exec(ctx, `
alter table site_endpoints add column if not exists service text not null default '';
alter table site_endpoints add column if not exists product text not null default '';
alter table site_endpoints add column if not exists version text not null default '';
create index if not exists site_endpoints_service_idx on site_endpoints (service) where service <> '';
alter table sites add column if not exists cert_org text;
alter table sites add column if not exists cert_sha256 text;
alter table sites add column if not exists cert_not_after timestamptz;
alter table sites add column if not exists url text not null default '';
create or replace view asset_cip_stats as
select s.project_id,
       set_masklen(network(s.ip), 24)::text as cidr,
       count(distinct s.ip)                 as ip_count,
       count(*)                             as host_count,
       max(s.last_seen)                     as last_seen
  from sites s
 where s.ip is not null and family(s.ip) = 4
 group by s.project_id, set_masklen(network(s.ip), 24);
create or replace view asset_fingerprint_stats as
select s.project_id,
       fr.id               as rule_id,
       fr.name             as rule_name,
       fr.category         as category,
       fr.source           as rule_source,
       fr.enabled          as enabled,
       count(*)            as site_count,
       max(fh.observed_at) as last_observed_at
  from fingerprint_hits fh
  join sites s on s.id = fh.site_id
  join fingerprint_rules fr on fr.id = fh.rule_id
 group by s.project_id, fr.id, fr.name, fr.category, fr.source, fr.enabled;`)
		if err != nil {
			dimSchemaOnce = sync.Once{}
		}
	})
	if err != nil {
		return fmt.Errorf("维度列/视图自检失败: %w", err)
	}
	return nil
}

// normalizeDimensionPage 归一分页：page<1→1，page_size 缺省 10、上限 100。
func normalizeDimensionPage(page, pageSize int) (p, size, offset int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize, (page - 1) * pageSize
}

// likeWrap 通用检索的两端模糊包装（沿用 result_repo 的口径，不转义通配符）。
func likeWrap(q string) string {
	return "%" + q + "%"
}

// projectFilter scan_results 的项目过滤：scan_results 没有 project_id，
// 按任务关联（与 project_ops_repo.go 的既有口径一致）。
const projectTaskFilter = `exists (select 1 from tasks t where t.id = sr.task_id and t.project_id = $1)`

// --- 服务识别落库 ---

// endpointScheme 把 svcid 协议映射到 site_endpoints.scheme（CHECK 只允许 http/https/tcp）。
func endpointScheme(protocol string, tls bool) string {
	switch {
	case protocol == "https":
		return "https"
	case protocol == "http" && tls:
		return "https"
	case protocol == "http":
		return "http"
	default:
		return "tcp"
	}
}

func (r *assetDimensionsRepo) UpsertEndpointService(ctx context.Context, projectID int64, in EndpointServiceInput) (bool, error) {
	if r.r == nil || r.r.pool == nil {
		return false, errUninitialized()
	}
	if err := r.ensureDimSchema(ctx); err != nil {
		return false, err
	}
	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if projectID <= 0 || in.Host == "" || in.Port <= 0 || protocol == "" || protocol == "unknown" {
		return false, nil
	}

	// 站点解析与 ImportRecords 同一散列口径（siteKey）：站点不存在就跳过。
	var siteID int64
	err := r.r.pool.QueryRow(ctx,
		`select id from sites where site_key = $1`, siteKey(projectID, in.Host)).Scan(&siteID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("服务维度解析站点失败: %w", err)
	}

	// 归并模式与 assets_repo.go 的入口 upsert 一致：识别结论只增不抹，
	// 空值（识别源没给 product 等）不覆盖旧值。
	var inserted bool
	err = r.r.pool.QueryRow(ctx, `
		INSERT INTO site_endpoints (site_id, scheme, host, port, status_code, service, product, version)
		VALUES ($1, $2, $3, $4, 0, $5, $6, $7)
		ON CONFLICT (site_id, scheme, port) DO UPDATE SET
			service = CASE WHEN EXCLUDED.service <> '' THEN EXCLUDED.service ELSE site_endpoints.service END,
			product = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product ELSE site_endpoints.product END,
			version = CASE WHEN EXCLUDED.version <> '' THEN EXCLUDED.version ELSE site_endpoints.version END,
			last_seen_at = now()
		RETURNING (xmax = 0)`,
		siteID, endpointScheme(protocol, in.TLS), in.Host, in.Port,
		protocol, strings.TrimSpace(in.Product), strings.TrimSpace(in.Version)).Scan(&inserted)
	if err != nil {
		return false, fmt.Errorf("服务维度归并端点失败: %w", err)
	}
	return inserted, nil
}

// --- service 维度 ---

func (r *assetDimensionsRepo) ListServices(ctx context.Context, q DimensionQuery) ([]*ServiceDimensionRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	if err := r.ensureDimSchema(ctx); err != nil {
		return nil, 0, err
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	where := `s.project_id = $1 and e.service <> ''`
	args := []any{q.ProjectID}
	if q.Service != "" {
		args = append(args, q.Service)
		where += fmt.Sprintf(" and e.service = $%d", len(args))
	}
	if q.Product != "" {
		args = append(args, q.Product)
		where += fmt.Sprintf(" and e.product = $%d", len(args))
	}
	if q.Version != "" {
		args = append(args, q.Version)
		where += fmt.Sprintf(" and e.version = $%d", len(args))
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(
			" and (s.host ilike $%d or e.host ilike $%d or coalesce(s.title,'') ilike $%d)", len(args), len(args), len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from site_endpoints e join sites s on s.id = e.site_id where `+where,
		args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("服务维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select e.id, s.id, s.host, coalesce(s.title,''), e.scheme, e.host, e.port,
		       coalesce(e.status_code, 0), e.service, e.product, e.version, e.last_seen_at
		  from site_endpoints e
		  join sites s on s.id = e.site_id
		 where `+where+`
		 order by e.last_seen_at desc, e.service, e.port
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("服务维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*ServiceDimensionRow, 0, size)
	for rows.Next() {
		row := &ServiceDimensionRow{}
		if err := rows.Scan(&row.EndpointID, &row.SiteID, &row.SiteHost, &row.SiteTitle,
			&row.Scheme, &row.Host, &row.Port, &row.StatusCode,
			&row.Service, &row.Product, &row.Version, &row.LastSeenAt); err != nil {
			return nil, 0, fmt.Errorf("服务维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// --- cert 维度 ---

func (r *assetDimensionsRepo) ListCerts(ctx context.Context, q DimensionQuery) ([]*CertDimensionRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	if err := r.ensureDimSchema(ctx); err != nil {
		return nil, 0, err
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	// 证书观测三列任一非空即入册：cert_org 是组织名、cert_sha256 是证书指纹、
	// cert_not_after 是到期时间。数据源与写入方见文件头注释。
	where := `s.project_id = $1
		and (coalesce(s.cert_org,'') <> '' or s.cert_sha256 is not null or s.cert_not_after is not null)`
	args := []any{q.ProjectID}
	if q.Org != "" {
		args = append(args, likeWrap(q.Org))
		where += fmt.Sprintf(" and coalesce(s.cert_org,'') ilike $%d", len(args))
	}
	if q.ExpiringDays > 0 {
		args = append(args, q.ExpiringDays)
		where += fmt.Sprintf(" and s.cert_not_after is not null and s.cert_not_after < now() + make_interval(days => $%d::int)", len(args))
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(" and (s.host ilike $%d or coalesce(s.cert_org,'') ilike $%d)", len(args), len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from sites s where `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("证书维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select s.id, s.host, coalesce(nullif(s.url,''), s.value), s.protocol, s.port, s.http_status,
		       coalesce(s.cert_org,''), coalesce(s.cert_sha256,''), s.cert_not_after,
		       coalesce(ceil(extract(epoch from (s.cert_not_after - now()))/86400)::int, 0),
		       s.state, s.last_seen
		  from sites s
		 where `+where+`
		 order by s.cert_not_after asc nulls last, s.host
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("证书维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*CertDimensionRow, 0, size)
	for rows.Next() {
		row := &CertDimensionRow{}
		if err := rows.Scan(&row.SiteID, &row.Host, &row.URL, &row.Protocol, &row.Port, &row.HTTPStatus,
			&row.CertOrg, &row.CertSha256, &row.CertNotAfter, &row.DaysLeft, &row.State, &row.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("证书维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// --- fileleak 维度 ---

func (r *assetDimensionsRepo) ListFileLeaks(ctx context.Context, q DimensionQuery) ([]*FileLeakDimensionRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	where := projectTaskFilter + ` and sr.type = 'fileleak'`
	args := []any{q.ProjectID}
	if q.Severity != "" {
		args = append(args, strings.ToLower(q.Severity))
		where += fmt.Sprintf(" and lower(coalesce(sr.data->>'severity','')) = $%d", len(args))
	}
	if q.Kind != "" {
		args = append(args, strings.ToLower(q.Kind))
		where += fmt.Sprintf(" and lower(coalesce(sr.data->>'kind','')) = $%d", len(args))
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(
			" and (coalesce(sr.url,'') ilike $%d or coalesce(sr.host,'') ilike $%d or coalesce(sr.data->>'name','') ilike $%d)",
			len(args), len(args), len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from scan_results sr where `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("文件泄露维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select sr.id, sr.task_id, coalesce(sr.host,''), coalesce(sr.url,''),
		       coalesce(sr.data->>'kind',''), coalesce(sr.data->>'name',''),
		       coalesce(sr.data->>'severity',''), coalesce(sr.status_code, 0),
		       (case when sr.data->>'length' ~ '^[0-9]+$' then (sr.data->>'length')::int else 0 end),
		       coalesce(sr.source,''), sr.created_at
		  from scan_results sr
		 where `+where+`
		 order by sr.created_at desc
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("文件泄露维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*FileLeakDimensionRow, 0, size)
	for rows.Next() {
		row := &FileLeakDimensionRow{}
		if err := rows.Scan(&row.ID, &row.TaskID, &row.Host, &row.URL,
			&row.Kind, &row.Name, &row.Severity, &row.StatusCode,
			&row.Length, &row.Source, &row.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("文件泄露维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// --- wih 维度 ---

func (r *assetDimensionsRepo) ListWIH(ctx context.Context, q DimensionQuery) ([]*WIHDimensionRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	// WIH 结论落的是 type='url' + source='wih'（task_executor.go WihResult 分支），
	// verified 是探测验证标记：true 的已并进站点路由，false 的只留在结果页。
	where := projectTaskFilter + ` and sr.type = 'url' and sr.source = 'wih'`
	args := []any{q.ProjectID}
	if q.Verified != nil {
		if *q.Verified {
			where += ` and sr.data->>'verified' = 'true'`
		} else {
			where += ` and coalesce(sr.data->>'verified','false') <> 'true'`
		}
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(
			" and (coalesce(sr.url,'') ilike $%d or coalesce(sr.host,'') ilike $%d)", len(args), len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from scan_results sr where `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("WIH 维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select sr.id, sr.task_id, coalesce(sr.host,''), coalesce(sr.url,''),
		       coalesce(sr.data->>'method',''), coalesce(sr.status_code, 0),
		       coalesce(sr.data->>'content_type',''),
		       (case when sr.data->>'length' ~ '^[0-9]+$' then (sr.data->>'length')::int else 0 end),
		       coalesce(sr.data->>'verified','false') = 'true',
		       coalesce(sr.data->>'server',''), coalesce(sr.data->>'allow',''),
		       sr.created_at
		  from scan_results sr
		 where `+where+`
		 order by sr.created_at desc
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("WIH 维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*WIHDimensionRow, 0, size)
	for rows.Next() {
		row := &WIHDimensionRow{}
		if err := rows.Scan(&row.ID, &row.TaskID, &row.Host, &row.URL,
			&row.Method, &row.StatusCode, &row.ContentType, &row.Length,
			&row.Verified, &row.Server, &row.Allow, &row.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("WIH 维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// --- cip 维度 ---

func (r *assetDimensionsRepo) ListCIP(ctx context.Context, q DimensionQuery) ([]*CIPDimensionRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	if err := r.ensureDimSchema(ctx); err != nil {
		return nil, 0, err
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	where := `project_id = $1`
	args := []any{q.ProjectID}
	if q.CIDR != "" {
		args = append(args, strings.TrimSuffix(q.CIDR, "/24"))
		where += fmt.Sprintf(" and cidr like $%d || '%%'", len(args))
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(" and cidr ilike $%d", len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from asset_cip_stats where `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("C 段维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select cidr, ip_count, host_count, last_seen
		  from asset_cip_stats
		 where `+where+`
		 order by ip_count desc, cidr
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("C 段维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*CIPDimensionRow, 0, size)
	for rows.Next() {
		row := &CIPDimensionRow{}
		if err := rows.Scan(&row.CIDR, &row.IPCount, &row.HostCount, &row.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("C 段维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// --- statfinger 维度 ---

func (r *assetDimensionsRepo) ListFingerprintStats(ctx context.Context, q DimensionQuery) ([]*FingerprintStatRow, int64, error) {
	if r.r == nil || r.r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if q.ProjectID <= 0 {
		return nil, 0, fmt.Errorf("project_id 必填")
	}
	if err := r.ensureDimSchema(ctx); err != nil {
		return nil, 0, err
	}
	_, size, offset := normalizeDimensionPage(q.Page, q.PageSize)

	where := `project_id = $1`
	args := []any{q.ProjectID}
	if q.Category != "" {
		args = append(args, q.Category)
		where += fmt.Sprintf(" and category = $%d", len(args))
	}
	if q.Enabled != nil {
		args = append(args, *q.Enabled)
		where += fmt.Sprintf(" and enabled = $%d", len(args))
	}
	if q.Q != "" {
		args = append(args, likeWrap(q.Q))
		where += fmt.Sprintf(" and rule_name ilike $%d", len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from asset_fingerprint_stats where `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("指纹统计维度计数失败: %w", err)
	}

	args = append(args, size, offset)
	rows, err := r.r.pool.Query(ctx, `
		select rule_id, rule_name, category, rule_source, enabled, site_count, last_observed_at
		  from asset_fingerprint_stats
		 where `+where+`
		 order by site_count desc, rule_name
		 limit $`+fmt.Sprint(len(args)-1)+` offset $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("指纹统计维度查询失败: %w", err)
	}
	defer rows.Close()

	out := make([]*FingerprintStatRow, 0, size)
	for rows.Next() {
		row := &FingerprintStatRow{}
		if err := rows.Scan(&row.RuleID, &row.RuleName, &row.Category, &row.RuleSource,
			&row.Enabled, &row.SiteCount, &row.LastObservedAt); err != nil {
			return nil, 0, fmt.Errorf("指纹统计维度读行失败: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}
