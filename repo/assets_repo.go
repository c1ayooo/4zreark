package repo

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Site 是归并后的资产（可访问站点），字段口径对齐 ScopesHub 实测结构。
type Site struct {
	ID          int64  `json:"id"`
	ProjectID   int64  `json:"project_id"`
	ProjectCode string `json:"project_code"`
	ProjectName string `json:"project_name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Value       string `json:"value"`
	// URL 是权威的可请求主入口（https 优先），value 保留为历史展示/索引字段。
	URL                 string     `json:"url"`
	IP                  string     `json:"ip"`
	HTTPStatus          int        `json:"http_status"`
	Title               string     `json:"title"`
	IconSHA256          string     `json:"icon_sha256"`
	Tech                []string   `json:"technology_stack"`
	DiscoveryType       string     `json:"discovery_type"`
	State               string     `json:"state"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	RetryStep           int        `json:"retry_step"`
	CleanupEligible     bool       `json:"cleanup_eligible"`
	VerificationStatus  string     `json:"verification_status"`
	VerificationReason  string     `json:"verification_reason"`
	Attempts            int        `json:"attempts"`
	MaxAttempts         int        `json:"max_attempts"`
	FirstSeen           time.Time  `json:"first_seen"`
	LastSeen            time.Time  `json:"last_seen"`
	VerifiedAt          *time.Time `json:"verified_at"`
	NextVerificationAt  *time.Time `json:"next_verification_at"`
	// ResourceType 固定为 site，方便前端统一渲染 29 字段里的类型列。
	ResourceType string `json:"resource_type"`
	// LastHTTPVerifiedAt 是「最近一次 HTTP 探测确认」的时间，语义比 verified_at 更窄。
	LastHTTPVerifiedAt *time.Time `json:"last_http_verified_at"`
	// ICP 是从页面正文提取的工信部备案/许可证号（多号逗号分隔），
	// 存活验证探测时提取；icp_seen_at 记录最近一次提取时间。
	Icp       string     `json:"icp,omitempty"`
	IcpSeenAt *time.Time `json:"icp_seen_at,omitempty"`
	// 治理四件套：星标 / 标签 / 备注 / 忽略（人工运营字段，扫描流程不碰）。
	// 忽略的资产默认从所有列表视图与拓扑图隐藏，只有 view=ignored 可见。
	Starred bool     `json:"starred"`
	Tags    []string `json:"tags"`
	Note    string   `json:"note"`
	Ignored bool     `json:"ignored"`
	// CertNotAfter 是站点当前证书的到期时间（指纹扫描顺带采集），
	// 证书到期检测循环用它发提醒；未采集过为 nil。
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	// ProtectedUntil 是人工删除保护期的截止时间（POST /assets/:id/protect 设置，
	// /assets/:id/unprotect 解除）；未设置或已过期为 nil。
	ProtectedUntil *time.Time `json:"protected_until,omitempty"`
	// ScreenshotSHA 是最新站点截图的内容寻址引用（sites.screenshot_sha256，POST
	// /sites/:id/screenshot 与流水线截图钩子共写）；PNG 实体落 data/screenshots/，
	// 前端按 GET /site-screenshots/:sha256 经登录态取图；空＝还没截过图。
	ScreenshotSHA string `json:"screenshot_sha256,omitempty"`
	// Soft404Verdict 是站点抗扫形态判定（随机路径探针分类 + 是否可扫），
	// 由 DirScan 模块产出、执行器/节点回流写 sites.soft404_verdict；nil＝未判定过。
	// 这是站点级字段而非「永远没有的接口」：后续模块与研判直接读它，不再各自探测。
	Soft404Verdict map[string]any `json:"soft404_verdict,omitempty"`
	// AliveLevel 站点存活分级（探活/自动存活验证写入）：business/auth_blocked/
	// app_error/not_found/app_not_ready/unreachable/unknown。
	AliveLevel string `json:"alive_level,omitempty"`
	// Endpoints 是站点的全部入口（协议 + 端口）。
	// 站点按 host 归并，所以 http:80 / https:443 / http:8080 都挂在这一个站点下，
	// 端口视图只能从这里读，sites.port 只是 https 优先的展示值。
	Endpoints []Endpoint `json:"endpoints"`
	// RiskScore / Priority 是读时按观测证据实时算出的优先级（0-100 / p0-p4），
	// 不落库：评分输入里有漏洞等级这类会独立变化的字段，落库就必须做失效重算。
	RiskScore int    `json:"risk_score"`
	Priority  string `json:"priority"`
	// RiskFactors 是评分因子明细（为什么是 P2），与 RiskScore 同时计算。
	RiskFactors []RiskFactor `json:"risk_factors,omitempty"`
	// 列表页需要的聚合计数，避免前端为每个站点再发一次详情请求。
	EndpointCount    int        `json:"endpoint_count"`
	RecordCount      int        `json:"record_count"`
	FingerprintCount int        `json:"fingerprint_count"`
	LastRecordAt     *time.Time `json:"last_record_at,omitempty"`
	// RecentRecords 是该站点最近几条采集证据，供列表行内展开；
	// 只在带 with_recent 参数时查询，避免给 381 行各带一条子查询拖慢列表。
	RecentRecords []*AssetRecord `json:"recent_records,omitempty"`
}

// RiskFactor 是一条评分因子：加分/减分的来源与原因。
type RiskFactor struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// Endpoint 是站点的入口（协议 + 端口）。
type Endpoint struct {
	Scheme     string `json:"scheme"`
	Port       int    `json:"port"`
	StatusCode int    `json:"status_code"`
}

// RawRecord 是一次采集得到的证据，只追加不覆盖业务状态。
// Tech/Server/Icon 是扫描阶段顺手拿到的富化字段：指纹写 sites.tech，
// 图标按 sha256 去重进 asset_icons，站点只存引用。
type RawRecord struct {
	Source     string   `json:"source"`
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"`
	Value      string   `json:"value"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	IP         string   `json:"ip"`
	Tech       []string `json:"tech,omitempty"`
	// Fingerprints 是本次命中的指纹规则名（与 fingerprint_rules.name 对应）。
	// 单独字段而不是塞进 Tech：Tech 是技术栈画像，Fingerprints 是「站点×规则」
	// 事实行，要落到 fingerprint_hits 供按指纹筛选/统计。
	Fingerprints    []string       `json:"fingerprints,omitempty"`
	Server          string         `json:"server,omitempty"`
	BodyHash        string         `json:"body_hash,omitempty"`
	CertOrg         string         `json:"cert_org,omitempty"`
	CertNotAfter    time.Time      `json:"cert_not_after,omitempty"`
	CookieNames     []string       `json:"cookie_names,omitempty"`
	JSFrameworks    []string       `json:"js_frameworks,omitempty"`
	APIHosts        []string       `json:"api_hosts,omitempty"`
	IconSHA256      string         `json:"icon_sha256,omitempty"`
	IconMMH3        int64          `json:"icon_mmh3,omitempty"`
	IconContentType string         `json:"icon_content_type,omitempty"`
	IconData        []byte         `json:"icon_data,omitempty"`
	Evidence        map[string]any `json:"evidence,omitempty"`
	// TaskID 记录发现该资产的任务，空则由入库方（执行器/网关）回填。
	TaskID string `json:"task_id,omitempty"`
}

// ImportResult 汇总一次导入。
type ImportResult struct {
	Records      int `json:"records"`
	NewSites     int `json:"new_sites"`
	DupRecords   int `json:"dup_records"`
	NewEndpoints int `json:"new_endpoints"`
	// FingerprintHits 是本次写入/刷新的「站点×规则」命中行数。
	// 导出成计数而不是只写日志：命中表长期为 0 的那类问题，只有在每次导入
	// 都带数字时才会在任务日志里暴露出来。
	FingerprintHits int `json:"fingerprint_hits"`
	// UnmatchedRules 是命中名在 fingerprint_rules 里查不到的次数（累积）。
	// 说明规则库缺该名称，属于「识别到了但记不成事实」，需要补规则而不是重扫。
	UnmatchedRules int `json:"unmatched_rules"`
	// FingerprintWriteErrors 是指纹命中写入失败被降级的次数：指纹是附属信息、
	// 资产是主产物，写入失败不回滚资产主干，但次数要在汇总里可见，静默丢数据
	// 之前已经吃过亏（见 pending-fixes P1-4）。
	FingerprintWriteErrors int `json:"fingerprint_write_errors"`
	// SkippedRuleNames 是命中名在规则库查不到的明细（对应 UnmatchedRules 计数），
	// 截断到前 50 个：这是给人看的「该补哪些规则」清单，不是全量审计，
	// 大批量导入时全量列出会撑爆日志和响应体。
	SkippedRuleNames []string `json:"skipped_rule_names,omitempty"`
}

// AssetRepo 是资产治理域的唯一数据入口。
type AssetRepo struct{ r *Repo }

func NewAssetRepo() *AssetRepo { return &AssetRepo{r: defaultRepo} }

const siteColumns = `s.id, s.project_id, p.code, p.name, s.host, s.port, s.protocol, s.value,
	coalesce(s.url,''),
	coalesce(s.ip::text,''), s.http_status, coalesce(s.title,''), coalesce(s.icon_sha256,''),
	s.tech, s.discovery_type, s.state, s.consecutive_failures, s.retry_step, s.cleanup_eligible,
	s.verification_status, coalesce(s.verification_reason,''), s.attempts, s.max_attempts,
	s.first_seen, s.last_seen, s.verified_at, s.next_verification_at, s.last_http_verified_at,
	s.icp, s.icp_seen_at,
	s.starred, coalesce(s.tags, '[]'::jsonb), coalesce(s.note, ''), s.ignored, s.cert_not_after,
	s.protected_until, coalesce(s.screenshot_sha256, ''),
	coalesce(s.alive_level, ''),
	coalesce(s.soft404_verdict::text, ''),
	coalesce((SELECT jsonb_agg(jsonb_build_object('scheme', e.scheme, 'port', e.port,
	                                             'status_code', e.status_code) ORDER BY e.port, e.scheme)
	            FROM site_endpoints e WHERE e.site_id = s.id), '[]'::jsonb),
	(SELECT count(*) FROM site_endpoints e WHERE e.site_id = s.id),
	(SELECT count(*) FROM raw_records rr WHERE rr.site_id = s.id),
	(SELECT count(*) FROM fingerprint_hits fh WHERE fh.site_id = s.id),
	(SELECT max(rr.observed_at) FROM raw_records rr WHERE rr.site_id = s.id)`

func scanSite(scan func(...any) error) (*Site, error) {
	var s Site
	var tech, eps, tags, verdict []byte
	err := scan(&s.ID, &s.ProjectID, &s.ProjectCode, &s.ProjectName, &s.Host, &s.Port,
		&s.Protocol, &s.Value, &s.URL, &s.IP, &s.HTTPStatus, &s.Title, &s.IconSHA256, &tech,
		&s.DiscoveryType, &s.State, &s.ConsecutiveFailures, &s.RetryStep, &s.CleanupEligible,
		&s.VerificationStatus, &s.VerificationReason, &s.Attempts, &s.MaxAttempts,
		&s.FirstSeen, &s.LastSeen, &s.VerifiedAt, &s.NextVerificationAt, &s.LastHTTPVerifiedAt,
		&s.Icp, &s.IcpSeenAt,
		&s.Starred, &tags, &s.Note, &s.Ignored, &s.CertNotAfter, &s.ProtectedUntil,
		&s.ScreenshotSHA, &s.AliveLevel, &verdict, &eps,
		&s.EndpointCount, &s.RecordCount, &s.FingerprintCount, &s.LastRecordAt)
	if err != nil {
		return nil, err
	}
	s.ResourceType = "site"
	if len(tech) > 0 {
		_ = json.Unmarshal(tech, &s.Tech)
	}
	if s.Tech == nil {
		s.Tech = []string{}
	}
	if len(tags) > 0 {
		_ = json.Unmarshal(tags, &s.Tags)
	}
	if s.Tags == nil {
		s.Tags = []string{}
	}
	if len(verdict) > 0 {
		_ = json.Unmarshal(verdict, &s.Soft404Verdict)
	}
	if len(eps) > 0 {
		_ = json.Unmarshal(eps, &s.Endpoints)
	}
	if s.Endpoints == nil {
		s.Endpoints = []Endpoint{}
	}
	return &s, nil
}

// Project 是资产归属边界。GroupID 归属集团（0＝未归集），只读展示；集团只归集
// 不授权（契约 §8），改派走 /project-groups/:id/assign，这里不带写路径。
type Project struct {
	ID          int64     `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Region      string    `json:"region"`
	Description string    `json:"description"`
	HomepageURL string    `json:"homepage_url"`
	Color       string    `json:"color"`
	IconSHA256  string    `json:"icon_sha256"`
	Paused      bool      `json:"collection_paused"`
	PauseReason string    `json:"collection_pause_reason"`
	CycleDays   int       `json:"cycle_interval_days"`
	SeedCount   int       `json:"seed_count"`
	AssetCount  int       `json:"asset_count"`
	RecordCount int       `json:"record_count"`
	LostCount   int       `json:"lost_count"`
	GroupID     int64     `json:"group_id"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ProjectInput 是新建/编辑项目时可写的字段；code 只在新建时生效。
type ProjectInput struct {
	Code        string
	Name        string
	Region      string
	Description string
	HomepageURL string
	Color       string
	CycleDays   int
}

const projectColumns = `p.id, p.code, p.name, p.region, coalesce(p.description,''), coalesce(p.homepage_url,''),
	coalesce(p.color,''), coalesce(p.icon_sha256,''), p.collection_paused, coalesce(p.collection_pause_reason,''),
	p.cycle_interval_days, coalesce(p.group_id, 0), p.updated_at,
	(SELECT count(*) FROM sites s WHERE s.project_id = p.id),
	(SELECT count(*) FROM raw_records r WHERE r.project_id = p.id),
	(SELECT count(*) FROM sites s WHERE s.project_id = p.id AND s.state = 'lost'),
	(SELECT count(*) FROM seeds se WHERE se.project_id = p.id)`

func scanProject(row pgx.Row) (*Project, error) {
	var p Project
	if err := row.Scan(&p.ID, &p.Code, &p.Name, &p.Region, &p.Description, &p.HomepageURL,
		&p.Color, &p.IconSHA256, &p.Paused, &p.PauseReason, &p.CycleDays, &p.GroupID, &p.UpdatedAt,
		&p.AssetCount, &p.RecordCount, &p.LostCount, &p.SeedCount); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (a *AssetRepo) ListProjects(ctx context.Context) ([]*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	rows, err := a.r.pool.Query(ctx, `SELECT `+projectColumns+` FROM projects p ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Project{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (a *AssetRepo) GetProject(ctx context.Context, id int64) (*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	return scanProject(a.r.pool.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.id = $1`, id))
}

// FindProjectByName 按项目名称精确查找；查不到返回 ErrNotFound。
// projects.name 没有唯一索引（只有 code 唯一），企业向导用它做「同名资产组」
// 的幂等检查——重名是业务规则而非数据库约束，检查与写入之间理论上仍有并发窗口，
// 真正的防重底线由 code 唯一键兜住。
func (a *AssetRepo) FindProjectByName(ctx context.Context, name string) (*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	return scanProject(a.r.pool.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.name = $1`, name))
}

func (a *AssetRepo) CreateProject(ctx context.Context, in ProjectInput) (*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	var id int64
	err := a.r.pool.QueryRow(ctx, `
		INSERT INTO projects (code, name, region, description, homepage_url, color, cycle_interval_days)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		in.Code, in.Name, in.Region, in.Description, in.HomepageURL, in.Color, in.CycleDays).Scan(&id)
	if isUniqueViolation(err) {
		return nil, fmt.Errorf("资产组编码 %q 已存在", in.Code)
	}
	if err != nil {
		return nil, err
	}
	return a.GetProject(ctx, id)
}

func (a *AssetRepo) UpdateProject(ctx context.Context, id int64, in ProjectInput) (*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	tag, err := a.r.pool.Exec(ctx, `
		UPDATE projects
		   SET name = $2, region = $3, description = $4, homepage_url = $5,
		       color = $6, cycle_interval_days = $7, updated_at = now()
		 WHERE id = $1`,
		id, in.Name, in.Region, in.Description, in.HomepageURL, in.Color, in.CycleDays)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return a.GetProject(ctx, id)
}

// SetProjectPaused 只改采集开关。到期的监控计划会在 DuePlans 里被项目开关拦住，
// 不级联改 monitoring_plans.enabled，恢复时能保留用户单独停用的计划。
func (a *AssetRepo) SetProjectPaused(ctx context.Context, id int64, paused bool, reason string) (*Project, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	tag, err := a.r.pool.Exec(ctx, `
		UPDATE projects
		   SET collection_paused = $2, collection_pause_reason = $3, updated_at = now()
		 WHERE id = $1`, id, paused, reason)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return a.GetProject(ctx, id)
}

// Overview 是对外统计口径：原始记录与归并站点分开计。
type Overview struct {
	Projects      int64            `json:"projects"`
	Assets        int64            `json:"assets"`
	Domains       int64            `json:"domains"`
	Sites         int64            `json:"sites"`
	VerifiedSites int64            `json:"verified_sites"`
	Records       int64            `json:"record_count"`
	Lost          int64            `json:"lost_count"`
	NewToday      int64            `json:"new_today"`
	TopTech       []map[string]any `json:"technology_counts"`
	// SourceCounts 是原始记录按采集来源的分布（subdomain/httpx/crawler/手工导入…），
	// 支撑「按来源聚合」的概览口径；只取 Top8。
	SourceCounts []map[string]any `json:"source_counts"`
	RecentEvents []map[string]any `json:"recent_events"`
}

func (a *AssetRepo) Overview(ctx context.Context) (*Overview, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	o := &Overview{}
	// 一次扫描算完：原来 4 个独立子查询各扫一遍 sites，22 万资产时是 4 倍开销。
	// projects / raw_records 的精确计数仍需各扫一次（表小；量级上来再换 reltuples 估算）。
	err := a.r.pool.QueryRow(ctx, `
		SELECT count(*),
		       count(DISTINCT host),
		       count(*) FILTER (WHERE state = 'reachable'),
		       count(*) FILTER (WHERE state = 'lost'),
		       count(*) FILTER (WHERE first_seen >= date_trunc('day', now())),
		       (SELECT count(*) FROM projects),
		       (SELECT count(*) FROM raw_records)
		  FROM sites`).
		Scan(&o.Sites, &o.Domains, &o.VerifiedSites, &o.Lost, &o.NewToday, &o.Projects, &o.Records)
	if err != nil {
		return nil, err
	}
	o.Assets = o.Sites

	rows, err := a.r.pool.Query(ctx, `
		-- 只统计能在指纹库里对上号的名称：sites.tech 里混着敏感信息抽取器写的
		-- 「电话号」「内网IP」这类非技术项，直接聚合会把它们排进技术栈 Top8。
		-- 同一产品被不同指纹源各记一条（OpenResty / OpenResty-product），
		-- 去掉 -product 后缀并按站点去重，避免一个产品占两行。
		SELECT base, count(*) FROM (
			SELECT DISTINCT s.id, regexp_replace(t.key, '-product$', '', 'i') AS base
			FROM sites s, jsonb_array_elements_text(s.tech) AS t(key)
			JOIN fingerprint_rules r ON r.name = t.key AND r.enabled
			-- 与站点默认视图同口径（buildAssetWhere 的 not s.ignored）：
			-- ignored 站点在 /assets 列表默认隐藏，技术栈分布若不排除，
			-- 点击 Top 卡片下钻 /assets?app=… 时列表 total 会比卡片数字多。
			WHERE not s.ignored
		) x GROUP BY base ORDER BY count(*) DESC LIMIT 8`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int64
			if rows.Scan(&k, &n) == nil {
				o.TopTech = append(o.TopTech, map[string]any{"key": k, "name": k, "site_count": n})
			}
		}
	}
	if o.TopTech == nil {
		o.TopTech = []map[string]any{}
	}
	// 来源分布：原始记录按 source 聚合，让「这些资产是谁发现的」一眼可见。
	srcRows, err := a.r.pool.Query(ctx, `
		SELECT source, count(*) AS cnt
		  FROM raw_records
		 GROUP BY source
		 ORDER BY cnt DESC
		 LIMIT 8`)
	if err == nil {
		defer srcRows.Close()
		for srcRows.Next() {
			var src string
			var n int64
			if srcRows.Scan(&src, &n) == nil {
				o.SourceCounts = append(o.SourceCounts, map[string]any{"source": src, "count": n})
			}
		}
	}
	if o.SourceCounts == nil {
		o.SourceCounts = []map[string]any{}
	}
	if o.RecentEvents, err = a.RecentEvents(ctx, 10); err != nil {
		o.RecentEvents = []map[string]any{}
	}
	return o, nil
}

func (a *AssetRepo) RecentEvents(ctx context.Context, limit int) ([]map[string]any, error) {
	return a.RecentEventsByProject(ctx, 0, limit)
}

// RecentEventsByProject 是事件时间线的项目收口版本；projectID=0 表示全部项目。
func (a *AssetRepo) RecentEventsByProject(ctx context.Context, projectID int64, limit int) ([]map[string]any, error) {
	rows, err := a.r.pool.Query(ctx, `
		SELECT e.id, e.project_id, e.site_id, e.record_id, e.event_type, e.title,
		       e.before, e.after, e.created_at, s.value, p.name
		FROM asset_events e
		JOIN sites s ON s.id = e.site_id
		JOIN projects p ON p.id = e.project_id
		WHERE ($2 = 0 OR e.project_id = $2)
		  AND not s.ignored -- ignored 站点的事件同默认视图一起隐藏（口径见 buildAssetWhere）
		ORDER BY e.created_at DESC, e.id DESC LIMIT $1`, limit, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, projectID, siteID int64
		var recordID *int64
		var et, title, value, pname string
		var before, after []byte
		var at time.Time
		if err := rows.Scan(&id, &projectID, &siteID, &recordID, &et, &title,
			&before, &after, &at, &value, &pname); err != nil {
			return nil, err
		}
		var beforeMap, afterMap map[string]any
		_ = json.Unmarshal(before, &beforeMap)
		_ = json.Unmarshal(after, &afterMap)
		if beforeMap == nil {
			beforeMap = map[string]any{}
		}
		if afterMap == nil {
			afterMap = map[string]any{}
		}
		out = append(out, map[string]any{
			"id": id, "project_id": projectID, "site_id": siteID, "record_id": recordID,
			"event_type": et, "title": title, "before": beforeMap, "after": afterMap,
			"asset_value": value, "project_name": pname, "created_at": at,
		})
	}
	return out, rows.Err()
}

// ImportRecords 写入原始记录并归并到站点。
//
// 归并键 (project, host)：http/https 合并成一个站点，端口取 https 优先，入口明细留在 raw_records。
// 同一 dedup_key 再次出现时更新证据字段，保留变化以便后续生成属性变更事件。
func (a *AssetRepo) ImportRecords(ctx context.Context, projectID int64, source string, recs []RawRecord) (*ImportResult, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	res := &ImportResult{}
	tx, err := a.r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	for _, rec := range recs {
		host := normalizeHost(rec.Host)
		if host == "" {
			continue
		}
		proto := rec.Protocol
		if proto == "" {
			proto = "https"
		}
		port := rec.Port
		if port == 0 {
			if proto == "http" {
				port = 80
			} else {
				port = 443
			}
		}
		value := rec.Value
		if value == "" {
			value = fmt.Sprintf("%s://%s", proto, host)
			if (proto == "http" && port != 80) || (proto == "https" && port != 443) {
				value = fmt.Sprintf("%s://%s:%d", proto, host, port)
			}
		}
		key := siteKey(projectID, host)
		dedup := dedupKey(projectID, source, host, port, proto, value)

		var recordID int64
		var inserted bool
		err = tx.QueryRow(ctx, `
			INSERT INTO raw_records (project_id, source, host, port, protocol, value, status_code,
				title, ip, server, evidence, dedup_key, observed_at, task_id, tech, icon_sha256)
			VALUES ($1,$2,$3,$4,$5,$6,$7,nullif($8,''),nullif($9,'')::inet,
			        $10,$11,$12,now(),nullif($13,''),
			        $14::jsonb, nullif($15,''))
			ON CONFLICT (dedup_key) DO UPDATE SET
				status_code = EXCLUDED.status_code,
				title = coalesce(EXCLUDED.title, raw_records.title),
				ip = coalesce(EXCLUDED.ip, raw_records.ip),
				server = CASE WHEN EXCLUDED.server <> '' THEN EXCLUDED.server ELSE raw_records.server END,
				evidence = EXCLUDED.evidence,
				task_id = coalesce(nullif(EXCLUDED.task_id,''), raw_records.task_id),
				tech = CASE WHEN $14::jsonb IS NOT NULL AND jsonb_typeof($14::jsonb) = 'array' AND jsonb_array_length($14::jsonb) > 0
				            THEN $14::jsonb ELSE raw_records.tech END,
				icon_sha256 = coalesce(nullif(EXCLUDED.icon_sha256,''), raw_records.icon_sha256),
				observed_at = now()
			RETURNING id, (xmax = 0)`,
			projectID, source, host, port, proto, value, rec.StatusCode, rec.Title, rec.IP,
			rec.Server, toJSONB(rec.Evidence), dedup, rec.TaskID,
			jsonOrNil(rec.Tech), rec.IconSHA256).Scan(&recordID, &inserted)
		if err != nil {
			return nil, fmt.Errorf("写入原始记录失败: %w", err)
		}
		if inserted {
			res.Records++
		} else {
			res.DupRecords++
		}

		// 事件用的旧站点快照（G5）：新建时无旧值，更新时做字段 diff。
		var oldTitle, oldIP string
		var oldStatus int
		oldFound := true
		err = tx.QueryRow(ctx,
			`SELECT coalesce(title, ''), http_status, coalesce(ip::text, '') FROM sites WHERE site_key = $1`,
			key).Scan(&oldTitle, &oldStatus, &oldIP)
		if errors.Is(err, pgx.ErrNoRows) {
			oldFound = false
			err = nil
		}
		if err != nil {
			return nil, fmt.Errorf("读取站点旧值失败: %w", err)
		}

		// 站点创建/更新：RETURNING (xmax = 0) 判定是否新建，RowsAffected 在 upsert 下恒为 1
		var siteID int64
		var siteInserted bool
		err = tx.QueryRow(ctx, `
			INSERT INTO sites (project_id, site_key, host, port, protocol, value, url, ip, http_status,
				title, body_hash, cert_org, cert_not_after, cookie_names, js_frameworks, api_hosts,
				state, verification_status, attempts, max_attempts, first_seen, last_seen, verified_at)
			VALUES ($1,$2,$3,$4,$5,$6,$6,nullif($7,'')::inet,$8,nullif($9,''),nullif($10,''),
				nullif($11,''),$15,$12,$13,$14,
				'pending','pending',0,3,now(),now(),null)
			ON CONFLICT (site_key) DO UPDATE SET
				last_seen = now(),
				http_status = CASE WHEN EXCLUDED.http_status > 0 THEN EXCLUDED.http_status ELSE sites.http_status END,
				title = coalesce(EXCLUDED.title, sites.title),
				ip = coalesce(EXCLUDED.ip, sites.ip),
				protocol = CASE WHEN EXCLUDED.protocol = 'https' THEN 'https' ELSE sites.protocol END,
				body_hash = coalesce(EXCLUDED.body_hash, sites.body_hash),
				cert_org = coalesce(nullif(EXCLUDED.cert_org,''), sites.cert_org),
				cert_not_after = coalesce(EXCLUDED.cert_not_after, sites.cert_not_after),
				cookie_names = coalesce(EXCLUDED.cookie_names, sites.cookie_names),
				js_frameworks = coalesce(EXCLUDED.js_frameworks, sites.js_frameworks),
				api_hosts = coalesce(EXCLUDED.api_hosts, sites.api_hosts),
				value = CASE WHEN EXCLUDED.protocol = 'https' THEN EXCLUDED.value ELSE sites.value END,
				url = CASE WHEN EXCLUDED.protocol = 'https' THEN EXCLUDED.url ELSE sites.url END,
				port = CASE WHEN EXCLUDED.protocol = 'https' THEN EXCLUDED.port ELSE sites.port END
			RETURNING id, (xmax = 0)`,
			projectID, key, host, port, proto, value, rec.IP, rec.StatusCode, rec.Title, rec.BodyHash,
			rec.CertOrg, stringSliceJSONB(rec.CookieNames), stringSliceJSONB(rec.JSFrameworks), stringSliceJSONB(rec.APIHosts),
			nullIfZeroTime(rec.CertNotAfter),
		).Scan(&siteID, &siteInserted)
		if err != nil {
			return nil, fmt.Errorf("归并站点失败: %w", err)
		}
		if siteInserted {
			res.NewSites++
		}

		// 指纹命中：把「站点 × 规则」落成事实行。此前 fingerprint_hits 只有读方
		// （资产表指纹数、看板 24h 命中数、按指纹筛资产），没有任何写方，导致三处
		// 数据恒为 0 —— 识别结果只在 sites.tech 里以名字形式存在，无法按规则统计。
		// 规则名 → rule_id 走 lower(name) 匹配（大小写不敏感，2026-12-28 起）：流水线报的
		// 名字大小写不固定（扫描器硬编码表写 OpenResty / Nginx，规则库是 openresty / nginx；
		// 模板仓规则名本身混合大小写），此前按 name 精确匹配，这整类名字永远进 UnmatchedRules。
		// 库里没有的规则名直接跳过：宁可少记，也不要为命中结果伪造规则 ID。
		//
		// 兜底：子域/探活分支产的记录只填 Tech、不填 Fingerprints，而两者在 DSL
		// 通道里同源（同一个 match.Technology）。没有规则名时用技术栈名去映射，
		// 否则同一批资产会因为走了哪条采集分支而时有时无地缺少命中行。
		hitNames := rec.Fingerprints
		if len(hitNames) == 0 {
			hitNames = rec.Tech
		}
		hitKeys := hitRuleKeys(hitNames)
		if res.Records+res.DupRecords <= 3 {
			log.Printf("[assets] 录入诊断 host=%s tech=%v fp=%v hit=%v", host, rec.Tech, rec.Fingerprints, hitKeys)
		}
		if len(hitKeys) > 0 {
			// 资产是主产物、指纹是附属：这条 INSERT 失败降级为计数 + 日志，不再
			// return err 回滚整批资产。但 PG 事务里语句一旦失败事务就进入 aborted
			// 状态、后续语句全会报错，所以先用 SAVEPOINT 圈住这一条语句——失败时
			// 回滚到保存点恢复事务，再继续后面的入口/技术栈等资产写入。
			// 保存点固定同名（fp_hits），成功、失败两条路都会 release，
			// 不会逐条记录嵌套堆叠。
			if _, err := tx.Exec(ctx, "savepoint fp_hits"); err != nil {
				return nil, fmt.Errorf("创建指纹保存点失败: %w", err)
			}
			//
			// 一条语句同时落命中行并带回精确的对账数字：
			//   - hits   本次真正落库（新增或刷新）的「站点×规则」行数；
			//   - missing 规则库里没有的名字（按入参顺序）。
			// 为什么不用 RowsAffected 和入参规模相减来推未匹配数：name 的唯一约束
			// 大小写敏感，fingers 与 fingers-template 两个来源并存着数十组只差大小写的
			// 同名规则（如 Cloudflare / cloudflare），按 lower(name) 匹配后一个键可能
			// 命中两行；此时「2 键 × 命中 2 行」里可能一个键命中两行、另一个键一行
			// 都没有，行数相等却确有缺口，相减法会把它吞掉。未匹配集合必须在语句里
			// 按键算出来，不能再靠行数推断。
			var hitCount int
			var missing []string
			fpErr := tx.QueryRow(ctx, `
				WITH keys AS (
					SELECT k, ord FROM unnest($6::text[]) WITH ORDINALITY AS t(k, ord)
				), matched AS (
					SELECT fr.id, keys.ord
					  FROM fingerprint_rules fr
					  JOIN keys ON lower(fr.name) = keys.k
				), ins AS (
					INSERT INTO fingerprint_hits (site_id, rule_id, observed_at, record_id, evidence)
					SELECT $1, id, now(), $2,
					       jsonb_build_object('host', $3::text, 'port', $4::int, 'source', $5::text)
					  FROM matched
					ON CONFLICT (site_id, rule_id) DO UPDATE SET
						observed_at = now(),
						record_id = EXCLUDED.record_id,
						evidence = fingerprint_hits.evidence || EXCLUDED.evidence
					RETURNING rule_id
				)
				SELECT (SELECT count(*) FROM ins),
				       coalesce((SELECT array_agg(k ORDER BY ord) FROM keys
			                  WHERE ord NOT IN (SELECT ord FROM matched)), '{}')`,
				siteID, recordID, host, port, source, hitKeys).Scan(&hitCount, &missing)
			if fpErr != nil {
				// 先 rollback 解除 aborted 状态，再 release 把保存点清掉，
				// 下一条记录才能用同名保存点重新起圈。
				if _, rbErr := tx.Exec(ctx, "rollback to savepoint fp_hits"); rbErr != nil {
					return nil, fmt.Errorf("回滚指纹保存点失败: %w", rbErr)
				}
				if _, relErr := tx.Exec(ctx, "release savepoint fp_hits"); relErr != nil {
					return nil, fmt.Errorf("释放指纹保存点失败: %w", relErr)
				}
				res.FingerprintWriteErrors++
				log.Printf("[assets] 指纹命中写入失败已降级: host=%s err=%v", host, fpErr)
			} else {
				if _, err := tx.Exec(ctx, "release savepoint fp_hits"); err != nil {
					return nil, fmt.Errorf("释放指纹保存点失败: %w", err)
				}
				res.FingerprintHits += hitCount
				if len(missing) > 0 {
					res.UnmatchedRules += len(missing)
					// 只有首批记明细：大批量导入时刷屏没有意义，汇总行已经带总数。
					if res.Records+res.DupRecords <= 3 {
						log.Printf("[assets] 指纹命中未匹配到规则: host=%s names=%v（规则库未收录该名称）", host, missing)
					}
					// 计数只有总数，调用方没法据此补规则；具体是哪些名字没被收录，
					// 去重后截断进 SkippedRuleNames。
					for _, name := range missing {
						if len(res.SkippedRuleNames) >= 50 {
							break
						}
						// 跨记录去重：同一批导入里同名会反复出现，明细列一次就够。
						if slices.Contains(res.SkippedRuleNames, name) {
							continue
						}
						res.SkippedRuleNames = append(res.SkippedRuleNames, name)
					}
				}
			}
		}

		// 入口：站点按 host 归并，端口视图落在这里。
		// 同 host 的 http:80 与 http:8080 靠 (site_id, scheme, port) 区分，不会互相覆盖。
		var epInserted bool
		err = tx.QueryRow(ctx, `
			INSERT INTO site_endpoints (site_id, scheme, host, port, status_code)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (site_id, scheme, port) DO UPDATE SET
				status_code = CASE WHEN EXCLUDED.status_code > 0 THEN EXCLUDED.status_code
				                   ELSE site_endpoints.status_code END,
				last_seen_at = now()
			RETURNING (xmax = 0)`,
			siteID, proto, host, port, rec.StatusCode).Scan(&epInserted)
		if err != nil {
			return nil, fmt.Errorf("归并站点入口失败: %w", err)
		}
		if epInserted {
			res.NewEndpoints++
		}

		// 指纹/图标随扫描结果自动落到站点画像：技术栈进 sites.tech，
		// 图标字节按 sha256 去重进 asset_icons，站点只存引用。
		// tech 是合并不是覆盖：这列同时承载探活复核写的规则名词汇
		//（fingerprint_rules），整组覆盖会把另一引擎的结论冲掉。
		//
		// 只带规则名、不带技术栈的记录也走这里：规则名就是探活复核写 sites.tech
		// 的那套词汇，不合并的话命中表有行、技术栈却空着，tech_status 也永远翻不了。
		siteTech := rec.Tech
		if len(siteTech) == 0 {
			siteTech = rec.Fingerprints
		}
		if len(siteTech) > 0 {
			if _, err := tx.Exec(ctx,
				`UPDATE sites SET tech = (
					select coalesce(jsonb_agg(distinct e order by e), '[]'::jsonb)
					from jsonb_array_elements_text(
						case when jsonb_typeof(sites.tech) = 'array' then sites.tech else '[]'::jsonb end
						|| $2::jsonb
					) e
				), tech_status = 'done' WHERE id = $1`,
				siteID, jsonOrNil(siteTech)); err != nil {
				return nil, fmt.Errorf("回写站点技术栈失败: %w", err)
			}
		}
		if rec.IconSHA256 != "" && len(rec.IconData) > 0 {
			ctype := rec.IconContentType
			if ctype == "" {
				ctype = "image/x-icon"
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO asset_icons (sha256, mmh3, content_type, size_bytes, data)
				VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (sha256) DO NOTHING`,
				rec.IconSHA256, rec.IconMMH3, ctype, len(rec.IconData), rec.IconData); err != nil {
				return nil, fmt.Errorf("写入图标失败: %w", err)
			}
			if _, err := tx.Exec(ctx,
				`UPDATE sites SET icon_sha256 = $2, icon_mmh3 = $3 WHERE id = $1`,
				siteID, rec.IconSHA256, rec.IconMMH3); err != nil {
				return nil, fmt.Errorf("回写站点图标失败: %w", err)
			}
		}

		// 回填 raw_records.site_id，P4 的事件需要从证据反查站点
		if _, err := tx.Exec(ctx, `UPDATE raw_records SET site_id = $1 WHERE dedup_key = $2 AND site_id IS NULL`,
			siteID, dedup); err != nil {
			return nil, fmt.Errorf("回填站点关联失败: %w", err)
		}

		// 事件（G5）：新站点 first_seen；已有站点做字段 diff。
		newTitle := rec.Title
		if newTitle == "" {
			newTitle = oldTitle
		}
		newStatus := rec.StatusCode
		if newStatus == 0 {
			newStatus = oldStatus
		}
		newIP := rec.IP
		if newIP == "" {
			newIP = oldIP
		}
		// 单主机 CIDR 归一（2026-12-29）：扫描侧给的 IP 常带 /32，库里存的是裸 IP——
		// 直接比字符串会把「x/32 → x」误判成属性变化，/events 时间线被这种噪音刷满。
		// 只有 /32（IPv4）和 /128（IPv6）剥后缀；/24 这类真网段保留原样。
		newIPNorm := stripSingleHostCIDR(newIP)
		oldIPNorm := stripSingleHostCIDR(oldIP)
		if siteInserted {
			if err := insertEventTx(ctx, tx, projectID, siteID, &recordID, "first_seen", "首次发现资产",
				map[string]any{}, map[string]any{
					"host": host, "ip": newIPNorm, "title": newTitle, "http_status": newStatus,
				}); err != nil {
				return nil, fmt.Errorf("写入首次发现事件失败: %w", err)
			}
		} else if oldFound && (newTitle != oldTitle || newStatus != oldStatus || newIPNorm != oldIPNorm) {
			if err := insertEventTx(ctx, tx, projectID, siteID, &recordID, "attribute_change", "资产属性发生变化",
				map[string]any{"title": oldTitle, "http_status": oldStatus, "ip": oldIP},
				map[string]any{"title": newTitle, "http_status": newStatus, "ip": newIPNorm}); err != nil {
				return nil, fmt.Errorf("写入属性变化事件失败: %w", err)
			}
		}
	}
	// 每批一行汇总：把「命中到底写进去没有」从悬案变成可核对的事实。
	// 之前命中表恒为 0 的问题之所以拖了很久，就是因为单条诊断日志只在前 3 条
	// 记录上打印，批次规模一上来就再也不出声了。
	if res.FingerprintHits > 0 || res.UnmatchedRules > 0 {
		log.Printf("[assets] 指纹命中入库: 命中 %d 行，未收录规则名 %d 个（source=%s project=%d）",
			res.FingerprintHits, res.UnmatchedRules, source, projectID)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return res, nil
}

// hitRuleKeys 把命中名归一成规则匹配键：去首尾空白、转小写、按首次出现去重，丢弃空名。
//
// 为什么必须归一：ImportRecords 按 lower(fingerprint_rules.name) 把名字映射到 rule_id。
// 流水线报的名字大小写不固定——扫描器硬编码的 header 表写 OpenResty / Nginx，规则库是
// openresty / nginx，模板仓规则名本身混合大小写（1919 条含大写）；一条记录里同一个产品
// 还可能以两种写法各出现一次（DSL 规则名 + header 表标签）。不归一的话同一键会重复
// 进 ANY 数组，对账时「键数」与「命中行数」对不上。
func hitRuleKeys(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		k := strings.ToLower(strings.TrimSpace(n))
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

// weakFailureThresholdDefault 弱失败（conn_fail/timeout 类）的判死阈值兜底值：
// connectivity_policies.weak_failure_threshold 列缺失或未配置时生效（误报修复 P4.2）。
const weakFailureThresholdDefault = 5

// isWeakConnectivityReason 失败权重分级（误报修复 P4.2）：conn_fail/timeout 类
// （TCP 拒绝、各类超时、HTTP 层错误）更像网络抖动或出口被封锁，判死阈值用
// weak_failure_threshold（默认 5）；dns_fail/tls_fail 是域名/证书层面的硬信号，
// 维持 failure_threshold（默认 3）。未知原因码按硬失败处理，行为与旧版一致。
func isWeakConnectivityReason(reasonCode string) bool {
	switch strings.TrimSpace(reasonCode) {
	case "conn_fail", "tcp_timeout", "http_timeout", "timeout", "http_error":
		return true
	default:
		return false
	}
}

// streakAllWeakFailures 自上次成功验证以来的失败流水是否全为弱失败。
// 每次判失联都会写一条 verifications 流水，用「上次 verified 之后」界定
// 本次连续失败窗口；全为弱失败时判死事件带 suspected_block（疑似出口被
// 封锁而非站点确认死亡，P4.3）。查询失败按 false 处理，不标封锁。
func streakAllWeakFailures(ctx context.Context, tx pgx.Tx, siteID int64) bool {
	rows, err := tx.Query(ctx, `
SELECT reason_code FROM verifications
 WHERE site_id = $1 AND status = 'failed'
   AND id > (SELECT coalesce(max(id), 0) FROM verifications WHERE site_id = $1 AND status = 'verified')`, siteID)
	if err != nil {
		return false
	}
	defer rows.Close()
	weak := 0
	for rows.Next() {
		var rc string
		if err := rows.Scan(&rc); err != nil {
			return false
		}
		if !isWeakConnectivityReason(rc) {
			return false
		}
		weak++
	}
	return weak > 0 && rows.Err() == nil
}

// VerifySite 记录一次可达性判定，并按退避阶梯推进下一次检查时间。
// 失联判死（连续失败达阈值且此前不是 lost）时同事务落 down 事件，
// 事件时间线里的「宕机」由此而来；恢复侧的 reappear 在 VerifyService。
func (a *AssetRepo) VerifySite(ctx context.Context, siteID int64, reachable bool, code int, reasonCode string) error {
	policy := struct {
		threshold     int
		weakThreshold int
		first         int
		second        int
		repeat        int
	}{3, weakFailureThresholdDefault, 24, 72, 168}
	// weak_failure_threshold 列在迁移没跑全的旧库不存在：查询失败走上面的兜底值
	_ = a.r.pool.QueryRow(ctx, `SELECT failure_threshold, weak_failure_threshold, first_hours, second_hours, repeat_hours
		FROM connectivity_policies WHERE id = 1`).Scan(&policy.threshold, &policy.weakThreshold, &policy.first, &policy.second, &policy.repeat)
	if policy.weakThreshold <= 0 {
		policy.weakThreshold = weakFailureThresholdDefault
	}
	// 本次失败按分级取阈值：弱失败要攒更多次才翻 lost
	effThreshold := policy.threshold
	if isWeakConnectivityReason(reasonCode) {
		effThreshold = policy.weakThreshold
	}

	tx, err := a.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// 失联判死需要知道旧状态与旧失败计数：此前 reachable/pending 才算「翻转为 lost」，
	// 已经是 lost 的继续失败不重复报事件。
	var prevState string
	var prevFailures int
	if !reachable {
		_ = tx.QueryRow(ctx, `SELECT state, consecutive_failures FROM sites WHERE id = $1`, siteID).
			Scan(&prevState, &prevFailures)
	}

	if reachable {
		_, err = tx.Exec(ctx, `
			UPDATE sites SET state='reachable', http_status=$2, consecutive_failures=0, retry_step=0,
				lost_since_ms=0, verified_at=now(), last_http_verified_at=now(), last_seen=now(),
				next_verification_at=now() + make_interval(hours => $3::int),
				verification_status='verified', verification_reason='http_ok', attempts=attempts+1
			WHERE id=$1`, siteID, code, policy.repeat)
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE sites SET consecutive_failures=consecutive_failures+1,
				retry_step=retry_step+1, http_status=0, attempts=attempts+1,
				verification_status='failed', verification_reason=nullif($2,''),
				next_verification_at = now() + make_interval(hours => (CASE retry_step
					WHEN 0 THEN $3::int WHEN 1 THEN $4::int ELSE $5::int END)),
				state = CASE WHEN consecutive_failures+1 >= $6 THEN 'lost' ELSE state END,
				lost_since_ms = CASE WHEN consecutive_failures+1 >= $6 AND lost_since_ms = 0
					THEN (extract(epoch from now())*1000)::bigint ELSE lost_since_ms END
			WHERE id=$1`, siteID, reasonCode, policy.first, policy.second, policy.repeat, effThreshold)
	}
	if err != nil {
		return err
	}
	// 判死瞬间落 down 事件（带失败原因），项目与资产值从站点行补出；
	// 提交成功后触发 OnSiteDown 通知钩子（若已安装）。
	var downProjectID int64
	var downValue string
	if !reachable && prevState != "lost" && prevFailures+1 >= effThreshold {
		if err := tx.QueryRow(ctx, `SELECT project_id, value FROM sites WHERE id = $1`, siteID).
			Scan(&downProjectID, &downValue); err == nil {
			after := map[string]any{"state": "lost", "consecutive_failures": prevFailures + 1, "reason": reasonCode}
			// 连续失败全为弱失败 → 疑似出口被封锁，写进事件内容供通知侧判定（P4.3）
			if isWeakConnectivityReason(reasonCode) && streakAllWeakFailures(ctx, tx, siteID) {
				after["suspected_block"] = true
			}
			if err := insertEventTx(ctx, tx, downProjectID, siteID, nil, "down", "资产失联",
				map[string]any{"state": prevState, "consecutive_failures": prevFailures}, after); err != nil {
				return err
			}
		}
	}
	status := "failed"
	if reachable {
		status = "verified"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO verifications (site_id, status, reason_code, http_status)
		VALUES ($1,$2,$3,$4)`, siteID, status, reasonCode, code); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if downValue != "" && OnSiteDown != nil {
		OnSiteDown(downProjectID, siteID, downValue, reasonCode)
	}
	return nil
}

// AssetTargetsForDomain 取种子域下已归并站点的全部入口，作为周期回归的执行单元。
// 每个 (host, port) 一条：同 host 的 80 与 8080 是两个独立目标。
// 没有入口记录的站点（历史数据缺）按展示协议回落 80/443，保证不会漏站点。
func (r *Repo) AssetTargetsForDomain(ctx context.Context, projectID int64, domain string, limit int) ([]TargetInput, error) {
	if r == nil || r.pool == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	rows, err := r.pool.Query(ctx, `
		SELECT DISTINCT s.host,
		       coalesce(e.port, CASE WHEN s.protocol = 'http' THEN 80 ELSE 443 END) AS port
		  FROM sites s
		  LEFT JOIN site_endpoints e ON e.site_id = s.id AND e.scheme IN ('http','https')
		 WHERE s.project_id = $1
		   AND (s.host = $2 OR s.host LIKE '%.' || $2)
		 ORDER BY s.host, port
		 LIMIT $3`, projectID, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TargetInput{}
	for rows.Next() {
		t := TargetInput{Capability: map[string]any{"probe": true, "source": "site"}}
		if err := rows.Scan(&t.Host, &t.Port); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AssetEndpoints 取一个站点的全部入口，供探测使用（含真实端口）。
func (a *AssetRepo) AssetEndpoints(ctx context.Context, siteID int64) ([]Endpoint, error) {
	if a == nil || a.r == nil {
		return nil, fmt.Errorf("资产仓储未初始化")
	}
	rows, err := a.r.pool.Query(ctx,
		`SELECT scheme, port, coalesce(status_code, 0)
		   FROM site_endpoints WHERE site_id = $1 ORDER BY port, scheme`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		if err := rows.Scan(&e.Scheme, &e.Port, &e.StatusCode); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SiteHost 取站点的主机名，探测时要用。
// SiteProjectID 返回站点所属项目；自动验证用它做 scope 校验。
func (a *AssetRepo) SiteProjectID(ctx context.Context, siteID int64) (int64, error) {
	var projectID int64
	err := a.r.pool.QueryRow(ctx, `SELECT project_id FROM sites WHERE id = $1`, siteID).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return projectID, err
}

func (a *AssetRepo) SiteHost(ctx context.Context, siteID int64) (string, error) {
	if a == nil || a.r == nil {
		return "", fmt.Errorf("资产仓储未初始化")
	}
	var host string
	err := a.r.pool.QueryRow(ctx, `SELECT host FROM sites WHERE id = $1`, siteID).Scan(&host)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return host, err
}

// SiteIDByHost 按 (项目, host) 找站点。站点按 host 归并，所以这个组合唯一。
func (a *AssetRepo) SiteIDByHost(ctx context.Context, projectID int64, host string) (int64, error) {
	if a == nil || a.r == nil {
		return 0, fmt.Errorf("资产仓储未初始化")
	}
	var id int64
	err := a.r.pool.QueryRow(ctx,
		`SELECT id FROM sites WHERE project_id = $1 AND host = $2 LIMIT 1`, projectID, host).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// RecordInconclusive 记一次「判不出真假」的探测：只落流水、推下一次检查，不动失败计数。
// FakeIP、公网域名解析到私网这两种情况走这里——它们既不能证明站点活着，也不能证明站点没了。
func (a *AssetRepo) RecordInconclusive(ctx context.Context, siteID int64, reasonCode string) error {
	if a == nil || a.r == nil {
		return fmt.Errorf("资产仓储未初始化")
	}
	firstHours := 24
	_ = a.r.pool.QueryRow(ctx, `SELECT first_hours FROM connectivity_policies WHERE id = 1`).Scan(&firstHours)

	tx, err := a.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		UPDATE sites SET attempts = attempts + 1,
		                 verification_status = 'pending',
		                 verification_reason = nullif($2, ''),
		                 next_verification_at = now() + make_interval(hours => $3)
		 WHERE id = $1`, siteID, reasonCode, firstHours); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO verifications (site_id, status, reason_code, attempts) VALUES ($1,'inconclusive',$2,1)`,
		siteID, reasonCode); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TargetAllowedForProject 判断主机是否落在项目的站点或种子范围内。
// 绑定项目的 MCP key 用它限制直接扫描的目标；全项目 key 不走这里。
func (a *AssetRepo) TargetAllowedForProject(ctx context.Context, projectID int64, host string) (bool, error) {
	if a == nil || a.r == nil {
		return false, errUninitialized()
	}
	rawHost := strings.TrimSpace(host)
	if _, _, parseErr := net.ParseCIDR(rawHost); parseErr == nil {
		host = strings.ToLower(rawHost)
	} else {
		host = normalizeHost(host)
	}
	if host == "" {
		return false, nil
	}
	var ok bool
	err := a.r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sites s
			 WHERE s.project_id = $1
			   AND (lower(s.host) = $2 OR lower(coalesce(s.ip::text, '')) = $2)
			UNION ALL
			SELECT 1 FROM seeds se
			 WHERE se.project_id = $1 AND se.enabled
			   AND (
			       (se.kind = 'domain' AND (lower(se.value) = $2 OR $2 LIKE '%.' || lower(se.value)))
			       OR (se.kind IN ('app','company','repo','dict') AND lower(se.value) = $2)
			   )
		)`, projectID, host).Scan(&ok)
	if err != nil || ok {
		return ok, err
	}
	// CIDR 目标：允许落在任一 CIDR 种子内（含相等）。
	if _, _, parseErr := net.ParseCIDR(host); parseErr == nil {
		err = a.r.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM seeds
				 WHERE project_id = $1 AND enabled AND kind = 'cidr'
				   AND value::cidr >>= $2::cidr
			)`, projectID, host).Scan(&ok)
		return ok, err
	}
	// IP 目标再查一次 CIDR 种子；单独查询避免非 IP 字符串做 inet 转换时报错。
	if net.ParseIP(host) == nil {
		return false, nil
	}
	err = a.r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM seeds
			 WHERE project_id = $1 AND enabled AND kind = 'cidr'
			   AND $2::inet <<= value::cidr
		)`, projectID, host).Scan(&ok)
	return ok, err
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") {
		h = strings.SplitN(strings.SplitN(h, "://", 2)[1], "/", 2)[0]
	}
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return h
}

// siteKey 按 (project, host) 归并：http/https 合并成一个站点，端口作为入口明细保留在 raw_records。
func siteKey(projectID int64, host string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("%d|%s", projectID, host)))
	return hex.EncodeToString(sum[:])
}

func dedupKey(projectID int64, source, host string, port int, proto, value string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("%d|%s|%s|%d|%s|%s", projectID, source, host, port, proto, value)))
	return hex.EncodeToString(sum[:])
}

func toJSONB(m map[string]any) []byte {
	if m == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// anyToJSONB 序列化任意值（含 []string），失败回落 "{}"。
// stringSliceJSONB 字符串切片转 jsonb：空切片返回 nil（SQL NULL），
// 让 upsert 的 coalesce 保住既有值，避免空覆盖。
func stringSliceJSONB(v []string) []byte {
	if len(v) == 0 {
		return nil
	}
	return anyToJSONB(v)
}

// jsonOrNil 序列化为 JSONB 参数。raw_records.tech 列 NOT NULL：nil/空
// 统一映射为空数组 '[]'（语义即「无技术栈」）；且 json.Marshal(nil) 产出
// "null" 字符串会转成 jsonb null 标量，jsonb_array_length 对标量直接报错。
func jsonOrNil(v any) any {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return []byte("[]")
	}
	return b
}

func anyToJSONB(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// nullIfZeroTime 零值时间转 SQL NULL，让 upsert 的 coalesce 保住既有证书到期时间。
func nullIfZeroTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// IntelMatchSite 是情报资产匹配查询的一行：命中某指纹规则的站点。
type IntelMatchSite struct {
	SiteID    int64
	Host      string
	ProjectID int64
	RuleID    string
}

// ListSitesForRules 返回命中任一指纹规则的站点（去重后上限 limit 条）。
func (a *AssetRepo) ListSitesForRules(ctx context.Context, ruleIDs []string, limit int) ([]*IntelMatchSite, error) {
	if a == nil || a.r == nil || len(ruleIDs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT DISTINCT s.id, s.host, s.project_id, f.rule_id
		FROM fingerprint_hits f
		JOIN sites s ON s.id = f.site_id
		WHERE f.rule_id = ANY($1)
		ORDER BY s.id
		LIMIT $2`, ruleIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*IntelMatchSite, 0, 8)
	for rows.Next() {
		st := &IntelMatchSite{}
		if err := rows.Scan(&st.SiteID, &st.Host, &st.ProjectID, &st.RuleID); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// stripSingleHostCIDR 剥掉单主机 IP 的 /32、/128 后缀，用于属性比较与事件载荷。
// 只处理合法 IP 前缀，/24 之类的真网段不动。
func stripSingleHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	for _, suffix := range []string{"/32", "/128"} {
		if strings.HasSuffix(ip, suffix) {
			base := strings.TrimSuffix(ip, suffix)
			if net.ParseIP(base) != nil {
				return base
			}
		}
	}
	return ip
}
