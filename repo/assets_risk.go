package repo

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/c1ayooo/4zreark/internal/recon/cdnmatch"
	"github.com/c1ayooo/4zreark/internal/recon/score"
)

// 资产风险评分（T4）。评分逻辑本身是 internal/recon/score 的纯函数；
// 这里负责两件事：
//
//  1. 装配输入（buildScoreInput）：把站点当前能观测到的字段喂进去——
//     开放端口（raw_records）、标题/技术栈（sites）、HTTP 结论、
//     漏洞实证（vulnerabilities.target 的 host 部分匹配）、站点路径
//     （site_routes，高产路径先验）、证书到期（sites.cert_not_after）。
//  2. 计算时机：写时计算——任务完成后 RecomputeSiteRisk* 批量重算落库
//     （migration_site_risk_score.sql 的 risk_score/risk_level/risk_factors/
//     risk_computed_at 列），排序与聚合下推 PG；读路径（attachRisk）读
//     存储列，risk_computed_at 为空的行惰性补算一次。此前「读时全量
//     现算 + 30s TTL 缓存」的形态已移除。
//
// 没有数据来源的维度（安全响应头、归属责任人、蜜罐）一律留空，不靠
// 默认值加分。CDN 归属：站点 IP 过 cdnmatch（内置精选表 + cdncheck
// 外部索引）——有 IP 不在任何已知边缘段 → "local"（按公网直连计暴露面
// 加分）；无 IP（dns-only）→ "unknown"（不猜，不加分）。

type riskInputRow struct {
	ID                 int64
	Host               string
	IP                 *string // 域名/IP 粒度按风险聚合时要用；站点无 IP 时为 nil
	Title              string
	Tech               []string
	HTTPStatus         int
	State              string
	VerificationStatus string
	Verified           bool
	Ports              []int
	Server             string
	CertNotAfter       *time.Time // 证书到期时间；nil=未采集
}

type vulnStat struct {
	Severity int // 0 无；1 info .. 5 critical
	Count    int
}

// riskOrder 是排序用的中间结构：站点序来自存储列（score DESC, id DESC，
// 与旧内存排序同口径，同分按 id 倒序保证分页稳定）。
type riskOrder struct {
	ID      int64
	Score   int
	Level   string
	Factors []RiskFactor
}

const riskSelect = `s.id, s.host, s.ip::text, coalesce(s.title,''), s.tech, s.http_status, s.state,
	s.verification_status, (s.verified_at IS NOT NULL),
	coalesce(rr.ports, '[]'::jsonb), coalesce(rr.server, ''), s.cert_not_after`

// riskFrom 把 raw_records 的端口与 Server 预聚合成一行，避免按站点逐行子查询。
// 外层查询条件会同步下推进聚合子查询（子查询里的 s/p 别名即内层 sites/projects）：
// 聚合会阻塞谓词下推，不过滤的话每次列表/详情查询都要全表 GROUP BY raw_records。
func riskFrom(cond string) string {
	return `FROM sites s
	JOIN projects p ON p.id = s.project_id
	LEFT JOIN (
		SELECT rr.site_id, jsonb_agg(DISTINCT rr.port) AS ports, max(nullif(rr.server, '')) AS server
		  FROM raw_records rr
		  JOIN sites s ON s.id = rr.site_id
		  JOIN projects p ON p.id = s.project_id
		 WHERE rr.site_id IS NOT NULL AND (` + cond + `)
		 GROUP BY rr.site_id
	) rr ON rr.site_id = s.id`
}

func (a *AssetRepo) queryRiskInputs(ctx context.Context, cond string, args []any) ([]riskInputRow, error) {
	stmt := fmt.Sprintf("SELECT %s %s WHERE %s", riskSelect, riskFrom(cond), cond)
	rows, err := a.r.pool.Query(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("查询风险评分输入失败: %w", err)
	}
	defer rows.Close()

	out := make([]riskInputRow, 0, 64)
	for rows.Next() {
		var r riskInputRow
		var tech, ports []byte
		if err := rows.Scan(&r.ID, &r.Host, &r.IP, &r.Title, &tech, &r.HTTPStatus, &r.State,
			&r.VerificationStatus, &r.Verified, &ports, &r.Server, &r.CertNotAfter); err != nil {
			return nil, fmt.Errorf("解析风险评分输入失败: %w", err)
		}
		if len(tech) > 0 {
			_ = json.Unmarshal(tech, &r.Tech)
		}
		if len(ports) > 0 {
			_ = json.Unmarshal(ports, &r.Ports)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// vulnStatsByHost 按站点 host 汇总未关闭漏洞的最高等级与条数。
// target 可能是 host、host:port 或完整 URL，统一取 host 部分再比较。
func (a *AssetRepo) vulnStatsByHost(ctx context.Context, hosts []string) (map[string]vulnStat, error) {
	out := map[string]vulnStat{}
	if len(hosts) == 0 {
		return out, nil
	}
	const stmt = `
WITH v AS (
	SELECT lower(CASE WHEN position('://' in target) > 0
	                  THEN split_part(split_part(target, '://', 2), '/', 1)
	                  ELSE split_part(target, '/', 1) END) AS hostport,
	       CASE severity
	         WHEN 'critical' THEN 5
	         WHEN 'high'     THEN 4
	         WHEN 'medium'   THEN 3
	         WHEN 'low'      THEN 2
	         ELSE 1
	       END AS rank
	  FROM vulnerabilities
	 WHERE status NOT IN ('fixed', 'ignored', 'false_positive')
)
SELECT lower(h.host), max(v.rank)::int, count(*)::int
  FROM unnest($1::text[]) AS h(host)
  JOIN v ON v.hostport = lower(h.host)
        OR left(v.hostport, length(lower(h.host)) + 1) = lower(h.host) || ':'
 GROUP BY lower(h.host)`
	rows, err := a.r.pool.Query(ctx, stmt, hosts)
	if err != nil {
		return nil, fmt.Errorf("查询漏洞等级失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		var st vulnStat
		if err := rows.Scan(&host, &st.Severity, &st.Count); err != nil {
			return nil, fmt.Errorf("解析漏洞等级失败: %w", err)
		}
		out[host] = st
	}
	return out, rows.Err()
}

// buildScoreInput 是「观测字段 → 评分输入」的唯一装配点（纯函数，单测覆盖）。
func buildScoreInput(r riskInputRow, vs vulnStat, paths []string) score.Input {
	in := score.Input{
		OpenPorts:    r.Ports,
		EdgeType:     edgeTypeFor(r.IP),
		Server:       r.Server,
		Title:        r.Title,
		Fingerprints: r.Tech,
		HTTPStatus:   r.HTTPStatus,
		HTTPSeen:     r.Verified || r.HTTPStatus > 0 || r.State == "reachable" || r.VerificationStatus == "verified",
		VulnSeverity: vs.Severity,
		VulnCount:    vs.Count,
		HasOwner:     true, // 归属字段尚未建模，不能据此判定影子资产
		// 高产路径先验：site_routes 的最近观测路径（此前从未喂入，先验分恒不触发）
		Paths: paths,
	}
	if r.CertNotAfter != nil && !r.CertNotAfter.IsZero() {
		in.CertExpired = r.CertNotAfter.Before(time.Now())
		// CertYearsValid 需要 issued_at，未采集，不猜
	}
	defaultPage, directoryListing, errorPage := webSurfaceFlags(r.Title)
	in.DefaultPage = defaultPage
	in.DirectoryListing = directoryListing
	in.ErrorPage = errorPage
	return in
}

// edgeTypeFor 用站点 IP 过 cdnmatch 得出 CDN/WAF/云归属，喂给评分的
// 暴露面维度（此前恒传 "unknown"，公网直连加分从未生效）。
// 口径与源站发现一致：不在任何已知边缘段 → "local"（直连）；无 IP
// （dns-only）→ "unknown"（不猜，不加分）。
func edgeTypeFor(ip *string) string {
	if ip == nil {
		return "unknown"
	}
	s := strings.TrimSpace(*ip)
	if s == "" {
		return "unknown"
	}
	if edge := cdnmatch.Classify("", []string{s}).EdgeType; edge != "" {
		return edge
	}
	return "local"
}

// computeSiteRisk 把装配好的输入交给评分纯函数并展平因子。
func computeSiteRisk(r riskInputRow, vs vulnStat, paths []string) (int, string, []RiskFactor) {
	total, level, raw := score.Compute(buildScoreInput(r, vs, paths))
	factors := make([]RiskFactor, 0, len(raw))
	for _, f := range raw {
		factors = append(factors, RiskFactor{Factor: f.Factor, Points: f.Points, Detail: f.Detail})
	}
	return total, level, factors
}

// attachRisk 给当前页的站点补上 risk_score / priority / risk_factors。
// 读存储列；risk_computed_at 为空的行（老数据/新装列）现算一次并落库
// ——写-on-读每行只发生一次，页大小 ≤100，代价可控。加列失败或补算
// 失败时退回纯读时现算（attachRiskComputed），展示不受阻。
func (a *AssetRepo) attachRisk(ctx context.Context, sites []*Site) error {
	if len(sites) == 0 {
		return nil
	}
	if err := a.ensureSiteExtendedSchema(ctx); err != nil {
		return a.attachRiskComputed(ctx, sites)
	}
	ids := make([]int64, 0, len(sites))
	for _, s := range sites {
		ids = append(ids, s.ID)
	}
	stored, err := a.storedRiskByIDs(ctx, ids)
	if err != nil {
		return a.attachRiskComputed(ctx, sites)
	}

	var stale []*Site
	for _, s := range sites {
		if r, ok := stored[s.ID]; ok && r.computed {
			s.RiskScore, s.Priority, s.RiskFactors = r.Score, r.Level, r.Factors
			continue
		}
		stale = append(stale, s)
	}
	if len(stale) == 0 {
		return nil
	}
	staleIDs := make([]int64, 0, len(stale))
	for _, s := range stale {
		staleIDs = append(staleIDs, s.ID)
	}
	if _, err := a.RecomputeSiteRiskByIDs(ctx, staleIDs); err != nil {
		log.Printf("[risk] 惰性补算失败，退回读时现算: %v", err)
		return a.attachRiskComputed(ctx, stale)
	}
	fresh, err := a.storedRiskByIDs(ctx, staleIDs)
	if err != nil {
		return a.attachRiskComputed(ctx, stale)
	}
	for _, s := range stale {
		if r, ok := fresh[s.ID]; ok && r.computed {
			s.RiskScore, s.Priority, s.RiskFactors = r.Score, r.Level, r.Factors
		}
	}
	return nil
}

// storedRisk 一行存储列的风险值；computed 表示该行已算过（risk_computed_at 非空）。
type storedRisk struct {
	Score    int
	Level    string
	Factors  []RiskFactor
	computed bool
}

// storedRiskByIDs 读站点的风险存储列。
func (a *AssetRepo) storedRiskByIDs(ctx context.Context, ids []int64) (map[int64]storedRisk, error) {
	out := make(map[int64]storedRisk, len(ids))
	stmt := `SELECT id, risk_score, risk_level, risk_factors, risk_computed_at
		  FROM sites WHERE id = ANY($1)`
	rows, err := a.r.pool.Query(ctx, stmt, ids)
	if err != nil {
		return nil, fmt.Errorf("读取风险评分失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var r storedRisk
		var factors []byte
		var computedAt *time.Time
		if err := rows.Scan(&id, &r.Score, &r.Level, &factors, &computedAt); err != nil {
			return nil, fmt.Errorf("解析风险评分失败: %w", err)
		}
		if len(factors) > 0 {
			_ = json.Unmarshal(factors, &r.Factors)
		}
		r.computed = computedAt != nil
		out[id] = r
	}
	return out, rows.Err()
}

// attachRiskComputed 读时现算兜底：存储列不可用（加列失败）时的旧行为，
// 输入口径与落库完全一致。
func (a *AssetRepo) attachRiskComputed(ctx context.Context, sites []*Site) error {
	if len(sites) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(sites))
	hosts := make([]string, 0, len(sites))
	for _, s := range sites {
		ids = append(ids, s.ID)
		hosts = append(hosts, strings.ToLower(s.Host))
	}
	inputs, err := a.queryRiskInputs(ctx, "s.id = ANY($1)", []any{ids})
	if err != nil {
		return err
	}
	stats, err := a.vulnStatsByHost(ctx, hosts)
	if err != nil {
		return err
	}
	paths, err := a.riskPathsForSites(ctx, ids)
	if err != nil {
		return err
	}
	byID := make(map[int64]riskInputRow, len(inputs))
	for _, r := range inputs {
		byID[r.ID] = r
	}
	for _, s := range sites {
		s.RiskScore, s.Priority, s.RiskFactors = computeSiteRisk(byID[s.ID], stats[strings.ToLower(s.Host)], paths[s.ID])
	}
	return nil
}

// riskPathsForSites 每站点最近观测的路径（高产路径先验的输入），
// 每站最多 50 条、按 last_seen 新→旧。
func (a *AssetRepo) riskPathsForSites(ctx context.Context, siteIDs []int64) (map[int64][]string, error) {
	out := make(map[int64][]string, len(siteIDs))
	if len(siteIDs) == 0 {
		return out, nil
	}
	stmt := `SELECT site_id, path FROM (
		SELECT site_id, path, row_number() OVER (PARTITION BY site_id ORDER BY last_seen DESC, id DESC) AS rn
		  FROM site_routes WHERE site_id = ANY($1)
	) t WHERE rn <= 50`
	rows, err := a.r.pool.Query(ctx, stmt, siteIDs)
	if err != nil {
		return nil, fmt.Errorf("查询站点路径失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var siteID int64
		var path string
		if err := rows.Scan(&siteID, &path); err != nil {
			return nil, fmt.Errorf("解析站点路径失败: %w", err)
		}
		out[siteID] = append(out[siteID], path)
	}
	return out, rows.Err()
}

// RecomputeSiteRiskByIDs 重算给定站点的风险并落库（写时计算的主入口）。
// 返回成功重算的行数。
func (a *AssetRepo) RecomputeSiteRiskByIDs(ctx context.Context, siteIDs []int64) (int64, error) {
	if len(siteIDs) == 0 {
		return 0, nil
	}
	if err := a.ensureSiteExtendedSchema(ctx); err != nil {
		return 0, err
	}
	inputs, err := a.queryRiskInputs(ctx, "s.id = ANY($1)", []any{siteIDs})
	if err != nil {
		return 0, err
	}
	hosts := make([]string, 0, len(inputs))
	for _, r := range inputs {
		hosts = append(hosts, strings.ToLower(r.Host))
	}
	stats, err := a.vulnStatsByHost(ctx, hosts)
	if err != nil {
		return 0, err
	}
	paths, err := a.riskPathsForSites(ctx, siteIDs)
	if err != nil {
		return 0, err
	}

	batch := &pgx.Batch{}
	for _, r := range inputs {
		total, level, factors := computeSiteRisk(r, stats[strings.ToLower(r.Host)], paths[r.ID])
		fj, err := json.Marshal(factors)
		if err != nil {
			fj = []byte("[]")
		}
		batch.Queue(`UPDATE sites SET risk_score=$2, risk_level=$3, risk_factors=$4::jsonb,
			risk_computed_at=now() WHERE id=$1`, r.ID, total, level, fj)
	}
	br := a.r.pool.SendBatch(ctx, batch)
	defer br.Close()
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			return int64(i), fmt.Errorf("写入风险评分失败: %w", err)
		}
	}
	return int64(batch.Len()), nil
}

// RecomputeSiteRiskByHosts 按 host 批量重算（任务完成挂钩的入口）。
// host 不区分大小写；未命中任何站点的 host 静默跳过。
func (a *AssetRepo) RecomputeSiteRiskByHosts(ctx context.Context, hosts []string) (int64, error) {
	if len(hosts) == 0 {
		return 0, nil
	}
	lowered := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		lowered = append(lowered, h)
	}
	if len(lowered) == 0 {
		return 0, nil
	}
	rows, err := a.r.pool.Query(ctx,
		`SELECT id FROM sites WHERE lower(host) = ANY($1)`, lowered)
	if err != nil {
		return 0, fmt.Errorf("按主机查站点失败: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("解析站点 ID 失败: %w", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("遍历站点失败: %w", err)
	}
	return a.RecomputeSiteRiskByIDs(ctx, ids)
}

// riskOrderResult 是风险排序的聚合结果：站点序 + 域名/IP 聚合视图。
// 站点/域名/IP 三种粒度的风险排序共用；域名/IP 取归属站点的最高分。
type riskOrderResult struct {
	order []riskOrder
	total int64
	// hostRisk / ipRisk 是域名/IP 粒度风险排序的聚合视图：取归属站点的最高分。
	hostRisk map[string]riskAgg // key: lower(host)
	ipRisk   map[string]riskAgg // key: ip 字符串；无 IP 站点不进表
}

// riskAgg 是聚合后的风险摘要（域名/IP 行只需要分数和等级）。
type riskAgg struct {
	Score int
	Level string
}

// riskOrdersFor 读风险存储列组装序表：站点序（score DESC, id DESC，与旧
// 内存排序同口径）、域名/IP 聚合（DISTINCT ON 归属站点最高分）。排序与
// 聚合下推 PG，不再全量现算——计算时机由 RecomputeSiteRisk*（任务完成
// 挂钩）与 attachRisk（读时惰性补算）负责；未计算的行 risk_score=0 沉底。
// 第二个返回值保留旧签名（原「是否命中缓存」语义，现恒 false）。
func (a *AssetRepo) riskOrdersFor(ctx context.Context, w *whereBuilder) (riskOrderResult, bool, error) {
	if err := a.ensureSiteExtendedSchema(ctx); err != nil {
		return riskOrderResult{}, false, err
	}
	base := `FROM sites s JOIN projects p ON p.id = s.project_id WHERE ` + w.String()

	var total int64
	if err := a.r.pool.QueryRow(ctx, "SELECT count(*) "+base, w.args...).Scan(&total); err != nil {
		return riskOrderResult{}, false, fmt.Errorf("统计资产失败: %w", err)
	}
	res := riskOrderResult{
		order: []riskOrder{}, total: total,
		hostRisk: map[string]riskAgg{}, ipRisk: map[string]riskAgg{},
	}
	if total == 0 {
		return res, false, nil
	}

	orderStmt := `SELECT s.id, s.risk_score, s.risk_level, s.risk_factors ` + base +
		` ORDER BY s.risk_score DESC, s.id DESC`
	rows, err := a.r.pool.Query(ctx, orderStmt, w.args...)
	if err != nil {
		return riskOrderResult{}, false, fmt.Errorf("查询风险序表失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var o riskOrder
		var factors []byte
		if err := rows.Scan(&o.ID, &o.Score, &o.Level, &factors); err != nil {
			return riskOrderResult{}, false, fmt.Errorf("解析风险序表失败: %w", err)
		}
		if len(factors) > 0 {
			_ = json.Unmarshal(factors, &o.Factors)
		}
		res.order = append(res.order, o)
	}
	if err := rows.Err(); err != nil {
		return riskOrderResult{}, false, fmt.Errorf("遍历风险序表失败: %w", err)
	}

	aggStmt := func(keyExpr, extraCond string) string {
		return `SELECT DISTINCT ON (` + keyExpr + `) ` + keyExpr + `, s.risk_score, s.risk_level ` +
			base + extraCond + ` ORDER BY ` + keyExpr + `, s.risk_score DESC, s.id DESC`
	}
	hostRows, err := a.r.pool.Query(ctx, aggStmt("lower(s.host)", ""), w.args...)
	if err != nil {
		return riskOrderResult{}, false, fmt.Errorf("聚合域名风险失败: %w", err)
	}
	defer hostRows.Close()
	for hostRows.Next() {
		var host string
		var agg riskAgg
		if err := hostRows.Scan(&host, &agg.Score, &agg.Level); err != nil {
			return riskOrderResult{}, false, fmt.Errorf("解析域名风险失败: %w", err)
		}
		res.hostRisk[host] = agg
	}
	if err := hostRows.Err(); err != nil {
		return riskOrderResult{}, false, fmt.Errorf("遍历域名风险失败: %w", err)
	}

	ipRows, err := a.r.pool.Query(ctx, aggStmt("s.ip::text", " AND s.ip IS NOT NULL"), w.args...)
	if err != nil {
		return riskOrderResult{}, false, fmt.Errorf("聚合 IP 风险失败: %w", err)
	}
	defer ipRows.Close()
	for ipRows.Next() {
		var ip string
		var agg riskAgg
		if err := ipRows.Scan(&ip, &agg.Score, &agg.Level); err != nil {
			return riskOrderResult{}, false, fmt.Errorf("解析 IP 风险失败: %w", err)
		}
		res.ipRisk[ip] = agg
	}
	if err := ipRows.Err(); err != nil {
		return riskOrderResult{}, false, fmt.Errorf("遍历 IP 风险失败: %w", err)
	}
	return res, false, nil
}

// listSiteRowsByRisk 按存储的风险列全局排序后取当前页（排序在 PG 完成）。
func (a *AssetRepo) listSiteRowsByRisk(ctx context.Context, w *whereBuilder, q AssetQuery) (any, int64, error) {
	cached, _, err := a.riskOrdersFor(ctx, w)
	if err != nil {
		return nil, 0, err
	}
	total := cached.total
	order := cached.order

	offset := (q.Page - 1) * q.PageSize
	if offset >= len(order) {
		return []*Site{}, total, nil
	}
	end := offset + q.PageSize
	if end > len(order) {
		end = len(order)
	}
	page := order[offset:end]
	ids := make([]int64, 0, len(page))
	riskByID := make(map[int64]riskOrder, len(page))
	for _, o := range page {
		ids = append(ids, o.ID)
		riskByID[o.ID] = o
	}

	stmt := fmt.Sprintf(`SELECT %s FROM sites s JOIN projects p ON p.id = s.project_id
		WHERE s.id = ANY($1) ORDER BY array_position($1::bigint[], s.id)`, siteColumns)
	rows, err := a.r.pool.Query(ctx, stmt, ids)
	if err != nil {
		return nil, 0, fmt.Errorf("查询资产失败: %w", err)
	}
	defer rows.Close()

	out := make([]*Site, 0, len(ids))
	for rows.Next() {
		s, err := scanSite(rows.Scan)
		if err != nil {
			return nil, 0, fmt.Errorf("解析资产失败: %w", err)
		}
		if r, ok := riskByID[s.ID]; ok {
			s.RiskScore, s.Priority, s.RiskFactors = r.Score, r.Level, r.Factors
		}
		out = append(out, s)
	}
	return out, total, rows.Err()
}

// defaultPagePatterns 是默认/示例页标题特征：默认部署通常版本旧、配置松。
var defaultPagePatterns = []string{
	"welcome to openresty", "welcome to nginx", "apache2 ubuntu default page",
	"apache2 debian default page", "it works!", "test page for the apache http server",
	"iis windows server", "welcome to tomcat", "welcome to jboss", "jboss as",
	"wildfly", "welcome to centos", "default web site page", "site not found",
	"no website is configured",
}

// errorPagePatterns 是错误/调试页标题特征：暴露框架、堆栈或 SQL 方言。
var errorPagePatterns = []string{
	"whitelabel error page", "whitelabel", "http status 500", "internal server error",
	"stack trace", "traceback", "werkzeug debugger", "phpinfo()", "fatal error",
	"sql syntax", "ora-0", "warning: mysql", "undefined index", "notice: undefined",
}

// webSurfaceFlags 从标题推导 Web 卫生三个弱信号；没有标题时全部为 false。
func webSurfaceFlags(title string) (defaultPage, directoryListing, errorPage bool) {
	t := strings.ToLower(strings.TrimSpace(title))
	if t == "" {
		return false, false, false
	}
	directoryListing = strings.HasPrefix(t, "index of /") || strings.Contains(t, "directory listing for")
	for _, p := range defaultPagePatterns {
		if strings.Contains(t, p) {
			defaultPage = true
			break
		}
	}
	for _, p := range errorPagePatterns {
		if strings.Contains(t, p) {
			errorPage = true
			break
		}
	}
	return defaultPage, directoryListing, errorPage
}
