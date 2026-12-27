package repo

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
)

// 资产画像（GET /api/assets/:id/profile，装配见 service.AssetService.GetAssetProfile）：
// 以站点 host 为中心一次取回 11 个维度的计数与每维前 N 条，供画像抽屉一屏看全
// （契约 §2「ChainDrawer 画像抽屉」行 →「扩成跨维度画像」；段集合见 UI-DESIGN §6.11）。
//
// 维度口径（与资产搜索的维度页签同一套数据源；ARL 12 维的 nuclei 段并入「风险」——
// 本仓漏洞表 vulnerabilities 不区分模板来源，风险与 Nuclei 同源，UI-DESIGN §6.10）：
//
//	site        同 host 的站点行（同项目）。本仓站点按 host 归并，一行 = 项目 × host。
//	domain      根域相同的去重主机（host=根域 或 host LIKE '%.'||根域）及站点数。
//	            根域用「末两段标签」的朴素切法：本项目资产多为国内域名场景，够用且可解释。
//	ip          根域内出现过的去重 IP 及站点数。
//	cert        根域内站点证书身份（cert_sha256+cert_org 去重）。cert_org/cert_sha256
//	            来自迁移（migration_sites_enrich_columns.sql / migration_relation_observations.sql）；
//	            cert_org 与中心站点查询同取（缺失列时整份画像报错——与 assets_repo 站点
//	            upsert 写 cert_org 是同一前置要求，apply_all.sh 全量迁移的库不受影响），
//	            段内统计另需 cert_sha256，缺列时该段报错由段级容错兜住。
//	service     根域内站点入口 (scheme, port) 去重（site_endpoints）。契约 §6 P2 会给该表加
//	            service/product/version 三列，落地后在本段 SELECT 里补服务名列即可。
//	fileleak    文件泄露：scan_results type='fileleak'，host/URL 命中中心 host；
//	            项目过滤经 task 关联（scan_results 无 project_id，vuln_repo.go:257 同款）。
//	url         中心站点的原始 URL 记录（raw_records）。
//	cip         同 C 段（set_masklen(ip,24) 相等）的去重 IP 与站点数；PG GROUP BY 现算，
//	            不建物化表（契约 §7 已拒绝物化表）。
//	stat_finger 根域内指纹命中按规则名去重（口径＝ARL stat_finger「按指纹名分组」，
//	            reference/ARL-Next backend/app/routes/assetOverview.py）。
//	wih         根域内 WIH 采集记录（raw_records evidence->>'collector'='wih'）。
//	            WIH＝ARL 的 Web Info Hunter；本仓由 task_executor 落库时打 collector 标
//	            （task_executor.go:2335），这里是精确子集——UI-DESIGN §6.10 的宽口径
//	            （爬虫与 JS/接口/敏感信息产物）留给维度页签，画像取最窄可判定子集。
//	vuln        风险：vulnerabilities.target 命中中心 host 或根域；项目过滤经 task 关联。
//
// 全部查询限定在中心站点的 project_id 内（契约 §8 红线：所有查询仍带 project_id，
// 集团层只归集不授权——画像不做跨项目聚合）。
// 单段失败不拖垮整份画像：Count 置 nil、Error 带文案，前端按段重试（UI-DESIGN §6.11 状态）。

// AssetProfileSection 是画像的一个维度段：计数 + 前 N 条。
type AssetProfileSection struct {
	// Count 为 nil 表示该段查询失败（前端徽标显示「—」而非 0，对齐 UI-DESIGN §6.10 计数口径）。
	Count *int64 `json:"count"`
	Items any    `json:"items"`
	Error string `json:"error,omitempty"`
}

// AssetProfile 是画像响应。Counts 是 Dimensions 各段计数的平铺视图，
// 供计数芯片导航条一次渲染（UI-DESIGN §6.11）。
type AssetProfile struct {
	SiteID      int64                          `json:"site_id"`
	ProjectID   int64                          `json:"project_id"`
	Host        string                         `json:"host"`
	RootDomain  string                         `json:"root_domain"`
	IP          string                         `json:"ip,omitempty"`
	CertOrg     string                         `json:"cert_org,omitempty"`
	GeneratedAt time.Time                      `json:"generated_at"`
	Limit       int                            `json:"limit"`
	Counts      map[string]*int64              `json:"counts"`
	Dimensions  map[string]AssetProfileSection `json:"dimensions"`
}

// rootDomainOf 取 host 的根域：末两段标签的朴素切法（无公共后缀表依赖）。
// IP 直接入中心（host 本身是 IP 时根域就是它），保留原大小写。
func rootDomainOf(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	labels := splitHostLabels(host)
	if len(labels) < 2 {
		return host
	}
	return labels[len(labels)-2] + "." + labels[len(labels)-1]
}

func splitHostLabels(host string) []string {
	out := []string{}
	cur := ""
	for _, r := range host {
		if r == '.' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// GetAssetProfile 聚合画像。limit 是每维条数上限（1..50，越界回落 10）。
func (a *AssetRepo) GetAssetProfile(ctx context.Context, siteID int64, limit int) (*AssetProfile, error) {
	if a == nil || a.r == nil {
		return nil, errUninitialized()
	}
	if err := a.ensureSiteExtendedSchema(ctx); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 50 {
		limit = 10
	}

	var (
		p        AssetProfile
		centerIP string
	)
	err := a.r.pool.QueryRow(ctx, `
		SELECT id, project_id, host, coalesce(ip::text,''), coalesce(cert_org,'')
		  FROM sites WHERE id = $1`, siteID).
		Scan(&p.SiteID, &p.ProjectID, &p.Host, &centerIP, &p.CertOrg)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.IP = centerIP
	p.RootDomain = rootDomainOf(p.Host)
	p.GeneratedAt = time.Now()
	p.Limit = limit
	p.Counts = map[string]*int64{}
	p.Dimensions = map[string]AssetProfileSection{}

	// 逐段执行：单段失败只记日志与本段 Error，不拖垮其它段（UI-DESIGN §6.11 状态）。
	run := func(name string, fn func() (*AssetProfileSection, error)) {
		sec, err := fn()
		if err != nil || sec == nil {
			log.Printf("[AssetProfile] 画像段 %s（site=%d）查询失败: %v", name, siteID, err)
			p.Dimensions[name] = AssetProfileSection{Count: nil, Items: []any{}, Error: "该段查询失败，请重试"}
			p.Counts[name] = nil
			return
		}
		p.Dimensions[name] = *sec
		p.Counts[name] = sec.Count
	}

	projectID, host, root := p.ProjectID, p.Host, p.RootDomain
	run("site", func() (*AssetProfileSection, error) { return a.profileSites(ctx, projectID, host, limit) })
	run("domain", func() (*AssetProfileSection, error) { return a.profileDomains(ctx, projectID, root, limit) })
	run("ip", func() (*AssetProfileSection, error) { return a.profileIPs(ctx, projectID, root, limit) })
	run("cert", func() (*AssetProfileSection, error) { return a.profileCerts(ctx, projectID, root, limit) })
	run("service", func() (*AssetProfileSection, error) { return a.profileServices(ctx, projectID, root, limit) })
	run("fileleak", func() (*AssetProfileSection, error) { return a.profileFileLeaks(ctx, projectID, host, limit) })
	run("url", func() (*AssetProfileSection, error) { return a.profileURLs(ctx, projectID, host, limit) })
	if centerIP == "" {
		// 中心站点没有 IP：C 段段为空，不查询（避免对空串 cast inet 报错）。
		empty := int64(0)
		p.Dimensions["cip"] = AssetProfileSection{Count: &empty, Items: []any{}}
		p.Counts["cip"] = &empty
	} else {
		run("cip", func() (*AssetProfileSection, error) { return a.profileCSegment(ctx, projectID, centerIP, limit) })
	}
	run("stat_finger", func() (*AssetProfileSection, error) { return a.profileFingerStats(ctx, projectID, root, limit) })
	run("wih", func() (*AssetProfileSection, error) { return a.profileWIH(ctx, projectID, root, limit) })
	run("vuln", func() (*AssetProfileSection, error) { return a.profileVulns(ctx, projectID, host, root, limit) })

	return &p, nil
}

// hostInRoot 是「host 属于根域」的公共条件：等于根域或以 .根域 结尾。
const hostInRoot = "(s.host = $2 OR s.host LIKE '%.' || $2)"

func ptrCount(v int64) *int64 { return &v }

// profileSites 同 host 的站点行（同项目）。
func (a *AssetRepo) profileSites(ctx context.Context, projectID int64, host string, limit int) (*AssetProfileSection, error) {
	type siteItem struct {
		ID         int64  `json:"id"`
		URL        string `json:"url"`
		Title      string `json:"title"`
		HTTPStatus int    `json:"http_status"`
		State      string `json:"state"`
		IP         string `json:"ip,omitempty"`
		Port       int    `json:"port"`
		Protocol   string `json:"protocol"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM sites s WHERE s.project_id = $1 AND s.host = $2`,
		projectID, host).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计站点失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT s.id, coalesce(nullif(s.url,''), s.value), coalesce(s.title,''), s.http_status,
		       s.state, coalesce(s.ip::text,''), s.port, s.protocol
		  FROM sites s
		 WHERE s.project_id = $1 AND s.host = $2
		 ORDER BY s.first_seen DESC, s.id DESC
		 LIMIT $3`, projectID, host, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []siteItem{}
	for rows.Next() {
		var it siteItem
		if err := rows.Scan(&it.ID, &it.URL, &it.Title, &it.HTTPStatus, &it.State, &it.IP, &it.Port, &it.Protocol); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileDomains 根域相同的去重主机（子域视图口径＝列表域名粒度 GROUP BY host）。
func (a *AssetRepo) profileDomains(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type domainItem struct {
		Host      string    `json:"host"`
		SiteCount int64     `json:"site_count"`
		LastSeen  time.Time `json:"last_seen"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT 1 FROM sites s WHERE s.project_id = $1 AND `+hostInRoot+` GROUP BY s.host) t`,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计子域失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT s.host, count(*) AS site_count, max(s.last_seen)
		  FROM sites s
		 WHERE s.project_id = $1 AND `+hostInRoot+`
		 GROUP BY s.host
		 ORDER BY site_count DESC, s.host
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []domainItem{}
	for rows.Next() {
		var it domainItem
		if err := rows.Scan(&it.Host, &it.SiteCount, &it.LastSeen); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileIPs 根域内出现过的去重 IP。
func (a *AssetRepo) profileIPs(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type ipItem struct {
		IP        string `json:"ip"`
		SiteCount int64  `json:"site_count"`
		HostCount int64  `json:"host_count"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT 1 FROM sites s WHERE s.project_id = $1 AND s.ip IS NOT NULL AND `+hostInRoot+` GROUP BY s.ip) t`,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计 IP 失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT s.ip::text, count(*) AS site_count, count(DISTINCT s.host) AS host_count
		  FROM sites s
		 WHERE s.project_id = $1 AND s.ip IS NOT NULL AND `+hostInRoot+`
		 GROUP BY s.ip
		 ORDER BY site_count DESC, s.ip
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ipItem{}
	for rows.Next() {
		var it ipItem
		if err := rows.Scan(&it.IP, &it.SiteCount, &it.HostCount); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileCerts 根域内站点证书身份去重（cert_sha256+cert_org）。
func (a *AssetRepo) profileCerts(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type certItem struct {
		CertSHA256 string     `json:"cert_sha256,omitempty"`
		CertOrg    string     `json:"cert_org,omitempty"`
		SiteCount  int64      `json:"site_count"`
		NotAfter   *time.Time `json:"not_after,omitempty"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT 1 FROM sites s WHERE s.project_id = $1 AND `+hostInRoot+`
		   AND (s.cert_sha256 IS NOT NULL OR coalesce(s.cert_org,'') <> '')
		   GROUP BY s.cert_sha256, s.cert_org) t`,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计证书失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT coalesce(s.cert_sha256,''), coalesce(s.cert_org,''), count(*) AS site_count,
		       min(s.cert_not_after)
		  FROM sites s
		 WHERE s.project_id = $1 AND `+hostInRoot+`
		   AND (s.cert_sha256 IS NOT NULL OR coalesce(s.cert_org,'') <> '')
		 GROUP BY s.cert_sha256, s.cert_org
		 ORDER BY site_count DESC
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []certItem{}
	for rows.Next() {
		var it certItem
		if err := rows.Scan(&it.CertSHA256, &it.CertOrg, &it.SiteCount, &it.NotAfter); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileServices 根域内站点入口 (scheme, port) 去重。
// service/product/version 三列是契约 §6 P2 对 site_endpoints 的扩展，落地后在此补列。
func (a *AssetRepo) profileServices(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type serviceItem struct {
		Scheme     string `json:"scheme"`
		Port       int    `json:"port"`
		SiteCount  int64  `json:"site_count"`
		StatusCode int    `json:"status_code"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT DISTINCT e.scheme, e.port
		   FROM site_endpoints e JOIN sites s ON s.id = e.site_id
		  WHERE s.project_id = $1 AND `+hostInRoot+`) t`,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计服务失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT e.scheme, e.port, count(DISTINCT e.site_id) AS site_count,
		       coalesce(max(e.status_code), 0) AS status_code
		  FROM site_endpoints e JOIN sites s ON s.id = e.site_id
		 WHERE s.project_id = $1 AND `+hostInRoot+`
		 GROUP BY e.scheme, e.port
		 ORDER BY e.port, e.scheme
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []serviceItem{}
	for rows.Next() {
		var it serviceItem
		if err := rows.Scan(&it.Scheme, &it.Port, &it.SiteCount, &it.StatusCode); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileFileLeaks 文件泄露（scan_results type='fileleak'），项目过滤经 task 关联。
func (a *AssetRepo) profileFileLeaks(ctx context.Context, projectID int64, host string, limit int) (*AssetProfileSection, error) {
	type fileLeakItem struct {
		ID         string    `json:"id"` // scan_results.id 是 char(24)
		URL        string    `json:"url,omitempty"`
		Host       string    `json:"host,omitempty"`
		Name       string    `json:"name,omitempty"`
		Kind       string    `json:"kind,omitempty"`
		StatusCode int       `json:"status_code"`
		CreatedAt  time.Time `json:"created_at"`
	}
	const cond = `sr.type = 'fileleak' AND t.project_id = $1
	   AND (coalesce(sr.host,'') = $2 OR sr.url ILIKE '%' || $2 || '%')`
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_results sr JOIN tasks t ON t.id = sr.task_id WHERE `+cond,
		projectID, host).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计文件泄露失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT sr.id, coalesce(sr.url,''), coalesce(sr.host,''),
		       coalesce(sr.data->>'name',''), coalesce(sr.data->>'kind',''),
		       coalesce(sr.status_code, 0), sr.created_at
		  FROM scan_results sr JOIN tasks t ON t.id = sr.task_id
		 WHERE `+cond+`
		 ORDER BY sr.created_at DESC
		 LIMIT $3`, projectID, host, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []fileLeakItem{}
	for rows.Next() {
		var it fileLeakItem
		if err := rows.Scan(&it.ID, &it.URL, &it.Host, &it.Name, &it.Kind, &it.StatusCode, &it.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileURLs 中心站点的原始 URL 记录。
func (a *AssetRepo) profileURLs(ctx context.Context, projectID int64, host string, limit int) (*AssetProfileSection, error) {
	type urlItem struct {
		URL        string    `json:"url"`
		Method     string    `json:"method,omitempty"`
		StatusCode int       `json:"status_code"`
		Collector  string    `json:"collector,omitempty"`
		ObservedAt time.Time `json:"observed_at"`
	}
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM raw_records r JOIN sites s ON s.id = r.site_id
		  WHERE s.project_id = $1 AND s.host = $2`,
		projectID, host).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计 URL 失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT r.value, coalesce(r.evidence->>'method',''), r.status_code,
		       coalesce(r.evidence->>'collector',''), r.observed_at
		  FROM raw_records r JOIN sites s ON s.id = r.site_id
		 WHERE s.project_id = $1 AND s.host = $2
		 ORDER BY r.observed_at DESC, r.id DESC
		 LIMIT $3`, projectID, host, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []urlItem{}
	for rows.Next() {
		var it urlItem
		if err := rows.Scan(&it.URL, &it.Method, &it.StatusCode, &it.Collector, &it.ObservedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileCSegment 同 C 段（/24）的去重 IP 与站点数。PG GROUP BY 现算，不建物化表（契约 §7）。
func (a *AssetRepo) profileCSegment(ctx context.Context, projectID int64, centerIP string, limit int) (*AssetProfileSection, error) {
	type cipItem struct {
		IP        string `json:"ip"`
		SiteCount int64  `json:"site_count"`
		HostCount int64  `json:"host_count"`
	}
	const cond = `s.project_id = $1 AND s.ip IS NOT NULL AND set_masklen(s.ip, 24) = set_masklen($2::inet, 24)`
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT 1 FROM sites s WHERE `+cond+` GROUP BY s.ip) t`,
		projectID, centerIP).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计 C 段失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT s.ip::text, count(*) AS site_count, count(DISTINCT s.host) AS host_count
		  FROM sites s
		 WHERE `+cond+`
		 GROUP BY s.ip
		 ORDER BY s.ip
		 LIMIT $3`, projectID, centerIP, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []cipItem{}
	for rows.Next() {
		var it cipItem
		if err := rows.Scan(&it.IP, &it.SiteCount, &it.HostCount); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileFingerStats 根域内指纹命中按规则名去重（口径＝ARL stat_finger 按指纹名分组）。
func (a *AssetRepo) profileFingerStats(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type fingerItem struct {
		Name      string    `json:"name"`
		SiteCount int64     `json:"site_count"`
		LastSeen  time.Time `json:"last_seen"`
	}
	const cond = `s.project_id = $1 AND ` + hostInRoot
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT fr.name
		   FROM fingerprint_hits fh
		   JOIN sites s ON s.id = fh.site_id
		   JOIN fingerprint_rules fr ON fr.id = fh.rule_id
		  WHERE `+cond+` GROUP BY fr.name) t`,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计指纹失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT fr.name, count(DISTINCT fh.site_id) AS site_count, max(fh.observed_at) AS last_seen
		  FROM fingerprint_hits fh
		  JOIN sites s ON s.id = fh.site_id
		  JOIN fingerprint_rules fr ON fr.id = fh.rule_id
		 WHERE `+cond+`
		 GROUP BY fr.name
		 ORDER BY site_count DESC, fr.name
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []fingerItem{}
	for rows.Next() {
		var it fingerItem
		if err := rows.Scan(&it.Name, &it.SiteCount, &it.LastSeen); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileWIH 根域内 WIH 采集记录（collector='wih' 的精确子集，口径见文件头注释）。
func (a *AssetRepo) profileWIH(ctx context.Context, projectID int64, root string, limit int) (*AssetProfileSection, error) {
	type wihItem struct {
		URL        string    `json:"url"`
		Method     string    `json:"method,omitempty"`
		StatusCode int       `json:"status_code"`
		ObservedAt time.Time `json:"observed_at"`
	}
	const cond = `s.project_id = $1 AND ` + hostInRoot + ` AND r.evidence->>'collector' = 'wih'`
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM raw_records r JOIN sites s ON s.id = r.site_id WHERE `+cond,
		projectID, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计 WIH 失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT r.value, coalesce(r.evidence->>'method',''), r.status_code, r.observed_at
		  FROM raw_records r JOIN sites s ON s.id = r.site_id
		 WHERE `+cond+`
		 ORDER BY r.observed_at DESC, r.id DESC
		 LIMIT $3`, projectID, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []wihItem{}
	for rows.Next() {
		var it wihItem
		if err := rows.Scan(&it.URL, &it.Method, &it.StatusCode, &it.ObservedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}

// profileVulns 风险：vulnerabilities.target 命中中心 host 或根域；项目过滤经 task 关联
// （漏洞表无 project_id，与 vuln_repo.go:257 同款）。
func (a *AssetRepo) profileVulns(ctx context.Context, projectID int64, host, root string, limit int) (*AssetProfileSection, error) {
	type vulnItem struct {
		ID        string    `json:"id"` // vulnerabilities.id 是 char(24)
		Name      string    `json:"name"`
		Severity  string    `json:"severity"`
		Status    string    `json:"status"`
		Target    string    `json:"target,omitempty"`
		CreatedAt time.Time `json:"created_at"`
	}
	const cond = `t.project_id = $1
	   AND (v.target ILIKE '%' || $2::text || '%' OR v.target ILIKE '%' || $3::text || '%')`
	var total int64
	if err := a.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities v JOIN tasks t ON t.id = v.task_id WHERE `+cond,
		projectID, host, root).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计风险失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `
		SELECT v.id, v.name, v.severity, v.status, v.target, v.created_at
		  FROM vulnerabilities v JOIN tasks t ON t.id = v.task_id
		 WHERE `+cond+`
		 ORDER BY v.created_at DESC
		 LIMIT $4`, projectID, host, root, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []vulnItem{}
	for rows.Next() {
		var it vulnItem
		if err := rows.Scan(&it.ID, &it.Name, &it.Severity, &it.Status, &it.Target, &it.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return &AssetProfileSection{Count: ptrCount(total), Items: items}, rows.Err()
}
