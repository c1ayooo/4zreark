package repo

import (
	"context"
	"time"
)

// 情报态势（intel-module 契约 §D.2，UI-DESIGN §6.1）的聚合查询。P01 的每张
// 卡片独立加载，这里一个方法对应一张卡，全部是单条 SQL 的只读聚合——
// 统计口径集中在一处，前端拿不到的字段就按「没有」处理，绝不拿 0 冒充。

// IntelOverviewStats 是总览四张 KPI ＋ 覆盖条的原始计数。
type IntelOverviewStats struct {
	KEV           int64 // kev=true 的实体数（在野利用）
	PoisonWarning int64 // poison_risk >= 40 的实体数（AGENTS §4.6「疑似投毒」阈值）
	NoCVESources  int64 // cve 为空的实体数（只有源站编号、无 CVE）
	CVSSCovered   int64 // cvss_score > 0
	EPSSCovered   int64 // epss 非空（与「评分 0」是两件事）
	MaturityT4    int64
	MaturityT3    int64
	ArchivedValid int64 // audit_state='pass' 且有归档快照的载体数
	ArchiveBytes  int64 // 归档快照总字节
}

// IntelDailyCount 是「某天新增的某严重度实体数」。
type IntelDailyCount struct {
	Day      time.Time
	Severity string
	Count    int64
}

// IntelDailyAudit 是「某天的审计结论数」，按级别与风险档分列。
type IntelDailyAudit struct {
	Day       time.Time
	Level     string
	RiskLevel string
	Count     int64
}

// IntelLatestAudit 是一个载体最新一次审计的结论（L2 优先于 L1）。
type IntelLatestAudit struct {
	PocID        int64
	Level        string
	RiskLevel    string
	QualityGrade string
}

// IntelStatsRepo 是态势聚合的仓储入口。
type IntelStatsRepo interface {
	Overview(ctx context.Context) (*IntelOverviewStats, error)
	// DailyNew 自 since 起按天、按严重度统计新收录实体（收录时间取
	// first_seen_at，缺则退回 created_at）。
	DailyNew(ctx context.Context, since time.Time) ([]IntelDailyCount, error)
	// DailyAudits 自 since 起按天统计审计结论。
	DailyAudits(ctx context.Context, since time.Time) ([]IntelDailyAudit, error)
	// MaturityDist 成熟度五档的实体数，键为 T0–T4。
	MaturityDist(ctx context.Context) (map[string]int64, error)
	// SeverityDist 严重度分布（只算统一实体；IntelRepo.SeverityStats 数的是全部
	// 源记录行，被吸收的源记录会让占比虚高）。
	SeverityDist(ctx context.Context) ([]IntelSeverityStat, error)
	// LatestAudits 每个载体最新一次审计结论（L2 优先、同级别取最新）。
	LatestAudits(ctx context.Context, limit int) ([]IntelLatestAudit, error)
}

type intelStatsRepo struct{ r *Repo }

func (r *Repo) IntelStats() IntelStatsRepo { return &intelStatsRepo{r: r} }

func (r *intelStatsRepo) Overview(ctx context.Context) (*IntelOverviewStats, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	st := &IntelOverviewStats{}
	err := r.r.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE kev),
		       count(*) FILTER (WHERE poison_risk >= 40),
		       count(*) FILTER (WHERE cve = ''),
		       count(*) FILTER (WHERE cvss_score > 0),
		       count(*) FILTER (WHERE epss IS NOT NULL),
		       count(*) FILTER (WHERE maturity = 'T4'),
		       count(*) FILTER (WHERE maturity = 'T3')
		  FROM vuln_intel
		 WHERE coalesce(vp_id, '') <> ''`).
		Scan(&st.KEV, &st.PoisonWarning, &st.NoCVESources, &st.CVSSCovered,
			&st.EPSSCovered, &st.MaturityT4, &st.MaturityT3)
	if err != nil {
		return nil, err
	}
	if err := r.r.pool.QueryRow(ctx, `
		SELECT count(*),
		       (SELECT coalesce(sum(size_bytes), 0) FROM vuln_intel_poc_snapshots)
		  FROM vuln_intel_pocs p
		 WHERE p.audit_state = 'pass'
		   AND EXISTS (SELECT 1 FROM vuln_intel_poc_snapshots s WHERE s.poc_id = p.id)`).
		Scan(&st.ArchivedValid, &st.ArchiveBytes); err != nil {
		return nil, err
	}
	return st, nil
}

func (r *intelStatsRepo) DailyNew(ctx context.Context, since time.Time) ([]IntelDailyCount, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT (date_trunc('day', COALESCE(first_seen_at, created_at)) AT TIME ZONE 'UTC')::date,
		       severity, count(*)
		  FROM vuln_intel
		 WHERE COALESCE(first_seen_at, created_at) >= $1
		   AND coalesce(vp_id, '') <> ''
		 GROUP BY 1, 2`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelDailyCount{}
	for rows.Next() {
		var c IntelDailyCount
		if err := rows.Scan(&c.Day, &c.Severity, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *intelStatsRepo) DailyAudits(ctx context.Context, since time.Time) ([]IntelDailyAudit, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT (date_trunc('day', created_at) AT TIME ZONE 'UTC')::date,
		       level, risk_level, count(*)
		  FROM vuln_intel_poc_audits
		 WHERE created_at >= $1
		 GROUP BY 1, 2, 3`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelDailyAudit{}
	for rows.Next() {
		var a IntelDailyAudit
		if err := rows.Scan(&a.Day, &a.Level, &a.RiskLevel, &a.Count); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *intelStatsRepo) MaturityDist(ctx context.Context) (map[string]int64, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx,
		`SELECT maturity, count(*) FROM vuln_intel WHERE coalesce(vp_id, '') <> '' GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var (
			m string
			n int64
		)
		if err := rows.Scan(&m, &n); err != nil {
			return nil, err
		}
		out[m] = n
	}
	return out, rows.Err()
}

func (r *intelStatsRepo) SeverityDist(ctx context.Context) ([]IntelSeverityStat, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT severity, count(*) FROM vuln_intel
		 WHERE coalesce(vp_id, '') <> ''
		 GROUP BY 1 ORDER BY 2 DESC, 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelSeverityStat{}
	for rows.Next() {
		var s IntelSeverityStat
		if err := rows.Scan(&s.Severity, &s.Count); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *intelStatsRepo) LatestAudits(ctx context.Context, limit int) ([]IntelLatestAudit, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 {
		limit = 20000
	}
	// DISTINCT ON (poc_id) 取每载体一行：L2 是更晚阶段的裁决，优先于 L1；
	// 同级别取 id 最大（最新）。
	rows, err := r.r.pool.Query(ctx, `
		SELECT poc_id, level, risk_level, quality_grade
		  FROM (
		    SELECT DISTINCT ON (poc_id) poc_id, level, risk_level, quality_grade
		      FROM vuln_intel_poc_audits
		     ORDER BY poc_id, (level = 'L2') DESC, id DESC
		  ) latest
		 LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelLatestAudit{}
	for rows.Next() {
		var a IntelLatestAudit
		if err := rows.Scan(&a.PocID, &a.Level, &a.RiskLevel, &a.QualityGrade); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
