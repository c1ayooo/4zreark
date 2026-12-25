package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/jackc/pgx/v5"
)

// 指纹候选仓储（被动学习最小闭环）：sites.icon_mmh3 的未覆盖图标簇 → 待审候选
// → 人工确认后落成 source='learned' 的规则。设计口径见
// service/fingerprint_candidate_service.go 与 docs/sql/migration_fingerprint_candidates.sql。

// 候选状态机：pending → confirmed / rejected（人工，不可逆；rejected 不再复现）。
const (
	FpCandidatePending   = "pending"
	FpCandidateConfirmed = "confirmed"
	FpCandidateRejected  = "rejected"
)

// FpCandidateSite 候选的样例站点（至多 5 条，按最近活跃）。
type FpCandidateSite struct {
	ID    int64  `json:"id"`
	Host  string `json:"host"`
	Title string `json:"title"`
}

// FpCandidate 一条待审指纹候选。
type FpCandidate struct {
	ID            int64             `json:"id"`
	Kind          string            `json:"kind"`
	FeatureKey    string            `json:"feature_key"`
	SuggestedName string            `json:"suggested_name"`
	DslExpr       string            `json:"dsl_expr"`
	SiteCount     int               `json:"site_count"`
	HitSiteCount  int               `json:"hit_site_count"`
	Samples       []FpCandidateSite `json:"sample_sites"`
	Status        string            `json:"status"`
	RuleID        string            `json:"rule_id,omitempty"`
	ReviewedAt    *time.Time        `json:"reviewed_at,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// FpIconCluster 按 icon_mmh3 聚出的站点簇（判别性过滤在 SQL HAVING 里做）。
type FpIconCluster struct {
	Mmh3         int64
	SiteCount    int
	HitSiteCount int
	Samples      []FpCandidateSite
}

// FingerprintCandidateRepo 指纹候选仓储。
type FingerprintCandidateRepo interface {
	// IconCandidateClusters 聚类 sites.icon_mmh3：簇内站点数 ≥ minSites，
	// 且至少一个站点没有任何指纹命中（现有规则未覆盖的才值得成为候选）。
	IconCandidateClusters(ctx context.Context, minSites int) ([]*FpIconCluster, error)
	// EnabledRuleExpressions 启用规则的 DSL 表达式全集（字面量排除用）。
	EnabledRuleExpressions(ctx context.Context) ([]string, error)
	// UpsertPending 写入/刷新待审候选：已存在的 pending 行更新计数与样例；
	// confirmed / rejected 行一律不动（驳回过的不再复现）。返回是否新插入。
	UpsertPending(ctx context.Context, cand *FpCandidate) (bool, error)
	// List 按状态分页；status 为空 = 全部。pending 在前，其余按 updated_at 降序。
	List(ctx context.Context, status string, page, pageSize int) ([]*FpCandidate, int64, error)
	// Get 单条。
	Get(ctx context.Context, id int64) (*FpCandidate, error)
	// MarkReviewed 人工处置（只有 pending 行可被处置）。
	MarkReviewed(ctx context.Context, id int64, status, ruleID string) error
	// CreateLearnedRule 生成 source='learned' 的规则；同名冲突返回 ErrDuplicate。
	CreateLearnedRule(ctx context.Context, name, category, expression, ruleHash string) (string, error)
}

type fingerprintCandidateRepo struct{ r *Repo }

// FingerprintCandidate 返回指纹候选仓储。
func (r *Repo) FingerprintCandidate() FingerprintCandidateRepo {
	return &fingerprintCandidateRepo{r: r}
}

func (r *fingerprintCandidateRepo) IconCandidateClusters(ctx context.Context, minSites int) ([]*FpIconCluster, error) {
	rows, err := r.r.pool.Query(ctx, `
SELECT s.icon_mmh3,
       count(*)                                          AS sites,
       count(DISTINCT fh.site_id)                        AS hit_sites,
       COALESCE((SELECT jsonb_agg(jsonb_build_object(
                   'id', t.id, 'host', t.host, 'title', coalesce(t.title, ''))
                   ORDER BY t.last_seen DESC)
          FROM (SELECT s2.id, s2.host, s2.title, s2.last_seen
                  FROM sites s2
                 WHERE s2.icon_mmh3 = s.icon_mmh3
                 ORDER BY s2.last_seen DESC
                 LIMIT 5) t), '[]'::jsonb)                AS samples
  FROM sites s
  LEFT JOIN fingerprint_hits fh ON fh.site_id = s.id
 WHERE s.icon_mmh3 IS NOT NULL AND s.icon_mmh3 <> 0
 GROUP BY s.icon_mmh3
HAVING count(*) >= $1 AND count(DISTINCT fh.site_id) < count(*)
 ORDER BY count(*) DESC`, minSites)
	if err != nil {
		return nil, fmt.Errorf("聚类图标候选: %w", err)
	}
	defer rows.Close()

	out := make([]*FpIconCluster, 0, 16)
	for rows.Next() {
		var (
			c       FpIconCluster
			rawJSON []byte
		)
		if err := rows.Scan(&c.Mmh3, &c.SiteCount, &c.HitSiteCount, &rawJSON); err != nil {
			return nil, fmt.Errorf("读取图标候选簇: %w", err)
		}
		if err := json.Unmarshal(rawJSON, &c.Samples); err != nil {
			return nil, fmt.Errorf("解析样例站点: %w", err)
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (r *fingerprintCandidateRepo) EnabledRuleExpressions(ctx context.Context) ([]string, error) {
	rows, err := r.r.pool.Query(ctx,
		`SELECT coalesce(expression, '') FROM fingerprint_rules WHERE enabled`)
	if err != nil {
		return nil, fmt.Errorf("读取启用规则表达式: %w", err)
	}
	defer rows.Close()

	out := make([]string, 0, 256)
	for rows.Next() {
		var expr string
		if err := rows.Scan(&expr); err != nil {
			return nil, err
		}
		if expr != "" {
			out = append(out, expr)
		}
	}
	return out, rows.Err()
}

func (r *fingerprintCandidateRepo) UpsertPending(ctx context.Context, cand *FpCandidate) (bool, error) {
	samples, err := json.Marshal(cand.Samples)
	if err != nil {
		return false, fmt.Errorf("序列化样例站点: %w", err)
	}
	tag, err := r.r.pool.Exec(ctx, `
INSERT INTO fingerprint_candidates (kind, feature_key, suggested_name, dsl_expr, site_count, hit_site_count, sample_sites)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (kind, feature_key) DO UPDATE
   SET suggested_name = EXCLUDED.suggested_name,
       site_count     = EXCLUDED.site_count,
       hit_site_count = EXCLUDED.hit_site_count,
       sample_sites   = EXCLUDED.sample_sites,
       updated_at     = now()
 WHERE fingerprint_candidates.status = 'pending'`,
		cand.Kind, cand.FeatureKey, cand.SuggestedName, cand.DslExpr,
		cand.SiteCount, cand.HitSiteCount, samples)
	if err != nil {
		return false, fmt.Errorf("写入指纹候选: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

const fpCandidateColumns = `
id, kind, feature_key, suggested_name, dsl_expr, site_count, hit_site_count,
sample_sites, status, coalesce(rule_id, ''), reviewed_at, created_at, updated_at`

func scanFpCandidate(rows pgx.Rows) (*FpCandidate, error) {
	var (
		c       FpCandidate
		rawJSON []byte
	)
	if err := rows.Scan(&c.ID, &c.Kind, &c.FeatureKey, &c.SuggestedName, &c.DslExpr,
		&c.SiteCount, &c.HitSiteCount, &rawJSON, &c.Status, &c.RuleID,
		&c.ReviewedAt, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	if len(rawJSON) > 0 {
		if err := json.Unmarshal(rawJSON, &c.Samples); err != nil {
			return nil, fmt.Errorf("解析样例站点: %w", err)
		}
	}
	if c.Samples == nil {
		c.Samples = []FpCandidateSite{}
	}
	return &c, nil
}

func (r *fingerprintCandidateRepo) List(ctx context.Context, status string, page, pageSize int) ([]*FpCandidate, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM fingerprint_candidates WHERE ($1 = '' OR status = $1)`,
		status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计指纹候选: %w", err)
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT `+fpCandidateColumns+`
  FROM fingerprint_candidates
 WHERE ($1 = '' OR status = $1)
 ORDER BY (status = 'pending') DESC, updated_at DESC
 LIMIT $2 OFFSET $3`, status, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询指纹候选: %w", err)
	}
	defer rows.Close()

	out := make([]*FpCandidate, 0, pageSize)
	for rows.Next() {
		c, err := scanFpCandidate(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

func (r *fingerprintCandidateRepo) Get(ctx context.Context, id int64) (*FpCandidate, error) {
	rows, err := r.r.pool.Query(ctx,
		`SELECT `+fpCandidateColumns+` FROM fingerprint_candidates WHERE id = $1`, id)
	if err != nil {
		return nil, fmt.Errorf("查询指纹候选: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, ErrNotFound
	}
	c, err := scanFpCandidate(rows)
	if err != nil {
		return nil, err
	}
	return c, rows.Err()
}

func (r *fingerprintCandidateRepo) MarkReviewed(ctx context.Context, id int64, status, ruleID string) error {
	tag, err := r.r.pool.Exec(ctx, `
UPDATE fingerprint_candidates
   SET status = $2, rule_id = NULLIF($3, ''), reviewed_at = now(), updated_at = now()
 WHERE id = $1 AND status = 'pending'`, id, status, ruleID)
	if err != nil {
		return fmt.Errorf("处置指纹候选: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("候选不存在或已被处置")
	}
	return nil
}

func (r *fingerprintCandidateRepo) CreateLearnedRule(ctx context.Context, name, category, expression, ruleHash string) (string, error) {
	var id string
	err := r.r.pool.QueryRow(ctx, `
INSERT INTO fingerprint_rules (id, name, category, expression, rule_hash, enabled, source, updated_at)
VALUES ($1, $2, $3, $4, $5, true, $6, now())
ON CONFLICT (name) DO NOTHING
RETURNING id`,
		oid.NewObjectID().Hex(), name, category, expression, ruleHash, "learned").Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: 规则名已存在：%s", ErrDuplicate, name)
	}
	if err != nil {
		return "", fmt.Errorf("生成 learned 规则: %w", err)
	}
	return id, nil
}
