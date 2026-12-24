package repo

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// 防投毒审计结果（intel-module 契约 §B.5）：vuln_intel_poc_audits。
//
// L1 静态与 L2 AI 审计的裁决都只追加、不更新；实体投毒风险按 AGENTS §4.6
// 的「全载体审计最大值」口径由 RefreshPoisonRisk 回写 vuln_intel.poison_risk。
type IntelAuditHit struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Rule    string `json:"rule"`
	Snippet string `json:"snippet"`
}

// IntelAuditInsert 是一次审计裁决的写入载荷（契约 §B.5）。
type IntelAuditInsert struct {
	PocID        int64
	Level        string // L1 / L2
	RiskLevel    string // safe/suspicious/dangerous（ghintel.Inspect 同档）
	PoisonRisk   int    // 0–100
	QualityScore int    // 0–100
	QualityGrade string // S/A/B/C（service 按 §4.6 分档后落）
	Hits         []IntelAuditHit
	Model        string // L2 记模型名；L1 留空
	Reason       string
}

// IntelAuditRow 是 vuln_intel_poc_audits 一行（全列）。
type IntelAuditRow struct {
	ID           int64
	PocID        int64
	Level        string
	RiskLevel    string
	PoisonRisk   int
	QualityScore int
	QualityGrade string
	Hits         []IntelAuditHit
	Model        string
	Reason       string
	CreatedAt    time.Time
}

// IntelAuditRepo 是审计结果的仓储入口（契约 §B.5）。
type IntelAuditRepo interface {
	// InsertAudit 只追加，不更新。
	InsertAudit(ctx context.Context, in IntelAuditInsert) (int64, error)
	// LatestByPoc 每 poc 每 level 各取最新；一个 poc 同时有 L1/L2 时取 L2
	//（更晚阶段的裁决）折叠进 map[int64]。
	LatestByPoc(ctx context.Context, pocIDs []int64) (map[int64]*IntelAuditRow, error)
	ListByPoc(ctx context.Context, pocID int64) ([]*IntelAuditRow, error)
	// RefreshPoisonRisk 实体投毒风险 = 全载体审计最大值（AGENTS §4.6），
	// 回写 vuln_intel.poison_risk 并返回新值。
	RefreshPoisonRisk(ctx context.Context, intelID int64) (int, error)
}

type intelAuditRepo struct{ r *Repo }

func (r *Repo) IntelAudits() IntelAuditRepo { return &intelAuditRepo{r: r} }

func (r *intelAuditRepo) InsertAudit(ctx context.Context, in IntelAuditInsert) (int64, error) {
	if in.PocID <= 0 {
		return 0, errors.New("审计 poc_id 为空")
	}
	if in.Level != "L1" && in.Level != "L2" {
		return 0, errors.New("审计 level 只允许 L1/L2")
	}
	var id int64
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO vuln_intel_poc_audits (poc_id, level, risk_level, poison_risk,
			quality_score, quality_grade, hits, model, reason)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)
		RETURNING id`,
		in.PocID, in.Level, in.RiskLevel, in.PoisonRisk, in.QualityScore,
		in.QualityGrade, jsonAuditHits(in.Hits), in.Model, in.Reason).Scan(&id)
	return id, err
}

// LatestByPoc 用 DISTINCT ON (poc_id, level) 取每档最新，再按 L2 优先折叠成
// 每 poc 一行——徽标展示只关心「这个载体最新的裁决」。
func (r *intelAuditRepo) LatestByPoc(ctx context.Context, pocIDs []int64) (map[int64]*IntelAuditRow, error) {
	out := make(map[int64]*IntelAuditRow, len(pocIDs))
	if len(pocIDs) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT DISTINCT ON (poc_id, level) `+intelAuditColumns+`
		  FROM vuln_intel_poc_audits
		 WHERE poc_id = ANY($1)
		 ORDER BY poc_id, level, created_at DESC, id DESC`, pocIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l1 := make(map[int64]*IntelAuditRow, len(pocIDs))
	for rows.Next() {
		a, pocID, err := scanIntelAuditRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		if a.Level == "L2" {
			out[pocID] = a
		} else {
			l1[pocID] = a
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for pocID, a := range l1 {
		if _, ok := out[pocID]; !ok {
			out[pocID] = a
		}
	}
	return out, nil
}

func (r *intelAuditRepo) ListByPoc(ctx context.Context, pocID int64) ([]*IntelAuditRow, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT `+intelAuditColumns+`
		  FROM vuln_intel_poc_audits
		 WHERE poc_id = $1
		 ORDER BY created_at DESC, id DESC`, pocID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*IntelAuditRow, 0, 4)
	for rows.Next() {
		a, _, err := scanIntelAuditRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RefreshPoisonRisk 单条 SQL 完成「算最大值 + 回写」并返回新值，避免并发
// 审计间的读改写竞态。没有载体审计时落 0（清理已删载体的残留风险值）。
func (r *intelAuditRepo) RefreshPoisonRisk(ctx context.Context, intelID int64) (int, error) {
	var risk int
	err := r.r.pool.QueryRow(ctx, `
		UPDATE vuln_intel v
		   SET poison_risk = m.risk
		  FROM (
		    SELECT coalesce(max(a.poison_risk), 0) AS risk
		      FROM vuln_intel_poc_audits a
		      JOIN vuln_intel_pocs p ON p.id = a.poc_id
		     WHERE p.intel_id = $1
		  ) m
		 WHERE v.id = $1
		RETURNING m.risk`, intelID).Scan(&risk)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return risk, nil
}

// intelAuditColumns 与 scanIntelAuditRow 的扫描顺序必须一致（poc_id 在首位）。
const intelAuditColumns = `poc_id, id, level, risk_level, poison_risk,
	quality_score, quality_grade, hits, model, reason, created_at`

func scanIntelAuditRow(scan func(...any) error) (*IntelAuditRow, int64, error) {
	var a IntelAuditRow
	var hitsB []byte
	err := scan(&a.PocID, &a.ID, &a.Level, &a.RiskLevel, &a.PoisonRisk,
		&a.QualityScore, &a.QualityGrade, &hitsB, &a.Model, &a.Reason, &a.CreatedAt)
	if err != nil {
		return nil, 0, err
	}
	a.Hits = auditHitsFromJSON(hitsB)
	return &a, a.PocID, nil
}

// jsonAuditHits 把命中位置序列化成 jsonb（[{file,line,rule,snippet}]）。
func jsonAuditHits(in []IntelAuditHit) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func auditHitsFromJSON(b []byte) []IntelAuditHit {
	out := []IntelAuditHit{}
	if len(b) == 0 {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return []IntelAuditHit{}
	}
	return out
}
