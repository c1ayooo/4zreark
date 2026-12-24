package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// AI 研判报告（intel-module 契约 §C.2）的读写：vuln_intel_analysis 以
// vuln_intel_id 为主键，一实体一份研判，重跑覆盖。
//
// 写入时同步回写实体的两个派生列（AGENTS §4.6）：ai_quality_score 与
// summary_zh。这两列只允许由研判写入——与 SetEntityCore 的 SummaryZh 同为
// 「非空且比现值长才覆盖」，避免短摘要冲掉已有的长摘要。

// IntelAnalysisEvidence 是一条引用证据：quote 必须能在研判材料的原文逐字
// 找到（Found=false 的引用在服务层已被剔除并降质量分，硬规则 5）。
type IntelAnalysisEvidence struct {
	Quote     string `json:"quote"`
	SourceURL string `json:"source_url"`
	Found     bool   `json:"found"`
}

// IntelAnalysisUpsert 是研判落库载荷。Usage 是 usage_json 的原始 JSON
// （空则落 {}）；QualityScore 为负时不回写实体的 ai_quality_score。
type IntelAnalysisUpsert struct {
	ReportMD     string
	QualityScore int
	PoisonRisk   int
	SummaryZh    string
	Evidence     []IntelAnalysisEvidence
	Usage        []byte
	Model        string
}

// IntelAnalysisRow 是一份已落库的研判报告（含实体 VP 编号，便于 API 直接回显）。
type IntelAnalysisRow struct {
	IntelID      int64
	VPID         string
	ReportMD     string
	QualityScore int // -1=无
	PoisonRisk   int
	Evidence     []IntelAnalysisEvidence
	Usage        []byte
	Model        string
	UpdatedAt    time.Time
}

// IntelAnalysisRepo 是研判报告的仓储入口。
type IntelAnalysisRepo interface {
	// UpsertAnalysis 按 vuln_intel_id 主键 upsert（一实体一份研判），
	// 并回写 vuln_intel.ai_quality_score（>=0 才写）与 summary_zh。
	UpsertAnalysis(ctx context.Context, intelID int64, in IntelAnalysisUpsert) error
	// GetAnalysis 读一份研判报告；没有报告时返回 repo.ErrNotFound。
	GetAnalysis(ctx context.Context, intelID int64) (*IntelAnalysisRow, error)
}

type intelAnalysisRepo struct{ r *Repo }

func (r *Repo) IntelAnalyses() IntelAnalysisRepo { return &intelAnalysisRepo{r: r} }

func (r *intelAnalysisRepo) UpsertAnalysis(ctx context.Context, intelID int64, in IntelAnalysisUpsert) error {
	if r == nil || r.r == nil {
		return errUninitialized()
	}
	if intelID <= 0 {
		return ErrNotFound
	}
	// evidence 落 [] 而不是 null：列是 jsonb NOT NULL，前端按数组消费。
	evidence := []byte("[]")
	if len(in.Evidence) > 0 {
		b, err := json.Marshal(in.Evidence)
		if err != nil {
			return err
		}
		evidence = b
	}
	usage := bytes.TrimSpace(in.Usage)
	if len(usage) == 0 {
		usage = []byte("{}")
	}
	score := in.QualityScore
	if score < 0 {
		score = -1
	}
	tag, err := r.r.pool.Exec(ctx, `
		INSERT INTO vuln_intel_analysis
			(vuln_intel_id, model, updated_at, report_md, quality_score,
			 poison_risk, evidence, usage_json, ai_generated)
		VALUES ($1, $2, now(), $3, nullif($4, -1), $5, $6, $7, true)
		ON CONFLICT (vuln_intel_id) DO UPDATE SET
			model        = EXCLUDED.model,
			updated_at   = now(),
			report_md    = EXCLUDED.report_md,
			quality_score = EXCLUDED.quality_score,
			poison_risk  = EXCLUDED.poison_risk,
			evidence     = EXCLUDED.evidence,
			usage_json   = EXCLUDED.usage_json,
			ai_generated = true`, intelID, in.Model, in.ReportMD, score,
		in.PoisonRisk, evidence, usage)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if score >= 0 || in.SummaryZh != "" {
		if _, err := r.r.pool.Exec(ctx, `
			UPDATE vuln_intel
			   SET ai_quality_score = CASE WHEN $2 >= 0 THEN $2 ELSE ai_quality_score END,
			       summary_zh = CASE WHEN length($3) > length(summary_zh) THEN $3 ELSE summary_zh END
			 WHERE id = $1`, intelID, score, in.SummaryZh); err != nil {
			return err
		}
	}
	return nil
}

func (r *intelAnalysisRepo) GetAnalysis(ctx context.Context, intelID int64) (*IntelAnalysisRow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	var (
		row      IntelAnalysisRow
		score    *int
		evidence []byte
		usage    []byte
	)
	err := r.r.pool.QueryRow(ctx, `
		SELECT a.vuln_intel_id, coalesce(v.vp_id, ''), a.report_md,
		       a.quality_score, a.poison_risk, a.evidence, a.usage_json,
		       a.model, a.updated_at
		  FROM vuln_intel_analysis a
		  JOIN vuln_intel v ON v.id = a.vuln_intel_id
		 WHERE a.vuln_intel_id = $1`, intelID).
		Scan(&row.IntelID, &row.VPID, &row.ReportMD, &score, &row.PoisonRisk,
			&evidence, &usage, &row.Model, &row.UpdatedAt)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	row.QualityScore = -1
	if score != nil {
		row.QualityScore = *score
	}
	row.Evidence = []IntelAnalysisEvidence{}
	if len(evidence) > 0 {
		if err := json.Unmarshal(evidence, &row.Evidence); err != nil {
			return nil, err
		}
	}
	if len(usage) == 0 {
		usage = []byte("{}")
	}
	row.Usage = usage
	return &row, nil
}
