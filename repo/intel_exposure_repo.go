package repo

import (
	"context"
	"errors"
	"time"
)

// 资产暴露面排查指纹（intel-module 契约 §B.5）：vuln_intel_exposure_queries。
//
// AI 生成的 FOFA / 鹰图（hunter）排查语句；syntax_valid=false 的语句不对
// 前端展示（UI-DESIGN §6.3.1），ListQueries(onlyValid) 同口径过滤。
type IntelExposureUpsert struct {
	Engine      string // fofa / hunter
	Query       string
	SyntaxValid bool
	InvalidNote string
	Model       string
}

// IntelExposureRow 是 vuln_intel_exposure_queries 一行（全列）。
type IntelExposureRow struct {
	ID          int64
	IntelID     int64
	Engine      string
	Query       string
	SyntaxValid bool
	InvalidNote string
	Model       string
	ValidatedAt time.Time // 零值=未校验
	CreatedAt   time.Time
}

// IntelExposureRepo 是排查指纹的仓储入口（契约 §B.5）。
type IntelExposureRepo interface {
	// ReplaceQueries 全量换入，幂等。
	ReplaceQueries(ctx context.Context, intelID int64, qs []IntelExposureUpsert) error
	// ListQueries 列出实体排查语句；onlyValid=true 只返回校验通过的。
	ListQueries(ctx context.Context, intelID int64, onlyValid bool) ([]*IntelExposureRow, error)
}

type intelExposureRepo struct{ r *Repo }

func (r *Repo) IntelExposures() IntelExposureRepo { return &intelExposureRepo{r: r} }

// ReplaceQueries 一个事务里先清后插：全量换入语义，重复调用结果一致。
// validated_at 只在语法校验通过时定格 now()——「查过一次但没过」不落校验时间。
func (r *intelExposureRepo) ReplaceQueries(ctx context.Context, intelID int64, qs []IntelExposureUpsert) error {
	if intelID <= 0 {
		return errors.New("排查语句 intel_id 为空")
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		`DELETE FROM vuln_intel_exposure_queries WHERE intel_id = $1`, intelID); err != nil {
		return err
	}
	for _, q := range qs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO vuln_intel_exposure_queries (intel_id, engine, query,
				syntax_valid, invalid_note, model, validated_at)
			VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $4 THEN now() ELSE NULL END)
			ON CONFLICT (intel_id, engine, query) DO UPDATE SET
				syntax_valid = EXCLUDED.syntax_valid,
				invalid_note = EXCLUDED.invalid_note,
				model        = EXCLUDED.model,
				validated_at = CASE WHEN EXCLUDED.syntax_valid THEN now() ELSE NULL END`,
			intelID, q.Engine, q.Query, q.SyntaxValid, q.InvalidNote, q.Model); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *intelExposureRepo) ListQueries(ctx context.Context, intelID int64, onlyValid bool) ([]*IntelExposureRow, error) {
	cond := ` WHERE intel_id = $1`
	if onlyValid {
		cond += ` AND syntax_valid`
	}
	rows, err := r.r.pool.Query(ctx,
		intelExposureColumns+` FROM vuln_intel_exposure_queries`+cond+
			` ORDER BY engine, id`, intelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*IntelExposureRow, 0, 4)
	for rows.Next() {
		var q IntelExposureRow
		var validatedAt *time.Time
		if err := rows.Scan(&q.ID, &q.IntelID, &q.Engine, &q.Query, &q.SyntaxValid,
			&q.InvalidNote, &q.Model, &validatedAt, &q.CreatedAt); err != nil {
			return nil, err
		}
		q.ValidatedAt = timeFromPG(validatedAt)
		out = append(out, &q)
	}
	return out, rows.Err()
}

// intelExposureColumns 与 ListQueries 的扫描顺序必须一致。
const intelExposureColumns = `SELECT id, intel_id, engine, query, syntax_valid,
	invalid_note, model, validated_at, created_at`
