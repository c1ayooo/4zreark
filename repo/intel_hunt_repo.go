package repo

// 高危待捕的检索队列（intel_hunt_repo.go）。ListHunting 是给追踪队列页面用的
// 全量列表；这里三个方法服务于后台检索：取「该查了」的一批、记下查过的时间、
// 把内核线索补进载体索引。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// huntingDueCond 与 ListHunting 同口径（critical/high 且 maturity<T2 的统一实体），
// 再叠加「到期」条件：没查过，或上次查早于 $1。排序列与
// migration_intel_hunted_at.sql 的 intel_hunting_due_idx 表达式一致。
const huntingDueCond = ` WHERE severity IN ('critical','high') AND maturity IN ('T0','T1')` +
	` AND coalesce(vp_id, '') <> '' AND (hunted_at IS NULL OR hunted_at < $1)`

func (r *intelRepo) ListHuntingDue(ctx context.Context, limit int, notHuntedSince time.Time) ([]*IntelRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	rows, err := r.r.pool.Query(ctx,
		intelColumns+` FROM vuln_intel`+huntingDueCond+
			` ORDER BY coalesce(hunted_at, '-infinity'::timestamptz) ASC, urgency DESC, id ASC LIMIT $2`,
		notHuntedSince, limit)
	if err != nil {
		return nil, classifyHuntErr(err)
	}
	defer rows.Close()

	out := make([]*IntelRow, 0, limit)
	for rows.Next() {
		i, err := scanIntelRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, classifyHuntErr(rows.Err())
}

func (r *intelRepo) MarkHunted(ctx context.Context, intelIDs []int64, at time.Time) error {
	if len(intelIDs) == 0 {
		return nil
	}
	_, err := r.r.pool.Exec(ctx,
		`UPDATE vuln_intel SET hunted_at = $1 WHERE id = ANY($2)`, at, intelIDs)
	return classifyHuntErr(err)
}

// ListWithUnindexedPocLeads 取「内核 vuln_pocs 里有线索、但至少一条还没进载体
// 索引」的统一实体。内核每轮聚合写的线索不经过归并器，靶向检索又只覆盖高危
// 待捕队列，KEV 里的中低危实体靠这里补进索引。同样按 hunted_at 到期轮转：
// 一条线索被分诊拦下、永远进不了索引的实体，不会每轮都被重复取出。
func (r *intelRepo) ListWithUnindexedPocLeads(ctx context.Context, limit int, notHuntedSince time.Time) ([]*IntelRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := r.r.pool.Query(ctx,
		intelColumns+` FROM vuln_intel v
		 WHERE coalesce(v.vp_id, '') <> '' AND coalesce(v.cve, '') <> ''
		   AND (v.hunted_at IS NULL OR v.hunted_at < $1)
		   AND EXISTS (
		       SELECT 1 FROM vuln_pocs p
		       WHERE p.cve_id = v.cve
		         AND NOT EXISTS (
		           SELECT 1 FROM vuln_intel_pocs ip
		           WHERE ip.intel_id = v.id AND ip.url = p.url))
		 ORDER BY coalesce(v.hunted_at, '-infinity'::timestamptz) ASC, v.urgency DESC, v.id ASC
		 LIMIT $2`,
		notHuntedSince, limit)
	if err != nil {
		return nil, classifyHuntErr(err)
	}
	defer rows.Close()

	out := make([]*IntelRow, 0, limit)
	for rows.Next() {
		i, err := scanIntelRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, classifyHuntErr(rows.Err())
}

// huntingSchemaSQL 与 docs/sql/migration_intel_hunted_at.sql 的两条 DDL 逐字一致
// （迁移文件那边还多一条 schema_migrations 记账）。启动时兜底执行：缺列只会让
// 检索静默空转，没有别的报错点。
const huntingSchemaSQL = `ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS hunted_at timestamptz;
CREATE INDEX IF NOT EXISTS intel_hunting_due_idx
    ON vuln_intel (coalesce(hunted_at, '-infinity'::timestamptz), urgency DESC, id)
    WHERE maturity IN ('T0','T1') AND severity IN ('critical','high') AND coalesce(vp_id, '') <> '';`

// EnsureHuntingSchema 幂等补 hunted_at 列与检索队列索引（main.go 启动期调用）。
func (r *intelRepo) EnsureHuntingSchema(ctx context.Context) error {
	_, err := r.r.pool.Exec(ctx, huntingSchemaSQL)
	if err != nil {
		return fmt.Errorf("补 vuln_intel.hunted_at 失败: %w", err)
	}
	return nil
}

// ErrHuntedAtMissing 表示 vuln_intel.hunted_at 列不存在（docs/sql 没跑）。
// 调用方据此给运维一句明确的提示，而不是让检索每轮静默失败。
var ErrHuntedAtMissing = errors.New("vuln_intel.hunted_at 列不存在：请执行 docs/sql/apply_all.sh")

// classifyHuntErr 把「hunted_at 列不存在」（SQLSTATE 42703）翻成 ErrHuntedAtMissing，
// 其余错误原样返回。
func classifyHuntErr(err error) error {
	if err == nil {
		return nil
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42703" && strings.Contains(pe.Message, "hunted_at") {
		return ErrHuntedAtMissing
	}
	return err
}
