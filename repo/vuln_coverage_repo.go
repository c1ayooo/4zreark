package repo

import (
	"context"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

// GetByTemplateTarget 按漏洞唯一键（workspace_id, template_id, target）
// 查旧工单，供复测重导入做状态流转。
func (r *vulnRepo) GetByTemplateTarget(ctx context.Context, workspaceID, templateID, target string) (*models.Vulnerability, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	templateID = strings.TrimSpace(templateID)
	target = strings.TrimSpace(target)
	if workspaceID == "" || templateID == "" || target == "" {
		return nil, ErrNotFound
	}
	return scanVuln(r.r.pool.QueryRow(ctx,
		`select `+vulnColumns+` from vulnerabilities
		  where workspace_id = $1 and template_id = $2 and target = $3
		  limit 1`, workspaceID, templateID, target))
}

// UpsertCoverage 写入/刷新一次目标×模板集的覆盖账本。
func (r *vulnRepo) UpsertCoverage(ctx context.Context, c *models.VulnScanCoverage) error {
	if c == nil || strings.TrimSpace(c.TaskID) == "" || strings.TrimSpace(c.Target) == "" {
		return nil
	}
	_, err := r.r.pool.Exec(ctx, `
INSERT INTO vuln_scan_coverage
  (workspace_id, project_id, task_id, target, template_ids,
   pairs_total, pairs_matched, pairs_clean, pairs_executed, pairs_failed,
   complete, reason)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (task_id, target) DO UPDATE SET
  workspace_id = EXCLUDED.workspace_id,
  project_id = EXCLUDED.project_id,
  template_ids = EXCLUDED.template_ids,
  pairs_total = EXCLUDED.pairs_total,
  pairs_matched = EXCLUDED.pairs_matched,
  pairs_clean = EXCLUDED.pairs_clean,
  pairs_executed = EXCLUDED.pairs_executed,
  pairs_failed = EXCLUDED.pairs_failed,
  complete = EXCLUDED.complete,
  reason = EXCLUDED.reason,
  scanned_at = now()`,
		c.WorkspaceID, c.ProjectID, c.TaskID, c.Target, textArray(c.TemplateIDs),
		c.PairsTotal, c.PairsMatched, c.PairsClean, c.PairsExecuted, c.PairsFailed,
		c.Complete, c.Reason)
	return err
}

// ListCoverage 按项目/任务查覆盖账本（最新在前）。
func (r *vulnRepo) ListCoverage(ctx context.Context, projectID int64, taskID string, limit int) ([]*models.VulnScanCoverage, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT id, workspace_id, project_id, task_id, target, template_ids,
       pairs_total, pairs_matched, pairs_clean, pairs_executed, pairs_failed,
       complete, reason, scanned_at
  FROM vuln_scan_coverage
 WHERE ($1::bigint = 0 OR project_id = $1)
   AND ($2 = '' OR task_id = $2)
 ORDER BY scanned_at DESC, id DESC
 LIMIT $3`, projectID, strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*models.VulnScanCoverage, 0, limit)
	for rows.Next() {
		var c models.VulnScanCoverage
		var scanned time.Time
		if err := rows.Scan(&c.ID, &c.WorkspaceID, &c.ProjectID, &c.TaskID, &c.Target, &c.TemplateIDs,
			&c.PairsTotal, &c.PairsMatched, &c.PairsClean, &c.PairsExecuted, &c.PairsFailed,
			&c.Complete, &c.Reason, &scanned); err != nil {
			return nil, err
		}
		c.ScannedAt = scanned
		out = append(out, &c)
	}
	return out, rows.Err()
}

// AutoFixUnreproduced 在任务已完成的前提下，把「本轮有完整覆盖、对应模板明确
// 执行且无失败、且本轮 scan_results 没有该模板/@目标命中」的旧 new/confirmed
// 漏洞置为 fixed。ignored/false_positive 尊重人工判断不动；已 fixed 不重复动。
// 返回被关闭的旧状态，调用方负责写 vuln_reviews（auto=true）形成审计链。
func (r *vulnRepo) AutoFixUnreproduced(ctx context.Context, workspaceID, taskID string) ([]VulnAutoFix, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	taskID = strings.TrimSpace(taskID)
	if workspaceID == "" || taskID == "" {
		return nil, nil
	}
	rows, err := r.r.pool.Query(ctx, `
WITH candidates AS (
    SELECT v.id, v.workspace_id, v.name, v.target, v.template_id,
           v.status::text AS old_status, v.review_count
      FROM vulnerabilities v
     WHERE v.workspace_id = $1
       AND v.status IN ('new', 'confirmed')
       AND v.template_id <> ''
       AND EXISTS (
           SELECT 1 FROM vuln_scan_coverage c
            WHERE c.task_id = $2
              AND c.workspace_id = $1
              AND c.complete
              AND lower(btrim(c.target)) = lower(btrim(v.target))
              AND v.template_id = ANY(c.template_ids)
       )
       AND NOT EXISTS (
           SELECT 1 FROM scan_results sr
            WHERE sr.task_id = $2
              AND sr.type = 'vuln'
              AND sr.data->>'vuln_id' = v.template_id
              AND lower(btrim(sr.data->>'target')) = lower(btrim(v.target))
       )
     FOR UPDATE
), updated AS (
    UPDATE vulnerabilities v
       SET status = 'fixed',
           fixed_at = now(),
           fixed_by = 'auto-coverage',
           last_verified_at = now(),
           updated_at = now()
      FROM candidates c
     WHERE v.id = c.id
    RETURNING v.id
)
SELECT c.id, c.workspace_id, c.name, c.target, c.template_id, c.old_status, c.review_count
  FROM candidates c
  JOIN updated u ON u.id = c.id`,
		workspaceID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VulnAutoFix
	for rows.Next() {
		f := VulnAutoFix{}
		var oldStatus string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.Name, &f.Target, &f.TemplateID, &oldStatus, &f.ReviewCount); err != nil {
			return nil, err
		}
		f.OldStatus = models.VulnStatus(oldStatus)
		out = append(out, f)
	}
	return out, rows.Err()
}
