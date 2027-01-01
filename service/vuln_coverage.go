package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// coverageIntData / coverageBoolData 用于兼容本地 struct 与远程 JSON 回传
// （float64/bool）两种数值形态。
func coverageIntData(data map[string]interface{}, key string) int {
	switch v := data[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case float32:
		return int(v)
	}
	return 0
}

func coverageBoolData(data map[string]interface{}, key string) bool {
	b, _ := data[key].(bool)
	return b
}

// vulnCoverageFromResults 纯函数：从 scan_results 的 vuln_coverage 回执抽出
// 覆盖账本行，便于单测。每条回执一个目标；不修改输入。
func vulnCoverageFromResults(task *models.Task, results []*models.ScanResult) []*models.VulnScanCoverage {
	if task == nil {
		return nil
	}
	ws := task.WorkspaceID.Hex()
	taskID := task.ID.Hex()
	seen := map[string]bool{}
	out := make([]*models.VulnScanCoverage, 0)
	for _, r := range results {
		if r == nil || r.Type != models.ResultTypeVulnCoverage {
			continue
		}
		target := strings.TrimSpace(stringField(r.Data, "target"))
		if target == "" {
			continue
		}
		dedup := strings.ToLower(target)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		c := &models.VulnScanCoverage{
			WorkspaceID:   ws,
			ProjectID:     task.ProjectID,
			TaskID:        taskID,
			Target:        target,
			TemplateIDs:   stringSliceField(r.Data, "templates"),
			PairsTotal:    coverageIntData(r.Data, "pairs_total"),
			PairsMatched:  coverageIntData(r.Data, "pairs_matched"),
			PairsClean:    coverageIntData(r.Data, "pairs_clean"),
			PairsExecuted: coverageIntData(r.Data, "pairs_executed"),
			PairsFailed:   coverageIntData(r.Data, "pairs_failed"),
			Complete:      coverageBoolData(r.Data, "complete"),
			Reason:        stringField(r.Data, "reason"),
		}
		// 覆盖完整必须同时满足：非空模板集、配对执行完、无失败配对。
		// 即便上游误传 complete=true，只要账本自相矛盾也降为不完整。
		if !c.Complete || len(c.TemplateIDs) == 0 || c.PairsTotal <= 0 ||
			c.PairsExecuted != c.PairsTotal || c.PairsFailed != 0 {
			c.Complete = false
		}
		out = append(out, c)
	}
	return out
}

// IngestVulnCoverageFromResults 把本轮漏洞扫描的覆盖回执落库。
// 控制面直跑在 flushResults 最后一批调用；远程 worker 在 PostResults 调。
func IngestVulnCoverageFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	rows := vulnCoverageFromResults(task, results)
	if len(rows) == 0 {
		return 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据库未就绪")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store := r.Vulns()
	n := 0
	var firstErr error
	for _, c := range rows {
		if err := store.UpsertCoverage(ctx, c); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		n++
	}
	return n, firstErr
}

// ListVulnCoverage 查询覆盖账本，供漏洞页/接口解释“本轮扫了哪些目标模板、
// 哪些没覆盖完整”。
func ListVulnCoverage(ctx context.Context, projectID int64, taskID string, limit int) ([]*models.VulnScanCoverage, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	return r.Vulns().ListCoverage(ctx, projectID, taskID, limit)
}

// FinalizeVulnCoverageForTask 只在任务状态确实为 completed 后执行自动关闭：
// 对每个目标，只有覆盖账本 complete=true 且包含旧漏洞的模板、并且本轮结果
// 没有再次命中，才把旧 new/confirmed 工单转 fixed，并写入 auto=true 的复核记录。
// 失败/超时/中断任务、未执行模板、ignored/false_positive 工单都不会被关闭。
func FinalizeVulnCoverageForTask(ctx context.Context, taskID string) (int, error) {
	if strings.TrimSpace(taskID) == "" {
		return 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, nil
	}
	task, err := r.Tasks().GetByID(ctx, taskID)
	if err != nil || task == nil {
		return 0, err
	}
	if task.Status != models.TaskStatusCompleted {
		return 0, nil
	}
	workspaceID := task.WorkspaceID.Hex()
	fixes, err := r.Vulns().AutoFixUnreproduced(ctx, workspaceID, taskID)
	if err != nil {
		return 0, err
	}
	store := r.Vulns()
	fixed := 0
	var firstErr error
	for _, f := range fixes {
		note := fmt.Sprintf("复测未复现：漏洞模板 %s 在 %s 上已完整执行且本轮无命中（任务 %s），自动关闭为已修复",
			f.TemplateID, f.Target, taskID)
		review := &models.VulnReview{
			VulnID:      f.ID,
			WorkspaceID: f.WorkspaceID,
			FromStatus:  f.OldStatus,
			ToStatus:    models.VulnStatusFixed,
			Reviewer:    "system",
			Note:        note,
			Auto:        true,
		}
		if err := store.AddReviewWithCount(ctx, review, models.VulnStatusFixed, f.ReviewCount+1); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		fixed++
	}
	return fixed, firstErr
}
