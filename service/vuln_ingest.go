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

// IngestVulnerabilitiesFromResults 把流水线扫描产生的漏洞命中
// （scan_results 里 type=vuln 的条目）同步进 vulnerabilities 复核队列——
// 漏洞页读的是后者，缺了这道流转用户在前端看不到任何扫描发现的漏洞。
//
// 复测语义：
//   - 新建：新模板/新目标创建 new 工单；
//   - 已 new/confirmed：刷新证据/严重度/最后验证时间，不改人工状态；
//   - 已 fixed 且再次命中：写一条 auto 复核记录并重新打开为 confirmed；
//   - ignored / false_positive：尊重人工结论，不自动改状态也不覆盖证据。
//
// 只有后面带完整覆盖回执的复测（FinalizeVulnCoverageForTask）才允许自动关闭。
func IngestVulnerabilitiesFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	if task == nil {
		return 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据库未就绪")
	}
	store := r.Vulns()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ws := task.WorkspaceID.Hex()
	svc := NewVulnService()
	ingested := 0
	var firstErr error

	for _, res := range results {
		if res == nil || res.Type != models.ResultTypeVuln {
			continue
		}
		name, _ := res.Data["name"].(string)
		target, _ := res.Data["target"].(string)
		if strings.TrimSpace(name) == "" || strings.TrimSpace(target) == "" {
			continue
		}
		sevStr, _ := res.Data["severity"].(string)
		vuln := &models.Vulnerability{
			WorkspaceID: task.WorkspaceID,
			TaskID:      task.ID,
			Name:        name,
			Description: stringField(res.Data, "description"),
			Severity:    models.VulnSeverity(strings.ToLower(sevStr)),
			TemplateID:  stringField(res.Data, "vuln_id"),
			Target:      target,
			Evidence:    stringField(res.Data, "evidence"),
			Request:     stringField(res.Data, "request"),
			Response:    stringField(res.Data, "response"),
			Solution:    stringField(res.Data, "remediation"),
			Scanner:     res.Source,
			References:  stringSliceField(res.Data, "reference"),
		}
		if v, ok := res.Data["vuln_type"].(string); ok && strings.TrimSpace(v) != "" {
			vuln.Type = strings.TrimSpace(v)
		} else if strings.Contains(res.Source, "js") {
			vuln.Type = "js_secret"
		} else if strings.Contains(strings.ToLower(res.Source), "neutron") {
			vuln.Type = "neutron"
		} else {
			vuln.Type = "nuclei"
		}
		if strings.TrimSpace(vuln.TemplateID) == "" {
			continue
		}

		existing, getErr := store.GetByTemplateTarget(ctx, ws, vuln.TemplateID, vuln.Target)
		if getErr == nil && existing != nil {
			updated, uerr := reimportExistingVulnerability(ctx, store, existing, vuln, task)
			if uerr != nil {
				if firstErr == nil {
					firstErr = uerr
				}
				continue
			}
			if updated {
				ingested++
			}
			continue
		}
		if getErr != nil && !errors.Is(getErr, repo.ErrNotFound) {
			if firstErr == nil {
				firstErr = getErr
			}
			continue
		}

		if err := svc.CreateVulnerability(vuln); err != nil {
			if strings.Contains(err.Error(), "已存在") {
				// 并发重复：重新查旧工单走更新/复现流程。
				if existing, gerr := store.GetByTemplateTarget(ctx, ws, vuln.TemplateID, vuln.Target); gerr == nil && existing != nil {
					if updated, uerr := reimportExistingVulnerability(ctx, store, existing, vuln, task); uerr != nil {
						if firstErr == nil {
							firstErr = uerr
						}
					} else if updated {
						ingested++
					}
				}
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ingested++
	}
	return ingested, firstErr
}

// reimportExistingVulnerability 处理已存在工单的复测更新。返回 false 表示
// 人工终态（ignored/false_positive）被保留、忽略本次观测。
func reimportExistingVulnerability(ctx context.Context, store repo.VulnRepo, existing, incoming *models.Vulnerability, task *models.Task) (bool, error) {
	if existing == nil || incoming == nil {
		return false, nil
	}
	now := time.Now().UTC()
	if existing.Status == models.VulnStatusIgnored || existing.Status == models.VulnStatusFalse {
		return false, nil
	}
	if existing.Status == models.VulnStatusFixed {
		note := fmt.Sprintf("复测再次命中：漏洞模板 %s 在 %s 上重新命中（任务 %s），自动重新打开为已确认",
			incoming.TemplateID, incoming.Target, task.ID.Hex())
		review := &models.VulnReview{
			VulnID:      existing.ID.Hex(),
			WorkspaceID: existing.WorkspaceID.Hex(),
			FromStatus:  models.VulnStatusFixed,
			ToStatus:    models.VulnStatusConfirmed,
			Reviewer:    "system",
			Note:        note,
			Auto:        true,
		}
		if err := store.AddReviewWithCount(ctx, review, models.VulnStatusConfirmed, existing.ReviewCount+1); err != nil {
			return false, err
		}
	}
	fields := map[string]any{
		"last_verified_at": now,
		"evidence":         incoming.Evidence,
		"request":          incoming.Request,
		"response":         incoming.Response,
		"scanner":          incoming.Scanner,
	}
	if strings.TrimSpace(incoming.Name) != "" {
		fields["name"] = incoming.Name
	}
	if strings.TrimSpace(incoming.Description) != "" {
		fields["description"] = incoming.Description
	}
	if strings.TrimSpace(incoming.Solution) != "" {
		fields["solution"] = incoming.Solution
	}
	if strings.TrimSpace(string(incoming.Severity)) != "" {
		fields["severity"] = string(incoming.Severity)
	}
	if strings.TrimSpace(incoming.Type) != "" {
		fields["type"] = incoming.Type
	}
	if len(incoming.References) > 0 {
		fields["references"] = incoming.References
	}
	if err := store.UpdateFields(ctx, existing.ID.Hex(), fields); err != nil {
		return false, err
	}
	return true, nil
}

func stringField(data map[string]interface{}, key string) string {
	v, _ := data[key].(string)
	return strings.TrimSpace(v)
}

// stringSliceField 兼容本地直跑（[]string）与远程 HTTP JSON 回传（[]interface{}），
// 以及旧调用方传入的逗号分隔字符串。
func stringSliceField(data map[string]interface{}, key string) []string {
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	switch v := raw.(type) {
	case []string:
		for _, s := range v {
			add(s)
		}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	case string:
		for _, s := range strings.Split(v, ",") {
			add(s)
		}
	}
	return out
}
