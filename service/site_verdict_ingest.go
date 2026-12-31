package service

import (
	"context"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// siteVerdictDataKeys 是落到 sites.soft404_verdict 的判定字段白名单。
var siteVerdictDataKeys = []string{"origin", "class", "status", "title", "content_type", "body_len", "reason", "scannable", "probes", "owner", "layer", "server"}

// IngestSiteVerdictsFromResults 把结果流中的站点抗扫形态判定落到 sites.soft404_verdict。
// 幂等：同一站点多次判定以后到的覆盖先到的（反映最新响应形态）。
// 用于控制面直跑执行器与远程节点结果回流（api.NodeGatewayHandler.PostResults）。
func IngestSiteVerdictsFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	if task == nil || task.ProjectID <= 0 || len(results) == 0 {
		return 0, nil
	}
	if repo.Default() == nil {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	assets := repo.NewAssetRepo()
	n := 0
	for _, r := range results {
		if r == nil || r.Type != models.ResultTypeSiteVerdict || len(r.Data) == 0 {
			continue
		}
		host := strings.TrimSpace(stringDataValue(r.Data["host"]))
		if host == "" {
			if origin := strings.TrimSpace(stringDataValue(r.Data["origin"])); origin != "" {
				if u, err := url.Parse(origin); err == nil {
					host = u.Hostname()
				}
			}
		}
		if host == "" {
			continue
		}
		verdict := make(map[string]any, len(siteVerdictDataKeys))
		for _, k := range siteVerdictDataKeys {
			if v, ok := r.Data[k]; ok {
				verdict[k] = v
			}
		}
		if len(verdict) == 0 {
			continue
		}
		if err := assets.SaveSiteSoft404Verdict(ctx, task.ProjectID, host, verdict); err != nil {
			log.Printf("[site_verdict] 站点抗扫判定入库失败 task=%s host=%s: %v", task.ID.Hex(), host, err)
			continue
		}
		n++
	}
	return n, nil
}

// stringDataValue 把结果 Data 里的字符串/数字宽松转成字符串（远程 JSON 回传数字为 float64）。
func stringDataValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return ""
	}
}
