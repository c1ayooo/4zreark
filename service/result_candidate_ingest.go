package service

import (
	"context"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// JS 残留环境域名的回流闭环：
//   JS 文本 → wih.ExtractEnvHosts → JSEndpoints.EnvHosts → WihResult.EnvHosts
//          → scan_results(source=js_env_host)
//          → 本文件把其中的 host 写入 asset_candidates(source=js_env_host, pending)
//          → 人工在候选页确认 → 建 domain 种子 + 直接入资产（未验证站点）
//          → 后续巡航补 HTTP 探测 + 关系图谱 env_sibling 建边（测试域名 ↔ 正式域名）。
//
// 维持原来的安全边界：只登记候选，不自动探测、不自动建种子。

const jsEnvHostResultSource = "js_env_host"

const (
	// jsAuthHintResultSource C 端→B 端权限线索结果行的 source。
	jsAuthHintResultSource = "js_auth_hint"
	// jsBEndCandidateSource 由 JS 权限痕迹推导出的 B 端子域候选的 source。
	jsBEndCandidateSource = "js_b_end"
)

// jsEnvHostConfidence 是 JS 残留环境域名进候选池的置信度（来自真实前端产物，
// 高于测绘引擎的泛命中，但仍需人工确认后才进入扫描范围）。
const jsEnvHostConfidence = 70

// jsBEndCandidateConfidence 是由 JS 权限/管理端痕迹推导的同根 B 端子域候选置信度：
// 比环境域名更弱（只是按根域拼 admin/manage 等前缀的候选，尚未验证存在），
// 必须由人工在候选页确认后才进入扫描范围。
const jsBEndCandidateConfidence = 60

// normalizeCandidateHost 把 origin/URL/host 归一化成裸主机名：
// 去 scheme、去端口、小写、去尾点；丢弃 localhost 与 IP 字面量。
func normalizeCandidateHost(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" {
		return ""
	}
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// envHostCandidatesFromResults 从结果批中收集 js_env_host 候选（纯函数，便于单测）。
// 按值去重，保留首次出现顺序。
func envHostCandidatesFromResults(results []*models.ScanResult) []repo.AssetCandidate {
	if len(results) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]repo.AssetCandidate, 0, len(results))
	for _, r := range results {
		if r == nil || r.Source != jsEnvHostResultSource || len(r.Data) == 0 {
			continue
		}
		var host string
		for _, key := range []string{"host", "origin", "url"} {
			if v := stringDataValue(r.Data[key]); v != "" {
				if host = normalizeCandidateHost(v); host != "" {
					break
				}
			}
		}
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, repo.AssetCandidate{
			Kind:       "domain",
			Value:      host,
			Source:     jsEnvHostResultSource,
			Confidence: jsEnvHostConfidence,
		})
	}
	return out
}

// authHintAdminHostCandidatesFromResults 从 js_auth_hint 结果行挑出 admin_host 线索
// 转成 domain 候选（纯函数，便于单测）。只收 hint_kind=admin_host 的行；
// role_field/admin_path 只是结果页线索，不进候选池也不自动探测。
func authHintAdminHostCandidatesFromResults(results []*models.ScanResult) []repo.AssetCandidate {
	if len(results) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]repo.AssetCandidate, 0, len(results))
	for _, r := range results {
		if r == nil || r.Source != jsAuthHintResultSource || len(r.Data) == 0 {
			continue
		}
		kind := stringDataValue(r.Data["hint_kind"])
		if kind == "" {
			kind = stringDataValue(r.Data["kind"])
		}
		if kind != "admin_host" {
			continue
		}
		var host string
		for _, key := range []string{"hint_value", "value", "host", "origin"} {
			if v := stringDataValue(r.Data[key]); v != "" {
				if host = normalizeCandidateHost(v); host != "" {
					break
				}
			}
		}
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, repo.AssetCandidate{
			Kind:       "domain",
			Value:      host,
			Source:     jsBEndCandidateSource,
			Confidence: jsBEndCandidateConfidence,
		})
	}
	return out
}

// ingestPendingDomainCandidates 把已归一化的 domain 候选写入候选池（pending）。
// 已是站点或已有种子的主机跳过，避免候选页出现噪音；重复调用幂等（UNIQUE 去重）。
func ingestPendingDomainCandidates(task *models.Task, cands []repo.AssetCandidate, logTag string) (int, error) {
	if task == nil || task.ProjectID <= 0 || len(cands) == 0 {
		return 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	known := make(map[string]struct{})
	if seeds, err := r.Seeds().ListSeeds(ctx, task.ProjectID); err == nil {
		for _, s := range seeds {
			if s == nil || s.Kind != "domain" {
				continue
			}
			if h := normalizeCandidateHost(s.Value); h != "" {
				known[h] = struct{}{}
			}
		}
	} else {
		log.Printf("[%s] 读取项目种子失败（继续按候选入库）project=%d: %v", logTag, task.ProjectID, err)
	}
	pending := make([]repo.AssetCandidate, 0, len(cands))
	for _, c := range cands {
		if _, ok := known[c.Value]; ok {
			continue
		}
		if _, err := repo.NewAssetRepo().SiteIDByHost(ctx, task.ProjectID, c.Value); err == nil {
			continue // 已是站点：关系图谱自动建边，无需候选
		}
		pending = append(pending, c)
	}
	if len(pending) == 0 {
		return 0, nil
	}
	inserted, err := r.AssetCandidates().UpsertCandidates(ctx, task.ProjectID, pending)
	if err != nil {
		return int(inserted), err
	}
	if inserted > 0 {
		log.Printf("[%s] 候选池新增 task=%s project=%d 新增=%d（待人工确认）", logTag, task.ID.Hex(), task.ProjectID, inserted)
	}
	return int(inserted), nil
}

// IngestEnvHostCandidatesFromResults 把结果流里的 JS 环境域名写入候选池（pending）。
// 与 IngestSiteVerdictsFromResults 同口径：控制面直跑由 flushResults 即时写库，
// 远程节点经 master 的 PostResults 回流。
func IngestEnvHostCandidatesFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	cands := envHostCandidatesFromResults(results)
	if len(cands) == 0 {
		return 0, nil
	}
	return ingestPendingDomainCandidates(task, cands, jsEnvHostResultSource)
}

// IngestAuthHintCandidatesFromResults 把 JS 权限痕迹推导出的同根 B 端子域候选
// 写入候选池（pending，人工确认后才建种子/入资产）。不自动探测、不自动授权。
func IngestAuthHintCandidatesFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	cands := authHintAdminHostCandidatesFromResults(results)
	if len(cands) == 0 {
		return 0, nil
	}
	return ingestPendingDomainCandidates(task, cands, jsBEndCandidateSource)
}
