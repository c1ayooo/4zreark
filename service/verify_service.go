package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// VerifyService 把一个站点的全部入口探一遍，按「任一入口可达即算活着」聚合后写回。
//
// 判定口径（对齐 v2 §8）：
//   - 收到任意 HTTP 响应（403/404/500 也算）→ reachable
//   - 全部入口都连不上 → 失败计数 +1，累计到阈值才进 lost
//   - FakeIP / 公网域名解析到私网 → inconclusive，只落流水，不计失败
type VerifyService struct {
	fp   *FingerprintService
	icon *IconService
}

func NewVerifyService() *VerifyService {
	return &VerifyService{fp: NewFingerprintService(), icon: NewIconService()}
}

// EndpointProbe 是单个入口的探测结果。
type EndpointProbe struct {
	Scheme     string `json:"scheme"`
	Port       int    `json:"port"`
	Outcome    string `json:"outcome"`
	ReasonCode string `json:"reason_code"`
	StatusCode int    `json:"status_code"`
	Addr       string `json:"addr"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	Detail     string `json:"detail"`
	// 关系层观测值：证书指纹与跳转后的最终 URL（非 HTTPS / 无跳转时为空）。
	CertSHA256 string `json:"cert_sha256,omitempty"`
	FinalURL   string `json:"final_url,omitempty"`
}

// SiteProbeReport 是一个站点的聚合结果。
type SiteProbeReport struct {
	SiteID     int64  `json:"site_id"`
	Host       string `json:"host"`
	Verdict    string `json:"verdict"` // reachable / unreachable / inconclusive
	ReasonCode string `json:"reason_code"`
	StatusCode int    `json:"status_code"`
	// AliveLevel 存活分级（business/auth_blocked/app_error/not_found/app_not_ready/
	// unreachable/unknown）与可读说明，由 GradeLiveness 按本次探测结果计算。
	AliveLevel string          `json:"alive_level,omitempty"`
	AliveHint  string          `json:"alive_hint,omitempty"`
	Endpoints  []EndpointProbe `json:"endpoints"`
	// 本次探测命中的指纹（规则名与技术栈）
	Tech         []string `json:"tech,omitempty"`
	MatchedRules []string `json:"matched_rules,omitempty"`
	IconSHA256   string   `json:"icon_sha256,omitempty"`
	IconMMH3     int64    `json:"icon_mmh3,omitempty"`
}

func (s *VerifyService) stores() (*repo.AssetRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return repo.NewAssetRepo(), nil
}

// ProbeSite 探测一个站点的全部入口并写回状态。
func (s *VerifyService) ProbeSite(ctx context.Context, siteID int64) (*SiteProbeReport, error) {
	assets, err := s.stores()
	if err != nil {
		return nil, err
	}
	host, err := assets.SiteHost(ctx, siteID)
	if err != nil {
		return nil, err
	}
	endpoints, err := assets.AssetEndpoints(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if len(endpoints) == 0 {
		// 没有入口记录的站点（历史数据缺）不能当成失联
		if err := assets.RecordInconclusive(ctx, siteID, "no_endpoint"); err != nil {
			return nil, err
		}
		return &SiteProbeReport{SiteID: siteID, Host: host, Verdict: "inconclusive",
			ReasonCode: "no_endpoint", Endpoints: []EndpointProbe{}}, nil
	}

	report := &SiteProbeReport{SiteID: siteID, Host: host, Endpoints: make([]EndpointProbe, 0, len(endpoints))}
	worstReason := ""
	var snapshot *ProbeResult
	var hitScheme string
	var hitPort int
	httpEndpoints := 0
	for _, ep := range endpoints {
		// 端口扫描会写入 ssh/redis 等非 HTTP 入口；可达性探测只处理 http/https。
		if ep.Scheme != "http" && ep.Scheme != "https" {
			report.Endpoints = append(report.Endpoints, EndpointProbe{
				Scheme: ep.Scheme, Port: ep.Port, Outcome: "skipped", ReasonCode: "non_http",
			})
			continue
		}
		httpEndpoints++
		res := ProbeEndpoint(ctx, report.Host, ep.Port, ep.Scheme)
		report.Endpoints = append(report.Endpoints, EndpointProbe{
			Scheme: ep.Scheme, Port: ep.Port, Outcome: string(res.Outcome),
			ReasonCode: res.ReasonCode, StatusCode: res.StatusCode, Addr: res.Addr,
			ElapsedMS: res.ElapsedMS, Detail: res.Detail,
			CertSHA256: res.CertSHA256, FinalURL: res.FinalURL,
		})
		if res.Reachable() {
			report.Verdict = "reachable"
			report.StatusCode = res.StatusCode
			report.ReasonCode = res.ReasonCode
			r := res
			snapshot = &r
			hitScheme, hitPort = ep.Scheme, ep.Port
			break
		}
		if res.Inconclusive() {
			// 先记下不确定，继续探其他入口：只要有一个通了就算活
			report.Verdict = "inconclusive"
			report.ReasonCode = res.ReasonCode
			continue
		}
		worstReason = res.ReasonCode
	}

	if httpEndpoints == 0 {
		// 只有非 HTTP 入口时不能按“失联”处理：探测口径覆盖不到这些协议。
		report.Verdict = "inconclusive"
		report.ReasonCode = "non_http_only"
	}

	// 存活分级：与失联判定解耦。可达时用本次响应快照；不可达时用失败原因
	// （http_error/tls_fail/http_timeout 说明 TCP 已通但 HTTP 未就绪）。
	var grade LivenessGrade
	if snapshot != nil && report.Verdict == "reachable" {
		grade = GradeLiveness(*snapshot)
	} else if report.Verdict == "inconclusive" {
		grade = LivenessGrade{Level: LivenessLevelUnknown, Label: "环境噪声或入口不足，无法判定", Rank: 0}
	} else {
		grade = GradeLiveness(ProbeResult{Outcome: ProbeConnFail, ReasonCode: worstReason})
	}
	report.AliveLevel = grade.Level
	report.AliveHint = grade.Label
	if err := assets.UpdateSiteAliveLevel(ctx, siteID, grade.Level); err != nil {
		log.Printf("[Verify] 站点 %d 存活分级写入失败: %v", siteID, err)
	}

	// G5：事件需要探测前后的状态/属性 diff。
	before, beforeErr := assets.SiteSnapshot(ctx, siteID)
	if beforeErr != nil {
		log.Printf("[Verify] 站点 %d 读取旧快照失败: %v", siteID, beforeErr)
		before = nil
	}

	switch report.Verdict {
	case "reachable":
		if err := assets.VerifySite(ctx, siteID, true, report.StatusCode, report.ReasonCode); err != nil {
			return report, err
		}
		// 关系层观测值：证书指纹 + 跳转后的最终 host（同站不记）。
		if snapshot != nil {
			_ = assets.UpdateSiteObservations(ctx, siteID, snapshot.CertSHA256,
				redirectHost(host, snapshot.FinalURL))
			// 备案号：从探测正文提取，是资产归属最强的外部证据之一。
			// 空值不覆盖（repo 侧保证），多号逗号分隔。
			if len(snapshot.ICP) > 0 {
				if ierr := assets.UpdateSiteICP(ctx, siteID, strings.Join(snapshot.ICP, ", ")); ierr != nil {
					log.Printf("[Verify] 站点 %d 备案号写入失败: %v", siteID, ierr)
				}
			}
		}
		// 图标先抓：条件树里的 icon_hash 叶子要用它，技术栈聚类也靠它。
		// 抓不到不影响探测结论，只记日志。
		var icon *IconResult
		if snapshot != nil && s.icon != nil {
			baseURL := fmt.Sprintf("%s://%s", hitScheme, net.JoinHostPort(host, strconv.Itoa(hitPort)))
			icon = FetchIcon(ctx, baseURL, snapshot.Body)
			if icon != nil {
				if ierr := s.icon.Save(ctx, siteID, icon); ierr != nil {
					log.Printf("[Verify] 站点 %d 图标入库失败: %v", siteID, ierr)
				} else {
					report.IconSHA256 = icon.SHA256
					report.IconMMH3 = icon.MMH3
				}
			}
		}

		// 顺手跑指纹：命中写 fingerprint_hits，技术栈写回 sites.tech。
		// 指纹失败不影响探测结论，只记日志。
		if snapshot != nil && s.fp != nil {
			snap := ResponseSnapshot{
				StatusCode: snapshot.StatusCode,
				Title:      snapshot.Title,
				Server:     snapshot.Server,
				Headers:    snapshot.Headers,
				Body:       snapshot.Body,
			}
			if icon != nil {
				snap.IconSHA256 = icon.SHA256
				snap.IconMMH3 = icon.MMH3
			}
			ids, tech, ferr := s.fp.ApplyToSite(ctx, siteID, snap, nil)
			if ferr != nil {
				log.Printf("[Verify] 站点 %d 指纹匹配失败: %v", siteID, ferr)
			} else {
				report.Tech = tech
				report.MatchedRules = ids
			}
		}

		// 事件：失联后重新可达 -> reappear；标题/状态码/技术栈/图标变化 -> attribute_change。
		if before != nil {
			if before.State == "lost" || before.State == "archived" {
				if err := assets.InsertEvent(ctx, before.ProjectID, siteID, nil, "reappear", "失联资产重新出现",
					map[string]any{"state": before.State}, map[string]any{"state": "reachable"}); err != nil {
					log.Printf("[Verify] 站点 %d 写入 reappear 事件失败: %v", siteID, err)
				} else {
					// 恢复通知（info）：IM 侧与 down 的 critical 通知成对。
					go NotifySiteReappear(ctx, siteID, before.State)
				}
			}
			afterTitle := before.Title
			if snapshot != nil && snapshot.Title != "" {
				afterTitle = snapshot.Title
			}
			techChanged := len(report.Tech) > 0 && !sameStringSet(before.Tech, report.Tech)
			iconChanged := report.IconSHA256 != "" && report.IconSHA256 != before.IconSHA256
			if afterTitle != before.Title || report.StatusCode != before.HTTPStatus || techChanged || iconChanged {
				if err := assets.InsertEvent(ctx, before.ProjectID, siteID, nil, "attribute_change", "资产属性发生变化",
					map[string]any{"title": before.Title, "http_status": before.HTTPStatus, "technology": before.Tech, "icon_sha256": before.IconSHA256},
					map[string]any{"title": afterTitle, "http_status": report.StatusCode, "technology": report.Tech, "icon_sha256": report.IconSHA256}); err != nil {
					log.Printf("[Verify] 站点 %d 写入 attribute_change 事件失败: %v", siteID, err)
				}
			}
		}
		// 指纹命中 -> 自动 nuclei 最小验证（默认关闭；服务内部再判一次配置）。
		// 这是旁路：入队失败不影响探活结论。
		if len(report.Tech) > 0 && hitScheme != "" {
			pid := int64(0)
			if before != nil {
				pid = before.ProjectID
			} else if p, perr := assets.SiteProjectID(ctx, siteID); perr == nil {
				pid = p
			}
			if pid > 0 {
				target := fmt.Sprintf("%s://%s", hitScheme, net.JoinHostPort(host, strconv.Itoa(hitPort)))
				for i, tech := range report.Tech {
					if i >= 8 {
						break
					}
					GetVulnVerifyService().Enqueue(strconv.FormatInt(pid, 10), target, tech)
				}
			}
		}
	case "inconclusive":
		if err := assets.RecordInconclusive(ctx, siteID, report.ReasonCode); err != nil {
			return report, err
		}
	default:
		report.Verdict = "unreachable"
		if worstReason == "" {
			worstReason = "all_endpoints_failed"
		}
		report.ReasonCode = worstReason
		if err := assets.VerifySite(ctx, siteID, false, 0, worstReason); err != nil {
			return report, err
		}
	}
	return report, nil
}

// ProbeHostPort 在站点还没归并出来时直接探一个 host:port（计划展开回落的那条目标）。
func (s *VerifyService) ProbeHostPort(ctx context.Context, host string, port int) ProbeResult {
	scheme := "https"
	if port == 80 || port == 8080 || port == 8000 || port == 8008 {
		scheme = "http"
	}
	return ProbeEndpoint(ctx, host, port, scheme)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, s := range a {
		counts[s]++
	}
	for _, s := range b {
		counts[s]--
		if counts[s] < 0 {
			return false
		}
	}
	return true
}

// redirectHost 从最终 URL 里取 host。跳回自身时返回空串：
// 关系层不需要「a.com -> a.com」这种没有信息量的边。
func redirectHost(original, finalURL string) string {
	u, err := url.Parse(finalURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == strings.ToLower(original) {
		return ""
	}
	return host
}
