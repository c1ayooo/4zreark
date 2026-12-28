// catchall.go 站点默认页去噪的导出入口：供 service/pipeline 在写库前复用
// 本包 stage 4 已有的同 IP 基线去噪（vhostdedup.go），并补上跨 IP 桶——
// (状态码, 长度桶, 标题, Server) 完全相同的站点在整批内聚到阈值以上时整组
// 打标（catch_all 疑似，只打标不剔除）。
//
// 判定红线与 vhostdedup.go 一致：宁可漏杀不可误杀。业务指纹特赦的站点
// （Business=true）不参与基线剔除也不参与任何打标；任何基线探针失败都
// 放弃该 IP 的去噪、候选照常放行。
package pipeline

import (
	"context"
	"net/http"
	"strings"

	"github.com/c1ayooo/4zreark/internal/recon/vhostdedup"
)

// SiteObservation 是一个待去噪站点的观测快照。字段是去噪判定的全部所需：
// Response 供基线同形与同 IP 聚类比较，Server 参与跨 IP 桶键，Business 由
// 调用方按业务指纹特赦预先判定。
type SiteObservation struct {
	URL      string // 仅用于结果可读，不参与判定
	Scheme   string // http / https；其余值不参与基线探测，只走聚类兜底
	IP       string // 源站 IP；空表示未知（如 CDN 侧未解出），跳过基线探测
	Port     int
	Response vhostdedup.Response
	Server   string // Web-Server 响应头，跨 IP 桶的第四要素
	Business bool   // 有业务指纹（infra 特赦）：不剔除不打标
}

// DenoiseStats 汇总一次去噪的动作量。
type DenoiseStats struct {
	Filtered       int // 基线同形剔除的站点数
	ClusterMarked  int // 同 IP 同形态聚类兜底打标的站点数
	CrossIPMarked  int // 跨 IP 桶新打标的站点数（不含同 IP 已打标的）
	BaselineFailed int // 基线探针失败、放弃去噪的 IP 数
}

// DenoiseSites 对一批站点观测做 catch-all 去噪，返回需剔除（drop）与需打标
// （mark，含同 IP 聚类与跨 IP 桶）的下标集合（以 sites 原始下标为键）。
// drop 与 mark 的并集就是「不入库 / 打标入库」的完整答案；两者都不在的
// 站点原样放行。client 为 nil 或 ctx 已取消时整体放行。
func DenoiseSites(ctx context.Context, client *http.Client, sites []SiteObservation) (drop, mark map[int]bool, stats DenoiseStats) {
	drop = map[int]bool{}
	mark = map[int]bool{}
	if client == nil || ctx.Err() != nil {
		return
	}

	// 业务特赦与无 IP 的站点不参与去噪，其余按 IP 走基线 + 同 IP 聚类。
	idxs := make([]int, 0, len(sites))
	alive := make([]aliveSite, 0, len(sites))
	for i, s := range sites {
		if s.Business || s.IP == "" {
			continue
		}
		idxs = append(idxs, i)
		alive = append(alive, aliveSite{
			target: httpTarget{host: hostOfURL(s.URL), ip: s.IP, port: s.Port, scheme: s.Scheme},
			url:    s.URL,
			resp:   s.Response,
		})
	}
	vdrop, vmark, vst := vhostFilter(ctx, client, alive)
	stats.BaselineFailed = vst.BaselineFailed
	for j, i := range idxs {
		if vdrop[j] {
			drop[i] = true
			stats.Filtered++
		}
		if vmark[j] {
			mark[i] = true
			stats.ClusterMarked++
		}
	}

	// 跨 IP 桶：对未剔除的站点（含无 IP 的）按形态键整批聚类。已在同 IP
	// 聚类打过标的不重复计数。
	markCrossIPClusters(sites, drop, mark, &stats)
	return
}

// markCrossIPClusters 跨 IP 桶：形态键 (status, length_bin, title, server)
// 完全相同的幸存站点数达到 vhostdedup.ClusterMinGroup 时整组打标。跨 IP 桶
// 是统计兜底——基线探针漏网、或源站分散在多个 IP 上发同一张默认页时，
// 同形量级本身就是 catch-all 的证据；只打标不剔除，交人工复核。
func markCrossIPClusters(sites []SiteObservation, drop, mark map[int]bool, stats *DenoiseStats) {
	groups := map[string][]int{}
	for i, s := range sites {
		if drop[i] || mark[i] || s.Business {
			continue
		}
		key := vhostdedup.FormKey(s.Response) + "|" + normalizeServer(s.Server)
		groups[key] = append(groups[key], i)
	}
	for _, idxs := range groups {
		if len(idxs) < vhostdedup.ClusterMinGroup {
			continue
		}
		for _, i := range idxs {
			mark[i] = true
		}
		stats.CrossIPMarked += len(idxs)
	}
}

// normalizeServer 跨 IP 桶键里的 Server 归一化：小写 + 去空白。同一台网关
// 的 Server 头大小写/空白抖动不参与比较。
func normalizeServer(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// hostOfURL 从观测 URL 里拆 host（仅用于 aliveSite.target 的可读字段）。
func hostOfURL(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}
