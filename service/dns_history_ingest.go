package service

import (
	"context"
	"log"
	"time"

	reconsub "github.com/c1ayooo/4zreark/internal/recon/subdomain"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 历史解析记录入库（dns_history 表）。
//
// 两个写入口共用 IngestDNSHistory：
//   - master 本地执行（每日被动发现 / all-in-one 角色跑任务）直接调用；
//   - worker 跑任务时执行器把记录随子域结果落进 scan_results.data.dns_history
//     上传，节点网关回放时经 IngestDNSHistoryFromResults 落库——worker 不连库，
//     数据只能搭结果上传这条路（凭据与拓扑约束见 AGENTS §4.2）。
//
// 写入幂等：同 (项目, 主机, IP, 源) 合并首见/末见窗口，重复回放无副作用。

// dnsHistoryKey 子域结果行里历史记录数组的键名。
const dnsHistoryKey = "dns_history"

// dnsHistoryIngestChunk 单批 upsert 的记录数（批内走一个事务化 pgx.Batch）。
const dnsHistoryIngestChunk = 500

// IngestDNSHistory 把一批历史解析记录写入项目。无库环境（纯 worker）
// 静默跳过，返回 0。
func IngestDNSHistory(ctx context.Context, projectID int64, recs []repo.DNSHistoryInput) (int, error) {
	if repo.Default() == nil || projectID <= 0 || len(recs) == 0 {
		return 0, nil
	}
	total := 0
	for start := 0; start < len(recs); start += dnsHistoryIngestChunk {
		end := start + dnsHistoryIngestChunk
		if end > len(recs) {
			end = len(recs)
		}
		n, err := repo.NewAssetRepo().UpsertDNSHistory(ctx, projectID, recs[start:end])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// IngestDNSHistoryFromResults 从 worker 上传的扫描结果里回放历史记录：
// 扫描结果行的 data.dns_history 数组（执行器随子域结果一并落 scan_results）。
// 逐行独立处理，单行解析失败只记日志。
func IngestDNSHistoryFromResults(task *models.Task, results []*models.ScanResult) (int, error) {
	if task == nil || repo.Default() == nil || len(results) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	total := 0
	var firstErr error
	for _, r := range results {
		if r == nil || len(r.Data) == 0 {
			continue
		}
		recs := dnsHistoryInputsFromData(r.Data)
		if len(recs) == 0 {
			continue
		}
		n, err := IngestDNSHistory(ctx, task.ProjectID, recs)
		total += n
		if err != nil {
			log.Printf("[DNSHistory] 回放失败（task=%s）: %v", task.ID.Hex(), err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return total, firstErr
}

// nonZeroTime 零值时间 → nil（源未提供）。
func nonZeroTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// dnsHistoryData 把流水线带来的历史记录转成 scan_results.data 里的非结构化
// 数组（时间用 RFC3339，源未提供时省略——零值时间落库会被当成 0001 年）。
func dnsHistoryData(recs []reconsub.HistoryRecord) []map[string]any {
	if len(recs) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(recs))
	for _, h := range recs {
		m := map[string]any{"host": h.Host, "ip": h.IP, "source": h.Source}
		if v := h.FirstSeen; !v.IsZero() {
			m["first_seen"] = v.UTC().Format(time.RFC3339)
		}
		if v := h.LastSeen; !v.IsZero() {
			m["last_seen"] = v.UTC().Format(time.RFC3339)
		}
		out = append(out, m)
	}
	return out
}

// dnsHistoryInputsFromData 从 scan_results.data 取出历史记录输入。
// 同一份结果有两种形态：进程内刚构造的 []map[string]any（all-in-one 角色
// 直接回放）与 JSON 往返后的 []any（worker 上传 / 读库）。
func dnsHistoryInputsFromData(data map[string]any) []repo.DNSHistoryInput {
	var recs []repo.DNSHistoryInput
	appendItem := func(it any) {
		m, ok := it.(map[string]any)
		if !ok {
			return
		}
		if in, ok := repo.DNSHistoryInputFromMap(m); ok {
			recs = append(recs, in)
		}
	}
	switch items := data[dnsHistoryKey].(type) {
	case []any:
		for _, it := range items {
			appendItem(it)
		}
	case []map[string]any:
		for _, it := range items {
			appendItem(it)
		}
	}
	return recs
}
