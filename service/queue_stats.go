package service

// 队列页统计口径（GET /api/queue/stats）。
//
// 页面（frontend/src/api/queue.ts 的 QueueStats）一直按「pending / processing /
// completed / failed / deadletter / totalProcessed / averageProcessTime /
// workersActive / workersTotal」十个字段取数，而接口只给了其中几个，且全部来自
// task_jobs——扫描、哨兵、情报各作业迁到 River 之后那张表就不再有写入。结果队列页
// 的「已完成 / 失败」恒为 0，成功率是用 0 算出来的 100%，Worker 一栏恒为「0 / 0」。
//
// 这里以 river_job 为准（task_jobs 只在仍有遗留作业时叠加），字段语义：
//   - pending：还没开跑的作业（等待领取 ＋ 延迟未到期 ＋ 待重试），scheduled 是
//     其中延迟未到期的明细；
//   - processing：执行中；
//   - completed / failed：成功终态 / 非成功终态（重试耗尽 ＋ 人工取消）；
//   - deadletter（与旧键 dead_letter 同值）：重试耗尽的作业，死信页签按它计数；
//   - totalProcessed：completed ＋ failed，成功率 ＝ 1 − failed / totalProcessed，
//     没有样本时页面应显示「-」而不是 100%；
//   - averageProcessTime：已完成作业最近一次尝试的平均耗时（毫秒），无样本为 0；
//   - workersActive / workersTotal：执行中的作业数 / 当前生效的并发预算总量。

import (
	"context"
	"errors"
	"math"

	"github.com/c1ayooo/4zreark/repo"
)

// queueStatsInput 是合并统计的三路输入，拆成结构体便于把纯逻辑拿出来单测。
type queueStatsInput struct {
	legacy map[string]int // task_jobs 的遗留计数（键同 TaskQueue.GetStats）
	river  *repo.RiverJobStats
	// workerSlots 是当前生效的并发预算总量（QueueCapacityManager 的预算快照）；
	// <= 0 表示未装配，页面按「0 / 0」如实显示。
	workerSlots int
}

// QueueStatsView 把队列页要的统计口径补齐，返回 /api/queue/stats 的响应体。
// legacy 是 service/queue 按 task_jobs 算出的旧计数；River 表还不存在时
// （队列从未初始化）只回旧计数，其余不伪造。
func QueueStatsView(ctx context.Context, legacy map[string]interface{}) (map[string]interface{}, error) {
	in := queueStatsInput{legacy: legacyInts(legacy)}
	if r := repo.Default(); r != nil && r.Pool() != nil {
		rs, err := r.RiverStats(ctx)
		switch {
		case err == nil:
			in.river = rs
		case errors.Is(err, repo.ErrRiverNotReady):
			// 队列从未初始化：只回遗留计数。
		default:
			return nil, err
		}
	}
	if m := DefaultQueueCapacityManager(); m != nil {
		if st := m.Status(); st != nil {
			in.workerSlots = st.Budget.Total
		}
	}
	return mergeQueueStats(in), nil
}

// legacyInts 取出旧计数里的整数项，缺键按 0；workers 原样透传，不参与合并。
func legacyInts(legacy map[string]interface{}) map[string]int {
	out := make(map[string]int, len(legacy))
	for k, v := range legacy {
		if n, ok := v.(int); ok {
			out[k] = n
		}
	}
	return out
}

// mergeQueueStats 是纯函数：旧计数 ＋ River 计数逐项相加，再派生比率与 Worker 位。
func mergeQueueStats(in queueStatsInput) map[string]interface{} {
	l := in.legacy
	var rs repo.RiverJobStats
	if in.river != nil {
		rs = *in.river
	}
	pending := l["pending"] + int(rs.Waiting())
	scheduled := l["scheduled"] + int(rs.Scheduled)
	processing := l["processing"] + int(rs.Running)
	completed := l["completed"] + int(rs.Completed)
	failed := l["failed"] + int(rs.Failed())
	deadletter := l["dead_letter"] + int(rs.Discarded)

	active := processing
	if in.workerSlots > 0 && active > in.workerSlots {
		active = in.workerSlots
	}
	avgMs := 0.0
	if rs.AvgRunMillis != nil {
		avgMs = math.Round(*rs.AvgRunMillis)
	}

	out := map[string]interface{}{
		"pending":            pending,
		"scheduled":          scheduled,
		"processing":         processing,
		"completed":          completed,
		"failed":             failed,
		"deadletter":         deadletter,
		"dead_letter":        deadletter,
		"river_discarded":    int(rs.Discarded),
		"totalProcessed":     completed + failed,
		"recentCompleted":    int(rs.RecentCompleted),
		"recentFailed":       int(rs.RecentFailed),
		"averageProcessTime": int64(avgMs),
		"workersActive":      active,
		"workersTotal":       in.workerSlots,
	}
	if w, ok := l["workers"]; ok {
		out["workers"] = w
	}
	return out
}
