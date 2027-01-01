package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 队列页统计合并的纯逻辑自测（service/queue_stats.go）。压三条线：
//   - 现役作业在 River：等待 / 处理中 / 已完成 / 失败以 river_job 为准，
//     遗留的 task_jobs 计数只是叠加；页面此前恒为 0 的几个字段由此有值；
//   - 成功率的分母是 totalProcessed＝completed＋failed，没有样本时不该被
//     算成 100%——这里只保证 totalProcessed 如实为 0，页面据此显示「-」；
//   - Worker 位：活跃＝执行中（不超过生效的并发预算），未装配时 0 / 0。
func TestMergeQueueStatsRiverIsSourceOfTruth(t *testing.T) {
	avg := 1234.6
	got := mergeQueueStats(queueStatsInput{
		legacy: map[string]int{
			"pending": 0, "scheduled": 0, "processing": 0, "completed": 0,
			"failed": 0, "dead_letter": 0, "workers": 2,
		},
		river: &repo.RiverJobStats{
			Available: 2, Scheduled: 3, Retryable: 1, Running: 4,
			Completed: 40, Discarded: 5, Cancelled: 1,
			RecentCompleted: 12, RecentFailed: 3, AvgRunMillis: &avg,
		},
		workerSlots: 29,
	})
	want := map[string]int{
		// 等待＝等待领取 2 ＋ 延迟未到期 3 ＋ 待重试 1
		"pending": 6, "scheduled": 3, "processing": 4,
		"completed": 40,
		// 失败＝重试耗尽 5 ＋ 人工取消 1
		"failed":          6,
		"deadletter":      5,
		"dead_letter":     5,
		"river_discarded": 5,
		"totalProcessed":  46,
		"recentCompleted": 12,
		"recentFailed":    3,
		"workersActive":   4,
		"workersTotal":    29,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %v, want %d", k, got[k], w)
		}
	}
	if got["averageProcessTime"] != int64(1235) {
		t.Errorf("averageProcessTime = %v, want 1235（毫秒，四舍五入）", got["averageProcessTime"])
	}
	// 旧键 workers 原样透传。
	if got["workers"] != 2 {
		t.Errorf("workers = %v, want 2", got["workers"])
	}
}

func TestMergeQueueStatsLegacySumClampAndEmpty(t *testing.T) {
	avg := 10.0
	// 遗留作业与 River 逐项相加；执行中超过并发预算时活跃位钳到预算。
	got := mergeQueueStats(queueStatsInput{
		legacy:      map[string]int{"pending": 1, "scheduled": 1, "processing": 2, "completed": 3, "failed": 1, "dead_letter": 1},
		river:       &repo.RiverJobStats{Available: 1, Running: 5, Completed: 1, AvgRunMillis: &avg},
		workerSlots: 4,
	})
	for k, w := range map[string]int{
		"pending": 2, "scheduled": 1, "processing": 7, "completed": 4, "failed": 1,
		"deadletter": 1, "totalProcessed": 5, "workersActive": 4,
	} {
		if got[k] != w {
			t.Errorf("%s = %v, want %d", k, got[k], w)
		}
	}

	// River 未就绪、预算未装配：只回遗留计数，Worker 位 0 / 0，平均耗时无样本为 0。
	got = mergeQueueStats(queueStatsInput{
		legacy: map[string]int{"pending": 1, "processing": 0, "completed": 0, "failed": 0, "dead_letter": 0},
	})
	for k, w := range map[string]int{
		"pending": 1, "processing": 0, "completed": 0, "failed": 0,
		"totalProcessed": 0, "workersActive": 0, "workersTotal": 0,
	} {
		if got[k] != w {
			t.Errorf("空场景 %s = %v, want %d", k, got[k], w)
		}
	}
	if got["averageProcessTime"] != int64(0) {
		t.Errorf("空场景 averageProcessTime = %v, want 0", got["averageProcessTime"])
	}
}

// legacyInts 只收整数项：接口层传进来的 map[string]interface{} 里混有非整数时不能 panic。
func TestLegacyIntsKeepsOnlyInts(t *testing.T) {
	got := legacyInts(map[string]interface{}{"pending": 3, "workers": 2, "note": "x", "nilv": nil})
	if len(got) != 2 || got["pending"] != 3 || got["workers"] != 2 {
		t.Fatalf("legacyInts = %v", got)
	}
}
