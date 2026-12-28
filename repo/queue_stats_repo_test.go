package repo

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// RiverStats 带库验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过，风格照
// proxy_node_repo_test.go）：插一条已完成的 River 作业，已完成计数应加一、
// 平均耗时有样本。river_job 由 River 迁移建表，没起过队列的库里表不存在，
// 此时 RiverStats 报 ErrRiverNotReady——这是约定的语义，照实跳过。
func TestRiverStatsCountsCompletedJob(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	before, err := r.RiverStats(ctx)
	if err != nil {
		if errors.Is(err, ErrRiverNotReady) {
			t.Skip("跳过：river_job 表不存在（队列未初始化）")
		}
		t.Fatalf("RiverStats: %v", err)
	}

	queue := "verify-stats-" + time.Now().Format("01021504.000000000")
	t.Cleanup(func() {
		_, _ = r.pool.Exec(ctx, `DELETE FROM river_job WHERE queue = $1`, queue)
	})
	// 一次尝试 4 秒后完成。
	if _, err := r.pool.Exec(ctx, `
		INSERT INTO river_job (kind, queue, state, args, attempted_at, finalized_at)
		VALUES ('verify_stats', $1, 'completed', '{}'::jsonb,
		        now() - interval '4 seconds', now())`, queue); err != nil {
		t.Fatalf("插入 river_job 失败: %v", err)
	}

	after, err := r.RiverStats(ctx)
	if err != nil {
		t.Fatalf("RiverStats（插入后）: %v", err)
	}
	if after.Completed != before.Completed+1 {
		t.Errorf("Completed = %d, want %d", after.Completed, before.Completed+1)
	}
	if after.Waiting() != before.Waiting() || after.Running != before.Running || after.Failed() != before.Failed() {
		t.Errorf("其余状态计数不应变化：before=%+v after=%+v", before, after)
	}
	if after.AvgRunMillis == nil || *after.AvgRunMillis <= 0 {
		t.Errorf("AvgRunMillis = %v，已有完成样本时应为正数", after.AvgRunMillis)
	}
}
