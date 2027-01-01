package repo

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrRiverNotReady 表示 river_job 表还不存在：队列从未初始化的环境（纯 repo 层
// 集成测试、未起队列的旁路工具）里 River 迁移没跑过。调用方按「暂无统计」处理，
// 不要把这些数字显示成 0。
var ErrRiverNotReady = errors.New("river_job 表不存在（队列未初始化）")

// RiverJobStats 是 river_job 按状态的计数。扫描、哨兵、情报各队列全部由 River
// 承载（task_jobs 只剩历史兼容），队列页的等待 / 处理中 / 已完成 / 失败都以这张
// 表为准。
type RiverJobStats struct {
	// Available：已到期、等待领取。Pending 是它的别名语义，便于调用方读。
	Available int64
	// Scheduled：延迟执行、还没到期（JobSnooze 续排的作业停在这里）。
	Scheduled int64
	// Retryable：失败待重试，到点后回到 Available。
	Retryable int64
	Running   int64
	Completed int64
	// Discarded：重试耗尽或永久失败；Cancelled：人工取消。两者都是非成功终态。
	Discarded int64
	Cancelled int64
	// RecentCompleted / RecentFailed：最近 24 小时落入终态的成功 / 非成功作业数。
	// 队列健康度用这个滚动窗口，避免早期历史失败长期把当前健康度压成个位数。
	RecentCompleted int64
	RecentFailed    int64
	// AvgRunMillis：已完成作业最近一次尝试（attempted_at → finalized_at）的平均
	// 耗时，毫秒。没有可计的样本时为 nil——这版 river_job 没有 started_at，
	// 只能用 attempted_at。
	AvgRunMillis *float64
}

// Waiting 返回还没开跑的作业数（等待领取 ＋ 延迟未到期 ＋ 待重试）。
func (s *RiverJobStats) Waiting() int64 {
	return s.Available + s.Scheduled + s.Retryable
}

// Failed 返回非成功终态的作业数（重试耗尽 ＋ 人工取消）。
func (s *RiverJobStats) Failed() int64 {
	return s.Discarded + s.Cancelled
}

// RiverStats 按状态聚合 river_job。
func (r *Repo) RiverStats(ctx context.Context) (*RiverJobStats, error) {
	if r == nil || r.pool == nil {
		return nil, errors.New("数据层未初始化")
	}
	var (
		s   RiverJobStats
		avg *float64
	)
	err := r.pool.QueryRow(ctx, `
		select count(*) filter (where state in ('available', 'pending')),
		       count(*) filter (where state = 'scheduled'),
		       count(*) filter (where state = 'retryable'),
		       count(*) filter (where state = 'running'),
		       count(*) filter (where state = 'completed'),
		       count(*) filter (where state = 'discarded'),
		       count(*) filter (where state = 'cancelled'),
		       count(*) filter (where state = 'completed'
		                  and finalized_at >= now() - interval '24 hours'),
		       count(*) filter (where state in ('discarded', 'cancelled')
		                  and finalized_at >= now() - interval '24 hours'),
		       avg(extract(epoch from (finalized_at - attempted_at)) * 1000)
		           filter (where state = 'completed'
		                  and attempted_at is not null and finalized_at is not null
		                  and finalized_at >= attempted_at)
		  from river_job`).
		Scan(&s.Available, &s.Scheduled, &s.Retryable, &s.Running, &s.Completed,
			&s.Discarded, &s.Cancelled, &s.RecentCompleted, &s.RecentFailed, &avg)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
			return nil, ErrRiverNotReady
		}
		return nil, err
	}
	s.AvgRunMillis = avg
	return &s, nil
}
