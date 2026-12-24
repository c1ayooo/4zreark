package kernel

// sync_test.go：调度器退避与循环的离线单测。
// 按 AGENTS §6.4，不写靠 sleep 的测试——等待走可注入的 wait 缝（记录时长、
// 即时返回），单轮同步走可注入的 round 缝（不打真网络）。

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// TestNextSyncDelay：退避谱 1/2/5/10/15 分钟封顶，成功回到基础间隔。
func TestNextSyncDelay(t *testing.T) {
	cases := []struct {
		name     string
		interval time.Duration
		failed   bool
		failures int
		want     time.Duration
	}{
		{"成功回到间隔", time.Hour, false, 0, time.Hour},
		{"首次失败 1 分钟", time.Hour, true, 1, time.Minute},
		{"连续 2 次失败 2 分钟", time.Hour, true, 2, 2 * time.Minute},
		{"连续 3 次失败 5 分钟", time.Hour, true, 3, 5 * time.Minute},
		{"连续 4 次失败 10 分钟", time.Hour, true, 4, 10 * time.Minute},
		{"连续 5 次失败 15 分钟", time.Hour, true, 5, 15 * time.Minute},
		{"第 6 次起封顶 15 分钟", time.Hour, true, 6, 15 * time.Minute},
		{"失败但计数为 0 按间隔", 30 * time.Minute, true, 0, 30 * time.Minute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := nextSyncDelay(c.interval, c.failed, c.failures)
			if got != c.want {
				t.Fatalf("nextSyncDelay(%v, %v, %d) = %v；要 %v", c.interval, c.failed, c.failures, got, c.want)
			}
		})
	}
}

// TestSchedulerLoopWaitDurations：两败一成的三轮里，等待应依次为
// 首拍(0) → 1m → 2m → 间隔(1h)，失败计数在成功后清零（第 4 拍后由 wait 缝
// 返回错误退出循环——不靠定时器，wait 即时返回）。
func TestSchedulerLoopWaitDurations(t *testing.T) {
	var mu sync.Mutex
	var waits []time.Duration

	s := NewSyncScheduler(nil, func() KernelSyncConfig { return KernelSyncConfig{} }, time.Hour)
	s.initialDelay = 0
	calls := 0
	s.round = func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls <= 2 {
			return errors.New("失败")
		}
		return nil
	}
	s.wait = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		if len(waits) >= 4 {
			return errors.New("停止调度循环")
		}
		return nil
	}

	done := make(chan struct{})
	go func() { s.loop(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("loop 没有退出")
	}

	mu.Lock()
	defer mu.Unlock()
	want := []time.Duration{0, time.Minute, 2 * time.Minute, time.Hour}
	if len(waits) != len(want) {
		t.Fatalf("等待拍数不符: %v", waits)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("第 %d 拍等待 = %v；要 %v", i, waits[i], want[i])
		}
	}
	if calls != 3 {
		t.Fatalf("轮数不符: %d", calls)
	}
}

// TestSchedulerStartStop：Stop 应立刻打断还没到点的首拍等待并等循环退出，
// 不许挂死优雅停机链。用的是真实 sleepCtx，但等待被 ctx 取消即时打断，
// 不属于 sleep 型测试。
func TestSchedulerStartStop(t *testing.T) {
	s := NewSyncScheduler(nil, func() KernelSyncConfig { return KernelSyncConfig{} }, time.Hour)
	s.initialDelay = time.Hour // 首拍永远等不到：靠 Stop 取消

	started := make(chan struct{})
	go func() { close(started); s.Start() }()
	<-started
	s.Stop() // 必须返回（循环已退出），不许阻塞到 1 小时

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		t.Fatalf("Stop 后 running 应为 false")
	}
}

// TestSchedulerStartIdempotent：重复 Start 只起一个循环。
func TestSchedulerStartIdempotent(t *testing.T) {
	s := NewSyncScheduler(nil, func() KernelSyncConfig { return KernelSyncConfig{} }, time.Hour)
	s.initialDelay = time.Hour
	s.Start()
	s.Start()
	s.Stop()
	// 第二次 Start 不应产生第二个循环：Stop 一次后 done 已关闭且不再变。
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running {
		t.Fatalf("重复 Start 后应只有一个循环")
	}
}

// TestNewSyncSchedulerDefaults：interval ≤0 落到默认 1h。
func TestNewSyncSchedulerDefaults(t *testing.T) {
	s := NewSyncScheduler(nil, func() KernelSyncConfig { return KernelSyncConfig{} }, 0)
	if s.interval != time.Hour {
		t.Fatalf("默认间隔应为 1h，实际 %v", s.interval)
	}
	if s.initialDelay <= 0 {
		t.Fatalf("首拍延迟应为正数，实际 %v", s.initialDelay)
	}
}
