package queue

import (
	"testing"
	"time"
)

// newTestTaskQueue 绕过 NewTaskQueue 的数据层依赖：SetWorkers 的 worker 编排
// 不依赖 repo（jobs 为 nil 时 worker 空转等退出信号）。
func newTestTaskQueue(workers int) *TaskQueue {
	return &TaskQueue{
		workers:  workers,
		handlers: make(map[string]TaskHandler),
		stopCh:   make(chan struct{}),
	}
}

func TestTaskQueueSetWorkers(t *testing.T) {
	q := newTestTaskQueue(2)
	q.Start()
	if got := q.Workers(); got != 2 {
		t.Fatalf("启动后应为 2 个 worker: %d", got)
	}

	// 扩容：立即补起 goroutine。
	if got := q.SetWorkers(5); got != 5 {
		t.Fatalf("扩容应返回 5: %d", got)
	}
	if got := q.Workers(); got != 5 {
		t.Fatalf("扩容后应为 5 个 worker: %d", got)
	}

	// 缩容：多余 worker 收到退出信号；给一点时间让 goroutine 到达检查点。
	if got := q.SetWorkers(1); got != 1 {
		t.Fatalf("缩容应返回 1: %d", got)
	}
	if got := q.Workers(); got != 1 {
		t.Fatalf("缩容后应为 1 个 worker: %d", got)
	}
	waitWorkersDrained(t, q, 1)

	// 下限钳制：至少 1。
	if got := q.SetWorkers(0); got != 1 {
		t.Fatalf("0 应钳到 1: %d", got)
	}

	// Stop 之后再调：no-op，不再起新 worker。
	q.Stop()
	if got := q.SetWorkers(4); got != 1 {
		t.Fatalf("Stop 后 SetWorkers 应为 no-op（返回当前值 1）: %d", got)
	}
	if got := q.Workers(); got != 1 {
		t.Fatalf("Stop 后 worker 数不应变: %d", got)
	}
}

func waitWorkersDrained(t *testing.T, q *TaskQueue, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	q.workersMu.Lock()
	quits := len(q.workerQuit)
	q.workersMu.Unlock()
	for quits > want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		q.workersMu.Lock()
		quits = len(q.workerQuit)
		q.workersMu.Unlock()
	}
	if quits != want {
		t.Fatalf("退出信号通道应剩 %d 个，实际 %d（多余的 worker 未退出）", want, quits)
	}
}
