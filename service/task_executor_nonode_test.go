package service

import (
	"testing"
	"time"
)

// master 派单模式下「无可用节点」的可视化与降频（RunScanJob 的 ErrNoNodeAvailable
// 分支）：计数逐轮累加、达到阈值后应放慢重试；不同任务各自计数、成功派单清零。
// 数据面（任务日志 / last_error 写库）在单测里落到「数据层未初始化」错误分支，
// 只打日志不影响断言。
func TestNoteNoNodeFailureCountsAndSlowsDown(t *testing.T) {
	e := NewTaskExecutor(0) // master 形态：无本地 worker
	if n := e.noteNoNodeFailure("t1"); n != 1 {
		t.Fatalf("首轮计数 = %d, want 1", n)
	}
	for i := 2; i <= noNodeSlowRetryAfter; i++ {
		if n := e.noteNoNodeFailure("t1"); int(n) != i {
			t.Fatalf("第 %d 轮计数 = %d, want %d", i, n, i)
		}
	}
	if n := e.noteNoNodeFailure("t1"); n < noNodeSlowRetryAfter {
		t.Fatalf("阈值后计数 = %d, want >= %d", n, noNodeSlowRetryAfter)
	}
	// 另一个任务独立计数
	if n := e.noteNoNodeFailure("t2"); n != 1 {
		t.Fatalf("新任务首轮计数 = %d, want 1", n)
	}
	// 成功派单清零后重新计
	e.noNodeFailures.Delete("t1")
	if n := e.noteNoNodeFailure("t1"); n != 1 {
		t.Fatalf("清零后首轮计数 = %d, want 1", n)
	}
	// 降频节奏必须真的比快速档慢，否则可视化了还是会刷作业
	if noNodeSlowRetry <= 3*time.Second {
		t.Fatalf("降频重试间隔 %v 应大于快速档 3s", noNodeSlowRetry)
	}
	if noNodeSlowRetryAfter < 2 {
		t.Fatalf("阈值 %d 轮才可视化的设定不合理", noNodeSlowRetryAfter)
	}
}
