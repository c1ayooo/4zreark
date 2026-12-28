package service

import (
	"strings"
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

// TestNoNodeDispatchDecision 表驱动锁定派单失败（ErrNoNodeAvailable）时的走向：
// 只有「本机节点被停用且没有可用远程节点」或「本机扫描被配置关闭」两种走不通的
// 情况才写可见提示；本机兜底可用时直接回退本地执行，不提示、不计数。
func TestNoNodeDispatchDecision(t *testing.T) {
	cases := []struct {
		name          string
		localFallback bool
		paused        bool
		wantFallback  bool // shouldFallbackLocal 期望值：true = 回退本机执行
		wantMsg       string
	}{
		{
			name:          "本机兜底可用：直接本地执行，不提示",
			localFallback: true,
			paused:        false,
			wantFallback:  true,
		},
		{
			name:          "本机节点被停用且无可用远程节点：提示启用本机或接远程",
			localFallback: true,
			paused:        true,
			wantFallback:  false,
			wantMsg:       waitNodeLocalDisabled,
		},
		{
			name:          "本机扫描被配置关闭：等待远程节点",
			localFallback: false,
			paused:        false,
			wantFallback:  false,
			wantMsg:       waitNodeRemoteOnly,
		},
		{
			name:          "本机扫描关闭且执行器恰好被暂停：仍走等待远程节点文案",
			localFallback: false,
			paused:        true,
			wantFallback:  false,
			wantMsg:       waitNodeRemoteOnly,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := NewTaskExecutor(1)
			e.SetLocalFallback(tc.localFallback)
			e.SetPaused(tc.paused)

			if got := e.shouldFallbackLocal(); got != tc.wantFallback {
				t.Errorf("shouldFallbackLocal() = %v, want %v", got, tc.wantFallback)
			}
			if tc.wantMsg == "" {
				return
			}
			msg := e.noNodeWaitMessage()
			if msg != tc.wantMsg {
				t.Errorf("提示文案 = %q, want %q", msg, tc.wantMsg)
			}
			if !strings.HasPrefix(msg, "暂无可用扫描节点") {
				t.Errorf("提示文案应以「暂无可用扫描节点」开头，实际 %q", msg)
			}
			// 提示必须说清影响与出路，用户才知道去节点页做什么
			if tc.localFallback && !strings.Contains(msg, "启用本机节点") {
				t.Errorf("本机停用场景的文案应指出去节点页启用本机节点，实际 %q", msg)
			}
			if !tc.localFallback && !strings.Contains(msg, "node.local_scan=false") {
				t.Errorf("本机关闭场景的文案应点出配置键 node.local_scan=false，实际 %q", msg)
			}
		})
	}
}

// TestWarnWaitingForNodeUsesGivenMessage 锁定 warnWaitingForNode 的契约：写什么文案
// 由调用方（RunScanJob 按停用/关闭场景）决定，数据面不可用时只记日志、不 panic。
func TestWarnWaitingForNodeUsesGivenMessage(t *testing.T) {
	e := NewTaskExecutor(0)
	e.warnWaitingForNode("t-nonode", waitNodeLocalDisabled) // 数据层未初始化：写库失败但不得 panic
}
