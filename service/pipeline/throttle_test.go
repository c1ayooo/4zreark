package pipeline

import (
	"context"
	"testing"
	"time"
)

func TestDynamicSemaphoreResizeWakesWaiter(t *testing.T) {
	sem := NewDynamicSemaphore(1)
	if !sem.Acquire(context.Background()) {
		t.Fatal("首个信号量应直接获取")
	}
	started := make(chan struct{})
	acquired := make(chan struct{})
	go func() {
		close(started)
		if sem.Acquire(context.Background()) {
			close(acquired)
		}
	}()
	<-started
	sem.SetLimit(2)
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("调高容量后等待者未被唤醒")
	}
	if got := sem.Limit(); got != 2 {
		t.Fatalf("容量 = %d，期望 2", got)
	}
	sem.Release()
	sem.Release()
}

func TestDynamicSemaphoreCancelWhileFull(t *testing.T) {
	sem := NewDynamicSemaphore(1)
	sem.Acquire(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- sem.Acquire(ctx) }()
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("取消后不应获得信号量")
		}
	case <-time.After(time.Second):
		t.Fatal("取消未唤醒等待者")
	}
	sem.Release()
}

func TestRuntimeThrottleUpdatesExistingSemaphores(t *testing.T) {
	rt := NewRuntimeThrottle(ThrottleValues{RatePerSec: 10, TargetDelayMs: 300}, nil)
	hosts := rt.HostSemaphore()
	modules := rt.ModuleSemaphore("PortScan", 2)
	fingerprints := rt.FingerprintSemaphore()
	if hosts.Limit() != 4 || modules.Limit() != 5 || fingerprints.Limit() != 2 {
		t.Fatalf("默认容量不符：host=%d module=%d fingerprint=%d", hosts.Limit(), modules.Limit(), fingerprints.Limit())
	}
	rt.Set(ThrottleValues{
		RatePerSec: 20, ModuleConcurrency: 7, HostConcurrency: 1,
		ToolProcessLimit: 3, ToolThreads: 11, FingerprintConcurrency: 2,
	})
	if hosts.Limit() != 1 || modules.Limit() != 7 || fingerprints.Limit() != 2 {
		t.Fatalf("热更新未落到既有信号量：host=%d module=%d fingerprint=%d", hosts.Limit(), modules.Limit(), fingerprints.Limit())
	}
	if rt.ToolThreads(5) != 11 || rt.Rate() != 20 {
		t.Fatal("工具线程与速率未读取新值")
	}
}

type fakeToolGate struct {
	calls    int
	release  int
	maxThr   int
	acquired chan struct{}
}

func (f *fakeToolGate) Acquire(_ context.Context, _ string, threads int) (func(), int, error) {
	f.calls++
	if f.maxThr > 0 && threads > f.maxThr {
		threads = f.maxThr
	}
	if f.acquired != nil {
		f.acquired <- struct{}{}
	}
	return func() { f.release++ }, threads, nil
}

func TestAcquireToolClampsAndReleases(t *testing.T) {
	gate := &fakeToolGate{maxThr: 4}
	rt := NewRuntimeThrottle(ThrottleValues{ToolProcessLimit: 1, ToolThreads: 20}, gate)
	release, threads, ok := rt.AcquireTool(context.Background(), nil, "gogo", 5)
	if !ok || threads != 4 {
		t.Fatalf("工具预算结果 ok=%v threads=%d，期望 true/4", ok, threads)
	}
	release()
	if gate.calls != 1 || gate.release != 1 {
		t.Fatalf("全局预算调用/释放 = %d/%d，期望 1/1", gate.calls, gate.release)
	}
}
