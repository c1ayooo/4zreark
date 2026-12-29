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

func TestRuntimeThrottleLoadScalePreservesBase(t *testing.T) {
	rt := NewRuntimeThrottle(ThrottleValues{RatePerSec: 20, TargetDelayMs: 200, HostConcurrency: 4, ToolProcessLimit: 2}, nil)
	rt.SetLoadScale(0.5)
	got := rt.Snapshot()
	if got.RatePerSec != 10 || got.HostConcurrency != 2 || got.ToolProcessLimit != 1 || got.TargetDelayMs != 400 {
		t.Fatalf("50%% 负载倍率生效值不符：%+v", got)
	}
	if rt.ToolThreads(8) != 4 {
		t.Fatalf("跟随工具线程 = %d，期望 4", rt.ToolThreads(8))
	}
	if rt.BaseSnapshot().HostConcurrency != 4 || rt.BaseSnapshot().RatePerSec != 20 {
		t.Fatalf("人工基值被自动倍率覆盖：%+v", rt.BaseSnapshot())
	}
	host := 3
	rt.Set(ThrottleValues{RatePerSec: 20, TargetDelayMs: 200, HostConcurrency: host, ToolProcessLimit: 2})
	if rt.Snapshot().HostConcurrency != 1 || rt.BaseSnapshot().HostConcurrency != 3 {
		t.Fatalf("降档中修改基值未正确叠加：effective=%+v base=%+v", rt.Snapshot(), rt.BaseSnapshot())
	}
	rt.SetLoadScale(1)
	if rt.Snapshot().HostConcurrency != 3 || rt.Snapshot().RatePerSec != 20 {
		t.Fatalf("恢复 100%% 未回到最新基值：%+v", rt.Snapshot())
	}
}

func TestRuntimeThrottleHeadlessGate(t *testing.T) {
	rt := NewRuntimeThrottle(ThrottleValues{RatePerSec: 20}, nil)
	if !rt.HeadlessAllowed() {
		t.Fatal("100% 档应允许无头浏览器")
	}
	rt.SetLoadScale(0.75)
	if rt.HeadlessAllowed() {
		t.Fatal("降档后不应再启动无头浏览器")
	}
	if headlessToolSem.Limit() != 1 {
		t.Fatalf("无头浏览器全进程上限 = %d，期望 1", headlessToolSem.Limit())
	}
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
