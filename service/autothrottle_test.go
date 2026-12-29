package service

import (
	"runtime"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/service/pipeline"
)

func TestAutoThrottleHighAndRecoveryHysteresis(t *testing.T) {
	var c autoThrottleController
	start := time.Unix(1000, 0)
	for i := 0; i < 2; i++ {
		if _, _, changed := c.observe(0.9, start.Add(time.Duration(i*5)*time.Second)); changed {
			t.Fatalf("第 %d 次高负载不应降档", i+1)
		}
	}
	if percent, _, changed := c.observe(0.9, start.Add(10*time.Second)); !changed || percent != 75 {
		t.Fatalf("连续三次高负载应降到 75%%，实际 %d%% changed=%v", percent, changed)
	}

	// 中间区不改变倍率并清计数，避免在阈值附近来回抖动。
	if _, _, changed := c.observe(0.7, start.Add(15*time.Second)); changed {
		t.Fatal("滞回中间区不应改变倍率")
	}
	for i := 0; i < 5; i++ {
		if _, _, changed := c.observe(0.4, start.Add(time.Duration(20+i*5)*time.Second)); changed {
			t.Fatalf("第 %d 次低负载不应恢复", i+1)
		}
	}
	if percent, _, changed := c.observe(0.4, start.Add(45*time.Second)); !changed || percent != 100 {
		t.Fatalf("连续六次低负载应恢复 100%%，实际 %d%% changed=%v", percent, changed)
	}
}

func TestAutoThrottleEmergencyStep(t *testing.T) {
	var c autoThrottleController
	start := time.Unix(2000, 0)
	c.observe(1.6, start)
	if percent, reason, changed := c.observe(1.6, start.Add(5*time.Second)); !changed || percent != 50 || reason != "高负载紧急降档" {
		t.Fatalf("极高负载应两步降到 50%%：percent=%d reason=%q changed=%v", percent, reason, changed)
	}
}

func TestAutoThrottleSampleAppliesScaleToTasks(t *testing.T) {
	a := newAutoThrottle()
	a.readLoad = func() (float64, error) { return float64(runtime.GOMAXPROCS(0)) * 1.6, nil }
	now := time.Unix(3000, 0)
	a.now = func() time.Time { return now }
	rt := pipeline.NewRuntimeThrottle(pipeline.ThrottleValues{RatePerSec: 20, TargetDelayMs: 200, HostConcurrency: 4}, nil)
	a.Register("task-1", rt)
	if err := a.sample(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if err := a.sample(); err != nil {
		t.Fatal(err)
	}
	if got := rt.Snapshot(); got.RatePerSec != 10 || got.HostConcurrency != 2 {
		t.Fatalf("采样降档未应用到运行任务：%+v", got)
	}
	if status := a.Status(); status.ScalePercent != 50 || status.Tasks != 1 || status.Reason != "高负载紧急降档" {
		t.Fatalf("自动调速状态不符：%+v", status)
	}
}

func TestAutoThrottleMemoryPressureTriggersScale(t *testing.T) {
	a := newAutoThrottle()
	a.readLoad = func() (float64, error) { return 0, nil }
	a.readMemory = func() (memoryStats, error) {
		return memoryStats{TotalKB: 100, AvailableKB: 10}, nil // 90% 压力
	}
	now := time.Unix(4000, 0)
	a.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if err := a.sample(); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Second)
	}
	if err := a.sample(); err != nil {
		t.Fatal(err)
	}
	if status := a.Status(); status.ScalePercent != 75 || status.MemoryPressure < 0.89 {
		t.Fatalf("内存压力应触发 75%% 降档：%+v", status)
	}
}

func TestAutoThrottleRegisterAppliesCurrentScale(t *testing.T) {
	a := newAutoThrottle()
	a.control.index = 2 // 50%
	rt := pipeline.NewRuntimeThrottle(pipeline.ThrottleValues{RatePerSec: 20, TargetDelayMs: 200, HostConcurrency: 4}, nil)
	a.Register("task-1", rt)
	if got := rt.Snapshot(); got.RatePerSec != 10 || got.HostConcurrency != 2 {
		t.Fatalf("注册时未应用当前自动倍率：%+v", got)
	}
	if got := a.Status().Tasks; got != 1 {
		t.Fatalf("注册任务数 = %d，期望 1", got)
	}
	a.Unregister("task-1")
	if got := a.Status().Tasks; got != 0 {
		t.Fatalf("注销后任务数 = %d，期望 0", got)
	}
}
