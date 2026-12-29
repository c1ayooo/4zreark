package service

import (
	"context"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

func TestResourceBudgetClampsThreadsAndReleases(t *testing.T) {
	budget := NewResourceBudget(1, 4)
	release, threads, err := budget.Acquire(context.Background(), "gogo", 20)
	if err != nil || threads != 4 {
		t.Fatalf("预算钳制 threads=%d err=%v，期望 4/nil", threads, err)
	}
	stats := budget.Stats()
	if stats.Processes != 1 || stats.Threads != 4 {
		t.Fatalf("占用统计 = %+v，期望 1 进程/4 线程", stats)
	}
	release()
	release() // 重复释放必须幂等
	stats = budget.Stats()
	if stats.Processes != 0 || stats.Threads != 0 {
		t.Fatalf("释放后统计 = %+v，期望归零", stats)
	}
}

func TestResourceBudgetWaitsForProcessSlot(t *testing.T) {
	budget := NewResourceBudget(1, 8)
	release, _, err := budget.Acquire(context.Background(), "gogo", 2)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan struct{})
	go func() {
		_, _, err := budget.Acquire(context.Background(), "spray", 2)
		if err == nil {
			close(acquired)
		}
	}()
	release()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("释放进程槽后等待者未获得预算")
	}
}

func TestValidateTaskThrottle(t *testing.T) {
	rate, hosts, delay := 0, 33, -1
	if err := validateTaskThrottle(&models.TaskThrottle{RatePerSec: &rate}); err == nil {
		t.Fatal("rate=0 应被参数校验拒绝")
	}
	if err := validateTaskThrottle(&models.TaskThrottle{HostConcurrency: &hosts}); err == nil {
		t.Fatal("host_concurrency=33 应被参数校验拒绝")
	}
	if err := validateTaskThrottle(&models.TaskThrottle{TargetDelayMs: &delay}); err == nil {
		t.Fatal("负目标间隔应被参数校验拒绝")
	}
}
