package service

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

func TestTaskThrottlePersistence(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	previous := repo.Default()
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(previous) })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Now()
	task := &models.Task{
		ID: oid.NewObjectID(), Name: "throttle-" + time.Now().Format("150405.000000"),
		Type: models.TaskTypeCustom, Status: models.TaskStatusPending,
		CreatedAt: now, UpdatedAt: now,
		Targets: []string{"example.com"}, TargetType: "domain",
		Config: models.TaskConfig{RatePerSec: 20, TargetDelayMs: 200},
	}
	if err := r.Tasks().Create(ctx, task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	taskID := task.ID.Hex()
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM tasks WHERE id = $1`, taskID)
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM app_settings WHERE key = $1`, taskThrottleKey(taskID))
	})

	svc := NewTaskService()
	rate, host := 5, 2
	if err := svc.SetTaskThrottle(taskID, &models.TaskThrottle{RatePerSec: &rate, HostConcurrency: &host}); err != nil {
		t.Fatalf("保存节奏失败: %v", err)
	}
	status, err := svc.GetTaskThrottle(taskID)
	if err != nil {
		t.Fatalf("回读节奏失败: %v", err)
	}
	if status.Effective.RatePerSec != 5 || status.Effective.HostConcurrency != 2 {
		t.Fatalf("生效值不符：%+v", status.Effective)
	}
	stored, err := svc.GetTaskByID(taskID)
	if err != nil || stored.Config.Throttle == nil || stored.Config.Throttle.HostConcurrency == nil {
		t.Fatalf("执行快照未写入：%+v err=%v", stored.Config.Throttle, err)
	}
	if *stored.Config.Throttle.HostConcurrency != 2 {
		t.Fatalf("执行快照主机并发 = %d，期望 2", *stored.Config.Throttle.HostConcurrency)
	}

	zero := 0
	if err := svc.SetTaskThrottle(taskID, &models.TaskThrottle{RatePerSec: &zero}); err == nil {
		t.Fatal("非法速率应被拒绝")
	}
	if err := svc.SetTaskThrottle(taskID, &models.TaskThrottle{}); err != nil {
		t.Fatalf("恢复默认失败: %v", err)
	}
	status, err = svc.GetTaskThrottle(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Effective.RatePerSec != 20 || status.Effective.HostConcurrency != 4 {
		t.Fatalf("恢复默认后的生效值不符：%+v", status.Effective)
	}
}
