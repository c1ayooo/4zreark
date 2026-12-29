package service

import (
	"context"
	"sync"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

func TestApplyTaskThrottle(t *testing.T) {
	base := pipeline.ThrottleValues{RatePerSec: 10, TargetDelayMs: 300, HostConcurrency: 4, ToolProcessLimit: 2}
	if got := applyTaskThrottle(base, nil); got != base {
		t.Fatalf("空覆盖改变默认值：%+v", got)
	}
	rate, hosts, threads := 3, 1, 6
	got := applyTaskThrottle(base, &models.TaskThrottle{RatePerSec: &rate, HostConcurrency: &hosts, ToolThreads: &threads})
	if got.RatePerSec != 3 || got.HostConcurrency != 1 || got.ToolThreads != 6 {
		t.Fatalf("覆盖未生效：%+v", got)
	}
	if got.TargetDelayMs != 300 || got.ToolProcessLimit != 2 {
		t.Fatalf("未填字段不应覆盖任务默认：%+v", got)
	}
}

func TestBaseTaskThrottleDefaults(t *testing.T) {
	got := baseTaskThrottle(models.TaskConfig{})
	if got.RatePerSec != 10 || got.TargetDelayMs != 300 || got.HostConcurrency != 4 || got.ToolProcessLimit != 2 {
		t.Fatalf("默认节奏不符：%+v", got)
	}
}

type fakeThrottleStore struct {
	taskStore
	mu   sync.Mutex
	task *models.Task
	logs []string
}

func (f *fakeThrottleStore) GetTaskByID(string) (*models.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *f.task
	return &cp, nil
}

func (f *fakeThrottleStore) AddLogCategory(_ context.Context, _ string, _ string, _ string, message, _ string) error {
	f.mu.Lock()
	f.logs = append(f.logs, message)
	f.mu.Unlock()
	return nil
}

func TestSyncTaskThrottleOnce(t *testing.T) {
	task := &models.Task{ID: oid.NewObjectID(), Config: models.TaskConfig{RatePerSec: 20, TargetDelayMs: 200}}
	store := &fakeThrottleStore{task: task}
	executor := &TaskExecutor{taskService: store}
	config := &pipeline.PipelineConfig{RatePerSec: 20, TargetDelayMs: 200}
	config.Throttle = pipeline.NewRuntimeThrottle(pipelineTaskThrottle(task, config), nil)

	host := 1
	store.task.Config.Throttle = &models.TaskThrottle{HostConcurrency: &host}
	changed, err := syncTaskThrottleOnce(executor, task.ID.Hex(), config)
	if err != nil || !changed {
		t.Fatalf("首轮同步 changed=%v err=%v，期望 true/nil", changed, err)
	}
	if got := config.Throttle.Snapshot().HostConcurrency; got != 1 {
		t.Fatalf("热更新后端口主机 = %d，期望 1", got)
	}
	if len(store.logs) != 1 {
		t.Fatalf("运行日志 = %d 条，期望 1", len(store.logs))
	}
	changed, err = syncTaskThrottleOnce(executor, task.ID.Hex(), config)
	if err != nil || changed {
		t.Fatalf("相同配置不应重复更新：changed=%v err=%v", changed, err)
	}
}
