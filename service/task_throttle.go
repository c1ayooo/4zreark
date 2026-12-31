package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

const taskThrottleSettingPrefix = "task.throttle."

var ErrInvalidTaskThrottle = errors.New("任务节奏参数无效")

// TaskThrottleStatus 同时给管理面覆盖项与执行面生效值；预算用于解释排队而不是显示成扫描进度。
type TaskThrottleStatus struct {
	TaskID    string                  `json:"task_id"`
	Effective pipeline.ThrottleValues `json:"effective"`
	Overrides *models.TaskThrottle    `json:"overrides"`
	Budget    ResourceBudgetStats     `json:"budget"`
	Auto      AutoThrottleStatus      `json:"auto"`
}

func taskThrottleKey(taskID string) string { return taskThrottleSettingPrefix + taskID }

func applyTaskThrottle(values pipeline.ThrottleValues, override *models.TaskThrottle) pipeline.ThrottleValues {
	if override == nil {
		return values
	}
	if override.RatePerSec != nil {
		values.RatePerSec = *override.RatePerSec
	}
	if override.ModuleConcurrency != nil {
		values.ModuleConcurrency = *override.ModuleConcurrency
	}
	if override.TargetDelayMs != nil {
		values.TargetDelayMs = *override.TargetDelayMs
	}
	if override.HostConcurrency != nil {
		values.HostConcurrency = *override.HostConcurrency
	}
	if override.ToolProcessLimit != nil {
		values.ToolProcessLimit = *override.ToolProcessLimit
	}
	if override.ToolThreads != nil {
		values.ToolThreads = *override.ToolThreads
	}
	if override.FingerprintConcurrency != nil {
		values.FingerprintConcurrency = *override.FingerprintConcurrency
	}
	if override.FingerprintDelayMs != nil {
		values.FingerprintDelayMs = *override.FingerprintDelayMs
	}
	return values
}

func baseTaskThrottle(config models.TaskConfig) pipeline.ThrottleValues {
	return baseTaskThrottleWithProfile(config, config.NodeProfile)
}

// baseTaskThrottleWithProfile 在任务默认值上先应用节点硬件画像（NodeProfile），
// 再叠加任务级显式字段与运行期 Throttle 覆盖：
// 运行期 Throttle > 任务显式 RatePerSec/Threads/TargetDelayMs > NodeProfile > 内置默认。
func baseTaskThrottleWithProfile(config models.TaskConfig, profile *models.ScanProfile) pipeline.ThrottleValues {
	values := pipeline.ThrottleValues{
		RatePerSec:        config.RatePerSec,
		ModuleConcurrency: config.Threads,
		TargetDelayMs:     config.TargetDelayMs,
		HostConcurrency:   4,
		ToolProcessLimit:  2,
	}
	if profile != nil {
		if values.RatePerSec == 0 && profile.RatePerSec > 0 {
			values.RatePerSec = profile.RatePerSec
		}
		if values.TargetDelayMs == 0 && profile.TargetDelayMs > 0 {
			values.TargetDelayMs = profile.TargetDelayMs
		}
		// 注意：任务显式 Threads==0 时此处沿用 profile 的模块并发，
		// 不再落到 pipeline 的 rate/divisor 推导。
		if values.ModuleConcurrency == 0 && profile.ModuleConcurrency > 0 {
			values.ModuleConcurrency = profile.ModuleConcurrency
		}
		if profile.HostConcurrency > 0 {
			values.HostConcurrency = profile.HostConcurrency
		}
		if profile.ToolProcessLimit > 0 {
			values.ToolProcessLimit = profile.ToolProcessLimit
		}
		if profile.ToolThreads > 0 {
			values.ToolThreads = profile.ToolThreads
		}
		if profile.FingerprintConcurrency > 0 {
			values.FingerprintConcurrency = profile.FingerprintConcurrency
		}
		if profile.FingerprintDelayMs > 0 {
			values.FingerprintDelayMs = profile.FingerprintDelayMs
		}
	}
	if values.RatePerSec == 0 {
		values.RatePerSec = 10
	}
	if values.TargetDelayMs == 0 {
		values.TargetDelayMs = 300
	}
	return values
}

func pipelineTaskThrottle(task *models.Task, config *pipeline.PipelineConfig) pipeline.ThrottleValues {
	profile := task.Config.NodeProfile
	if profile == nil && config != nil {
		profile = config.NodeProfile
	}
	values := baseTaskThrottleWithProfile(task.Config, profile)
	if config != nil {
		if config.RatePerSec > 0 {
			values.RatePerSec = config.RatePerSec
		}
		if config.FixedModuleConcurrency > 0 {
			values.ModuleConcurrency = config.FixedModuleConcurrency
		}
		if config.TargetDelayMs > 0 {
			values.TargetDelayMs = config.TargetDelayMs
		}
	}
	// 通用任务编辑也可能改了创建期字段，轮询时以最新任务为准。
	if task.Config.RatePerSec > 0 {
		values.RatePerSec = task.Config.RatePerSec
	}
	if task.Config.Threads > 0 {
		values.ModuleConcurrency = task.Config.Threads
	}
	if task.Config.TargetDelayMs > 0 {
		values.TargetDelayMs = task.Config.TargetDelayMs
	}
	return applyTaskThrottle(values, task.Config.Throttle)
}

func validateTaskThrottle(t *models.TaskThrottle) error {
	if t == nil {
		return nil
	}
	limits := []struct {
		name     string
		value    *int
		min, max int
	}{
		{"每秒请求上限", t.RatePerSec, 1, 1000},
		{"模块并发", t.ModuleConcurrency, 1, 256},
		{"目标间隔", t.TargetDelayMs, 0, 60000},
		{"端口主机并发", t.HostConcurrency, 1, 32},
		{"工具进程上限", t.ToolProcessLimit, 1, 16},
		{"工具线程数", t.ToolThreads, 1, 256},
		{"指纹并发", t.FingerprintConcurrency, 1, 256},
		{"指纹目标间隔", t.FingerprintDelayMs, 0, 60000},
	}
	for _, limit := range limits {
		if limit.value != nil && (*limit.value < limit.min || *limit.value > limit.max) {
			return fmt.Errorf("%w：%s必须在 %d–%d 之间", ErrInvalidTaskThrottle, limit.name, limit.min, limit.max)
		}
	}
	return nil
}

func cloneTaskThrottle(t *models.TaskThrottle) *models.TaskThrottle {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func (s *TaskService) readTaskThrottleOverride(ctx context.Context, task *models.Task) (*models.TaskThrottle, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	var stored *models.TaskThrottle
	found, err := r.Settings().Get(ctx, taskThrottleKey(task.ID.Hex()), &stored)
	if err != nil {
		return nil, fmt.Errorf("读取任务节奏失败: %w", err)
	}
	if found {
		return stored, nil
	}
	// 执行快照兼容：设置键尚未写入或旧实例只更新了任务 config 时仍能读回。
	return cloneTaskThrottle(task.Config.Throttle), nil
}

func (s *TaskService) GetTaskThrottle(taskID string) (*TaskThrottleStatus, error) {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbCtx()
	defer cancel()
	override, err := s.readTaskThrottleOverride(ctx, task)
	if err != nil {
		return nil, err
	}
	return &TaskThrottleStatus{
		TaskID:    taskID,
		Effective: applyTaskThrottle(baseTaskThrottle(task.Config), override),
		Overrides: override,
		Budget:    DefaultResourceBudget().Stats(),
		Auto:      DefaultAutoThrottle().Status(),
	}, nil
}

// SetTaskThrottle 全量替换覆盖项；空对象 = 恢复任务创建时的节奏。
// app_settings 是管理面事实源，tasks.config.throttle 是远程 worker 可读的执行快照。
func (s *TaskService) SetTaskThrottle(taskID string, override *models.TaskThrottle) error {
	if err := validateTaskThrottle(override); err != nil {
		return err
	}
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}
	r := repo.Default()
	if r == nil {
		return errors.New("数据层未初始化")
	}
	ctx, cancel := dbCtx()
	defer cancel()
	previous, err := s.readTaskThrottleOverride(ctx, task)
	if err != nil {
		return err
	}
	override = cloneTaskThrottle(override)
	if err := r.Settings().Set(ctx, taskThrottleKey(taskID), override); err != nil {
		return fmt.Errorf("保存任务节奏失败: %w", err)
	}
	task.Config.Throttle = override
	if err := s.UpdateTask(taskID, map[string]interface{}{"config": task.Config}); err != nil {
		// 两个既有存储没有跨仓储事务；任务快照失败时回滚管理面，避免双值长期分叉。
		rollbackCtx, rollbackCancel := context.WithTimeout(context.Background(), dbTimeout)
		defer rollbackCancel()
		if previous == nil {
			_ = r.Settings().Delete(rollbackCtx, taskThrottleKey(taskID))
		} else {
			_ = r.Settings().Set(rollbackCtx, taskThrottleKey(taskID), previous)
		}
		return fmt.Errorf("下发任务节奏失败: %w", err)
	}
	return nil
}

// syncTaskThrottleOnce 抽出一轮同步，既供 ticker 调用，也让回归测试不等待真实定时器。
func syncTaskThrottleOnce(e *TaskExecutor, taskID string, config *pipeline.PipelineConfig) (bool, error) {
	latest, err := e.taskService.GetTaskByID(taskID)
	if err != nil {
		return false, err
	}
	next := pipelineTaskThrottle(latest, config)
	if next == config.Throttle.BaseSnapshot() {
		return false, nil
	}
	config.Throttle.Set(next)
	logCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = e.taskService.AddLogCategory(logCtx, taskID, "system", "info",
		fmt.Sprintf("运行节奏已更新：速率 %d/s，端口主机 %d，工具进程 %d，工具线程 %d",
			next.RatePerSec, next.HostConcurrency, next.ToolProcessLimit, next.ToolThreads), "")
	cancel()
	log.Printf("[TaskExecutor] 任务 %s 运行节奏已热更新", taskID)
	return true, nil
}

// watchTaskThrottle 让本机与远程 worker 共用既有任务读取通道接收运行期变更。
// 配置快照不含凭据；app_settings 不会暴露给 worker。
func watchTaskThrottle(ctx context.Context, e *TaskExecutor, taskID string, config *pipeline.PipelineConfig) {
	if config == nil || config.Throttle == nil {
		return
	}
	GoSafe("task-throttle-"+taskID, func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = syncTaskThrottleOnce(e, taskID, config)
			}
		}
	})
}
