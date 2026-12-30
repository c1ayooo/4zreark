package service

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// 模板仓同步控制（2026-12-30）：同步在 master 进程内每 30 分钟一拍（写死），
// 完全不可见。模板工坊「模板仓」页签把它暴露出来——状态视图 ＋ 手动触发 ＋
// 间隔热调。kernel 的 source.Manager 类型留在 main 装配层，这里只定义窄接口，
// service 不 import 4zrecon。

// TemplateSyncView 同步状态视图（模板工坊页签的状态卡）。
type TemplateSyncView struct {
	Repo                string    `json:"repo"`
	Ref                 string    `json:"ref"`
	Commit              string    `json:"commit"`                // 当前生效的树 commit（空=从未同步成功）
	PreviousCommit      string    `json:"previous_commit"`       // 上一棵树（回退点）
	Running             bool      `json:"running"`               // 正在拉取/换树
	Phase               string    `json:"phase"`                 // 进行中阶段（fetch/unpack/validate…）
	SyncedAt            time.Time `json:"synced_at"`             // 上次成功同步时间
	LastCheckAt         time.Time `json:"last_check_at"`         // 上次远端检查时间（含 head 未变短路）
	ConsecutiveFailures int       `json:"consecutive_failures"`  // 连续失败趟数（自动退避中）
	StateError          string    `json:"state_error,omitempty"` // 上一趟失败原因
	IntervalMinutes     int       `json:"interval_minutes"`      // 当前检查间隔（设置键热调）
}

// TemplateSyncControl 同步控制窄接口（main 用 kernel.Manager 适配实现）。
type TemplateSyncControl interface {
	View() TemplateSyncView
	// TriggerForce 立即强制一趟（忽略 head 相同短路）；同一时刻只跑一趟，
	// 若已有趟在跑返回错误。非阻塞：触发后状态卡轮询看进度。
	TriggerForce(ctx context.Context) error
}

var templateSyncControl atomic.Pointer[TemplateSyncControl]

// SetTemplateSyncControl main 装配时注入；nil 参数忽略。
func SetTemplateSyncControl(c TemplateSyncControl) {
	if c == nil {
		return
	}
	templateSyncControl.Store(&c)
}

// TemplateSyncControl 取当前控制接口（未装配返回 nil——worker 进程无模板仓）。
func TemplateSyncController() TemplateSyncControl {
	if p := templateSyncControl.Load(); p != nil {
		return *p
	}
	return nil
}

// 模板仓同步间隔设置键（分钟）。间隔在 Manager 每拍重新求值（kernel.
// TemplateSyncCfgDynamic），改设置下一拍生效，无需重启。
const (
	TemplateSyncSettingsKey = "template_sync"
	defaultSyncIntervalMin  = 30
	minSyncIntervalMin      = 5
	maxSyncIntervalMin      = 1440
)

// TemplateSyncSettings 同步设置（app_settings 持久化）。
type TemplateSyncSettings struct {
	IntervalMinutes int `json:"interval_minutes"`
}

// LoadTemplateSyncSettings 读同步间隔设置，缺省回落默认值。
func LoadTemplateSyncSettings(ctx context.Context) (TemplateSyncSettings, error) {
	cfg := TemplateSyncSettings{IntervalMinutes: defaultSyncIntervalMin}
	if repo.Default() == nil {
		return cfg, nil
	}
	stored, err := repo.Default().Settings().Get(ctx, TemplateSyncSettingsKey, &cfg)
	if err != nil {
		return TemplateSyncSettings{IntervalMinutes: defaultSyncIntervalMin}, err
	}
	if !stored || cfg.IntervalMinutes <= 0 {
		cfg.IntervalMinutes = defaultSyncIntervalMin
	}
	return cfg, nil
}

// SaveTemplateSyncSettings 校验并保存同步间隔设置。
func SaveTemplateSyncSettings(ctx context.Context, cfg TemplateSyncSettings) error {
	if cfg.IntervalMinutes < minSyncIntervalMin || cfg.IntervalMinutes > maxSyncIntervalMin {
		return fmt.Errorf("同步间隔需在 %d-%d 分钟之间", minSyncIntervalMin, maxSyncIntervalMin)
	}
	if repo.Default() == nil {
		return fmt.Errorf("数据层未初始化")
	}
	return repo.Default().Settings().Set(ctx, TemplateSyncSettingsKey, cfg)
}
