package test

// GitHub 监控全局运行参数收尾（步骤 5）的带库验收：
//   - MigrateGitHubMonitorGlobals：存量项目行的非默认高级参数一次性搬进
//     app_settings 键 github.monitor.runtime，键已存在即跳过（幂等，二次运行
//     不被种子行的后续变化覆盖）；
//   - UpsertSettings 收窄为只写开关：upsert 只改 enabled / updated，已退役的
//     高级列（全局参数已在 app_settings）不被触碰，新行保持 DDL 缺省。
//
// 缺 ZRE_PG_PASSWORD 时整体跳过。夹具复用 github_monitor_rules_test.go 的
// seedGhRulesProject（外联到 projects，删项目即全清）。

import (
	"context"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// ghGlobalsKey 全局监控运行参数的设置键（service 包内常量未导出，这里用同一字面量）。
const ghGlobalsKey = "github.monitor.runtime"

// TestMigrateGitHubMonitorGlobalsCopiesOnce 复制恰好一次：种一行 lookback_days=30
// → 迁移后键值 lookback_days=30；把种子行改成 99 再跑一遍，键仍是 30（键已存在
// 即跳过，不被二次覆盖）。
func TestMigrateGitHubMonitorGlobalsCopiesOnce(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.GitHubMonitor().EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema 失败: %v", err)
	}

	// 夹具前置：键不存在迁移才会走复制分支；结束后还原原值（共享库不留痕）。
	var prior map[string]any
	had, err := r.Settings().Get(ctx, ghGlobalsKey, &prior)
	if err != nil {
		t.Fatalf("读取现有全局参数失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		if had {
			_ = r.Settings().Set(cctx, ghGlobalsKey, prior)
			return
		}
		_ = r.Settings().Delete(cctx, ghGlobalsKey)
	})
	if err := r.Settings().Delete(ctx, ghGlobalsKey); err != nil {
		t.Fatalf("删除全局参数键失败: %v", err)
	}

	pid := seedGhRulesProject(t, r, "ghglobals-copy-"+time.Now().Format("150405.000000"), false)
	// UpsertSettings 已收窄为只写开关，非默认高级参数只能直插（迁移的输入形态）。
	if _, err := r.Pool().Exec(ctx,
		`insert into github_monitor_settings (project_id, enabled, lookback_days) values ($1, true, 30)`,
		pid); err != nil {
		t.Fatalf("种监控设置行失败: %v", err)
	}

	service.MigrateGitHubMonitorGlobals(ctx)
	var got map[string]any
	if found, err := r.Settings().Get(ctx, ghGlobalsKey, &got); err != nil {
		t.Fatalf("读全局参数键失败: %v", err)
	} else if !found {
		t.Fatalf("迁移后应存在全局参数键 %s", ghGlobalsKey)
	}
	if got["lookback_days"] != float64(30) {
		t.Fatalf("lookback_days 应从种子行复制为 30，实际 %v", got["lookback_days"])
	}

	// 幂等：种子行再变也不影响已落键的全局参数。
	if _, err := r.Pool().Exec(ctx,
		`update github_monitor_settings set lookback_days = 99 where project_id = $1`, pid); err != nil {
		t.Fatalf("更新种子行失败: %v", err)
	}
	service.MigrateGitHubMonitorGlobals(ctx)
	var again map[string]any
	if found, err := r.Settings().Get(ctx, ghGlobalsKey, &again); err != nil {
		t.Fatalf("复读全局参数键失败: %v", err)
	} else if !found {
		t.Fatalf("第二次运行后键不应消失")
	}
	if again["lookback_days"] != float64(30) {
		t.Fatalf("键已存在时迁移应跳过（lookback_days 保持 30），实际 %v", again["lookback_days"])
	}
}

// TestUpsertSettingsOnlyWritesEnabled 收窄后的 UpsertSettings 只写 enabled 与
// updated：已有行的高级列原样保留（迁移来的全局参数不受开关保存影响）；
// 无行项目的首次 upsert 落 DDL 缺省（0 / ” / true / true）。
func TestUpsertSettingsOnlyWritesEnabled(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.GitHubMonitor().EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema 失败: %v", err)
	}

	pid := seedGhRulesProject(t, r, "ghglobals-upsert-"+time.Now().Format("150405.000000"), false)
	if _, err := r.Pool().Exec(ctx, `
insert into github_monitor_settings (project_id, enabled, lookback_days, extra_rules_path, updated)
values ($1, true, 45, '/tmp/ghglobals-rules.json', now() - interval '1 hour')`, pid); err != nil {
		t.Fatalf("种监控设置行失败: %v", err)
	}
	var seededUpdated time.Time
	if err := r.Pool().QueryRow(ctx,
		`select updated from github_monitor_settings where project_id = $1`, pid).Scan(&seededUpdated); err != nil {
		t.Fatalf("读种子行 updated 失败: %v", err)
	}

	if err := r.GitHubMonitor().UpsertSettings(ctx, &repo.GitHubMonitorSettings{
		ProjectID: pid, Enabled: false,
	}); err != nil {
		t.Fatalf("UpsertSettings 失败: %v", err)
	}
	var enabled bool
	var lookback int
	var extra string
	var updated time.Time
	if err := r.Pool().QueryRow(ctx, `
select enabled, lookback_days, extra_rules_path, updated
from github_monitor_settings where project_id = $1`, pid).
		Scan(&enabled, &lookback, &extra, &updated); err != nil {
		t.Fatalf("回读设置行失败: %v", err)
	}
	if enabled {
		t.Fatalf("开关应写为 false")
	}
	if lookback != 45 || extra != "/tmp/ghglobals-rules.json" {
		t.Fatalf("已退役的高级列不应被开关保存触碰（lookback_days=45, extra_rules_path 原值），实际 %d / %q", lookback, extra)
	}
	if !updated.After(seededUpdated) {
		t.Fatalf("updated 应被刷新（种子值 %v，实际 %v）", seededUpdated, updated)
	}

	// 无行项目首次 upsert：高级列保持 DDL 缺省，不出现半截配置。
	pid2 := seedGhRulesProject(t, r, "ghglobals-fresh-"+time.Now().Format("150405.000000"), false)
	if err := r.GitHubMonitor().UpsertSettings(ctx, &repo.GitHubMonitorSettings{
		ProjectID: pid2, Enabled: true,
	}); err != nil {
		t.Fatalf("无行项目 UpsertSettings 失败: %v", err)
	}
	var lookback2, blobRescan, notifyEnabled int
	var extra2 string
	if err := r.Pool().QueryRow(ctx, `
select lookback_days, extra_rules_path, blob_rescan::int, notify_enabled::int
from github_monitor_settings where project_id = $1`, pid2).
		Scan(&lookback2, &extra2, &blobRescan, &notifyEnabled); err != nil {
		t.Fatalf("回读新行失败: %v", err)
	}
	if lookback2 != 0 || extra2 != "" || blobRescan != 1 || notifyEnabled != 1 {
		t.Fatalf("新行高级列应保持 DDL 缺省（0 / '' / true / true），实际 %d / %q / %d / %d",
			lookback2, extra2, blobRescan, notifyEnabled)
	}
}
