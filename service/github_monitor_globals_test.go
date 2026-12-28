package service

// 全局监控运行参数读取（github_monitor_service.go 的 loadGitHubMonitorGlobals）
// 的验收。loader 是非导出测试缝，按本仓惯例用例放 service 包内测试文件：
//   - TestLoadGlobalsReturnsDefaultsWhenRepoNil：数据层未就绪（repo.Default()==nil）
//     回默认值且不 panic——离线，任何环境都跑；
//   - TestGitHubMonitorGlobalsDefaultsWhenKeyMissing：app_settings 无键时回默认值
//     （blob 重扫 / 通知默认开，其余零值）——带库，缺 ZRE_PG_PASSWORD 跳过。

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// assertGlobalsDefaults 断言 gv 与 DDL 缺省一致：blob 重扫与通知默认开，其余零值。
func assertGlobalsDefaults(t *testing.T, gv githubMonitorGlobals) {
	t.Helper()
	if !gv.BlobRescan {
		t.Fatalf("缺省 blob_rescan 应为 true")
	}
	if !gv.NotifyEnabled {
		t.Fatalf("缺省 notify_enabled 应为 true")
	}
	if gv.IntervalSeconds != 0 || gv.RepoMaxAgeDays != 0 || gv.LookbackDays != 0 ||
		gv.BoilerplateRepos != 0 || gv.MaxBlobRescansPerRule != 0 || gv.ExtraRulesPath != "" {
		t.Fatalf("缺省高级参数应为零值，实际 %+v", gv)
	}
}

// TestLoadGlobalsReturnsDefaultsWhenRepoNil 数据层未就绪（如 worker 角色、测试进程）
// 时 loader 回默认值，不 panic——syncOnce 每 2 分钟都会调它，这里炸了监控就停。
func TestLoadGlobalsReturnsDefaultsWhenRepoNil(t *testing.T) {
	prev := repo.Default()
	repo.SetDefaultForTest(nil)
	t.Cleanup(func() { repo.SetDefaultForTest(prev) })

	assertGlobalsDefaults(t, loadGitHubMonitorGlobals(context.Background()))
}

// TestGitHubMonitorGlobalsDefaultsWhenKeyMissing app_settings 无
// github.monitor.runtime 键（全新部署的常态）→ 默认值。键先删后测，若库里原本
// 有值则结束时还原（共享开发库不留痕）。
func TestGitHubMonitorGlobalsDefaultsWhenKeyMissing(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	prev := repo.Default()
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(prev) })
	t.Cleanup(r.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var prior map[string]any
	had, err := r.Settings().Get(ctx, ghMonitorRuntimeSettingKey, &prior)
	if err != nil {
		t.Fatalf("读取现有全局参数失败: %v", err)
	}
	if had {
		t.Cleanup(func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer ccancel()
			_ = r.Settings().Set(cctx, ghMonitorRuntimeSettingKey, prior)
		})
	}
	if err := r.Settings().Delete(ctx, ghMonitorRuntimeSettingKey); err != nil {
		t.Fatalf("删除全局参数键失败: %v", err)
	}

	assertGlobalsDefaults(t, loadGitHubMonitorGlobals(ctx))
}
