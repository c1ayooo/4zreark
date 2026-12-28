package test

// GitHub 监控「有效开关」口径（repo 层）的带库验收：
//   - ListAllEnabledRules 的 coalesce(s.enabled, true)：没保存过设置的资产组默认参与监控，
//     显式关掉开关的排除，暂停采集的资产组排除（回归保护）；
//   - HasSettings 行存在性（面板 effective_enabled 的口径依据）。
//
// 缺 ZRE_PG_PASSWORD 时整体跳过。

import (
	"context"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// seedGhRulesProject 造一个资产组（paused 决定 collection_paused），返回项目 id；
// 规则/设置行外联到 projects（on delete cascade），清理删项目即全清。
func seedGhRulesProject(t *testing.T, r *repo.Repo, name string, paused bool) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var pid int64
	if err := r.Pool().QueryRow(ctx,
		`insert into projects (code, name, collection_paused) values ($1, $1, $2) returning id`,
		name, paused).Scan(&pid); err != nil {
		t.Fatalf("种资产组失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		// 依赖外键级联也应全清；显式删一遍以防表结构变动留下孤儿行
		_, _ = r.Pool().Exec(cctx, `delete from github_monitor_rules where project_id = $1`, pid)
		_, _ = r.Pool().Exec(cctx, `delete from github_monitor_settings where project_id = $1`, pid)
		_, _ = r.Pool().Exec(cctx, `delete from projects where id = $1`, pid)
	})
	return pid
}

// listHasProject 规则列表里是否包含该项目的规则（共享库里有其它项目的行，按项目过滤断言）。
func listHasProject(rules []repo.GitHubMonitorRule, pid int64) bool {
	for _, ru := range rules {
		if ru.ProjectID == pid {
			return true
		}
	}
	return false
}

// TestListAllEnabledRulesIncludesProjectWithoutSettingsRow 无 settings 行但规则启用
// → 入选（coalesce 默认开：未动过开关的资产组实际在参与监控）。
func TestListAllEnabledRulesIncludesProjectWithoutSettingsRow(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pid := seedGhRulesProject(t, r, "ghrules-nosettings-"+time.Now().Format("150405.000000"), false)
	if _, err := r.GitHubMonitor().CreateRule(ctx, &repo.GitHubMonitorRule{
		ProjectID: pid, Name: "nosettings", Keywords: []string{"example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("建规则失败: %v", err)
	}

	rules, err := r.GitHubMonitor().ListAllEnabledRules(ctx)
	if err != nil {
		t.Fatalf("ListAllEnabledRules 失败: %v", err)
	}
	if !listHasProject(rules, pid) {
		t.Fatalf("无 settings 行的资产组（规则启用）应入选监控，实际未入选")
	}
}

// TestListAllEnabledRulesExcludesExplicitlyDisabledSwitch settings 行 enabled=false
// → 排除（开关就是「暂停参与全局监控」）。
func TestListAllEnabledRulesExcludesExplicitlyDisabledSwitch(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pid := seedGhRulesProject(t, r, "ghrules-disabled-"+time.Now().Format("150405.000000"), false)
	if _, err := r.GitHubMonitor().CreateRule(ctx, &repo.GitHubMonitorRule{
		ProjectID: pid, Name: "disabled", Keywords: []string{"example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("建规则失败: %v", err)
	}
	if err := r.GitHubMonitor().UpsertSettings(ctx, &repo.GitHubMonitorSettings{
		ProjectID: pid, Enabled: false,
	}); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}

	rules, err := r.GitHubMonitor().ListAllEnabledRules(ctx)
	if err != nil {
		t.Fatalf("ListAllEnabledRules 失败: %v", err)
	}
	if listHasProject(rules, pid) {
		t.Fatalf("开关显式关闭的资产组应被排除，实际仍入选")
	}
}

// TestListAllEnabledRulesExcludesPausedProject projects.collection_paused=true
// → 排除（回归保护：暂停采集的资产组不参与监控，与开关无关）。
func TestListAllEnabledRulesExcludesPausedProject(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pid := seedGhRulesProject(t, r, "ghrules-paused-"+time.Now().Format("150405.000000"), true)
	if _, err := r.GitHubMonitor().CreateRule(ctx, &repo.GitHubMonitorRule{
		ProjectID: pid, Name: "paused", Keywords: []string{"example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("建规则失败: %v", err)
	}

	rules, err := r.GitHubMonitor().ListAllEnabledRules(ctx)
	if err != nil {
		t.Fatalf("ListAllEnabledRules 失败: %v", err)
	}
	if listHasProject(rules, pid) {
		t.Fatalf("暂停采集的资产组应被排除，实际仍入选")
	}
}

// TestHasSettingsReflectsRowExistence 行存在性：无行 → false；Upsert 后 → true。
// GetSettings 对缺行返回 Enabled=false 的零值结构，面板要靠本方法算 effective_enabled。
func TestHasSettingsReflectsRowExistence(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pid := seedGhRulesProject(t, r, "ghrules-hassettings-"+time.Now().Format("150405.000000"), false)

	has, err := r.GitHubMonitor().HasSettings(ctx, pid)
	if err != nil {
		t.Fatalf("HasSettings 失败: %v", err)
	}
	if has {
		t.Fatalf("未保存过设置的资产组 HasSettings 应为 false")
	}

	if err := r.GitHubMonitor().UpsertSettings(ctx, &repo.GitHubMonitorSettings{
		ProjectID: pid, Enabled: true,
	}); err != nil {
		t.Fatalf("写设置失败: %v", err)
	}
	has, err = r.GitHubMonitor().HasSettings(ctx, pid)
	if err != nil {
		t.Fatalf("Upsert 后 HasSettings 失败: %v", err)
	}
	if !has {
		t.Fatalf("保存设置后 HasSettings 应为 true")
	}
}
