package test

import (
	"context"
	"testing"
	"time"
)

// GitHub 监控的两张表不在迁移文件里，靠运行期 Ensure 创建。启动流程在 M13 凭据迁移之前
// 调 EnsureSchema：全新库上迁移读 github_monitor_settings 不再撞上「表不存在」。
// 重复调用必须幂等（启动一次、各读写方法首次调用还会再调）。缺 ZRE_PG_PASSWORD 时跳过。
func TestGitHubMonitorEnsureSchemaIdempotent(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for i := 0; i < 2; i++ {
		if err := r.GitHubMonitor().EnsureSchema(ctx); err != nil {
			t.Fatalf("第 %d 次 EnsureSchema 失败: %v", i+1, err)
		}
	}
	var n int
	if err := r.Pool().QueryRow(ctx, `
		select count(*) from information_schema.tables
		 where table_schema = current_schema() and table_name in ('github_monitor_rules', 'github_monitor_settings')`).Scan(&n); err != nil {
		t.Fatalf("查表失败: %v", err)
	}
	if n != 2 {
		t.Errorf("两张表都应存在，得到 %d", n)
	}
}
