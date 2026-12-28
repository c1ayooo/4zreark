package test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/service"
)

// github 数据源类型已整体下线（2026-12-28）：GitHub 凭据统一走检索 Token 池 /
// 仓库访问令牌（service/github_token.go），存量 github 行由启动迁移
// MigrateGitHubCredentials 并入检索池后删除。Create 必须在访问数据库前以
// 「不支持的数据源类型」拒绝（validateSourceInput 先于 DB 访问，本用例离线可跑）。
func TestCreateSourceRejectsGithubKind(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	svc := service.NewSourceService()
	_, err := svc.Create(ctx, service.SourceInput{
		Kind: "github", Name: "github-should-be-rejected", Enabled: true,
	})
	if err == nil {
		t.Fatal("kind=github 已下线，Create 应被拒绝")
	}
	if !strings.Contains(err.Error(), "不支持的数据源类型") {
		t.Fatalf("错误应提示「不支持的数据源类型」: %v", err)
	}
}
