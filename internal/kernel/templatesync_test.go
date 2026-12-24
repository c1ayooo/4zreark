package kernel

// templatesync_test.go：模板仓同步接线的离线单测。
// 校验回调与 Manager 装配不碰 GitHub：合法性语义归 4zrecon 自己的测试，
// 这里守的是「接线正确」——校验阻断、审计可注入、配置原样映射。

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zrecon/source"
)

// TestNewTemplateSyncWiring：root 合法时 Manager 建好、tree/ 布局正确，
// audit 允许为 nil（internal 层不 import repo，operation_logs 由装配层注入）。
func TestNewTemplateSyncWiring(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewTemplateSync(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("NewTemplateSync: %v", err)
	}
	if got, want := mgr.TreeDir(), filepath.Join(root, "tree"); got != want {
		t.Fatalf("TreeDir = %q；要 %q", got, want)
	}
}

// TestNewTemplateSyncRejectsEmptyRoot：root 为空要报错且带中文包装。
func TestNewTemplateSyncRejectsEmptyRoot(t *testing.T) {
	_, err := NewTemplateSync(context.Background(), "", nil)
	if err == nil || !strings.Contains(err.Error(), "初始化模板仓同步失败") {
		t.Fatalf("空 root 应报「初始化模板仓同步失败」包装错误，实际 %v", err)
	}
}

// TestValidateTemplateTreeBlocks：不存在的目录必须被校验回调阻断（硬规则 9：
// 换入前必跑 template.Validate，error 阻断整趟）。
func TestValidateTemplateTreeBlocks(t *testing.T) {
	if err := validateTemplateTree(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatalf("不存在的模板目录应阻断换入")
	}
}

// TestTemplateSyncConfig：字段原样映射，不加工 token / 代理。
func TestTemplateSyncConfig(t *testing.T) {
	cfg := TemplateSyncConfig("c1ayooo/4zrecon-template", "main", "tok", "http://127.0.0.1:7890",
		360*time.Minute, true)
	if cfg.Repo != "c1ayooo/4zrecon-template" || cfg.Ref != "main" || cfg.Token != "tok" ||
		cfg.Proxy != "http://127.0.0.1:7890" || cfg.Interval != 360*time.Minute || !cfg.Force {
		t.Fatalf("配置映射不符: %+v", cfg)
	}
}

// TestTemplateRunnerStop：Runner 的 Stop 必须等 Run 循环退出后即时返回
// （停机链不许挂死）。manager.Run 的首拍延迟是 20s，远长于本用例的运行时间，
// Stop 能立刻返回本身就证明 ctx 取消打断了等待——不需要 sleep 型断言。
func TestTemplateRunnerStop(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewTemplateSync(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seenConfig int
	runner := StartTemplateSync(mgr, func() source.Config {
		seenConfig++
		return source.Config{Repo: "c1ayooo/4zrecon-template", Interval: time.Hour}
	})
	if runner.Manager() != mgr {
		t.Fatalf("Manager() 应返回底层 Manager")
	}
	runner.Stop()
	if seenConfig != 0 {
		t.Fatalf("Stop 之前不该有任何一拍读到配置（首拍延迟 20s），实际 %d", seenConfig)
	}
}
