package pipeline

import (
	"context"
	"testing"

	"github.com/c1ayooo/4zreark/scanner/scope"
)

// TestScreenshotHookRespectsScope 截图钩子的 URL 授权检查（评审 2026-12-27）：
// buildModuleChain 构造钩子后必须 hook.SetScope(p.scope)（与其他模块同款），
// 否则 ModuleRun 的 m.scope != nil 检查是空操作，scope 外 URL 也会被浏览器
// 截图（主动发包）。本测试锁住行为：scope 外 URL 不进预算、不进去重表、
// 不起截图协程；对照组证明无 scope 时同一条数据会进预算（拦截点唯一）。
// 数据照常透传下游——钩子的「跳过」是旁路跳过，不是断流。
func TestScreenshotHookRespectsScope(t *testing.T) {
	s := scope.New([]string{"example.com"})

	// scope 外 URL：不消耗预算、不进去重表。
	m := &ScreenshotHookModule{
		BaseModule: BaseModule{
			name:       "ScreenshotHook",
			ctx:        context.Background(),
			dupChecker: NewDuplicateChecker(),
		},
		projectID: 1,
		budget:    3,
		scope:     s,
	}
	m.SetInput(make(chan interface{}, 4))
	m.GetInput() <- AssetHttp{URL: "https://evil.test/login", Host: "evil.test"}
	close(m.GetInput())
	if err := m.ModuleRun(); err != nil {
		t.Fatalf("ModuleRun 失败: %v", err)
	}
	if m.used != 0 {
		t.Fatalf("scope 外 URL 不应消耗截图预算，实际消耗 %d 张", m.used)
	}
	if _, ok := m.hosts.Load("evil.test"); ok {
		t.Fatalf("scope 外 URL 不应进入同主机去重表")
	}

	// 对照组：未接 scope 时同一条数据会进预算（放行发生在 takeBudget 之前的
	// scope 检查——证明上面的拦截正是 scope 检查干的活）。目标用环回地址：
	// safehttp.CheckHost 确定性拒绝（红线 2），旁路协程在起浏览器、发包之前
	// 就返回，测试零网络零浏览器依赖；ctx 保持存活，避免 ModuleRun 的 select
	// 在 ctx.Done 与输入之间随机分叉。
	m2 := &ScreenshotHookModule{
		BaseModule: BaseModule{
			name:       "ScreenshotHook",
			ctx:        context.Background(),
			dupChecker: NewDuplicateChecker(),
		},
		projectID: 1,
		budget:    3,
	}
	m2.SetInput(make(chan interface{}, 4))
	m2.GetInput() <- AssetHttp{URL: "http://127.0.0.1:9/login", Host: "127.0.0.1"}
	close(m2.GetInput())
	if err := m2.ModuleRun(); err != nil {
		t.Fatalf("对照组 ModuleRun 失败: %v", err)
	}
	if m2.used != 1 {
		t.Fatalf("无 scope 时同一条数据应进预算（对照拦截点唯一），实际 %d", m2.used)
	}
}
