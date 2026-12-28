package pipeline

import (
	"context"
	"sync"
	"testing"

	"github.com/c1ayooo/4zreark/models"
)

// 模块运行明细必须能到达 executor 注入的出口。
//
// PipelineConfig.ModuleLogSink 的注释写着「executor 装配时注入，落 task_logs」，但全仓没有任何
// 赋值——wireModuleLogSink 在 nil 上直接 return，所有模块 Logf（含指纹模块每 25 站一条的
// 「指纹识别：累计 N 个站点」）静默丢弃，任务日志页只剩执行器自己写的阶段进出两行。
// 这里锁住接线本身：模块链建好后每个模块的 Logf 都带自己的模块名到达出口。
// executor 侧的注入与分类映射见 service/task_log_sink_test.go。
func TestWireModuleLogSinkReachesEveryModule(t *testing.T) {
	cfg := DefaultPipelineConfig()
	cfg.SubdomainScan = false
	cfg.PortScan = true
	cfg.Fingerprint = true
	cfg.HTTPProbeScan = true
	cfg.WebCrawler = false
	cfg.DirScan = false
	cfg.SensitiveScan = false
	cfg.VulnScan = false

	var mu sync.Mutex
	var got []string
	cfg.ModuleLogSink = func(module, level, message string) {
		mu.Lock()
		got = append(got, module+"|"+level+"|"+message)
		mu.Unlock()
	}
	p := NewStreamingPipeline(context.Background(), &models.Task{}, cfg)
	if err := p.buildModuleChain(); err != nil {
		t.Fatalf("构建模块链失败: %v", err)
	}
	p.wireModuleLogSink()

	if p.portScanModule == nil || p.fingerprintModule == nil || p.httpProbeModule == nil {
		t.Fatalf("模块链不完整：port=%v fp=%v probe=%v", p.portScanModule, p.fingerprintModule, p.httpProbeModule)
	}
	p.portScanModule.Logf("warn", "%s DNS 解析失败，跳过端口扫描", "a.example.com")
	p.fingerprintModule.Logf("info", "指纹识别：累计 %d 个站点", 25)
	p.httpProbeModule.Logf("warn", "%s httpx 探活失败，回退纯 Go：%v", "b.example.com", context.Canceled)

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"PortScan|warn|a.example.com DNS 解析失败，跳过端口扫描",
		"Fingerprint|info|指纹识别：累计 25 个站点",
		"HTTPProbe|warn|b.example.com httpx 探活失败，回退纯 Go：context canceled",
	}
	if len(got) != len(want) {
		t.Fatalf("出口收到 %d 条，期望 %d 条：%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 条 = %q，期望 %q", i+1, got[i], want[i])
		}
	}
}

// 没注入出口时接线是空操作（模块 Logf 本身 nil-safe）。
func TestWireModuleLogSinkWithoutSinkIsNoop(t *testing.T) {
	cfg := DefaultPipelineConfig()
	cfg.SubdomainScan = false
	cfg.PortScan = true
	cfg.Fingerprint = true
	p := NewStreamingPipeline(context.Background(), &models.Task{}, cfg)
	if err := p.buildModuleChain(); err != nil {
		t.Fatalf("构建模块链失败: %v", err)
	}
	p.wireModuleLogSink()
	p.portScanModule.Logf("info", "不应 panic")
}
