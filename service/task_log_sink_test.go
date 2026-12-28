package service

import (
	"reflect"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// 执行器把流水线模块的运行明细接进任务日志（修复 5）。
//
// PipelineConfig.ModuleLogSink 此前全仓没有赋值：wireModuleLogSink 在 nil 上直接 return，模块
// Logf 全部静默丢弃。开发库那 tasks 行 task_logs 里 category=fingerprint 恰好 1 行（执行器进度
// 循环写的「进入…阶段」），「指纹识别：累计 N 个站点」0 条。这里锁住执行器侧的两件事：
//  1. attachModuleLogSink 真的把出口放进 config（流水线在 Start() 里构建模块链后才接线，
//     所以必须在构造流水线之前赋值）；
//  2. 出口按模块名映射到任务日志的功能分类，进 streamRun 的日志缓冲（随 10 秒 ticker 批量落库）。
func TestStreamRunAttachModuleLogSink(t *testing.T) {
	run := newIngestTestRun(t, "example.com")
	cfg := &pipeline.PipelineConfig{}
	if cfg.ModuleLogSink != nil {
		t.Fatalf("前置：默认 config 不应带出口")
	}
	run.attachModuleLogSink(cfg)
	if cfg.ModuleLogSink == nil {
		t.Fatalf("attachModuleLogSink 后 config.ModuleLogSink 仍为 nil，模块明细会继续被丢弃")
	}

	cfg.ModuleLogSink("Fingerprint", "info", "指纹识别：累计 25 个站点")
	cfg.ModuleLogSink("PortScan", "warn", "a.example.com DNS 解析失败，跳过端口扫描")
	cfg.ModuleLogSink("PortPreparation", "info", "跳过 CDN 域名")
	cfg.ModuleLogSink("HTTPProbe", "warn", "b.example.com httpx 探活失败，回退纯 Go")
	cfg.ModuleLogSink("JSAudit", "info", "x.js source map 还原 3 个源文件进审计")
	cfg.ModuleLogSink("FileLeak", "warn", "备份文件探测请求失败")
	cfg.ModuleLogSink("SomethingNew", "error", "未登记的模块名也不能丢")

	want := []repo.TaskLogInsert{
		{Category: "fingerprint", Level: "info", Message: "指纹识别：累计 25 个站点"},
		{Category: "port_scan", Level: "warn", Message: "a.example.com DNS 解析失败，跳过端口扫描"},
		{Category: "port_scan", Level: "info", Message: "跳过 CDN 域名"},
		{Category: "fingerprint", Level: "warn", Message: "b.example.com httpx 探活失败，回退纯 Go"},
		{Category: "crawler", Level: "info", Message: "x.js source map 还原 3 个源文件进审计"},
		{Category: "sensitive", Level: "warn", Message: "备份文件探测请求失败"},
		{Category: "system", Level: "error", Message: "未登记的模块名也不能丢"},
	}
	if !reflect.DeepEqual(run.logRows, want) {
		t.Fatalf("任务日志缓冲不符:\n got %+v\nwant %+v", run.logRows, want)
	}
}
