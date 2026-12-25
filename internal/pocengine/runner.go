package pocengine

// runner.go：neutron-runner——本平台二进制的 busybox 式子命令
// （`<self> neutron-runner -u <目标> -t <模板>`）。
//
// 为什么不在宿主进程内直接执行：靶场验证的目标（pocverify-target）位于
// docker --internal 网络，宿主进程路由不可达；因此 sentinel_pocverify 把本
// 二进制复制进沙箱容器（只读 /poc），在「与靶场同内网」的容器里执行同一套
// 引擎。取代的是旧方案里复制进容器的 nuclei 二进制——引擎换成 neutron，
// 隔离模型不变（同内网、只读 /poc、512m/1cpu、容器 5 分钟硬超时）。
//
// rule-9 三层安全不减：执行走 Engine.Run（每模板 panic recover + 目标×模板
// 墙钟硬超时 + 目标×模板对全局节流），外层另有 runner 自身墙钟（-timeout，
// 默认须小于容器上限）兜底。
//
// 输出协议（stdout 逐行）：命中为一行 Result JSON（含 "template_id"），
// 收尾固定一行 {"summary":true,...}；stderr 只写诊断。退出码：0=执行完成
// （0 命中也算完成），2=参数或模板加载/编译失败，1=引擎执行失败。

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

// runnerWallClockDefault 默认墙钟（秒）：须小于沙箱容器的 5 分钟硬超时，
// 给判定与清理留出余量。
const runnerWallClockDefault = 240

// RunnerMain 是 neutron-runner 子命令入口。stdout 注入是为了可测：测试传
// bytes.Buffer 即可拿到命中与 summary 行。
func RunnerMain(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("neutron-runner", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("u", "", "目标 URL（靶场容器地址）")
	tmpl := fs.String("t", "", "nuclei 兼容 YAML 模板路径")
	wall := fs.Int("timeout", runnerWallClockDefault, "整体墙钟秒数")
	reqTimeout := fs.Int("rt", 10, "单请求超时秒数")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" || *tmpl == "" {
		fmt.Fprintln(os.Stderr, "neutron-runner: 需要 -u <目标> 与 -t <模板路径>")
		return 2
	}

	engine := &Engine{}
	id, err := engine.LoadTemplateFile(*tmpl, FilterOptions{TimeoutSeconds: *reqTimeout})
	if err != nil {
		fmt.Fprintf(os.Stderr, "neutron-runner: %v\n", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*wall)*time.Second)
	defer cancel()
	res, err := engine.Run(ctx, RunOptions{
		Targets:        []string{*target},
		Templates:      []string{id},
		RequestTimeout: *reqTimeout,
		RateLimit:      20,
		Concurrency:    1,
		MaxDuration:    time.Duration(*wall) * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "neutron-runner: 执行失败: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	for _, r := range res.Results {
		_ = enc.Encode(r)
	}
	_ = enc.Encode(map[string]any{
		"summary":          true,
		"total":            res.Total,
		"templates":        res.Templates,
		"duration_seconds": res.Duration.Seconds(),
	})
	return 0
}
