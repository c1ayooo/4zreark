// pocsmith 是 CommitSentinel 的差分复现独立进程（v0.3 §7.6-7.9）。
//
// 为什么独立：docker build/run 吃满 CPU/磁盘，文档 §3.0 决策不让它和控制面
// 抢资源。它连同一个 PostgreSQL，只注册 sentinel_repro 队列的 worker，
// 与主进程的 SentinelQueue 共享 river_job 表、互不抢作业。
//
// 用法：
//
//	go build -o pocsmith ./cmd/pocsmith
//	CONFIG_PATH=config/config.yaml ZRE_PG_PASSWORD=... \
//	  pocsmith -workdir /var/lib/pocsmith -timeout 30
//
// 容器（DooD）部署时：镜像内需带 docker CLI、挂载 /var/run/docker.sock，
// 并用 -mount-source 指定 docker -v 的挂载源（命名卷名），否则 PoC 目录在
// 宿主 daemon 上不存在、PoC 容器读不到脚本。
//
// 未启用 sentinel 时直接退出（提示而非报错）；docker 不可用时启动即失败。
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/pocengine"
	"github.com/c1ayooo/4zreark/internal/sentinelsandbox"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

func main() {
	// busybox 子命令：靶场验证沙箱把本二进制复制进隔离容器，以
	// `<self> neutron-runner` 在容器内执行 nuclei 兼容模板（取代旧 nuclei
	// 二进制）。必须先于 flag 解析，避免子命令参数与本进程 flag 混淆。
	if len(os.Args) > 1 && os.Args[1] == "neutron-runner" {
		os.Exit(pocengine.RunnerMain(os.Args[2:], os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "poc-audit-runner" {
		os.Exit(pocengine.AuditRunnerMain(os.Args[2:], os.Stdout))
	}

	workdir := flag.String("workdir", "data/pocsmith", "PoC 文件沙箱目录（挂载进容器 /poc）")
	timeout := flag.Int("timeout", 30, "单次 PoC 执行超时秒数")
	mountSource := flag.String("mount-source", "", "docker -v 挂载源（DooD 部署填命名卷名；宿主机直跑留空）")
	cfgPath := os.Getenv("CONFIG_PATH")
	if cfgPath == "" {
		cfgPath = "config/config.yaml"
	}
	flag.Parse()

	cfg := config.LoadConfig(cfgPath)
	if !cfg.Sentinel.Enabled {
		log.Fatal("[pocsmith] sentinel.enabled=false，无需启动复现进程")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := sentinelsandbox.Available(ctx); err != nil {
		log.Fatalf("[pocsmith] %v", err)
	}
	if err := os.MkdirAll(*workdir, 0o755); err != nil {
		log.Fatalf("[pocsmith] 创建沙箱目录失败: %v", err)
	}

	pool, err := repo.Open(ctx, &cfg.Postgres)
	if err != nil {
		log.Fatalf("[pocsmith] 连接 PostgreSQL 失败: %v", err)
	}
	defer pool.Close()

	repro := service.NewReproService(*workdir, *timeout, *mountSource)
	verify := service.NewPocVerifyService(*workdir, *mountSource)
	client, err := service.NewSentinelReproClient(ctx, pool.Pool(), repro, verify)
	if err != nil {
		log.Fatalf("[pocsmith] %v", err)
	}
	if err := client.Start(ctx); err != nil {
		log.Fatalf("[pocsmith] 启动 worker 失败: %v", err)
	}
	log.Printf("[pocsmith] 已启动（queue=sentinel_repro,sentinel_poc_verify workdir=%s mount_source=%q timeout=%ds）——等待复现/靶场验证任务", *workdir, *mountSource, *timeout)

	<-ctx.Done()
	log.Println("[pocsmith] 收到退出信号，等待在跑任务收尾…")
	stopped := make(chan struct{})
	go func() {
		_ = client.Stop(context.Background())
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Minute):
		log.Println("[pocsmith] 收尾超时，强制退出")
	}
	log.Println("[pocsmith] 已退出")
}
