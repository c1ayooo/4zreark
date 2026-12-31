// 4zreark - 资产侦察与漏洞管理平台
// 作者: c1ayoo

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	// 精简容器（scratch/alpine）常无系统 tzdata：cruise 的 CRON_TZ 调度依赖它。
	_ "time/tzdata"

	"github.com/c1ayooo/4zreark/api"
	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/pocengine"
	"github.com/c1ayooo/4zreark/internal/recon/cdnmatch"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap"
	"github.com/c1ayooo/4zreark/internal/toolruntime"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/router"
	"github.com/c1ayooo/4zreark/service"

	"github.com/gin-gonic/gin"
)

// AppVersion 平台版本号；Release 构建经 ldflags 注入（-X .../service.AppVersion）。
// 本地/源码构建为 "dev"。
var AppVersion = "dev"

func init() {
	service.AppVersion = AppVersion
}

func main() {
	// busybox 子命令：靶场验证沙箱把本二进制复制进隔离容器，以
	// `<self> neutron-runner` 在容器内用内置 neutron 引擎执行 nuclei 兼容
	// 模板（internal/pocengine.RunnerMain，取代旧 nuclei 二进制）。详见
	// service/sentinel_pocverify.go 与 internal/pocengine/runner.go。
	if len(os.Args) > 1 && os.Args[1] == "neutron-runner" {
		os.Exit(pocengine.RunnerMain(os.Args[2:], os.Stdout))
	}
	// L2 防投毒审计容器内只运行这个最小转发器；模型密钥留在宿主代理。
	if len(os.Args) > 1 && os.Args[1] == "poc-audit-runner" {
		os.Exit(pocengine.AuditRunnerMain(os.Args[2:], os.Stdout))
	}

	// 分布式部署时用命令行覆盖节点身份；配置文件/service 环境变量同样生效。
	roleFlag := flag.String("role", "", "节点角色: all|master|worker（覆盖配置）")
	nameFlag := flag.String("node-name", "", "节点展示名（覆盖配置）")
	idFlag := flag.String("node-id", "", "节点唯一标识（覆盖配置）")
	maxTasksFlag := flag.Int("max-tasks", 0, "单节点并发任务数（覆盖配置）")
	platformURLFlag := flag.String("platform-url", "", "worker 连接的平台地址（覆盖配置）")
	tokenFlag := flag.String("node-token", "", "worker 节点密钥（覆盖配置）")
	flag.Parse()

	// Get executable directory for config path
	execPath, err := os.Executable()
	if err != nil {
		log.Fatalf("Failed to get executable path: %v", err)
	}
	execDir := filepath.Dir(execPath)

	// Windows 自更新接力：以 .new 启动的进程把正式名让给自己，下次仍从原路径启动。
	if strings.HasSuffix(execPath, ".new") {
		base := strings.TrimSuffix(execPath, ".new")
		_ = os.Remove(base)
		if rerr := os.Rename(execPath, base); rerr == nil {
			execPath = base
			execDir = filepath.Dir(execPath)
		}
	}

	// 自更新留下的旧二进制：新进程已经跑起来了，直接清掉，目标机不留垃圾。
	_ = os.Remove(execPath + ".old")

	// 配置原文留在内存：自更新 exec 重启要用同一份内容把 fd 0 重新灌满，
	// 目标机不允许落地配置文件。
	cfg, rawConfig := loadConfig(execDir)
	service.SetConfigSource(rawConfig)

	if *roleFlag != "" {
		cfg.Node.Role = *roleFlag
	}
	if *nameFlag != "" {
		cfg.Node.Name = *nameFlag
	}
	if *idFlag != "" {
		cfg.Node.ID = *idFlag
	}
	if *maxTasksFlag > 0 {
		cfg.Node.MaxTasks = *maxTasksFlag
	}
	if *platformURLFlag != "" {
		cfg.Node.PlatformURL = *platformURLFlag
	}
	if *tokenFlag != "" {
		cfg.Node.Token = *tokenFlag
	}
	if cfg.Node.Role != "" &&
		cfg.Node.Role != config.NodeRoleAll &&
		cfg.Node.Role != config.NodeRoleMaster &&
		cfg.Node.Role != config.NodeRoleWorker {
		log.Fatalf("无效的节点角色 %q（可选 all|master|worker）", cfg.Node.Role)
	}
	cfg.Node.Normalize()

	// 单节点并发：node.max_tasks > scanner.worker_count > 5
	workerCount := cfg.Node.MaxTasks
	if workerCount <= 0 {
		workerCount = cfg.Scanner.WorkerCount
	}
	if workerCount <= 0 {
		workerCount = 5
	}
	if workerCount > service.MaxNodeWorkers {
		workerCount = service.MaxNodeWorkers
	}
	cfg.Node.MaxTasks = workerCount

	// worker 不连接数据库：只拿 platform_url + 可吊销 token 连平台。
	if cfg.Node.Role == config.NodeRoleWorker {
		runRemoteWorker(cfg, workerCount)
		return
	}

	// Set Gin mode
	gin.SetMode(cfg.Server.Mode)

	// ---------------------------------------------------------------- PostgreSQL
	// 唯一存储。连接 + 启动自检（连接、迁移账本、必需表、当月/次月分区）任一项不过即以退出码 2 退出。
	initCtx, initCancel := context.WithTimeout(context.Background(), 15*time.Second)
	pg, pgErr := repo.Open(initCtx, &cfg.Postgres)
	if pgErr == nil {
		pgErr = pg.SelfCheck(initCtx)
	}
	initCancel()
	if pgErr != nil {
		log.Printf("[FATAL] PostgreSQL 启动自检失败: %v", pgErr)
		os.Exit(2)
	}
	defer pg.Close()
	log.Println("PostgreSQL 就绪，启动自检通过")

	// 对话工作台：conversation/message 是既有表，这里只补 skill/model/事件列与新表。
	if err := repo.Default().Chat().EnsureChatSchema(context.Background()); err != nil {
		log.Printf("[FATAL] 对话表结构初始化失败: %v", err)
		os.Exit(2)
	}

	// 巡航误报修复的小增量 DDL（迁移文件之外的 runtime Ensure，均幂等）：
	// 通知冷却表 + 站点巡检文本样本列。失败不阻断启动，冷却退化为直发。
	if err := repo.Default().NotifyCooldowns().Ensure(context.Background()); err != nil {
		log.Printf("[WARN] 通知冷却表初始化失败（冷却将退化为直发）: %v", err)
	}
	if err := service.EnsureSiteWatchSchema(context.Background()); err != nil {
		log.Printf("[WARN] 站点巡检文本样本列初始化失败: %v", err)
	}
	if err := service.EnsureSiteSnapshotSchema(context.Background()); err != nil {
		log.Printf("[WARN] 站点页面快照表初始化失败（首次使用时重试）: %v", err)
	}
	if n, err := service.InitSensitiveRules(context.Background()); err != nil {
		log.Printf("[WARN] 敏感规则初始化失败（界面操作时会重试）: %v", err)
	} else {
		log.Printf("[Sensitive] 已加载 %d 条启用的敏感规则", n)
	}
	if err := service.ResumeExportJobs(context.Background()); err != nil {
		log.Printf("[WARN] 导出中心启动恢复失败（首次操作时会重试）: %v", err)
	} else {
		log.Println("[ExportCenter] 异步导出 worker 已启动")
	}
	// 高危待捕检索的轮转列（同上，迁移文件之外的 runtime Ensure）。缺了它检索
	// 只会静默空转，所以启动时兜底；失败不阻断启动，检索退化为不运行并留日志。
	if err := repo.Default().Intels().EnsureHuntingSchema(context.Background()); err != nil {
		log.Printf("[WARN] 高危待捕检索列初始化失败（PoC 检索将不运行）: %v", err)
	}
	// GitHub 泄露监控的两张表（github_monitor_rules / github_monitor_settings）不在迁移
	// 文件里，由运行期 Ensure 创建，读写方法首次调用时自动执行。下面的 M13 凭据迁移
	// 启动得比监控的首次使用早，全新库上会读到「relation "github_monitor_settings"
	// does not exist」——这里先建好。失败不阻断启动，各读写方法仍会在首次使用时重试。
	if err := repo.Default().GitHubMonitor().EnsureSchema(context.Background()); err != nil {
		log.Printf("[WARN] GitHub 监控表初始化失败（首次使用时重试）: %v", err)
	}

	if n, err := service.SeedSentinelSkills(context.Background()); err != nil {
		log.Printf("[WARN] 内置审计技能写入失败（界面将回退到内置清单）: %v", err)
	} else if n > 0 {
		log.Printf("[Sentinel] 已写入 %d 个内置审计技能", n)
	}
	// 内置技能信号的启动期兜底（与 migration_sentinel_skill_signals.sql 同闸同回填，只做一次）：
	// 只换二进制、不跑 apply_all 的升级路径上，信号两列是 EnsureChatSchema 补的空数组、seed
	// 补不回来，选择器会静默失效——技能只能显式指定。失败不阻断启动，但要说清后果。
	if n, err := service.BackfillBuiltinSkillSignals(context.Background()); err != nil {
		log.Printf("[WARN] 内置审计技能信号回填失败（未跑 apply_all 的升级会让技能只能显式指定）: %v", err)
	} else if n > 0 {
		log.Printf("[Sentinel] 已为 %d 个内置审计技能回填信号（等价于 migration_sentinel_skill_signals；其余迁移仍需执行 docs/sql/apply_all.sh）", n)
	}

	// 出网代理解析的数据源：规则同步/工具下载/情报等出网点从这里取代理设置。
	outbound.SetStore(repo.Default().Settings())

	// 代理节点池的出口提供者（P4）：三域策略（network.proxy.policies）引用的
	// 节点经这里解析成出口 URL（service 层解密凭据、过滤禁用节点）。worker
	// 在此之前已返回（不连数据库），不会执行到。
	outbound.SetNodeProvider(service.NewProxyPoolService())

	// spacemap 引擎自定义端点：数据源 endpoint 同步写在 app_settings 的
	// spacemap.baseurl.<引擎> 键（如 zoomeye 国内账号配 api.zoomeye.org）。
	// 这里注入回读钩子；repo 不可用（worker）时保持 nil = 内置默认端点。
	if r := repo.Default(); r != nil {
		spacemap.DefaultBaseURLResolver = func(provider string) string {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var v string
			ok, err := r.Settings().Get(ctx, spacemap.BaseURLSettingsKey(provider), &v)
			if err != nil || !ok {
				return ""
			}
			return strings.TrimSpace(v)
		}
	}

	// CDN/WAF/云 IP 段外部索引（cdnmatch）加载状态：加载失败会静默退回
	// 内置精选表（国内 CDN 无段），这里把后果说清。
	if info := cdnmatch.SourcesInfoOf(); info.Error != "" || !info.Loaded {
		log.Printf("[WARN] CDN IP 段外部索引不可用（%s），退回内置精选表：国内 CDN 的 IP 判定会大量漏判", info.Error)
	} else {
		log.Printf("CDN IP 段外部索引就绪：%d 网段 / %d 厂商", info.Ranges, info.Providers)
	}

	// 安全审计 M13：存量明文凭据（数据源会话 / Token 池 / 监控 / 通知）启动迁移。
	// 未配置 ZRE_SECRET_KEY 时跳过并告警；配置后重启自动完成。
	service.GoSafe("migrate-plaintext-secrets", func() {
		service.MigratePlaintextSecrets(context.Background())
	})

	// 恢复上次部署的 rem 反连隧道：按 data/tunnels 下的记录交给 pier 的 rem 引擎监督
	// （后台执行，不拖慢启动）；停机收尾时停掉全部引擎，下次启动再按记录重拉。
	api.RestoreRemTunnels()
	defer api.StopRemTunnels()

	if cfg.Node.RunsControlPlane() {
		// JWT 签名密钥是随仓库入库的默认值时拒绝启动：任何知道该值的人都能
		// 伪造 role=admin 的 JWT 完全接管平台。确有内网隔离把握可用
		// ZRE_ALLOW_DEFAULT_SECRET=1 显式放行，但正确做法是配置随机密钥。
		if cfg.JWT.JWTSecretIsDefault() && os.Getenv("ZRE_ALLOW_DEFAULT_SECRET") != "1" {
			log.Fatalf("[FATAL] jwt.secret 仍是随仓库分发的默认值，拒绝启动控制面。" +
				"请设置随机密钥（环境变量 ZRE_JWT_SECRET 或配置文件 jwt.secret，" +
				"如 $(openssl rand -hex 32)）；确要带默认密钥运行请显式设置 ZRE_ALLOW_DEFAULT_SECRET=1")
		}

		// 不再自动生成默认管理员：首次部署由前端引导到初始化页，
		// 由使用者自行创建第一个管理员账号（见 /api/auth/bootstrap）。

		// Scan POC directory for auto-import
		log.Println("Scanning POC directory...")
		pocService := service.NewPOCService()
		pocDir := filepath.Join(execDir, "..", "pocs")
		if envPocDir := os.Getenv("POC_DIR"); envPocDir != "" {
			pocDir = envPocDir
		}
		// If pocs directory not found at execDir, try current directory
		if _, err := os.Stat(pocDir); os.IsNotExist(err) {
			pocDir = "pocs"
		}
		// Create pocs directory if it doesn't exist
		if _, err := os.Stat(pocDir); os.IsNotExist(err) {
			if mkErr := os.MkdirAll(pocDir, 0755); mkErr == nil {
				log.Printf("Created POC directory: %s", pocDir)
			}
		}
		pocService.ScanPOCDirectory(pocDir)
	} else {
		log.Printf("[Node] role=worker，跳过管理员初始化与 POC 目录导入（控制面负责）")
	}

	// 节点网关：worker 通过 WebSocket 连上来，master 通过它派单。
	nodeHub := api.NewNodeHub()

	// 引擎查询额度落账：worker 的 scan_done 上报与本地执行（all 角色）共用。
	engineBudget := service.GetEngineBudgetService()
	engineUsageReport := func(m map[string]int) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		engineBudget.ConsumeMany(ctx, m)
	}
	nodeHub.SetEngineUsageSink(engineUsageReport)
	service.SetEngineUsageSink(engineUsageReport)
	service.SetTaskCancelNotifier(func(taskID string) {
		nodeHub.CancelTask(taskID)
	})

	// worker 二进制托管：节点心跳回包里比对版本，不一致就从这个地址拉新版自更新。
	workerBinaryPath := os.Getenv("ZRE_WORKER_BINARY")
	if workerBinaryPath == "" {
		workerBinaryPath = filepath.Join("data", "dist", "worker-linux-amd64.gz")
	}
	// 托管包缺失时用平台自身二进制补一份（master 与 worker 同二进制）：瘦安装的
	// 引导脚本与心跳自更新都从这里取，缺了节点首次启动就自取失败。
	workerBinaryPath = api.SeedNodeBinaryForGateway(workerBinaryPath)
	nodeBinaryHandler := api.NewNodeBinaryHandler(workerBinaryPath)
	nodeHub.SetBinaryVersionFn(nodeBinaryHandler.Version)
	// 托管工具清单哈希：worker 心跳比对，不一致时拉清单同步工具。
	nodeToolsHandler := api.NewNodeToolsHandler()
	nodeHub.SetToolsHashFn(nodeToolsHandler.ManifestHash)

	// 节点专用 HTTPS 网关：独立端口 + TLS，只暴露 /api/node/*，不复用 Web 端口。
	if cfg.Node.GatewayPort == cfg.Server.Port {
		log.Fatalf("[FATAL] node.gateway_port(%d) 不能和 server.port(%d) 相同", cfg.Node.GatewayPort, cfg.Server.Port)
	}
	gatewayTLS, gerr := service.EnsureNodeGatewayTLS(&cfg.Node)
	if gerr != nil {
		log.Fatalf("[FATAL] 准备节点网关 TLS 失败: %v", gerr)
	}
	gatewayRouter := router.SetupNodeGatewayRouter(nodeHub, nodeBinaryHandler)
	// 网关与主 Web 同款超时（审计 M11）+ 显式 http.Server 以支持 Shutdown：
	// RunTLS 裸起既没有读/写/空闲超时（慢连接可占满 fd），也拿不到 *http.Server
	// 挂进关停链——停机时在跑的 worker 回传会被硬切。
	gatewaySrv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Node.GatewayPort),
		Handler:           gatewayRouter,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	// 网关挂了（起不来/监听器死亡）不能 log.Fatalf：那会绕过全部 defer 直接退进程，
	// 在跑的扫描收不了尾。把错误送回主 goroutine，走统一的优雅关停链。
	// 主 Web 监听器同样投递到这里，两条监听链共用一条收尾路径。
	fatalCh := make(chan error, 3)
	go func() {
		log.Printf("[NodeGateway] HTTPS listening on %s", gatewaySrv.Addr)
		if err := gatewaySrv.ListenAndServeTLS(gatewayTLS.CertFile, gatewayTLS.KeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatalCh <- fmt.Errorf("节点网关停止/失败: %w", err)
		}
	}()

	// 扫描执行器：master 与 all 同为控制面、行为等价——优先把任务派给已连接的
	// 远程节点；node.local_scan 开启（默认）时没有可用远程节点就回退本机扫描。
	var taskExecutor *service.TaskExecutor
	taskExecutor = service.NewTaskExecutor(workerCount)
	taskExecutor.SetIdentity(cfg.Node.ID, cfg.Node.Name)
	taskExecutor.SetDispatcher(nodeHub)
	if cfg.Node.LocalScanEnabled() {
		taskExecutor.SetLocalFallback(true)
		log.Printf("[Node] role=%s，本机扫描已启用，%d 个本地扫描 worker（有远程节点时优先派发）", cfg.Node.Role, workerCount)
	} else {
		log.Printf("[Node] role=%s，本机扫描已关闭（node.local_scan=false），%d 个调度 worker 等待远程节点连接", cfg.Node.Role, workerCount)
	}
	taskExecutor.Start()
	defer taskExecutor.Stop()

	// 节点离线看门狗：心跳超时置离线并推 IM，恢复后再推一条。
	service.StartNodeWatchdog(context.Background())

	// River 扫描队列：master/all 都运行 River Work（master 派单，all 本地执行）。
	queueCtx := context.Background()
	scanQueue, qErr := service.NewScanQueue(queueCtx, pg.Pool(), workerCount, taskExecutor, true)
	if qErr != nil {
		log.Printf("[FATAL] 初始化 River 扫描队列失败: %v", qErr)
		os.Exit(2)
	}
	service.SetDefaultScanQueue(scanQueue)
	if err := scanQueue.MigrateLegacy(queueCtx); err != nil {
		log.Printf("[Node] 旧 task_jobs 扫描作业迁移失败（可忽略，任务仍可在新队列重试）: %v", err)
	}
	if err := scanQueue.Start(queueCtx); err != nil {
		log.Printf("[FATAL] 启动 River 扫描队列失败: %v", err)
		os.Exit(2)
	}
	// 僵尸任务回收：节点离线或长时间无进展的 running 任务自动置失败并取消 River job。
	service.StartStaleTaskReaper(queueCtx)

	// 提交哨兵：采集（collect）/ 判定（judge）两个 River 队列。
	// 与 ScanQueue 各自持有 river.Client，共用同一连接池与 river_job 表，
	// 队列集合互不重叠，因此不会抢对方的作业。
	if cfg.Sentinel.Enabled {
		sentinelSource := service.NewSentinelSource(cfg.Sentinel)
		sentinelJudge := service.NewSentinelJudge(cfg.Sentinel, cfg.LLM)
		// 仓级 AI 审计服务（审计任务工作区）：审计 worker 从进程级单例取用，
		// 必须在队列启动前注册，否则入队作业会因服务未初始化而失败。
		service.SetDefaultSentinelAuditService(service.NewSentinelAuditService(cfg.Sentinel, cfg.LLM))
		sentinelQueue, sErr := service.NewSentinelQueue(queueCtx, pg.Pool(), cfg.Sentinel, sentinelSource, sentinelJudge, true)
		if sErr != nil {
			log.Printf("[Sentinel] 初始化提交哨兵队列失败（功能降级为不可用）: %v", sErr)
		} else {
			service.SetDefaultSentinelQueue(sentinelQueue)
			if err := sentinelQueue.Start(queueCtx); err != nil {
				log.Printf("[Sentinel] 启动提交哨兵队列失败: %v", err)
			} else {
				service.GoSafe("sentinel-scheduler", func() { sentinelQueue.RunScheduler(queueCtx) })
			}
			defer func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if err := sentinelQueue.Stop(stopCtx); err != nil {
					log.Printf("[Sentinel] 停止提交哨兵队列失败: %v", err)
				}
			}()
		}
	}

	// 启动并发预算：所有队列共享 pgxpool，超出时先降 Gate、再降通用队列、最后降探测。
	budget := service.ComputeConcurrencyBudget(cfg)
	for _, w := range budget.Warnings {
		log.Printf("[Budget] %s", w)
	}
	log.Printf("[Budget] scan=%d gate=%d collect=%d judge=%d repro=%d audit=%d task=%d probe=%d intel=%d publish=%d total=%d max_conns=%d",
		budget.Scan, budget.Gate, budget.Collect, budget.Judge, budget.Repro, budget.Audit,
		budget.TaskQueue, budget.Probe, budget.Intel, budget.Publish, budget.Total, budget.MaxConns)

	// 信息收集侧 AI Gate（影子）：独立 River 队列，默认 off。
	// 只消费 raw 快照、写 ai_gate_verdicts，不参与扫描调度/重试/限流，不阻塞主链。
	if cfg.Collection.GateMode == "shadow" || cfg.Collection.GateMode == "enforce" {
		if gate := service.NewCollectionGate(cfg.LLM); gate != nil {
			gateQueue, gerr := service.NewCollectionGateQueue(queueCtx, pg.Pool(), gate, budget.Gate, true)
			if gerr != nil {
				log.Printf("[CollectionGate] 初始化失败（Gate 不可用）: %v", gerr)
			} else {
				service.SetDefaultCollectionGateQueue(gateQueue)
				if err := gateQueue.Start(queueCtx); err != nil {
					log.Printf("[CollectionGate] 启动失败: %v", err)
				} else {
					log.Printf("[CollectionGate] 影子队列已启动（queue=%s workers=%d）",
						service.CollectionGateQueueName, budget.Gate)
					defer func() {
						stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
						defer cancel()
						_ = gateQueue.Stop(stopCtx)
					}()
				}
			}
		}
	}

	// 先停 River（不再拉新作业），再由 taskExecutor.Stop 取消本地流水线/派单。
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if err := scanQueue.Stop(stopCtx); err != nil {
			log.Printf("[Node] 停止 River 队列失败: %v", err)
		}
	}()

	// 本机自动节点：控制面进程把自己登记成扫描节点（scanner_nodes.is_local=true，
	// 节点页标「本机」）；node.local_scan=false 时回退旧行为，不注册、只派远程。
	if cfg.Node.LocalScanEnabled() {
		nodeRuntime := service.NewNodeRuntime(&cfg.Node, cfg.Server.Port, taskExecutor)
		nodeRuntime.Start()
		defer nodeRuntime.Stop()
	}

	// Start cruise scheduler
	log.Println("Starting cruise scheduler...")
	cruiseService := service.NewCruiseService()
	if err := cruiseService.Start(); err != nil {
		log.Printf("Warning: Failed to start cruise scheduler: %v", err)
	}
	log.Println("Cruise scheduler started")
	defer cruiseService.Stop()

	// 信息收集阶段编排对账：完成钩子丢失时（master 派单场景）由它推进计划。
	collectionPlanSvc := service.GetCollectionPlanService()
	collectionPlanSvc.StartReconciler(context.Background())
	defer collectionPlanSvc.Stop()

	// Start asset governance cycle scheduler（种子 → 计划 → 批次，每 60 秒推进一次）
	log.Println("Starting governance cycle scheduler...")
	cycleService := service.NewCycleService()
	cycleService.Start()
	// 任务日志：每小时按留存时段自动清空（时段可在任务日志页调整）
	taskLogSvc := service.NewTaskLogService()
	taskLogSvc.StartRetention()
	log.Println("Governance cycle scheduler started")
	defer cycleService.Stop()

	// Start asset probe executor（批次执行单元 → 真实 HTTP 探测 → 写回站点连通性）
	log.Println("Starting asset probe executor...")
	probeExecutor := service.NewProbeExecutor(budget.Probe)
	probeExecutor.Start()
	log.Println("Asset probe executor started")
	defer probeExecutor.Stop()

	// 惰性 worker 启动保障：种子收集与 ICP 查询的 worker 原是首次请求才拉起，
	// 重启后残留的 queued 任务会滞留到下一次人工触发。启动时立即拉起并恢复。
	service.GetSeedCollectionService().EnsureStarted()
	service.DefaultICPService().EnsureStarted()

	// 自动存活验证：新扫描/导入的 pending 站点后台探测，不等人工点。
	// 开关与参数在 config site_liveness 段（环境变量可单项覆盖）。
	if service.SiteLivenessEnabled() {
		autoVerify := service.NewAutoVerifyService()
		autoVerify.Start()
		log.Println("Auto verify scheduler started")
		defer autoVerify.Stop()
	}

	// Start retention scheduler（scan_results / raw_records / verifications / events）
	log.Println("Starting data retention scheduler...")
	retentionService := service.NewRetentionService()
	retentionService.Start()
	defer retentionService.Stop()
	log.Println("Data retention scheduler started")

	// 内置指纹种子落库：只补 source='seed'。种子是内置规则集里唯一没有其他入库
	// 路径的组：模板仓规则走 kernel 模板同步循环，fingers 快照由治理页手动全量
	// 同步；种子若不落库，扫描器按规则名写的命中映射不到 rule_id，只能被丢弃。
	// 这里单独补一次，幂等（按 name/rule_hash upsert）。
	if r := repo.Default(); r != nil {
		seedCtx, cancelSeed := context.WithTimeout(context.Background(), 90*time.Second)
		if st, err := service.NewFingerprintSyncService().SyncSeedRules(seedCtx); err != nil {
			log.Printf("Warning: 内置指纹种子落库失败: %v", err)
		} else if st.Rules > 0 {
			log.Printf("内置指纹种子已落库: 规则 %d 条，写入 %d 条，同名合并 %d，跳过 %d",
				st.Rules, st.Imported, st.Merged, st.Skipped)
		}
		cancelSeed()
	}

	// 技术栈画像清洗：历史上敏感特征名（Linkfinder 等）被当成技术栈写入，
	// tech 只增不减，不清就永远留在画像里。扫描侧已禁止写入，这里清存量。
	if r := repo.Default(); r != nil {
		cleanCtx, cancelClean := context.WithTimeout(context.Background(), 60*time.Second)
		if _, err := service.CleanupNonTechLabels(cleanCtx); err != nil {
			log.Printf("Warning: 技术栈画像清洗失败: %v", err)
		}
		cancelClean()
	}

	// ---- 4zrecon 内核接线（契约 intel-module §C.0）：情报表 DDL → intel 同步
	// 调度（NVD/KEV/GHSA/EPSS/PoC）→ 模板仓同步（fingers/ → 指纹库）。重源
	//（EPSS、PoC 检索、全量回填）默认关闭，前两个走设置键、后一个走环境变量，
	// 管理员显式开启（硬规则 4）。worker 无库，只在控制面启动。
	if cfg.Node.RunsControlPlane() {
		// GitHub 取号统一走 service/github_token.go 的三档解析器。内核与
		// toolruntime 是 internal 包、不得 import service，取号在这里装配期注入：
		// toolruntime 是懒加载单例（Default()），main 不构造其 Manager，
		// 直接调包级注入函数即可；内核同步每轮经 KernelSyncConfig 闭包重新取号。
		toolruntime.SetGitHubTokenFn(func() string {
			return service.ResolveGitHubToken(context.Background(), service.GitHubTokenRepoAccess)
		})
		// 启动日志只打来源枚举，不打值（硬规则 6）。
		log.Printf("[GitHubTokens] 仓库访问令牌来源: %s",
			service.GitHubTokenSource(context.Background(), service.GitHubTokenRepoAccess))
		if err := kernel.EnsureSchema(context.Background(), pg.Pool()); err != nil {
			log.Printf("Warning: 内核情报表 DDL 失败（intel 同步不可用）: %v", err)
		} else {
			intelSched := kernel.NewSyncScheduler(pg.Pool(), func() kernel.KernelSyncConfig {
				// 每轮重新求值：PoC / EPSS 开关是 vuln_intel_settings 里的键，管理员
				// 改了下一轮生效；环境变量 =1 仍可强制开（容器里没有界面时用）。
				setCtx, cancelSet := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancelSet()
				return kernel.KernelSyncConfig{
					ProxyURL:     outbound.ProxyURLFor("intel"),
					NvdAPIKey:    os.Getenv("ZRE_NVD_API_KEY"),
					GitHubToken:  service.ResolveGitHubToken(setCtx, service.GitHubTokenRepoAccess),
					PocEnabled:   service.PoCLookupEnabled(setCtx),
					EPSSEnabled:  settingBool("intel.kernel.epss_enabled") || os.Getenv("ZRE_INTEL_EPSS") == "1",
					BackfillDays: envInt("ZRE_INTEL_BACKFILL_DAYS", 0),
				}
			}, intelSyncInterval())
			// 高危待捕的定向检索与主同步共用同一份出网参数（token / 代理）。
			service.SetKernelConfigFn(intelSched.Config())
			// 每轮同步结束（不论成败：部分成功的轮次也已写行）→ 排一轮归并，把
			// vuln_cves 增量并进统一实体。回调只做入队，不阻塞调度循环。
			intelSched.SetAfterRound(func() { enqueueIntelIngest() })
			// 总闸 intel.kernel.sync_enabled（缺键即开，见 migration_intel_settings.sql）：
			// 关掉只是不自动同步，库里的旧数据照常可查，管理接口仍可手动触发。
			if !settingEnabled("intel.kernel.sync_enabled") {
				log.Println("Kernel intel sync disabled（intel.kernel.sync_enabled=false）")
			} else {
				now := intelSched.Config()()
				intelSched.Start()
				defer intelSched.Stop()
				log.Printf("Kernel intel sync scheduler started（KEV/NVD；EPSS=%v，GitHub PoC 检索=%v——开关 intel.kernel.epss_enabled / intel.kernel.poc_enabled，默认关）",
					now.EPSSEnabled, now.PocEnabled)
				// 近期高危快通道（默认关，intel.kernel.fastlane_enabled）：按公开日期拉
				// 「刚披露的」CVSS≥9 或 KEV，几十分钟进库，不必等主同步回填到近期窗口。
				if settingEnabled("intel.kernel.fastlane_enabled") {
					fastLane := kernel.NewFastLaneScheduler(pg.Pool(), intelSched.Config(), 0)
					fastLane.SetAfterRound(func() { enqueueIntelIngest() })
					fastLane.Start()
					defer fastLane.Stop()
					log.Println("Kernel intel fast lane started（近期高危快通道）")
				}
			}
		}

		tplCtx, tplCancel := context.WithCancel(context.Background())
		tplMgr, tplErr := kernel.NewTemplateSync(tplCtx, kernel.DefaultTemplateRoot(),
			func(action, note string) error {
				log.Printf("[kernel] 模板仓同步 %s: %s", action, note)
				return nil
			})
		if tplErr != nil {
			tplCancel()
			log.Printf("Warning: 模板仓同步初始化失败（指纹模板库不可用）: %v", tplErr)
		} else {
			// 模板/fingers 同步的 cfg 是静态串：装配期求值一次仓库访问令牌，
			// 换号（环境变量/github.env/库内值）需重启生效。
			// 同步间隔走设置键热调（模板工坊「模板仓」页签可改，改后下一拍生效）。
			tplRepo := envOr("ZRE_TEMPLATE_REPO", "c1ayooo/4zrecon-template")
			tplRef := envOr("ZRE_TEMPLATE_REF", "main")
			tplToken := service.ResolveGitHubToken(context.Background(), service.GitHubTokenRepoAccess)
			tplProxy := outbound.ProxyURLFor("intel")
			tplRunner := kernel.StartTemplateSync(tplMgr, kernel.TemplateSyncCfgDynamic(
				tplRepo, tplRef, tplToken, tplProxy,
				func() time.Duration {
					intervalCtx, intervalCancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer intervalCancel()
					cfgSync, err := service.LoadTemplateSyncSettings(intervalCtx)
					if err != nil || cfgSync.IntervalMinutes <= 0 {
						return 30 * time.Minute
					}
					return time.Duration(cfgSync.IntervalMinutes) * time.Minute
				}, false))
			// 模板工坊「模板仓」页签的状态视图与手动触发。
			service.SetTemplateSyncControl(&kernelTemplateSyncControl{
				repo: tplRepo, ref: tplRef,
				view: func() kernel.SyncStatusView { return kernel.ManagerStatusView(tplMgr) },
				force: func(ctx context.Context) error {
					if kernel.ManagerIsRunning(tplMgr) {
						return fmt.Errorf("同步正在进行中，请等当前趟完成")
					}
					return kernel.ManagerForceSync(ctx, tplMgr, tplRepo, tplRef,
						service.ResolveGitHubToken(ctx, service.GitHubTokenRepoAccess),
						tplProxy, kernel.ManagerStatusView(tplMgr).Commit)
				},
			})
			tplStop := make(chan struct{})
			kernel.WatchTemplateSync(tplMgr, func(commit string) {
				service.GoSafe("template-fingers-import", func() {
					importCtx, cancelImport := context.WithTimeout(context.Background(), 120*time.Second)
					defer cancelImport()
					st, err := service.NewFingerprintSyncService().SyncTemplateFingers(
						importCtx, filepath.Join(kernel.DefaultTemplateRoot(), "tree"))
					if err != nil {
						log.Printf("[kernel] 模板指纹入库失败: %v", err)
						return
					}
					if st.Imported > 0 || st.Rules > 0 {
						log.Printf("[kernel] 模板指纹入库: 规则 %d 条，写入 %d 条，同名合并 %d，跳过 %d（commit %s）",
							st.Rules, st.Imported, st.Merged, st.Skipped, commit)
					}
					// 模板仓 pocs/（自家精选库）→ PoC 库：替代官方 nuclei-templates
					// 同步；按 template_id 幂等，重复导入自动跳过。
					service.NewPOCService().ScanPOCDirectory(
						filepath.Join(kernel.DefaultTemplateRoot(), "tree", "pocs"))
					// PoC 库里带 CVE 的 nuclei 模板 → 情报实体的载体索引（内容已在
					// 本地，不出网；模板仓来源是 T3「权威来源」的证据）。模板可能带来
					// 内核还没有的 CVE，所以随后再排一轮归并。
					if n, err := service.IndexPocLibrary(importCtx, 500); err != nil {
						log.Printf("[kernel] PoC 库接入情报载体失败: %v", err)
					} else if n > 0 {
						log.Printf("[kernel] PoC 库接入情报载体: 新增载体 %d 份", n)
					}
					enqueueIntelIngest()
					// 官方 nuclei 镜像（tree/nuclei）：只导 critical/high 带 CVE
					// （source='mirror'，2026-12-30 用户拍板）。14000+ 文件整扫较慢，
					// 独立协程＋长超时；按 template_id 幂等，重扫只付解析成本。
					service.GoSafe("template-mirror-import", func() {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
						defer cancel()
						res, err := service.NewPOCService().ScanNucleiMirror(ctx,
							filepath.Join(kernel.DefaultTemplateRoot(), "tree", "nuclei"))
						if err != nil {
							log.Printf("[kernel] nuclei 镜像导入失败: %v", err)
							return
						}
						if res.Imported > 0 {
							log.Printf("[kernel] nuclei 镜像导入: 新增 %d（高危带 CVE），跳过 %d", res.Imported, res.Skipped)
						}
					})
					// dicts 词表回灌跟随 commit（2026-12-30 用户拍板，此前每日一次）：
					// sha 守卫幂等，重跑零写入。
					service.GoSafe("template-dicts-sync", func() {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
						defer cancel()
						sum, err := service.GetDictSyncService().Sync(ctx)
						if err != nil {
							log.Printf("[kernel] 模板词表回灌失败: %v", err)
							return
						}
						if sum.Rewrote > 0 || sum.Inserted > 0 {
							log.Printf("[kernel] 模板词表回灌: 重写 %d 个词表，新增 %d 条（commit %s）", sum.Rewrote, sum.Inserted, commit)
						}
					})
				})
			}, 30*time.Second, tplStop)
			defer tplCancel()
			defer tplRunner.Stop()
			defer close(tplStop)
			log.Println("Kernel template sync started（fingers/ → 指纹库）")
		}

		// fingers 快照仓（c1ayooo/fingers）运行期同步：出厂快照（go:embed）只是
		// 发版兜底基线，fingers 库的 HTTP 指纹随 commit 热更新入库（source='fingers'，
		// service.SyncFingersSnapshot；哈希守卫，内容没变零写入）。校验只认
		// resources/fingers_http.json.gz；解析失败不换树，旧规则继续可用。
		fgCtx, fgCancel := context.WithCancel(context.Background())
		fgMgr, fgErr := kernel.NewFingersSync(fgCtx, kernel.DefaultFingersRoot(),
			func(action, note string) error {
				log.Printf("[kernel] fingers 快照仓同步 %s: %s", action, note)
				return nil
			})
		if fgErr != nil {
			fgCancel()
			log.Printf("Warning: fingers 快照仓同步初始化失败（出厂快照兜底，规则不热更新）: %v", fgErr)
		} else {
			fgRepo := envOr("ZRE_FINGERS_REPO", "c1ayooo/fingers")
			fgRunner := kernel.StartTemplateSync(fgMgr, kernel.TemplateSyncCfgFunc(
				fgRepo,
				envOr("ZRE_FINGERS_REF", "master"),
				// 同上：装配期求值一次，换号需重启。
				service.ResolveGitHubToken(context.Background(), service.GitHubTokenRepoAccess),
				outbound.ProxyURLFor("intel"),
				6*time.Hour, false))
			fgStop := make(chan struct{})
			kernel.WatchTemplateSync(fgMgr, func(commit string) {
				log.Printf("[kernel] fingers onChange 触发（commit %s）", commit)
				service.GoSafe("fingers-snapshot-import", func() {
					importCtx, cancelImport := context.WithTimeout(context.Background(), 120*time.Second)
					defer cancelImport()
					data, err := os.ReadFile(kernel.FingersSnapshotPath(kernel.DefaultFingersRoot()))
					if err != nil {
						log.Printf("[kernel] fingers 快照读取失败: %v", err)
						return
					}
					st, err := service.NewFingerprintSyncService().SyncFingersSnapshot(
						importCtx, data, fmt.Sprintf("git+%s@%s", fgRepo, commit))
					if err != nil {
						log.Printf("[kernel] fingers 快照入库失败: %v", err)
						return
					}
					if st.Imported > 0 {
						log.Printf("[kernel] fingers 快照入库: 规则 %d 条，写入 %d 条（commit %s）",
							st.Rules, st.Imported, commit)
					}
				})
			}, 30*time.Second, fgStop)
			defer fgCancel()
			defer fgRunner.Stop()
			defer close(fgStop)
			log.Println("Kernel fingers snapshot sync started（fingers_http 随 commit 热更新）")
		}

		// 指纹候选分析定时器（被动学习最小闭环）：启动 5 分钟后首轮，之后每 6 小时
		// 一轮；候选进指纹库页「候选待审」，人工确认才转正（source='learned'）。
		fpCandStop := make(chan struct{})
		defer close(fpCandStop)
		service.GoSafe("fingerprint-candidates-timer", func() {
			warm := time.NewTimer(5 * time.Minute)
			defer warm.Stop()
			select {
			case <-warm.C:
			case <-fpCandStop:
				return
			}
			runFpCandidates := func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				if _, _, err := service.NewFingerprintCandidateService().Run(ctx); err != nil {
					log.Printf("[fingerprint-candidates] 候选分析失败: %v", err)
				}
			}
			runFpCandidates()
			fpTicker := time.NewTicker(6 * time.Hour)
			defer fpTicker.Stop()
			for {
				select {
				case <-fpTicker.C:
					runFpCandidates()
				case <-fpCandStop:
					return
				}
			}
		})

		// ---- 情报模块的队列与定时器（intel-module 契约 §C.11）。五个队列共用一个
		// River 客户端；poc_publish 单独一个（发布含 clone / push，单 worker 串行）。
		// 两者只轮询自己的队列名，与 ScanQueue 互不抢作业，停机时各自 Stop。
		// 只在控制面启动：worker 角色不连数据库。
		intelQueue, iqErr := service.NewIntelQueue(queueCtx, pg.Pool(), budget.IntelWorkers(), true)
		if iqErr != nil {
			log.Printf("Warning: 情报队列初始化失败（归并/研判/审计/关注匹配/投递不会自动运行）: %v", iqErr)
		} else {
			service.SetDefaultIntelQueue(intelQueue)
			if err := intelQueue.Start(queueCtx); err != nil {
				log.Printf("Warning: 情报队列启动失败: %v", err)
			}
			defer func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := intelQueue.Stop(stopCtx); err != nil {
					log.Printf("[IntelQueue] 停止情报队列失败: %v", err)
				}
			}()
			log.Println("Intel queues started（ingest/report/audit/watch/deliver）")
		}
		publishQueue, pqErr := service.NewPocPublishQueue(queueCtx, pg.Pool(), service.NewIntelPublishService(), 1, true)
		if pqErr != nil {
			log.Printf("Warning: 模板仓发布队列初始化失败（PoC 不会自动提交到模板仓）: %v", pqErr)
		} else {
			service.SetDefaultPocPublishQueue(publishQueue)
			if err := publishQueue.Start(queueCtx); err != nil {
				log.Printf("Warning: 模板仓发布队列启动失败: %v", err)
			}
			defer func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
				defer cancel()
				if err := publishQueue.Stop(stopCtx); err != nil {
					log.Printf("[IntelPublish] 停止模板仓发布队列失败: %v", err)
				}
			}()
			log.Println("Template publish queue started（推送受 poc_publish.enabled 控制，默认关闭）")
		}

		// 关注清单内置产品库（幂等换入）：关注页分组网格与词库级匹配的数据源。
		seedCtx, cancelWatchSeed := context.WithTimeout(context.Background(), service.EnsureBuiltinSeedTimeout)
		if err := service.NewWatchService().EnsureBuiltinSeed(seedCtx); err != nil {
			log.Printf("Warning: 内置产品库落库失败: %v", err)
		}
		cancelWatchSeed()

		// 首轮归并不等内核同步：把库里已有的内核行与未归并旧行先并成统一实体，
		// 重启后列表立刻有数据。
		enqueueIntelIngest()

		// 情报模块的定时器（一个协程、两个节拍）：5 分钟一拍跑高危待捕检索
		//（intel.kernel.poc_enabled，默认关 → 每拍直接返回、不出网），每 6 拍
		//（30 分钟）跑一轮慢任务：PoC 库 → 载体索引、关注匹配兜底重算、排查语句
		// 定时生成（intel.exposure.enabled，默认关）。检索单独成拍是因为它要按
		// hunted_at 轮转整个追踪队列（每轮 20 个），30 分钟一轮要 25 天才扫完一遍。
		timerCtx, timerCancel := context.WithCancel(context.Background())
		defer timerCancel()
		service.GoSafe("intel-timers", func() {
			// 启动后先让首轮归并与模板同步跑一会儿，再进第一个整轮。
			warm := time.NewTimer(2 * time.Minute)
			defer warm.Stop()
			select {
			case <-warm.C:
			case <-timerCtx.Done():
				return
			}
			ticker := time.NewTicker(intelHuntInterval)
			defer ticker.Stop()
			for tick := 1; ; tick++ {
				if (tick-1)%intelSlowEvery == 0 {
					runIntelTimers(timerCtx)
				}
				runIntelHunt(timerCtx, tick)
				select {
				case <-ticker.C:
				case <-timerCtx.Done():
					return
				}
			}
		})
	}

	// 工具运行时（gogo/spray/katana/rem）：定时检查上游版本，staged 安装+可回滚。
	// worker 不启动（无库，工具由节点网关按清单分发）。
	if cfg.Node.RunsControlPlane() {
		toolRuntimeService := service.GetToolRuntimeService()
		defer toolRuntimeService.Stop()
		log.Println("Tool runtime service started (gogo/spray/katana/rem)")

		// 企业采集遗留任务回收：采集器运行态在内存，控制面重启后 running
		// 行无人执行也无人收尾，不回收就永久悬挂（Cancel 只查内存表）。
		if r := repo.Default(); r != nil {
			if n, err := r.ReapOrphanEnterpriseJobs(context.Background()); err != nil {
				log.Printf("Warning: 企业采集遗留任务回收失败: %v", err)
			} else if n > 0 {
				log.Printf("已回收 %d 个进程重启遗留的企业采集任务", n)
			}
		}

		// 资产巡航 v2：被动发现（新内容候选）+ 站点内容慢速巡检（hash 判变→慢爬）
		discoveryService := service.GetDiscoveryService()
		discoveryService.Start()
		defer discoveryService.Stop()
		siteWatchService := service.GetSiteWatchService()
		siteWatchService.Start()
		defer siteWatchService.Stop()
		log.Println("Asset cruise v2 started (discovery + site watch)")

		// ICP 备案号裂变反查：周期把 sites.icp 交给测绘引擎反查新域名入候选池。
		// 开关与节奏在 config icp_fission 段（ZRE_ICP_FISSION_* 可覆盖）。
		if config.ICPFissionEnabled() {
			icpFissionSvc := service.GetICPFissionService()
			icpFissionSvc.Start(context.Background())
			defer icpFissionSvc.Stop()
			log.Println("ICP fission scheduler started")
		}

		// 证书到期检测：每日扫 sites.cert_not_after，7 天内 critical / 30 天内 warning
		certExpiryService := service.NewCertExpiryService()
		certExpiryService.Start()
		defer certExpiryService.Stop()
		log.Println("Cert expiry monitor started")

		// 站点判死（down）通知钩子：reappear 的恢复通知在 VerifyService 内直调
		service.InstallSiteDownNotifyHook()

		// 内置词表自动同步（embed + 磁盘 config/dicts/txt → dictionaries 表）
		dictSyncService := service.GetDictSyncService()
		dictSyncService.Start()
		defer dictSyncService.Stop()
		log.Println("Dict sync service started (builtin dictionaries)")
	}

	// 进程内 PoC 引擎（neutron）单例：无二进制/模板下载，若 data/pocs-engine
	// 已有物化模板则预加载（扫描链路在扫描前各自加载自己的模板目录）。
	_ = service.GetPOCEngine()

	// Start vuln intel poller（9 个公开漏洞源 → vuln_intel）
	// 设置里 vulnintel.enabled=false 时不轮询，但仍可手动触发。
	log.Println("Starting vuln intel poller...")
	intelService := service.NewIntelService()
	if err := intelService.Start(); err != nil {
		log.Printf("Warning: Failed to start vuln intel poller: %v", err)
	}
	log.Println("Vuln intel poller started")
	defer intelService.Stop()

	// 指纹命中后的自动 PoC 验证（默认关闭；开启前确认项目种子即授权边界）
	vulnVerifyService := service.GetVulnVerifyService()
	vulnVerifyService.Start(context.Background())
	defer vulnVerifyService.Stop()

	// GitHub 泄露监控（4zreco 迁移）：全局单例，规则按项目同步
	if gm, err := service.GetGitHubMonitor(); err != nil {
		log.Printf("[GitHubLeak] 监控初始化失败（不阻塞启动）: %v", err)
	} else {
		gm.Start(context.Background())
	}

	// 可选 pprof（ZRE_PPROF=1 时开在 127.0.0.1:6060，排查挂起用）
	if os.Getenv("ZRE_PPROF") == "1" {
		service.GoSafe("pprof", func() { _ = http.ListenAndServe("127.0.0.1:6060", nil) })
	}

	// Initialize WebSocket hub for real-time data
	log.Println("Initializing WebSocket hub...")
	wsHub := api.NewHub()
	// Hub.Stop 必须在 HTTP 关停前后都能终止广播与监控 goroutine，否则
	// 进程退出时会残留向无人消费 channel 发送的协程。
	defer wsHub.Stop()
	service.GoSafe("ws-hub", wsHub.Run)
	service.GoSafe("ws-hub-monitor", wsHub.StartMonitorTask)

	// sentinel run 事件（采集/判定）→ WS 广播：前端订阅 sentinel_run_event 实时刷新。
	// 广播非阻塞，Hub 停止或拥塞时静默丢弃，绝不拖慢落库方。
	repo.OnRunEvent = func(ev *repo.SentinelRunEvent) {
		payload, err := json.Marshal(gin.H{
			"type":    "sentinel_run_event",
			"run_id":  ev.RunID,
			"seq":     ev.Seq,
			"kind":    ev.Kind,
			"level":   ev.Level,
			"message": ev.Message,
		})
		if err == nil {
			wsHub.BroadcastTryNonBlocking(payload)
		}
	}

	// 队列并发热调（P4）：管理器持各 River 客户端，PUT /api/queue/capacity 运行期
	// 换容量（Queues().Remove+Add，受并发预算钳制）；通用队列在路由注册时挂入。
	// 只加装配：启动顺序与优雅停机链不动，worker 角色（上方已 return）不装配。
	service.InitQueueCapacityManager(cfg, budget, taskExecutor)

	// Setup router with WebSocket hub
	r := router.SetupRouterWithWebSocket(wsHub, nodeHub)

	// 通用队列 worker（/api/queue）随路由注册启动，关停时先于 HTTP 断开前收口。
	defer api.StopQueueHandler()

	// Start server
	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)

	// Graceful shutdown：http.Server 才有 Shutdown；r.Run 裸起做不到。
	// 超时配置（审计 M11/A）：防慢速连接占满 fd 与请求体无界读取。
	srv := &http.Server{
		Addr:              addr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	// 原生 TLS（审计 M11）：证书/密钥成对配置时主 Web 直接 HTTPS；配一缺一拒绝启动。
	nativeTLS := cfg.Server.TLSCert != "" || cfg.Server.TLSKey != ""
	if nativeTLS && (cfg.Server.TLSCert == "" || cfg.Server.TLSKey == "") {
		log.Fatal("[FATAL] server.tls_cert 与 server.tls_key 必须成对配置")
	}
	if nativeTLS {
		log.Printf("Server starting on %s (TLS, 强制 HTTPS)", addr)
		go func() {
			if err := srv.ListenAndServeTLS(cfg.Server.TLSCert, cfg.Server.TLSKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
				// 不能在这里 os.Exit：那会绕过 defer 收尾链，正在跑的扫描无法落库。
				fatalCh <- fmt.Errorf("主 HTTPS 服务停止/失败: %w", err)
			}
		}()
	} else {
		if cfg.Server.ForceHTTPS {
			log.Printf("Server starting on %s (HTTP, force_https: 明文请求将 308 到 HTTPS)", addr)
		} else {
			log.Printf("Server starting on %s (HTTP)", addr)
		}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fatalCh <- fmt.Errorf("主 HTTP 服务停止/失败: %w", err)
			}
		}()
	}

	waitForShutdown("server", fatalCh)

	// 先给在跑的 HTTP 请求（建任务/写结果）最多 30 秒收尾，再进 defer 链
	// 停队列/执行器/调度器/DB。节点网关同批收口：worker 的结果回传不硬切。
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[Shutdown] HTTP server shutdown: %v", err)
	}
	log.Println("[Shutdown] HTTP server stopped")
	if err := gatewaySrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[Shutdown] node gateway shutdown: %v", err)
	}
	log.Println("[Shutdown] node gateway stopped")
}

// runRemoteWorker 启动不连接数据库的扫描节点：
// 只持有平台地址 + 可吊销密钥，通过 WebSocket 接单、通过 HTTP 回传结果。
func runRemoteWorker(cfg *config.Config, workerCount int) {
	if cfg.Node.PlatformURL == "" || cfg.Node.Token == "" {
		log.Fatalf("[FATAL] role=worker 需要 node.platform_url 和 node.token（平台签发的节点密钥）")
	}
	log.Printf("[Node] remote worker 启动：platform=%s name=%s max_tasks=%d",
		cfg.Node.PlatformURL, cfg.Node.Name, workerCount)

	client := service.NewRemoteClient(cfg.Node.PlatformURL, cfg.Node.Token, cfg.Node.Proxy, cfg.Node.PlatformCA)
	executor := service.NewRemoteTaskExecutor(workerCount, client)
	executor.SetIdentity(cfg.Node.ID, cfg.Node.Name)
	executor.Start()
	defer executor.Stop()

	// 漏洞扫描的 POC 从平台拉取，不读本地/远程数据库。
	client.InstallPOCLoader()

	// 密钥被吊销时 Agent 会自行返回，进程随之退出；SIGTERM 也会取消 ctx。
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	agent := service.NewRemoteAgent(&cfg.Node, client, executor)
	agent.Run(ctx)
	log.Println("[Node] remote worker 已停止")
}

// waitForShutdown 阻塞到 SIGINT/SIGTERM，或 extra 里的组件致命错误（如节点网关
// 监听器死亡）；返回后 defer 链负责停 HTTP、执行器、心跳与调度器。
func waitForShutdown(kind string, extra <-chan error) {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-quit:
		log.Printf("Shutting down %s...", kind)
	case err := <-extra:
		log.Printf("[FATAL] %v，触发优雅关停", err)
	}
}

// loadConfig 读配置并返回原文。
// 节点零配置部署时 CONFIG_PATH=/dev/stdin，配置只在管道里存在一次；
// 自更新 exec 重启要靠这份原文把 fd 0 重新灌满，所以两条路径都要留下字节。
func loadConfig(execDir string) (*config.Config, []byte) {
	// Windows 没有 /dev/stdin，自更新接力时配置走环境变量（base64）。
	if enc := os.Getenv("ZRE_CONFIG_BASE64"); enc != "" {
		if raw, derr := base64.StdEncoding.DecodeString(enc); derr == nil && len(raw) > 0 {
			return config.LoadConfigRaw(raw), raw
		}
	}

	configPath := filepath.Join(execDir, "..", "config", "config.yaml")
	if envPath := os.Getenv("CONFIG_PATH"); envPath != "" {
		configPath = envPath
	}
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		configPath = "config/config.yaml"
	}

	if configPath == "/dev/stdin" || configPath == "-" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("Failed to read config from stdin: %v", err)
		}
		return config.LoadConfigRaw(raw), raw
	}

	raw, _ := os.ReadFile(configPath)
	return config.LoadConfig(configPath), raw
}

// envOr / envInt 内核接线的小助手：读环境变量，空/非法回退默认。只在本文件使用。
// settingEnabled 读 vuln_intel_settings 里的布尔开关。只有值恰为 "false" 才算关：
// 缺键、读失败都按开处理——同步失败只会记日志并退避重试，不会比「静默不同步」
// 更糟；而快通道这类默认关的键由迁移显式落 "false"。
func settingEnabled(key string) bool {
	r := repo.Default()
	if r == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return true
	}
	return kv[key] != "false"
}

// intelHuntInterval / intelSlowEvery 是情报模块定时器的两个节拍：每拍跑高危
// 待捕检索，每 intelSlowEvery 拍跑一轮慢任务（5 分钟 × 6 = 30 分钟）。
const (
	intelHuntInterval = 5 * time.Minute
	intelSlowEvery    = 6
)

// runIntelHunt 跑一轮高危待捕检索（service.IntelPocService.Hunt）。功能关闭时
// 直接返回、不出网。环境类错误（如 hunted_at 列缺失）每小时提示一次，不刷屏。
func runIntelHunt(ctx context.Context, tick int) {
	hctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	if _, err := service.NewIntelPocService().Hunt(hctx, 0); err != nil {
		if tick%12 == 1 {
			log.Printf("[IntelTimers] 高危待捕检索失败: %v", err)
		}
	}
}

// intelSyncDefaultInterval 是内核同步的缺省间隔：intel.Run 单轮上限 30 分钟，
// 全量回填阶段 30 分钟一轮才能连着补；回填完之后 KEV / 近期公告也是半小时级新鲜度。
const intelSyncDefaultInterval = 30 * time.Minute

// intelSyncInterval 读 intel.kernel.interval_minutes（5–1440，缺键或非法取
// intelSyncDefaultInterval）。调度器建好之后间隔就固定了：改这个键要重启进程。
func intelSyncInterval() time.Duration {
	r := repo.Default()
	if r == nil {
		return intelSyncDefaultInterval
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return intelSyncDefaultInterval
	}
	n, err := strconv.Atoi(strings.TrimSpace(kv["intel.kernel.interval_minutes"]))
	if err != nil || n < 5 || n > 1440 {
		return intelSyncDefaultInterval
	}
	return time.Duration(n) * time.Minute
}

// settingBool 读默认关的布尔开关：只有值恰为 "true" 才算开（缺键、读失败都按关）。
// 与 settingEnabled 相反——那个是给「缺键即开」的键用的，别混。
func settingBool(key string) bool {
	r := repo.Default()
	if r == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return false
	}
	return kv[key] == "true"
}

// enqueueIntelIngest 排一轮情报归并（内核同步 / 模板仓同步 / 启动时调用）。
// 队列没装配时是 no-op，所以任何启动顺序下调用都安全。
func enqueueIntelIngest() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := service.EnqueueIntelIngest(ctx); err != nil {
		log.Printf("[IntelQueue] 归并入队失败: %v", err)
	}
}

// runIntelTimers 是情报模块的慢定时任务（每轮 5 分钟预算）：PoC 库接入载体
// 索引、关注匹配兜底重算、排查语句定时生成。单项失败只记日志，不影响其余。
func runIntelTimers(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if n, err := service.IndexPocLibrary(ctx, 500); err != nil {
		log.Printf("[IntelTimers] PoC 库接入情报载体失败: %v", err)
	} else if n > 0 {
		log.Printf("[IntelTimers] PoC 库接入情报载体: 新增载体 %d 份", n)
	}
	if err := service.EnqueueWatchMatch(ctx, ""); err != nil {
		log.Printf("[IntelTimers] 关注匹配入队失败: %v", err)
	}
	// L2 审计的兜底补排（M20）：归档时的入队与业务写入不同事务，崩溃窗口里
	// 丢失的那批在这里按「有 L1 结论、无 L2 行」补回；开关关闭时是 no-op。
	if n := service.SweepMissingL2Audits(ctx, 20); n > 0 {
		log.Printf("[IntelTimers] L2 审计兜底补排 %d 条", n)
	}
	// 信号对齐（KEV / EPSS / 裸标题）的兜底节拍：归并作业收尾会排，这里再排一次
	// 防队列漏触发（按参数去重，不会堆积）。
	if err := service.EnqueueIntelSignal(ctx); err != nil {
		log.Printf("[IntelTimers] 信号对齐入队失败: %v", err)
	}
	if n, err := service.NewIntelExposureService().RunScheduled(ctx, 20); err != nil {
		log.Printf("[IntelTimers] 排查语句定时生成失败: %v", err)
	} else if n > 0 {
		log.Printf("[IntelTimers] 排查语句定时生成: %d 条", n)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// kernelTemplateSyncControl 把 kernel 的模板仓管理器适配成
// service.TemplateSyncControl 窄接口（kernel 提供纯数据投影与强制同步，
// main 不直接 import 4zrecon/source——依赖方向规则，AGENTS §5）。
// 手动触发的令牌现取：手动是显式动作，用最新号；自动趟仍是装配期求值一次。
type kernelTemplateSyncControl struct {
	repo  string
	ref   string
	view  func() kernel.SyncStatusView
	force func(ctx context.Context) error
}

func (c *kernelTemplateSyncControl) View() service.TemplateSyncView {
	st := c.view()
	return service.TemplateSyncView{
		Repo:                c.repo,
		Ref:                 c.ref,
		Commit:              st.Commit,
		PreviousCommit:      st.PreviousCommit,
		Running:             st.Running,
		Phase:               st.Phase,
		SyncedAt:            st.SyncedAt,
		LastCheckAt:         st.LastCheckAt,
		ConsecutiveFailures: st.ConsecutiveFailures,
		StateError:          st.StateError,
	}
}

func (c *kernelTemplateSyncControl) TriggerForce(ctx context.Context) error {
	return c.force(ctx)
}
