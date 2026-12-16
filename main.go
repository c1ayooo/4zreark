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
	"strings"
	"syscall"
	"time"

	// 精简容器（scratch/alpine）常无系统 tzdata：cruise 的 CRON_TZ 调度依赖它。
	_ "time/tzdata"

	"github.com/c1ayooo/4zreark/api"
	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap"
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

	if n, err := service.SeedSentinelSkills(context.Background()); err != nil {
		log.Printf("[WARN] 内置审计技能写入失败（界面将回退到内置清单）: %v", err)
	} else if n > 0 {
		log.Printf("[Sentinel] 已写入 %d 个内置审计技能", n)
	}

	// 出网代理解析的数据源：规则同步/工具下载/情报等出网点从这里取代理设置。
	outbound.SetStore(repo.Default().Settings())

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

	// 安全审计 M13：存量明文凭据（数据源会话 / Token 池 / 监控 / 通知）启动迁移。
	// 未配置 ZRE_SECRET_KEY 时跳过并告警；配置后重启自动完成。
	go service.MigratePlaintextSecrets(context.Background())

	// 恢复上次部署的 rem 反连隧道：进程还活着则跳过，死了就按记录重新拉起。
	api.RestoreRemTunnels()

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
	// 网关挂了（起不来/监听器死亡）不能 log.Fatalf：那会绕过全部 defer 直接退进程，
	// 在跑的扫描收不了尾。把错误送回主 goroutine，走统一的优雅关停链。
	// 主 Web 监听器同样投递到这里，两条监听链共用一条收尾路径。
	fatalCh := make(chan error, 3)
	go func() {
		addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Node.GatewayPort)
		log.Printf("[NodeGateway] HTTPS listening on %s", addr)
		if err := gatewayRouter.RunTLS(addr, gatewayTLS.CertFile, gatewayTLS.KeyFile); err != nil {
			fatalCh <- fmt.Errorf("节点网关停止/失败: %w", err)
		}
	}()

	// 扫描执行器：
	//   role=all    ：River Work 在本地跑流水线
	//   role=master ：River Work 只负责把任务推给已连接的 worker
	var taskExecutor *service.TaskExecutor
	taskExecutor = service.NewTaskExecutor(workerCount)
	taskExecutor.SetIdentity(cfg.Node.ID, cfg.Node.Name)
	if cfg.Node.Role == config.NodeRoleMaster {
		taskExecutor.SetDispatcher(nodeHub)
		log.Printf("[Node] role=master，%d 个调度 worker 等待远程节点连接", workerCount)
	} else {
		// all 模式：优先派给已连接的远程节点，没有节点时回退本机扫描。
		taskExecutor.SetDispatcher(nodeHub)
		taskExecutor.SetLocalFallback(true)
		log.Printf("[Node] role=all，%d 个本地扫描 worker（有远程节点时优先派发）", workerCount)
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
	log.Printf("[Budget] scan=%d gate=%d collect=%d judge=%d repro=%d task=%d probe=%d total=%d max_conns=%d",
		budget.Scan, budget.Gate, budget.Collect, budget.Judge, budget.Repro,
		budget.TaskQueue, budget.Probe, budget.Total, budget.MaxConns)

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

	// 单机 all 模式把本进程也登记成扫描节点；master 只做调度，不写节点记录。
	if cfg.Node.Role == config.NodeRoleAll {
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

	// 内置指纹种子落库：只补 source='seed'，不动 dddd 与上游同源规则。
	// 启动流程不能调 SyncEmbedded（会覆盖上游 dddd），但种子也因此长期没进库，
	// 命中结果映射不到 rule_id。这里单独补一次，幂等（按 name/rule_hash upsert）。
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

	// Start fingerprint upstream sync（wappalyzergo / webanalyze / dddd，24h）
	log.Println("Starting fingerprint upstream sync...")
	fpUpstreamService := service.NewFingerprintUpstreamService()
	fpUpstreamService.Start()
	defer fpUpstreamService.Stop()
	log.Println("Fingerprint upstream sync started")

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

	// nuclei 运行时后台同步：每小时 Ensure(auto)，auto_update 开启且到期时
	// 自动拉上游模板快照与二进制（在 GetNucleiRuntimeService 单例里自启动）
	_ = service.GetNucleiRuntimeService()

	// Start vuln intel poller（9 个公开漏洞源 → vuln_intel）
	// 设置里 vulnintel.enabled=false 时不轮询，但仍可手动触发。
	log.Println("Starting vuln intel poller...")
	intelService := service.NewIntelService()
	if err := intelService.Start(); err != nil {
		log.Printf("Warning: Failed to start vuln intel poller: %v", err)
	}
	log.Println("Vuln intel poller started")
	defer intelService.Stop()

	// 指纹命中后的自动 nuclei 验证（默认关闭；开启前确认项目种子即授权边界）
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
		go func() { _ = http.ListenAndServe("127.0.0.1:6060", nil) }()
	}

	// Initialize WebSocket hub for real-time data
	log.Println("Initializing WebSocket hub...")
	wsHub := api.NewHub()
	// Hub.Stop 必须在 HTTP 关停前后都能终止广播与监控 goroutine，否则
	// 进程退出时会残留向无人消费 channel 发送的协程。
	defer wsHub.Stop()
	go wsHub.Run()
	go wsHub.StartMonitorTask()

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
			log.Printf("Server starting on %s (HTTP, force_https: 明文请求将 301 到 HTTPS)", addr)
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
	// 停队列/执行器/调度器/DB。
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[Shutdown] HTTP server shutdown: %v", err)
	}
	log.Println("[Shutdown] HTTP server stopped")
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
