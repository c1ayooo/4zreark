package router

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/api"
	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/service/queue"

	"github.com/gin-gonic/gin"
)

func SetupRouter() *gin.Engine {
	return setupRouter(api.NewNodeHub())
}

func setupRouter(nodeHub *api.NodeHub) *gin.Engine {
	// 审计 M8：脱敏访问日志——WebSocket JWT 与其它凭据类 query 参数不落日志。
	r := gin.New()
	r.Use(middleware.SanitizedLogger(), gin.Recovery())

	// 审计日志的 ClientIP 默认可被 X-Forwarded-For 伪造（gin 默认信任所有代理）。
	// 默认不信任任何代理头，ClientIP 取直连地址；反向代理部署用
	// ZRE_TRUSTED_PROXIES（逗号分隔 IP/CIDR）声明可信代理。
	if tp := os.Getenv("ZRE_TRUSTED_PROXIES"); strings.TrimSpace(tp) != "" {
		_ = r.SetTrustedProxies(strings.Split(tp, ","))
	} else {
		_ = r.SetTrustedProxies(nil)
	}

	// Middleware
	// 强制 HTTPS（审计 M11）：原生 TLS 或 force_https 开启时，明文请求 301 + HSTS。
	// 挂在最前，任何路由（含静态资源与健康检查）都在边界内。
	r.Use(middleware.ForceHTTPS())
	r.Use(middleware.CORSMiddleware())
	// 请求体上限：未单独设限的 JSON 端点统一封顶，防超大 body 撑爆内存。
	r.Use(middleware.MaxBodyLimit(32 << 20))
	r.Use(middleware.Gzip())
	r.Use(middleware.OperationLogMiddleware())

	// SPA 静态托管：有前端构建产物时，根路径直接出页面，不用另起 nginx。
	serveFrontend(r)

	// Health check
	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	// API routes
	apiGroup := r.Group("/api")

	// Protected routes：登录态 + 改密守卫 + 幂等键，全部业务域的公共挂点。
	protected := apiGroup.Group("")
	protected.Use(middleware.AuthMiddleware(), middleware.MustChangePasswordGuard(), middleware.IdempotencyMiddleware())

	// ---------------------------------------------------------------- 路由注册
	// 按业务域拆分在各 registerXxxRoutes（审计清单 P1-2）：路由快照
	//（routes_snapshot_test.go）保护方法+路径+处理器三元组，任何增删改
	// 都会在快照对比里显形。各函数内部自建所需 handler（构造函数无副作用，
	// 重复构造等价）；protected 的中间件链只在这里挂，各注册函数不得再改。
	registerPublicRoutes(r, apiGroup)
	registerAccountRoutes(protected)
	registerAssetRoutes(protected)
	// 站点协作（P2：站点笔记 / 截图）：注册函数在 api 包内自建 handler、
	// 自带权限档位（笔记登录即可，截图写 asset:write），不改中间件链。
	api.RegisterSiteCollabRoutes(protected)
	// 站点截图开关（app_settings assets.screenshot.enabled）：读登录即可，
	// 写仅 admin（UI-DESIGN §6.15：内容采集类危险能力，开启需管理员）。
	api.RegisterScreenshotSettingsRoutes(protected)
	// 多维导出（P2：任务 / 资产 xlsx 工作簿）：/exports 命名空间，
	// 权限档位（task:read / asset:read）在注册函数内，对齐既有导出端点。
	api.RegisterExportRoutes(protected)
	// 导出中心（异步作业：任务/资产 xlsx 入队、进度、下载、重试、过期清理）。
	api.RegisterExportCenterRoutes(protected)
	// 敏感规则运营（内置/自定义 Go RE2 规则、试跑、统计与命中原文回看）。
	api.RegisterSensitiveRuleRoutes(protected)
	// 站点页面快照历史与版本 diff（内容巡检落库）。
	api.RegisterSiteSnapshotRoutes(protected)
	registerGovernanceRoutes(protected)
	registerUserRoutes(protected)
	registerTaskRoutes(protected)
	registerVulnRoutes(protected)
	registerIntelRoutes(protected)
	registerInfraRoutes(protected, nodeHub)
	registerScanRoutes(protected)
	registerSourcesRoutes(protected)
	registerNotifyRoutes(protected)
	registerNucleiRoutes(protected)
	registerToolRuntimeRoutes(protected)
	registerSentinelRoutes(protected)
	// 对话独立模块（/chat 页面的后端）：登录即可、按 user_id 隔离；与旧
	// /api/sentinel/conversations* 共用 handler 方法与服务实现。
	registerChatRoutes(protected)
	registerCruiseAndQueueRoutes(protected)
	registerScheduleRoutes(protected)
	registerQueueCapacityRoutes(protected)

	return r
}

func registerPublicRoutes(r *gin.Engine, apiGroup *gin.RouterGroup) {
	// MCP 接入（外部平台只读访问）：用 API key 鉴权，不复用 JWT 登录态。
	// POST 走 JSON-RPC，GET/DELETE 只为协议探测与无状态会话收尾。
	mcpHandler := api.NewMCPHandler()
	apiGroup.POST("/mcp", middleware.APIKeyMiddleware(), mcpHandler.Serve)
	apiGroup.GET("/mcp", middleware.APIKeyMiddleware(), mcpHandler.Serve)
	apiGroup.DELETE("/mcp", middleware.APIKeyMiddleware(), mcpHandler.Serve)
	// SKILL.md 导出：工具清单由注册表生成，与 /api/mcp 同一套 API key 鉴权。
	apiGroup.GET("/mcp/skill.md", middleware.APIKeyMiddleware(), mcpHandler.SkillDoc)

	// Auth routes (no auth required)
	authHandler := api.NewAuthHandler()
	statusHandler := api.NewStatusHandler()
	apiGroup.GET("/status", statusHandler.Status)
	authGroup := apiGroup.Group("/auth")
	{
		authGroup.POST("/login", authHandler.Login)
		authGroup.POST("/register", authHandler.Register)
		// 首次初始化：仅在没有账号时可用，建号后自动关闭。
		authGroup.GET("/bootstrap", authHandler.BootstrapStatus)
		authGroup.POST("/bootstrap", authHandler.Bootstrap)
		authGroup.POST("/refresh", authHandler.RefreshToken)

		// 图标按内容哈希寻址，公开可取：<img> 标签带不了 Authorization
		assetHandlerPublic := api.NewAssetHandler()
		apiGroup.GET("/asset-icons/:sha256", assetHandlerPublic.IconImage)
	}
}

func registerAccountRoutes(protected *gin.RouterGroup) {
	authHandler := api.NewAuthHandler()
	// Auth routes (auth required)
	protected.POST("/auth/logout", authHandler.Logout)
	protected.GET("/auth/profile", authHandler.GetProfile)
	protected.PUT("/auth/profile", authHandler.UpdateProfile)
	protected.PUT("/auth/password", authHandler.ChangePassword)

	// 版本检查收进认证内：它是唯一匿名触发出网（api.github.com）的路由，
	// 且响应含 release notes 等外部内容，登录后可见足够。
	protected.GET("/system/version", api.NewSystemUpdateHandler().Version)

	// 外部平台 / MCP 的 API key 管理（仅管理员）
	apiKeyHandler := api.NewAPIKeyHandler()
	apiKeyGroup := protected.Group("/api-keys")
	{
		apiKeyGroup.GET("", middleware.AdminMiddleware(), apiKeyHandler.ListAPIKeys)
		apiKeyGroup.POST("", middleware.AdminMiddleware(), apiKeyHandler.CreateAPIKey)
		apiKeyGroup.PUT("/:id", middleware.AdminMiddleware(), apiKeyHandler.UpdateAPIKey)
		apiKeyGroup.DELETE("/:id", middleware.AdminMiddleware(), apiKeyHandler.DeleteAPIKey)
	}

	// MCP 治理面（仅管理员）：工具总闸 + 速率配额
	mcpGov := api.NewMCPGovernanceHandler()
	mcpGovGroup := protected.Group("/mcp-governance")
	{
		mcpGovGroup.GET("", middleware.AdminMiddleware(), mcpGov.Overview)
		mcpGovGroup.PUT("/tools/:name", middleware.AdminMiddleware(), mcpGov.SetToolEnabled)
		mcpGovGroup.PUT("/rate-limit", middleware.AdminMiddleware(), mcpGov.UpdateRateLimit)
	}
}

func registerAssetRoutes(protected *gin.RouterGroup) {
	statusHandler := api.NewStatusHandler()

	// Asset governance routes（ScopesHub 复刻 P0）
	assetHandler := api.NewAssetHandler()
	verificationHandler := api.NewVerificationHandler()
	projectOpsHandler := api.NewProjectOpsHandler()
	retentionHandler := api.NewRetentionHandler()
	compatHandler := api.NewCompatHandler()
	{
		protected.GET("/overview", middleware.RequirePermission("project:read"), assetHandler.Overview)
		protected.GET("/projects", middleware.RequirePermission("project:read"), assetHandler.ListProjects)
		protected.GET("/projects/options", middleware.RequirePermission("project:read"), projectOpsHandler.Options)
		protected.GET("/projects/stats", middleware.RequirePermission("project:read"), projectOpsHandler.Stats)
		protected.GET("/project-cycle/status", projectOpsHandler.CycleStatus)
		protected.GET("/projects/:id", middleware.RequirePermission("project:read"), assetHandler.GetProject)
		protected.POST("/projects", middleware.RequirePermission("project:write"), assetHandler.CreateProject)
		protected.POST("/projects/:id/onboard", middleware.RequirePermission("run:execute"), api.NewOnboardHandler().Onboard)
		protected.PUT("/projects/:id", middleware.RequirePermission("project:write"), assetHandler.UpdateProject)
		protected.PATCH("/projects/:id", middleware.RequirePermission("project:write"), assetHandler.UpdateProject)
		protected.POST("/projects/:id/pause", middleware.RequirePermission("project:write"), assetHandler.PauseProject)
		protected.POST("/projects/:id/resume", middleware.RequirePermission("project:write"), assetHandler.ResumeProject)
		protected.PUT("/projects/:id/icon", middleware.RequirePermission("project:write"), projectOpsHandler.UploadIcon)
		protected.DELETE("/projects/:id/icon", middleware.RequirePermission("project:write"), projectOpsHandler.DeleteIcon)
		protected.GET("/projects/:id/collection-state", middleware.RequirePermission("project:read"), projectOpsHandler.CollectionState)
		autoSeedHandler := api.NewAutoSeedHandler()
		protected.GET("/projects/:id/auto-seed", middleware.RequirePermission("project:read"), autoSeedHandler.Get)
		protected.PUT("/projects/:id/auto-seed", middleware.RequirePermission("project:write"), autoSeedHandler.Put)
		protected.GET("/projects/:id/collect-overview", middleware.RequirePermission("project:read"), api.NewCollectOverviewHandler().GetCollectOverview)
		// 资产组详情页聚合（契约 docs/contracts/project-detail.md）：头部数字 / 采集进度条 / 巡航摘要一次取齐，
		// 「端口」页签按 (port, scheme) 聚合；两条都只回计数与状态，不带种子值与扫描目标。
		collectionOverviewHandler := api.NewCollectionOverviewHandler()
		protected.GET("/projects/:id/collection-overview", middleware.RequirePermission("project:read"), collectionOverviewHandler.GetCollectionOverview)
		protected.GET("/projects/:id/ports", middleware.RequirePermission("project:read"), collectionOverviewHandler.ListPorts)
		// 集团层（ARL-Next 基线 contract §2/§8）：集团只归集不授权，不设新权限码，
		// 档位与 /projects 对齐（读 project:read、写 project:write、删 project:delete）。
		projectGroupHandler := api.NewProjectGroupHandler()
		protected.GET("/project-groups", middleware.RequirePermission("project:read"), projectGroupHandler.ListGroups)
		protected.POST("/project-groups", middleware.RequirePermission("project:write"), projectGroupHandler.CreateGroup)
		protected.PUT("/project-groups/:id", middleware.RequirePermission("project:write"), projectGroupHandler.UpdateGroup)
		protected.DELETE("/project-groups/:id", middleware.RequirePermission("project:delete"), projectGroupHandler.DeleteGroup)
		protected.POST("/project-groups/:id/assign", middleware.RequirePermission("project:write"), projectGroupHandler.AssignProjects)
		protected.GET("/system/update/status", middleware.RequirePermission("settings:write"), api.NewSystemUpdateHandler().UpdateStatus)
		protected.GET("/task-logs", middleware.RequirePermission("task:read"), api.NewTaskLogHandler().List)
		protected.GET("/task-logs/settings", middleware.RequirePermission("task:read"), api.NewTaskLogHandler().GetSettings)
		protected.PUT("/task-logs/settings", middleware.RequirePermission("settings:write"), api.NewTaskLogHandler().UpdateSettings)
		protected.POST("/task-logs/purge", middleware.RequirePermission("settings:write"), api.NewTaskLogHandler().Purge)

		// 模型接入（LLM）：判定与对话共用同一份配置，密钥加密落库，保存即生效
		llmSettingsHandler := api.NewLLMSettingsHandler()
		// GitHub 凭据两域（取号唯一入口 service/github_token.go）：
		// 检索 Token 池（多条轮换，settings:write 可写）＋ 仓库访问令牌
		// （单条，secretbox 落 app_settings 键 github.repo_token，环境变量优先）。
		githubTokenHandler := api.NewGitHubTokenHandler()
		protected.GET("/github/tokens", middleware.RequirePermission("settings:read"), githubTokenHandler.List)
		protected.POST("/github/tokens", middleware.RequirePermission("settings:write"), githubTokenHandler.Add)
		protected.DELETE("/github/tokens/:id", middleware.RequirePermission("settings:write"), githubTokenHandler.Delete)
		protected.PATCH("/github/tokens/:id/enabled", middleware.RequirePermission("settings:write"), githubTokenHandler.SetEnabled)
		protected.POST("/github/tokens/refresh", middleware.RequirePermission("settings:write"), githubTokenHandler.RefreshAll)
		protected.GET("/github/repo-token", middleware.RequirePermission("settings:read"), githubTokenHandler.RepoTokenGet)
		protected.PUT("/github/repo-token", middleware.RequirePermission("settings:write"), githubTokenHandler.RepoTokenSave)
		protected.DELETE("/github/repo-token", middleware.RequirePermission("settings:write"), githubTokenHandler.RepoTokenDelete)

		protected.GET("/llm/settings", middleware.RequirePermission("settings:write"), llmSettingsHandler.Get)
		protected.PUT("/llm/settings", middleware.RequirePermission("settings:write"), llmSettingsHandler.Save)
		protected.POST("/llm/settings/test", middleware.RequirePermission("settings:write"), llmSettingsHandler.Test)
		// 模型用量卡：窗口内按用途（purpose）聚合的调用数 / token / 费用，管理端可见
		protected.GET("/llm/usage", middleware.RequirePermission("settings:write"), llmSettingsHandler.Usage)
		protected.POST("/system/update", middleware.RequirePermission("settings:write"), api.NewSystemUpdateHandler().StartUpdate)
		// 备份与恢复（P4）：pg_dump/pg_restore 编排，备份含平台全部数据、恢复
		// 会整库重建，五条只给管理员；恢复/上传即恢复走 confirm 门
		// （system_backup_handler）。备份/恢复与自更新在 service 层共用一把维护
		// 互斥位（maintenanceMu）：更新在途拒绝备份/恢复，备份/恢复在途拒绝触发更新，
		// 两边冲突都回 409。
		backupHandler := api.NewSystemBackupHandler()
		protected.GET("/system/backups", middleware.AdminMiddleware(), backupHandler.List)
		protected.POST("/system/backups", middleware.AdminMiddleware(), backupHandler.Create)
		protected.GET("/system/backups/:name/download", middleware.AdminMiddleware(), backupHandler.Download)
		protected.POST("/system/backups/restore", middleware.AdminMiddleware(), backupHandler.Restore)
		protected.POST("/system/backups/upload", middleware.AdminMiddleware(), backupHandler.Upload)
		protected.DELETE("/projects/:id", middleware.RequirePermission("project:delete"), projectOpsHandler.DeleteProject)
		protected.GET("/assets", middleware.RequirePermission("asset:read"), assetHandler.ListAssets)
		protected.GET("/assets/export", middleware.RequirePermission("asset:read"), assetHandler.ExportAssets)
		protected.GET("/assets/graph", middleware.RequirePermission("asset:read"), assetHandler.AssetGraph)
		protected.GET("/assets/routes", middleware.RequirePermission("asset:read"), assetHandler.ListSiteRoutes)
		protected.GET("/dns/status", statusHandler.DNSStatus)
		protected.GET("/assets/query-check", middleware.RequirePermission("asset:read"), assetHandler.CheckQuery)
		protected.GET("/assets/icons", middleware.RequirePermission("asset:read"), assetHandler.IconClusters)
		protected.GET("/assets/technologies", middleware.RequirePermission("asset:read"), assetHandler.TechClusters)
		protected.GET("/assets/apps", middleware.RequirePermission("asset:read"), assetHandler.AppOptions)
		protected.GET("/assets/fingerprint-scores", middleware.RequirePermission("asset:read"), assetHandler.ListFingerprintScores)
		// 资产补充维度（ARL-Next 12 维视图）：服务 / 证书 / 文件泄露 / WIH / C 段 / 指纹统计，
		// 静态段 /assets/dimensions/* 与参数段 /assets/:id 同级，gin 静态优先（既有 /assets/export 已证明）。
		dimHandler := api.NewAssetDimensionHandler()
		protected.GET("/assets/dimensions/service", middleware.RequirePermission("asset:read"), dimHandler.ListServices)
		protected.GET("/assets/dimensions/cert", middleware.RequirePermission("asset:read"), dimHandler.ListCerts)
		protected.GET("/assets/dimensions/fileleak", middleware.RequirePermission("asset:read"), dimHandler.ListFileLeaks)
		protected.GET("/assets/dimensions/wih", middleware.RequirePermission("asset:read"), dimHandler.ListWIH)
		protected.GET("/assets/dimensions/cip", middleware.RequirePermission("asset:read"), dimHandler.ListCIP)
		protected.GET("/assets/dimensions/statfinger", middleware.RequirePermission("asset:read"), dimHandler.ListFingerprintStats)
		protected.POST("/assets/import", middleware.RequirePermission("asset:write"), assetHandler.ImportAssets)
		protected.POST("/assets/import/preview", middleware.RequirePermission("asset:write"), assetHandler.PreviewImport)
		protected.POST("/assets/import/commit", middleware.RequirePermission("asset:write"), assetHandler.CommitImport)
		protected.POST("/assets/lost-delete", middleware.RequirePermission("asset:delete"), verificationHandler.DeleteLostAssets)
		protected.POST("/assets/verification-recheck", middleware.RequirePermission("verification:recheck"), verificationHandler.RecheckAssets)
		protected.GET("/verifications", middleware.RequirePermission("asset:read"), verificationHandler.ListVerifications)
		protected.GET("/verifications/stats", middleware.RequirePermission("asset:read"), verificationHandler.Stats)
		protected.POST("/verifications/batches/preview", middleware.RequirePermission("asset:write"), verificationHandler.PreviewBatch)
		protected.POST("/verifications/batches", middleware.RequirePermission("asset:write"), verificationHandler.ExecuteBatch)
		protected.GET("/assets/:id", middleware.RequirePermission("asset:read"), assetHandler.GetAsset)
		protected.GET("/assets/:id/records", middleware.RequirePermission("asset:read"), assetHandler.ListSiteRecords)
		// 资产画像（ARL-Next assetOverview）：以站点为中心聚合 11 维计数与样例。
		protected.GET("/assets/:id/profile", middleware.RequirePermission("asset:read"), assetHandler.GetAssetProfile)
		protected.POST("/assets/:id/verify", middleware.RequirePermission("asset:write"), assetHandler.VerifyAsset)
		protected.GET("/events", middleware.RequirePermission("asset:read"), assetHandler.ListEvents)
		protected.GET("/changes", compatHandler.Changes)
		protected.GET("/history-retention", middleware.RequirePermission("settings:write"), retentionHandler.Policy)
	}
}

func registerGovernanceRoutes(protected *gin.RouterGroup) {
	assetHandler := api.NewAssetHandler()
	retentionHandler := api.NewRetentionHandler()
	seedCatalogHandler := api.NewSeedCatalogHandler()
	seedRestartHandler := api.NewSeedRestartHandler()
	fpImportHandler := api.NewFingerprintImportHandler()
	monitoringHandler := api.NewMonitoringHandler()
	enrichmentHandler := api.NewEnrichmentHandler()

	// Asset governance cycle routes（种子 → 计划 → 批次 → 执行单元）
	govHandler := api.NewGovernanceHandler()
	{
		protected.GET("/relations", middleware.RequirePermission("governance:read"), govHandler.ListRelations)
		protected.GET("/relations/index-status", middleware.RequirePermission("governance:read"), govHandler.RelationIndexStatus)
		// 单条边的证据行（关系图谱点边查看）；静态路径避免与 index-status 冲突。
		protected.GET("/relations/evidence", middleware.RequirePermission("governance:read"), govHandler.RelationEdgeEvidence)
		// 攻击路径推荐（边缘入口 → 核心资产，启发式优先级建议）。
		protected.GET("/relations/attack-paths", middleware.RequirePermission("governance:read"), govHandler.RelationAttackPaths)
		// 审计 M12：别名路由与 /relations 同一处理器，权限口径必须一致。
		protected.GET("/asset-relations", middleware.RequirePermission("governance:read"), govHandler.ListRelations)
		protected.GET("/asset-relations/index-status", middleware.RequirePermission("governance:read"), govHandler.RelationIndexStatus)
		protected.POST("/governance/relations/rebuild", middleware.RequirePermission("governance:write"), govHandler.RebuildRelations)
		protected.POST("/governance/replay-results", middleware.RequirePermission("governance:write"), govHandler.ReplayResults)
		protected.GET("/seeds", middleware.RequirePermission("governance:read"), govHandler.ListSeeds)
		protected.GET("/seeds/capabilities", middleware.RequirePermission("governance:read"), seedCatalogHandler.Capabilities)
		protected.GET("/seeds/domain-counts", middleware.RequirePermission("governance:read"), seedCatalogHandler.DomainCounts)
		protected.POST("/seeds/preview", middleware.RequirePermission("seed:write"), govHandler.PreviewSeed)
		protected.POST("/seeds/batch", middleware.RequirePermission("seed:write"), seedCatalogHandler.CreateBatch)
		protected.POST("/seeds", middleware.RequirePermission("seed:write"), govHandler.CreateSeed)
		protected.DELETE("/seeds/:id", middleware.RequirePermission("seed:write"), govHandler.DeleteSeed)
		// 种子启停（采集目标页 / 资产组详情「停用 / 启用」，UI-DESIGN §6.24）：与删除同档 seed:write
		protected.PUT("/seeds/:id", middleware.RequirePermission("seed:write"), govHandler.UpdateSeed)
		protected.POST("/seeds/:id/restart-preview", middleware.RequirePermission("seed:write"), seedRestartHandler.PreviewRestart)
		protected.POST("/seeds/:id/restart", middleware.RequirePermission("seed:write"), seedRestartHandler.Restart)
		protected.GET("/monitoring-presets", middleware.RequirePermission("governance:read"), monitoringHandler.ListPresets)
		protected.POST("/monitoring-presets", middleware.AdminMiddleware(), monitoringHandler.CreatePreset)
		protected.PUT("/monitoring-presets/:id", middleware.AdminMiddleware(), monitoringHandler.UpdatePreset)
		protected.DELETE("/monitoring-presets/:id", middleware.AdminMiddleware(), monitoringHandler.DeletePreset)
		protected.GET("/monitoring-defaults", middleware.RequirePermission("governance:read"), monitoringHandler.DefaultPreset)
		protected.POST("/monitoring-bulk/preview", middleware.AdminMiddleware(), monitoringHandler.PreviewBulk)
		protected.POST("/monitoring-bulk", middleware.AdminMiddleware(), monitoringHandler.ApplyBulk)
		protected.GET("/enrichment/status", enrichmentHandler.Status)
		protected.GET("/plans", middleware.RequirePermission("governance:read"), govHandler.ListPlans)
		protected.POST("/plans", middleware.RequirePermission("plan:write"), govHandler.CreatePlan)
		protected.PUT("/plans/:id", middleware.RequirePermission("plan:write"), govHandler.UpdatePlan)
		protected.PATCH("/plans/:id", middleware.RequirePermission("plan:write"), govHandler.UpdatePlan)
		protected.DELETE("/plans/:id", middleware.RequirePermission("plan:write"), govHandler.DeletePlan)
		protected.POST("/plans/:id/trigger", middleware.RequirePermission("run:execute"), govHandler.TriggerPlan)
		protected.GET("/runs", middleware.RequirePermission("governance:read"), govHandler.ListRuns)
		protected.GET("/runs/:id", middleware.RequirePermission("governance:read"), govHandler.GetRun)
		protected.GET("/runs/:id/targets", middleware.RequirePermission("governance:read"), govHandler.ListTargets)
		protected.POST("/governance/tick", middleware.RequirePermission("governance:write"), govHandler.Tick)
		protected.POST("/assets/:id/probe", middleware.RequirePermission("asset:write"), govHandler.ProbeAsset)
		protected.POST("/runs/:id/execute", middleware.RequirePermission("run:execute"), govHandler.ExecuteRun)
		protected.POST("/governance/archive", middleware.RequirePermission("asset:write"), govHandler.ArchiveLost)
		protected.GET("/governance/retention", middleware.RequirePermission("settings:write"), retentionHandler.Policy)
		protected.POST("/governance/retention/run", middleware.RequirePermission("settings:write"), retentionHandler.Run)
		protected.POST("/assets/:id/protect", middleware.RequirePermission("asset:write"), govHandler.ProtectAsset)
		protected.POST("/assets/:id/unprotect", middleware.RequirePermission("asset:write"), govHandler.UnprotectAsset)
		protected.DELETE("/assets/:id", middleware.RequirePermission("asset:delete"), assetHandler.DeleteAsset)
		protected.POST("/assets/:id/governance", middleware.RequirePermission("asset:write"), assetHandler.UpdateAssetGovernance)
		protected.GET("/assets/:id/fingerprints", middleware.RequirePermission("fingerprint:read"), govHandler.SiteFingerprints)
		protected.GET("/governance/engine-usage", middleware.RequirePermission("governance:read"), govHandler.EngineUsageStatus)
		protected.PUT("/governance/engine-usage/limits", middleware.RequirePermission("governance:write"), govHandler.EngineUsageSetLimits)

		// 资产巡航 v2：发现候选 + 站点内容巡检
		discoveryHandler := api.NewDiscoveryHandler()
		seedCollectionHandler := api.NewSeedCollectionHandler()
		protected.GET("/projects/:id/candidates", middleware.RequirePermission("asset:read"), discoveryHandler.ListCandidates)
		protected.POST("/projects/:id/candidates/decide", middleware.RequirePermission("asset:write"), discoveryHandler.DecideCandidates)
		protected.POST("/projects/:id/discovery/run", middleware.RequirePermission("asset:write"), discoveryHandler.RunDiscovery)
		protected.PUT("/sites/:id/watch-excluded", middleware.RequirePermission("asset:write"), discoveryHandler.SetWatchExcluded)
		protected.GET("/sites/:id/watch-status", middleware.RequirePermission("asset:read"), discoveryHandler.WatchStatus)
		protected.POST("/projects/:id/seeds/collect", middleware.RequirePermission("seed:write"), seedCollectionHandler.Collect)
		protected.GET("/projects/:id/seeds/collect/jobs", middleware.RequirePermission("asset:read"), seedCollectionHandler.Jobs)
		protected.GET("/projects/:id/cruise/status", middleware.RequirePermission("asset:read"), seedCollectionHandler.CruiseStatus)
		// GitHub 泄露监控（迁移自 4zreco/internal/githubleak）
		ghMonitorHandler := api.NewGitHubMonitorHandler()
		protected.GET("/projects/:id/github-monitor", middleware.RequirePermission("asset:read"), ghMonitorHandler.Overview)
		protected.PUT("/projects/:id/github-monitor/settings", middleware.RequirePermission("asset:write"), ghMonitorHandler.SaveSettings)
		protected.GET("/projects/:id/github-monitor/rules", middleware.RequirePermission("asset:read"), ghMonitorHandler.ListRules)
		protected.POST("/projects/:id/github-monitor/rules", middleware.RequirePermission("asset:write"), ghMonitorHandler.CreateRule)
		protected.DELETE("/projects/:id/github-monitor/rules/:rid", middleware.RequirePermission("asset:write"), ghMonitorHandler.DeleteRule)
		protected.GET("/projects/:id/github-monitor/findings", middleware.RequirePermission("asset:read"), ghMonitorHandler.ListFindings)
		protected.PUT("/projects/:id/github-monitor/findings/:fid/status", middleware.RequirePermission("asset:write"), ghMonitorHandler.UpdateFindingStatus)
		// 泄露监控全局运维（Run/Backfill/抑制/水线/清理等，迁移自 4zreco 17 端点）
		ghLeakAdmin := api.NewGitHubLeakAdminHandler()
		protected.GET("/github-monitor/runtime", middleware.RequirePermission("asset:read"), ghLeakAdmin.RuntimeStatus)
		protected.GET("/github-monitor/stats", middleware.RequirePermission("asset:read"), ghLeakAdmin.Stats)
		// 统一 Token 池只读视图：与设置页 /github/tokens 同一个 List 处理器/同一张表，
		// 但挂 asset:read（operator 无 settings:read），供「敏感信息监控」页展示配额消耗。
		protected.GET("/github-monitor/tokens", middleware.RequirePermission("asset:read"), api.NewGitHubTokenHandler().List)
		// 全局命中（独立「敏感信息监控」页）：不带项目过滤，与 /projects/:id/... 并存不冲突
		protected.GET("/github-monitor/findings", middleware.RequirePermission("asset:read"), ghLeakAdmin.GlobalFindings)
		protected.PUT("/github-monitor/findings/:fid/status", middleware.RequirePermission("asset:write"), ghLeakAdmin.GlobalUpdateFindingStatus)
		protected.POST("/github-monitor/findings/:fid/verify-result", middleware.RequirePermission("asset:write"), ghLeakAdmin.GlobalRecordVerifyResult)
		protected.POST("/github-monitor/run", middleware.RequirePermission("asset:write"), ghLeakAdmin.Run)
		protected.POST("/github-monitor/backfill", middleware.RequirePermission("asset:write"), ghLeakAdmin.Backfill)
		protected.GET("/github-monitor/suppressions", middleware.RequirePermission("asset:read"), ghLeakAdmin.ListSuppressions)
		protected.POST("/github-monitor/suppressions", middleware.RequirePermission("asset:write"), ghLeakAdmin.AddSuppression)
		protected.DELETE("/github-monitor/suppressions/:sid", middleware.RequirePermission("asset:write"), ghLeakAdmin.DeleteSuppression)
		protected.POST("/github-monitor/waterline/reset", middleware.RequirePermission("asset:write"), ghLeakAdmin.ResetWaterline)
		protected.GET("/github-monitor/rules/stats", middleware.RequirePermission("asset:read"), ghLeakAdmin.RulePrecisionStats)
		protected.POST("/github-monitor/rules/auto", middleware.RequirePermission("asset:write"), ghLeakAdmin.AddAutoRules)
		protected.POST("/github-monitor/cleanup/preview", middleware.RequirePermission("asset:write"), ghLeakAdmin.CleanupPreview)
		protected.POST("/github-monitor/cleanup/apply", middleware.RequirePermission("asset:write"), ghLeakAdmin.CleanupApply)
		// 全局命中导出与原文查看（读侧：仅元数据 + 脱敏摘录，明文不进响应）
		protected.GET("/github-leaks/export.csv", middleware.RequirePermission("asset:read"), ghLeakAdmin.ExportFindingsCSV)
		protected.GET("/github-leaks/findings/:fid/content", middleware.RequirePermission("asset:read"), ghLeakAdmin.GlobalFindingContent)
		// 旧 /github-tokens 段已收口：池管理走 /github/tokens（settings:*），
		// 占位行清理由启动迁移 PrunePlaceholders 接管，不再暴露路由。
		protected.GET("/cruise/v2/overview", middleware.RequirePermission("asset:read"), seedCollectionHandler.CruiseOverview)
		protected.GET("/governance/fingerprints", middleware.RequirePermission("fingerprint:read"), govHandler.ListFingerprints)
		protected.GET("/governance/fingerprints/sources", middleware.RequirePermission("fingerprint:read"), govHandler.FingerprintSources)
		// 指纹候选（被动学习最小闭环）：待审列表 / 手动分析 / 确认 / 驳回
		fpCandHandler := api.NewFingerprintCandidateHandler()
		protected.GET("/governance/fingerprint-candidates", middleware.RequirePermission("fingerprint:read"), fpCandHandler.ListCandidates)
		protected.POST("/governance/fingerprint-candidates/run", middleware.RequirePermission("fingerprint:write"), fpCandHandler.RunCandidates)
		protected.POST("/governance/fingerprint-candidates/:id/confirm", middleware.RequirePermission("fingerprint:write"), fpCandHandler.ConfirmCandidate)
		protected.POST("/governance/fingerprint-candidates/:id/reject", middleware.RequirePermission("fingerprint:write"), fpCandHandler.RejectCandidate)
		protected.POST("/governance/fingerprints/sync", middleware.RequirePermission("fingerprint:write"), govHandler.SyncFingerprints)
		protected.POST("/governance/fingerprints", middleware.RequirePermission("fingerprint:write"), govHandler.UpsertFingerprint)
		protected.POST("/governance/fingerprints/preview", govHandler.PreviewFingerprint)
		protected.POST("/governance/fingerprints/import", middleware.RequirePermission("fingerprint:write"), fpImportHandler.PreviewImport)
		protected.POST("/governance/fingerprints/import/commit", middleware.RequirePermission("fingerprint:write"), fpImportHandler.CommitImport)
		protected.POST("/governance/fingerprints/bulk", middleware.RequirePermission("fingerprint:write"), fpImportHandler.BulkToggle)
		protected.DELETE("/governance/fingerprints/:name", middleware.RequirePermission("fingerprint:write"), govHandler.DeleteFingerprint)
		protected.POST("/governance/fingerprints/:name/toggle", middleware.RequirePermission("fingerprint:write"), govHandler.ToggleFingerprint)
		// 指纹反哺发布（learned → 模板仓 fingers/）：手动触发 + 发布日志；
		// 发布配置（仓址 + 独立发布令牌，与监控令牌池分离）
		pubCfgHandler := api.NewPublishConfigHandler()
		protected.POST("/governance/fingerprint-publish", middleware.RequirePermission("fingerprint:write"), pubCfgHandler.PublishFingerprintRule)
		protected.GET("/governance/fingerprint-publish/log", middleware.RequirePermission("fingerprint:read"), pubCfgHandler.PublishLog)
		protected.GET("/publish/config", middleware.RequirePermission("settings:write"), pubCfgHandler.GetConfig)
		protected.PUT("/publish/config", middleware.RequirePermission("settings:write"), pubCfgHandler.SaveConfig)
		protected.GET("/publish/gh-user", middleware.RequirePermission("settings:write"), pubCfgHandler.GetGitHubUser)
		protected.POST("/publish/config/verify", middleware.RequirePermission("settings:write"), pubCfgHandler.VerifyToken)
	}
}

func registerUserRoutes(protected *gin.RouterGroup) {
	// User routes
	userHandler := api.NewUserHandler()
	userGroup := protected.Group("/users")
	{
		userGroup.GET("", middleware.AdminMiddleware(), userHandler.ListUsers)
		userGroup.GET("/:id", middleware.SelfOrPermission("user:manage"), userHandler.GetUser)
		userGroup.POST("", middleware.RequirePermission("user:manage"), userHandler.CreateUser)
		userGroup.PUT("/:id", middleware.RequirePermission("user:manage"), userHandler.UpdateUser)
		userGroup.PATCH("/:id", middleware.RequirePermission("user:manage"), userHandler.UpdateUser)
		userGroup.DELETE("/:id", middleware.RequirePermission("user:manage"), userHandler.DeleteUser)
		userGroup.PUT("/:id/status", middleware.RequirePermission("user:manage"), userHandler.SetUserStatus)
		userGroup.PUT("/:id/password", middleware.RequirePermission("user:manage"), userHandler.ResetPassword)
	}

	// 注册码（管理员）
	registrationHandler := api.NewRegistrationHandler()
	protected.GET("/registration-codes", middleware.RequirePermission("user:manage"), registrationHandler.List)
	protected.POST("/registration-codes", middleware.RequirePermission("user:manage"), registrationHandler.Generate)
	protected.POST("/registration-codes/batch-delete", middleware.RequirePermission("user:manage"), registrationHandler.BatchDelete)
	protected.DELETE("/registration-codes/:code", middleware.RequirePermission("user:manage"), registrationHandler.Delete)
}

func registerTaskRoutes(protected *gin.RouterGroup) {
	assetHandler := api.NewAssetHandler()

	// Task routes
	taskHandler := api.NewTaskHandler()
	resultHandler := api.NewResultHandler()
	taskGroup := protected.Group("/tasks")
	{
		taskGroup.GET("", middleware.RequirePermission("task:read"), taskHandler.ListTasks)
		taskGroup.GET("/stats", middleware.RequirePermission("task:read"), taskHandler.GetTaskStats)
		taskGroup.GET("/templates", middleware.RequirePermission("task:read"), taskHandler.ListTaskTemplates)
		taskGroup.GET("/templates/:id", middleware.RequirePermission("task:read"), taskHandler.GetTaskTemplate)
		taskGroup.POST("/templates", middleware.RequirePermission("task:write"), taskHandler.CreateTaskTemplate)
		taskGroup.PUT("/templates/:id", middleware.RequirePermission("task:write"), taskHandler.UpdateTaskTemplate)
		taskGroup.DELETE("/templates/:id", middleware.RequirePermission("task:write"), taskHandler.DeleteTaskTemplate)
		taskGroup.POST("/from-template", middleware.RequirePermission("task:write"), taskHandler.CreateTaskFromTemplate)
		taskGroup.GET("/:id", middleware.RequirePermission("task:read"), taskHandler.GetTask)
		taskGroup.GET("/:id/progress-matrix", middleware.RequirePermission("task:read"), api.NewTaskProgressHandler().GetTaskProgressMatrix)
		taskGroup.GET("/:id/throttle", middleware.RequirePermission("task:read"), taskHandler.GetTaskThrottle)
		taskGroup.PUT("/:id/throttle", middleware.RequirePermission("task:write"), taskHandler.PutTaskThrottle)
		taskGroup.POST("", middleware.RequirePermission("task:write"), taskHandler.CreateTask)
		taskGroup.POST("/batch", middleware.RequirePermission("task:write"), taskHandler.BatchTaskOps)
		taskGroup.PUT("/:id", middleware.RequirePermission("task:write"), taskHandler.UpdateTask)
		taskGroup.DELETE("/:id", middleware.RequirePermission("task:write"), taskHandler.DeleteTask)
		taskGroup.POST("/:id/start", middleware.RequirePermission("task:write"), taskHandler.StartTask)
		taskGroup.POST("/:id/pause", middleware.RequirePermission("task:write"), taskHandler.PauseTask)
		taskGroup.POST("/:id/resume", middleware.RequirePermission("task:write"), taskHandler.ResumeTask)
		taskGroup.POST("/:id/cancel", middleware.RequirePermission("task:write"), taskHandler.CancelTask)
		taskGroup.POST("/:id/retry", middleware.RequirePermission("task:write"), taskHandler.RetryTask)
		taskGroup.POST("/:id/rescan", middleware.RequirePermission("task:write"), taskHandler.RescanTask)
		taskGroup.GET("/:id/logs", middleware.RequirePermission("task:read"), taskHandler.GetTaskLogs)
		// Task Results routes
		taskGroup.GET("/:id/results", middleware.RequirePermission("task:read"), resultHandler.GetTaskResults)
		taskGroup.GET("/:id/results/stats", middleware.RequirePermission("task:read"), resultHandler.GetTaskResultStats)
		taskGroup.GET("/:id/assets", middleware.RequirePermission("task:read"), assetHandler.ListTaskAssets)
		taskGroup.GET("/:id/results/subdomains", middleware.RequirePermission("task:read"), resultHandler.GetSubdomainResults)
		taskGroup.GET("/:id/results/ports", middleware.RequirePermission("task:read"), resultHandler.GetPortResults)
		taskGroup.GET("/:id/results/export", middleware.RequirePermission("task:read"), resultHandler.ExportResults)
	}

	// 信息收集计划与阶段账本（只读）＋ 采集目标合并表（种子 / 企业候选 / 发现候选，
	// UI-DESIGN §6.24）。合并表挂三个源各自读权限的 OR：能读任一源就进得来，处理器只返回
	// 调用方可读的源——只挂 governance:read 会把 user/viewer 整张表挡成 403，可他们在资产组
	// 详情页本就能看发现候选（asset:read）；只挂登录态又会把种子值降级给全角色。
	collectionHandler := api.NewCollectionHandler()
	collectionGroup := protected.Group("/collection")
	{
		collectionGroup.GET("/plans", middleware.RequirePermission("task:read"), collectionHandler.ListPlans)
		collectionGroup.GET("/plans/:id", middleware.RequirePermission("task:read"), collectionHandler.GetPlan)
		collectionGroup.GET("/targets", middleware.RequireAnyPermission("governance:read", "digital:read", "asset:read"), collectionHandler.ListTargets)
	}

	// Results routes (for tag management and batch operations)
	resultGroup := protected.Group("/results")
	{
		resultGroup.PUT("/:id/tags", middleware.RequirePermission("task:write"), resultHandler.UpdateResultTags)
		resultGroup.POST("/:id/tags", middleware.RequirePermission("task:write"), resultHandler.AddResultTag)
		resultGroup.DELETE("/:id/tags", middleware.RequirePermission("task:write"), resultHandler.RemoveResultTag)
		resultGroup.POST("/batch-delete", middleware.RequirePermission("task:write"), resultHandler.BatchDeleteResults)
	}
}

func registerVulnRoutes(protected *gin.RouterGroup) {
	// Vulnerability routes
	vulnHandler := api.NewVulnHandler()
	reportHandler := api.NewReportHandler()
	vulnGroup := protected.Group("/vulnerabilities")
	{
		vulnGroup.GET("", vulnHandler.ListVulnerabilities)
		vulnGroup.GET("/stats", vulnHandler.GetVulnStats)
		vulnGroup.GET("/export", vulnHandler.ExportVulnerabilities)
		vulnGroup.GET("/review-stats", vulnHandler.ReviewStats)     // 复核分布
		vulnGroup.GET("/statistics", vulnHandler.GetVulnStatistics) // 详细统计
		// 漏洞复测覆盖账本（必须在 /:id 之前注册，避免被参数路由吞掉）。
		vulnGroup.GET("/coverage", vulnHandler.ListVulnCoverage)
		vulnGroup.POST("/batch-update", middleware.RequirePermission("vuln:write"), vulnHandler.BatchUpdateVulnStatus) // 批量更新
		vulnGroup.GET("/:id", vulnHandler.GetVulnerability)
		vulnGroup.POST("", middleware.RequirePermission("vuln:write"), vulnHandler.CreateVulnerability)
		vulnGroup.PUT("/:id", middleware.RequirePermission("vuln:write"), vulnHandler.UpdateVulnerability)
		vulnGroup.DELETE("/:id", middleware.RequirePermission("vuln:delete"), vulnHandler.DeleteVulnerability)
		vulnGroup.POST("/:id/review", middleware.RequirePermission("vuln:write"), vulnHandler.ReviewVuln) // 复核（流转 + 记录）
		vulnGroup.GET("/:id/reviews", vulnHandler.ListVulnReviews)                                        // 复核历史
		vulnGroup.PUT("/:id/fixed", middleware.RequirePermission("vuln:write"), vulnHandler.MarkVulnAsFixed)
		vulnGroup.PUT("/:id/ignore", middleware.RequirePermission("vuln:write"), vulnHandler.MarkVulnAsIgnored)
		vulnGroup.PUT("/:id/false-positive", middleware.RequirePermission("vuln:write"), vulnHandler.MarkVulnAsFalsePositive)
		vulnGroup.POST("/:id/verify", middleware.RequirePermission("vuln:write"), vulnHandler.VerifyVulnerability) // 验证漏洞
	}

	// POC routes
	pocHandler := api.NewPOCHandler()
	pocGroup := protected.Group("/pocs")
	{
		pocGroup.GET("", pocHandler.ListPOCs)
		pocGroup.GET("/statistics", pocHandler.GetPOCStatistics)
		pocGroup.POST("/import", middleware.RequirePermission("poc:write"), pocHandler.ImportPOCsFromZip)
		pocGroup.POST("/batch-delete", middleware.RequirePermission("poc:write"), pocHandler.BatchDeletePOCs)
		pocGroup.DELETE("/clear-all", middleware.RequirePermission("poc:write"), pocHandler.ClearAllPOCs)
		pocGroup.GET("/:id", pocHandler.GetPOC)
		pocGroup.POST("", middleware.RequirePermission("poc:write"), pocHandler.CreatePOC)
		pocGroup.PUT("/:id", middleware.RequirePermission("poc:write"), pocHandler.UpdatePOC)
		pocGroup.DELETE("/:id", middleware.RequirePermission("poc:write"), pocHandler.DeletePOC)
		pocGroup.POST("/:id/toggle", middleware.RequirePermission("poc:write"), pocHandler.TogglePOCEnabled)
	}

	// 组件档案与证据质量
	componentHandler := api.NewComponentHandler()
	componentGroup := protected.Group("/components")
	{
		componentGroup.GET("/cves", componentHandler.CVEs)
		componentGroup.GET("/evidence-quality", componentHandler.EvidenceQuality)
	}

	// 手工验证工具（OOB / 凭据只读验证 / 差分 / JS 侦察），均要求管理员
	toolkitHandler := api.NewToolkitHandler()
	toolkitGroup := protected.Group("/tools", middleware.AdminMiddleware())
	{
		toolkitGroup.GET("/oob/base", toolkitHandler.OOBBaseGet)
		toolkitGroup.PUT("/oob/base", toolkitHandler.OOBBaseSet)
		toolkitGroup.POST("/oob/domain", toolkitHandler.OOBDomain)
		toolkitGroup.POST("/oob/records", toolkitHandler.OOBRecords)
		toolkitGroup.POST("/creds/cloud", toolkitHandler.VerifyCloudCredential)
		toolkitGroup.POST("/creds/db", toolkitHandler.VerifyDB)
		toolkitGroup.POST("/creds/ssh", toolkitHandler.VerifySSH)
		toolkitGroup.POST("/diffprobe", toolkitHandler.DiffProbe)
		toolkitGroup.POST("/webrecon", toolkitHandler.WebRecon)
		toolkitGroup.POST("/quote-check", toolkitHandler.QuoteCheck)
		toolkitGroup.GET("/playbooks", toolkitHandler.Playbooks)
		toolkitGroup.POST("/playbooks/run", toolkitHandler.RunPlaybook)
		toolkitGroup.GET("/github-leak/dorks", toolkitHandler.GithubLeakDorks)
		toolkitGroup.POST("/github-leak/scan", toolkitHandler.GithubLeakScan)
		toolkitGroup.GET("/enterprise/providers", toolkitHandler.EnterpriseProviders)
		toolkitGroup.POST("/enterprise/search", toolkitHandler.EnterpriseSearch)
		toolkitGroup.POST("/extract", toolkitHandler.Extract)
	}

	// 自动 nuclei 验证（默认关闭）
	vulnVerifyHandler := api.NewVulnVerifyHandler()
	vulnVerifyGroup := protected.Group("/vuln-verify")
	{
		vulnVerifyGroup.GET("/stats", vulnVerifyHandler.Stats)
		vulnVerifyGroup.POST("/enqueue", middleware.AdminMiddleware(), vulnVerifyHandler.Enqueue)
	}

	// Report routes
	reportGroup := protected.Group("/reports")
	{
		reportGroup.GET("", vulnHandler.ListReports)
		reportGroup.GET("/templates", reportHandler.ListTemplates)
		reportGroup.POST("/generate", middleware.RequirePermission("report:write"), reportHandler.GenerateReport)
		reportGroup.GET("/:id/download", reportHandler.DownloadReport)
		reportGroup.GET("/:id", vulnHandler.GetReport)
		reportGroup.POST("", middleware.RequirePermission("report:write"), vulnHandler.CreateReport)
		reportGroup.DELETE("/:id", middleware.RequirePermission("report:delete"), vulnHandler.DeleteReport)
	}
}

func registerIntelRoutes(protected *gin.RouterGroup) {
	// Vuln intel routes（9 个公开漏洞源的轮询结果）
	intelHandler := api.NewIntelHandler()
	intelGroup := protected.Group("/vuln-intel")
	{
		intelGroup.GET("", intelHandler.ListIntel)
		intelGroup.GET("/stats", intelHandler.Stats)
		// 轮询触发与设置写要走管理员：轮询会真实访问外部源，
		// 高频触发等于替别人扛爬取压力。
		intelGroup.POST("/poll", middleware.AdminMiddleware(), intelHandler.Poll)
		intelGroup.POST("/match-assets", middleware.AdminMiddleware(), intelHandler.MatchAssets)
		intelGroup.GET("/settings", intelHandler.GetSettings)
		intelGroup.PUT("/settings", middleware.AdminMiddleware(), intelHandler.UpdateSettings)
		// 富化会真实访问 GitHub API 并消耗配额，只给管理员。
		intelGroup.POST("/:unique_key/enrich", middleware.AdminMiddleware(), intelHandler.Enrich)
		intelGroup.GET("/:unique_key/enrich", intelHandler.EnrichStatus)
	}

	// 情报实体 v2（统一实体 / 载体 / 审计 / AI 研判 / 态势）。
	// 路由契约：docs/contracts/intel-module.md §D.1/§D.2。个人页面登录即可；
	// 出网抓取、AI 触发、发布等危险动作走管理员（与 /vuln-intel poll/enrich
	// 同口径，不新增权限码）。
	intelV2Handler := api.NewIntelV2Handler()
	intelV2Group := protected.Group("/intel")
	{
		intelV2Group.GET("", intelV2Handler.List)
		intelV2Group.GET("/hunting", intelV2Handler.Hunting)
		intelV2Group.GET("/stats/overview", intelV2Handler.OverviewKpis)
		intelV2Group.GET("/stats/trends", intelV2Handler.Trends)
		intelV2Group.GET("/stats/distribution", intelV2Handler.Distribution)
		intelV2Group.GET("/stats/feeds", intelV2Handler.Feeds)
		intelV2Group.GET("/stats/poison", intelV2Handler.PoisonIntercept)
		// 归并与载体管道的手动触发：归并扫描 / 出网抓取 / AI 审计，只给管理员。
		intelV2Group.POST("/merge/run", middleware.AdminMiddleware(), intelV2Handler.RunMerge)
		intelV2Group.POST("/pipeline/run", middleware.AdminMiddleware(), intelV2Handler.RunPipeline)
		intelV2Group.GET("/entities/:vpId", intelV2Handler.GetEntity)
		intelV2Group.GET("/entities/:vpId/aliases", intelV2Handler.ListAliases)
		intelV2Group.GET("/entities/:vpId/artifacts", intelV2Handler.ListArtifacts)
		intelV2Group.GET("/entities/:vpId/http-pairs", intelV2Handler.ListHTTPPairs)
		// 静态推演不发包、不出网，登录即可（契约 §D.1）。
		intelV2Group.POST("/entities/:vpId/http-pairs/derive", intelV2Handler.DeriveHTTPPairs)
		intelV2Group.GET("/entities/:vpId/audits", intelV2Handler.ListAudits)
		// L2 审计计 AI 用量，AI 研判同理：管理员显式触发（硬规则 4）。
		intelV2Group.POST("/entities/:vpId/audit", middleware.AdminMiddleware(), intelV2Handler.RunAudit)
		// 人工成熟度降级（§4.6：人工只能降级并记录理由）：管理员显式动作；
		// reason 为空即撤销覆盖。人工升档永远不存在——晋级只由证据驱动。
		intelV2Group.PUT("/entities/:vpId/maturity/override", middleware.AdminMiddleware(), intelV2Handler.SetMaturityOverride)
		intelV2Group.GET("/entities/:vpId/analysis", intelV2Handler.GetAnalysis)
		intelV2Group.POST("/entities/:vpId/analyze", middleware.AdminMiddleware(), intelV2Handler.Analyze)
		intelV2Group.GET("/entities/:vpId/exposure-queries", intelV2Handler.ListExposureQueries)
		intelV2Group.POST("/entities/:vpId/exposure-queries", middleware.AdminMiddleware(), intelV2Handler.GenerateExposureQueries)
		intelV2Group.GET("/entities/:vpId/case", intelV2Handler.ExportCase)
		intelV2Group.POST("/entities/:vpId/publish", middleware.AdminMiddleware(), intelV2Handler.PublishCarrier)
		intelV2Group.POST("/entities/:vpId/archive", middleware.AdminMiddleware(), intelV2Handler.ArchiveEntity)
		// 发布会真实推送模板仓（危险能力默认关，硬规则 4）。载体级发布与归档同构
		// （/artifacts/:id/publish）；实体级（自动选已验真载体）是上面的 /entities/:vpId/publish。
		intelV2Group.POST("/artifacts/:id/publish", middleware.AdminMiddleware(), intelV2Handler.PublishArtifact)
		intelV2Group.GET("/artifacts/:id", intelV2Handler.GetArtifact)
		intelV2Group.GET("/artifacts/:id/content", intelV2Handler.ArtifactContent)
		intelV2Group.GET("/artifacts/:id/snapshots", intelV2Handler.ListSnapshots)
		intelV2Group.POST("/artifacts/:id/archive", middleware.AdminMiddleware(), intelV2Handler.ArchiveArtifact)
	}

	// 关注清单与订阅告警（P07/P08）：个人数据登录即可，无管理员动作
	//（契约 §D.4/§D.5；个人页面所有角色可用）。
	watchHandler := api.NewWatchHandler()
	watchGroup := protected.Group("/watch")
	{
		watchGroup.GET("/overview", watchHandler.Overview)
		watchGroup.GET("/products", watchHandler.ListProducts)
		watchGroup.PUT("/groups/:slug/enabled", watchHandler.SetGroupEnabled)
		watchGroup.POST("/custom", watchHandler.CreateCustomGroup)
		watchGroup.PUT("/custom/:slug", watchHandler.UpdateCustomGroup)
		watchGroup.DELETE("/custom/:slug", watchHandler.DeleteCustomGroup)
		watchGroup.POST("/custom/:slug/copy", watchHandler.CopyBuiltinGroup)
		watchGroup.GET("/settings", watchHandler.GetSettings)
		watchGroup.PUT("/settings", watchHandler.UpdateSettings)
		watchGroup.POST("/match/run", watchHandler.RunMatch)
		watchGroup.GET("/match/status", watchHandler.MatchStatus)
		watchGroup.GET("/hits", watchHandler.ListHits)
		// 个人推送渠道（契约 §C.10/§D.6 scope 语义；走 NotifyManager 的
		// user 作用域变体，密钥掩码回显、登录即可）。
		watchGroup.GET("/channels", watchHandler.ListChannels)
		watchGroup.POST("/channels", watchHandler.CreateChannel)
		watchGroup.PUT("/channels", watchHandler.UpdateChannel)
		watchGroup.DELETE("/channels", watchHandler.DeleteChannel)
		watchGroup.POST("/channels/enable", watchHandler.EnableChannel)
		watchGroup.POST("/channels/test", watchHandler.TestChannel)
	}

	// 订阅规则 / 投递记录 / 额度（契约 §D.5；handler 在 watch_handler.go）。
	subGroup := protected.Group("/sub")
	{
		subGroup.GET("/rules", watchHandler.ListRules)
		subGroup.POST("/rules", watchHandler.CreateRule)
		subGroup.PUT("/rules/:id", watchHandler.UpdateRule)
		subGroup.DELETE("/rules/:id", watchHandler.DeleteRule)
		subGroup.PUT("/rules/:id/enabled", watchHandler.SetRuleEnabled)
		subGroup.GET("/deliveries", watchHandler.ListDeliveries)
		subGroup.GET("/quota", watchHandler.Quota)
	}
}

func registerInfraRoutes(protected *gin.RouterGroup, nodeHub *api.NodeHub) {
	fpImportHandler := api.NewFingerprintImportHandler()

	// 平台出网代理设置：规则库同步/工具下载/情报/被动收集/通知等出网走代理。
	// 修改直接改全局出网行为，只给管理员。
	networkProxyHandler := api.NewNetworkProxyHandler()
	proxyGroup := protected.Group("/network/proxy", middleware.AdminMiddleware())
	{
		proxyGroup.GET("", networkProxyHandler.GetConfig)
		proxyGroup.PUT("", networkProxyHandler.UpdateConfig)
		proxyGroup.POST("/test", networkProxyHandler.TestProxy)
	}

	// 代理节点池与三域（scan/osint/intel）出口策略（P4）：节点凭据 secretbox
	// 加密落库、接口只出掩码视图；复用同组 AdminMiddleware——改全局出网
	// 行为只给管理员，与上面的代理设置同档位。
	proxyPoolHandler := api.NewProxyPoolHandler()
	{
		proxyGroup.GET("/nodes", proxyPoolHandler.ListNodes)
		proxyGroup.POST("/nodes", proxyPoolHandler.CreateNode)
		proxyGroup.PUT("/nodes/:id", proxyPoolHandler.UpdateNode)
		proxyGroup.DELETE("/nodes/:id", proxyPoolHandler.DeleteNode)
		proxyGroup.POST("/nodes/:id/probe", proxyPoolHandler.ProbeNode)
		proxyGroup.POST("/probe-all", proxyPoolHandler.ProbeAll)
		proxyGroup.GET("/policies", proxyPoolHandler.GetPolicies)
		proxyGroup.PUT("/policies", proxyPoolHandler.UpdatePolicies)
	}

	// 数据源会话托管（扫码/Cookie/账号密码）+ 无头托管扫码登录
	dsSessionHandler := api.NewDatasourceSessionHandler()
	qrSessionHandler := api.NewQrSessionHandler()
	dsGroup := protected.Group("/datasource-sessions", middleware.AdminMiddleware())
	{
		dsGroup.GET("", dsSessionHandler.List)
		dsGroup.PUT("/:provider", dsSessionHandler.Save)
		dsGroup.DELETE("/:provider", dsSessionHandler.Delete)
		dsGroup.POST("/:provider/qr/begin", qrSessionHandler.Begin)
		dsGroup.GET("/:provider/qr/poll", qrSessionHandler.Poll)
		dsGroup.POST("/:provider/qr/cancel", qrSessionHandler.Cancel)
	}

	// Node routes
	nodeHandler := api.NewNodeHandler(nodeHub)
	nodeGroup := protected.Group("/nodes")
	{
		nodeGroup.GET("", nodeHandler.ListNodes)
		nodeGroup.GET("/stats", nodeHandler.GetNodeStats)
		// 代理型出口节点（c 代理型节点）：出口列表登录即可读；立即探测与删除会改动
		// 平台出口行为，只给管理员（与 /api/nodes/deploy 同档位）。
		nodeGroup.GET("/egress", nodeHandler.ListEgressTunnels)
		nodeGroup.POST("/egress/:id/probe", middleware.AdminMiddleware(), nodeHandler.ProbeEgressTunnel)
		nodeGroup.DELETE("/egress/:id", middleware.AdminMiddleware(), nodeHandler.DeleteEgressTunnel)
		nodeGroup.POST("/enroll", middleware.AdminMiddleware(), nodeHandler.EnrollNode)
		nodeGroup.POST("/deploy", middleware.AdminMiddleware(), nodeHandler.DeployNode)
		nodeGroup.POST("/register", middleware.RequirePermission("node:write"), nodeHandler.RegisterNode)
		nodeGroup.GET("/:id", nodeHandler.GetNode)
		nodeGroup.PUT("/:id", middleware.RequirePermission("node:write"), nodeHandler.UpdateNode)
		nodeGroup.DELETE("/:id", middleware.RequirePermission("node:write"), nodeHandler.DeleteNode)
		nodeGroup.POST("/:id/heartbeat", middleware.RequirePermission("node:write"), nodeHandler.Heartbeat)
		nodeGroup.PUT("/:id/status", middleware.RequirePermission("node:write"), nodeHandler.SetNodeStatus)
		nodeGroup.POST("/:id/token", middleware.AdminMiddleware(), nodeHandler.RotateNodeToken)
		nodeGroup.DELETE("/:id/token", middleware.AdminMiddleware(), nodeHandler.RevokeNodeToken)
		// 默认扫描节点：任务没显式指定节点时用它；空 = 任意在线节点。
		protected.GET("/nodes/default", nodeHandler.GetDefaultScanNode)
		protected.PUT("/nodes/default", middleware.AdminMiddleware(), nodeHandler.SetDefaultScanNode)
	}

	// Plugin routes
	pluginHandler := api.NewPluginHandler()
	pluginGroup := protected.Group("/plugins")
	{
		pluginGroup.GET("", pluginHandler.ListPlugins)
		pluginGroup.GET("/:id", pluginHandler.GetPlugin)
		pluginGroup.POST("", middleware.RequirePermission("settings:write"), pluginHandler.CreatePlugin)
		pluginGroup.PUT("/:id", middleware.RequirePermission("settings:write"), pluginHandler.UpdatePlugin)
		pluginGroup.DELETE("/:id", middleware.RequirePermission("settings:write"), pluginHandler.DeletePlugin)
		pluginGroup.PUT("/:id/toggle", middleware.RequirePermission("settings:write"), pluginHandler.TogglePlugin)
		pluginGroup.POST("/:id/install", middleware.RequirePermission("settings:write"), pluginHandler.InstallPlugin)
		pluginGroup.POST("/:id/uninstall", middleware.RequirePermission("settings:write"), pluginHandler.UninstallPlugin)
	}

	// Fingerprint routes
	fingerprintGroup := protected.Group("/fingerprints")
	{
		fingerprintGroup.GET("", pluginHandler.ListFingerprintRules)
		fingerprintGroup.POST("", middleware.RequirePermission("fingerprint:write"), pluginHandler.CreateFingerprintRule)
		fingerprintGroup.POST("/import", middleware.RequirePermission("fingerprint:write"), fpImportHandler.PreviewImport)
		fingerprintGroup.POST("/import/commit", middleware.RequirePermission("fingerprint:write"), fpImportHandler.CommitImport)
		fingerprintGroup.POST("/bulk", middleware.RequirePermission("fingerprint:write"), fpImportHandler.BulkToggle)
		fingerprintGroup.DELETE("/:id", middleware.RequirePermission("fingerprint:write"), pluginHandler.DeleteFingerprintRule)
	}

	// Dictionary routes
	dictionaryGroup := protected.Group("/dictionaries")
	{
		dictionaryGroup.GET("", middleware.RequirePermission("dictionary:read"), pluginHandler.ListDictionaries)
		dictionaryGroup.POST("", middleware.RequirePermission("dictionary:write"), pluginHandler.CreateDictionary)
		dictionaryGroup.POST("/preview", middleware.RequirePermission("dictionary:write"), pluginHandler.PreviewDictionary)
		dictionaryGroup.POST("/import", middleware.RequirePermission("dictionary:write"), pluginHandler.ImportDictionary)
		dictionaryGroup.GET("/:id/entries", middleware.RequirePermission("dictionary:read"), pluginHandler.ListDictionaryEntries)
		dictionaryGroup.DELETE("/:id", middleware.RequirePermission("dictionary:write"), pluginHandler.DeleteDictionary)

		// 字典自学习：热词计频与阈值配置
		dictLearningHandler := api.NewDictLearningHandler()
		protected.GET("/dict-learning", middleware.RequirePermission("dictionary:read"), dictLearningHandler.ListLearning)
		protected.GET("/dict-learning/stats", middleware.RequirePermission("dictionary:read"), dictLearningHandler.LearningStats)
		protected.GET("/dict-learning/config", middleware.RequirePermission("dictionary:read"), dictLearningHandler.GetLearningConfig)
		protected.PUT("/dict-learning/config", middleware.RequirePermission("dictionary:write"), dictLearningHandler.UpdateLearningConfig)
		protected.POST("/dict-learning/:id/deny", middleware.RequirePermission("dictionary:write"), dictLearningHandler.SetDenied)

		// 路径发布候选（学得路径 → 审批 → 模板仓 dicts/dirscan/）：
		// 列表 / 发布日志 / 状态计数 / 生成 / 审批 / 入队发布。
		// 注意挂 :id/deny 之后——gin 参数路由与静态段共存时静态优先，
		// /dict-learning/publish/* 不会被 :id 捕获。
		dictPubHandler := api.NewDictPublishHandler()
		protected.GET("/dict-learning/publish/candidates", middleware.RequirePermission("dictionary:read"), dictPubHandler.ListCandidates)
		protected.GET("/dict-learning/publish/log", middleware.RequirePermission("dictionary:read"), dictPubHandler.PublishLog)
		protected.GET("/dict-learning/publish/stats", middleware.RequirePermission("dictionary:read"), dictPubHandler.CountsByStatus)
		protected.POST("/dict-learning/publish/generate", middleware.RequirePermission("dictionary:write"), dictPubHandler.Generate)
		protected.POST("/dict-learning/publish/candidates/approve", middleware.RequirePermission("dictionary:write"), dictPubHandler.Approve)
		protected.POST("/dict-learning/publish/candidates/reject", middleware.RequirePermission("dictionary:write"), dictPubHandler.Reject)
		protected.POST("/dict-learning/publish/enqueue", middleware.RequirePermission("dictionary:write"), dictPubHandler.Enqueue)
		// 按建议一键处理（批量批准「发布」档＋驳回「放弃」档，同写操作日志）。
		protected.POST("/dict-learning/publish/apply-advice", middleware.RequirePermission("dictionary:write"), dictPubHandler.ApplyAdvice)

		// 模板工坊「情报转换」（2026-12-30）：情报载体分级处置（高危好利用转
		// neutron 模板 / 其余归档 archive/）。读 fingerprint:read，动作
		// fingerprint:write，配置 settings:write；动作全部写 operation_logs。
		convertHandler := api.NewWorkshopConvertHandler()
		protected.GET("/workshop/intel-convert/candidates", middleware.RequirePermission("fingerprint:read"), convertHandler.ListCandidates)
		protected.GET("/workshop/intel-convert/config", middleware.RequirePermission("fingerprint:read"), convertHandler.GetConfig)
		protected.POST("/workshop/intel-convert/round", middleware.RequirePermission("fingerprint:write"), convertHandler.RunRound)
		protected.POST("/workshop/intel-convert/import", middleware.RequirePermission("fingerprint:write"), convertHandler.ImportPending)
		protected.POST("/workshop/intel-convert/skip", middleware.RequirePermission("fingerprint:write"), convertHandler.Skip)
		protected.POST("/workshop/intel-convert/publish", middleware.RequirePermission("fingerprint:write"), convertHandler.PublishArchive)
		protected.PUT("/workshop/intel-convert/config", middleware.RequirePermission("settings:write"), convertHandler.SaveConfig)

		// 模板仓同步（模板工坊「模板仓」页签）：状态视图 / 手动强制同步 / 间隔热调。
		syncHandler := api.NewTemplateSyncHandler()
		protected.GET("/template-sync/status", middleware.RequirePermission("settings:read"), syncHandler.Status)
		protected.POST("/template-sync/trigger", middleware.RequirePermission("settings:write"), syncHandler.Trigger)
		protected.PUT("/template-sync/interval", middleware.RequirePermission("settings:write"), syncHandler.SaveInterval)
	}

	// Dashboard routes
	dashboardHandler := api.NewDashboardHandler()
	dashboardGroup := protected.Group("/dashboard")
	{
		dashboardGroup.GET("/stats", dashboardHandler.GetDashboardStats)
		dashboardGroup.GET("/trends", dashboardHandler.GetTrends)
		dashboardGroup.GET("/activities", dashboardHandler.GetRecentActivities)
		dashboardGroup.GET("/recent-tasks", dashboardHandler.GetRecentTasks)
		dashboardGroup.GET("/recent-vulns", dashboardHandler.GetRecentVulnerabilities)
		dashboardGroup.GET("/recent-assets", dashboardHandler.GetRecentAssets)
		dashboardGroup.GET("/panels", dashboardHandler.GetPanels)
	}
}

func registerScanRoutes(protected *gin.RouterGroup) {
	// Scan routes (实时扫描)
	scanHandler := api.NewScanHandler()
	scanGroup := protected.Group("/scan")
	scanGroup.Use(middleware.RequirePermission("run:execute"))
	// 平台会对 body 里的 target 发起真实请求：拦掉云元数据地址，
	// 防止扫描端点被当成读取实例元数据（凭据）的跳板。
	scanGroup.Use(middleware.MetadataTargetGuard())
	{
		// 端口扫描
		scanGroup.POST("/port/quick", scanHandler.QuickPortScan)
		scanGroup.POST("/port/custom", scanHandler.CustomPortScan)
		scanGroup.GET("/port/single", scanHandler.SinglePortScan)

		// C段扫描
		scanGroup.POST("/csegment", scanHandler.CSegmentScan)
		scanGroup.POST("/csegment/quick", scanHandler.QuickCSegmentScan)
		scanGroup.POST("/csegment/full", scanHandler.FullCSegmentScan)

		// 域名扫描
		scanGroup.GET("/domain/info", scanHandler.DomainInfo)
		scanGroup.POST("/subdomain/quick", scanHandler.QuickSubdomainScan)
		scanGroup.POST("/subdomain/full", scanHandler.FullSubdomainScan)
		scanGroup.POST("/subdomain/custom", scanHandler.CustomSubdomainScan)

		// CDN检测
		scanGroup.POST("/cdn/detect", scanHandler.CDNDetect)
		scanGroup.POST("/cdn/batch", scanHandler.CDNBatchDetect)

		// 指纹识别
		scanGroup.POST("/fingerprint", scanHandler.FingerprintScan)
		scanGroup.POST("/fingerprint/batch", scanHandler.FingerprintBatchScan)

		// 漏洞扫描
		scanGroup.POST("/vuln", scanHandler.VulnScan)
		scanGroup.POST("/vuln/quick", scanHandler.VulnQuickScan)
		scanGroup.GET("/vuln/pocs", scanHandler.GetPOCList)

		// 目录扫描
		scanGroup.POST("/dir", scanHandler.DirScan)
		scanGroup.POST("/dir/quick", scanHandler.QuickDirScan)

		// 敏感信息扫描
		scanGroup.POST("/sensitive", scanHandler.SensitiveScan)
		scanGroup.POST("/sensitive/batch", scanHandler.SensitiveBatchScan)

		// 爬虫
		scanGroup.POST("/crawler", scanHandler.CrawlerScan)

		// 弱口令扫描
		scanGroup.POST("/weakpwd", scanHandler.WeakPwdScan)

		// 子域名接管检测
		scanGroup.POST("/takeover", scanHandler.TakeoverScan)
		scanGroup.POST("/takeover/batch", scanHandler.TakeoverBatchScan)
		scanGroup.GET("/takeover/fingerprints", scanHandler.GetTakeoverFingerprints)
	}
}

func registerSourcesRoutes(protected *gin.RouterGroup) {
	// 数据源与凭据（G4）：凭据只写不读
	sourceHandler := api.NewSourceHandler()
	sourceGroup := protected.Group("/sources")
	{
		sourceGroup.GET("", middleware.RequirePermission("source:read"), sourceHandler.ListSources)
		sourceGroup.GET("/:id", middleware.RequirePermission("source:read"), sourceHandler.GetSource)
		sourceGroup.POST("", middleware.RequirePermission("source:write"), sourceHandler.CreateSource)
		sourceGroup.PUT("/:id", middleware.RequirePermission("source:write"), sourceHandler.UpdateSource)
		sourceGroup.DELETE("/:id", middleware.RequirePermission("source:write"), sourceHandler.DeleteSource)
		sourceGroup.POST("/:id/test", middleware.RequirePermission("source:write"), sourceHandler.TestSource)
	}

	// 兼容旧设置页：第三方 API 配置。
	// 底层已改为 sources 表（AES-GCM 密文），不再挂旧 thirdparty 客户端。
	protected.GET("/thirdparty/config", sourceHandler.GetLegacyConfig)
	protected.PUT("/thirdparty/config", middleware.RequirePermission("source:write"), sourceHandler.UpdateLegacyConfig)
	protected.GET("/thirdparty/sources", sourceHandler.GetLegacySources)

	// 审计日志（只读，管理员）
	auditHandler := api.NewAuditHandler()
	protected.GET("/audit", middleware.RequirePermission("audit:read"), auditHandler.ListAudit)

	// 数字资产名单与本地文档导入（v4 §14）：名单与站点库解耦
	assessmentHandler := api.NewAssessmentHandler()
	digitalHandler := api.NewDigitalHandler()
	protected.GET("/digital-assets", middleware.RequireAnyPermission("digital:read", "asset:read"), digitalHandler.ListDigitalAssets)
	protected.POST("/digital-assets/preview", middleware.RequirePermission("digital:write"), digitalHandler.PreviewDigitalAssets)
	protected.POST("/digital-assets/commit", middleware.RequirePermission("digital:write"), digitalHandler.CommitDigitalImport)
	protected.DELETE("/digital-assets/:id", middleware.RequirePermission("digital:write"), digitalHandler.DeleteDigitalAsset)
	protected.GET("/digital-candidates", middleware.RequirePermission("digital:read"), digitalHandler.ListDigitalCandidates)
	protected.POST("/digital-candidates/collect", middleware.RequirePermission("digital:write"), digitalHandler.CollectDigitalCandidates)
	protected.POST("/digital-candidates/confirm", middleware.RequirePermission("digital:write"), digitalHandler.ConfirmDigitalCandidates)
	protected.POST("/digital-candidates/reject", middleware.RequirePermission("digital:write"), digitalHandler.RejectDigitalCandidates)
	protected.GET("/digital-imports", middleware.RequirePermission("digital:read"), digitalHandler.ListImportBatches)
	protected.POST("/digital-imports/preview", middleware.RequirePermission("digital:write"), digitalHandler.PreviewDigitalAssets)
	protected.POST("/digital-imports/commit", middleware.RequirePermission("digital:write"), digitalHandler.CommitDigitalImport)
	protected.POST("/digital-imports/undo", middleware.RequirePermission("digital:write"), digitalHandler.UndoImportBatch)
	protected.POST("/digital-imports/cancel", middleware.RequirePermission("digital:write"), digitalHandler.CancelPreview)
	protected.POST("/local-documents/preview", middleware.RequirePermission("digital:write"), digitalHandler.PreviewLocalDocument)
	protected.POST("/local-documents/import", middleware.RequirePermission("digital:write"), digitalHandler.ImportLocalDocument)

	// 企业身份线索（v4 功能域 15）：手工维护 + 数据源采集 + 与 APP 名单对齐
	enterpriseHandler := api.NewEnterpriseHandler()
	protected.GET("/enterprise-entities", middleware.RequireAnyPermission("digital:read", "asset:read"), enterpriseHandler.List)
	protected.GET("/enterprise-entities/providers", middleware.RequireAnyPermission("digital:read", "asset:read"), enterpriseHandler.Providers)
	// 深度采集硬上限（层级/节点）：GET 读当前值，PUT 热更新（保存即生效）
	protected.GET("/enterprise-entities/settings", middleware.RequireAnyPermission("digital:read", "asset:read"), enterpriseHandler.GetSettings)
	protected.PUT("/enterprise-entities/settings", middleware.RequirePermission("digital:write"), enterpriseHandler.UpdateSettings)
	protected.POST("/enterprise-entities", middleware.RequirePermission("digital:write"), enterpriseHandler.Upsert)
	protected.POST("/enterprise-entities/import", middleware.RequirePermission("digital:write"), enterpriseHandler.Import)
	protected.POST("/enterprise-entities/collect", middleware.RequirePermission("digital:write"), enterpriseHandler.Collect)
	protected.POST("/enterprise-entities/search", middleware.RequirePermission("digital:write"), enterpriseHandler.SearchProvider)
	protected.POST("/enterprise-entities/discover", middleware.RequirePermission("digital:write"), enterpriseHandler.Discover)
	protected.GET("/enterprise-entities/jobs", middleware.RequirePermission("digital:read"), enterpriseHandler.Jobs)
	protected.GET("/enterprise-entities/jobs/:id", middleware.RequirePermission("digital:read"), enterpriseHandler.GetJob)
	protected.POST("/enterprise-entities/jobs/:id/cancel", middleware.RequirePermission("digital:write"), enterpriseHandler.CancelJob)
	protected.GET("/enterprise-entities/candidates", middleware.RequirePermission("digital:read"), enterpriseHandler.Candidates)
	protected.POST("/enterprise-entities/candidates/confirm", middleware.RequirePermission("digital:write"), enterpriseHandler.ConfirmCandidates)
	protected.POST("/enterprise-entities/candidates/reject", middleware.RequirePermission("digital:write"), enterpriseHandler.RejectCandidates)
	protected.DELETE("/enterprise-entities/:id", middleware.RequirePermission("digital:write"), enterpriseHandler.Delete)
	protected.GET("/enterprise-entities/:id/assets", middleware.RequirePermission("digital:read"), enterpriseHandler.AlignedAssets)
	protected.POST("/enterprise-entities/purge-dead", middleware.RequirePermission("digital:write"), enterpriseHandler.PurgeDead)
	// 企业候选一键建组：候选转种子 + 资产组 + 可选首扫（编排复用既有建组/建种子/建任务链）
	protected.POST("/enterprise/wizard", middleware.RequirePermission("digital:write"), enterpriseHandler.Wizard)
	protected.GET("/projects/:id/assessment", middleware.RequirePermission("asset:read"), assessmentHandler.GetProjectAssessment)
	protected.GET("/projects/:id/assessment/sites", middleware.RequirePermission("asset:read"), assessmentHandler.ListAssessmentSites)

	// 工信部 ICP 官方查询（异步单 worker + 全局限速，独立队列）
	icpHandler := api.NewICPHandler()
	protected.POST("/icp/queries", middleware.RequirePermission("run:execute"), icpHandler.Enqueue)
	protected.GET("/icp/queries", middleware.RequireAnyPermission("digital:read", "asset:read"), icpHandler.List)
	protected.GET("/icp/queries/:id", middleware.RequireAnyPermission("digital:read", "asset:read"), icpHandler.Get)
	protected.POST("/icp/queries/:id/cancel", middleware.RequirePermission("run:execute"), icpHandler.Cancel)
	// 备案结果回灌种子：把 icp_filings 里的域名变成 domain 种子 + 监控计划，
	// 补上「查完就停」的断点。写种子，因此用 seed:write。
	protected.POST("/icp/queries/:id/promote", middleware.RequirePermission("seed:write"), icpHandler.Promote)

	// 备案号裂变反查：把 sites.icp 收集到的备案号交给测绘引擎反查新域名，
	// 入资产候选池。触发型动作与入队同级权限（run:execute）。
	icpFissionHandler := api.NewICPFissionHandler()
	protected.POST("/icp/fission/run", middleware.RequirePermission("run:execute"), icpFissionHandler.Run)
}

func registerNotifyRoutes(protected *gin.RouterGroup) {
	// 通知管理
	notifyHandler := api.NewNotifyHandler()
	notifyGroup := protected.Group("/notify")
	{
		// 配置管理。GET /configs 返回全部渠道（含他人个人渠道）的凭据字段
		//（webhook 地址即凭据），只对具备管理权限的角色开放。
		notifyGroup.GET("/types", notifyHandler.GetSupportedTypes)
		notifyGroup.GET("/configs", middleware.RequirePermission("notify:write"), notifyHandler.GetConfigs)
		notifyGroup.POST("/configs", middleware.RequirePermission("notify:write"), notifyHandler.AddConfig)
		notifyGroup.PUT("/configs", middleware.RequirePermission("notify:write"), notifyHandler.UpdateConfig)
		notifyGroup.DELETE("/configs", middleware.RequirePermission("notify:write"), notifyHandler.DeleteConfig)
		notifyGroup.POST("/configs/enable", middleware.RequirePermission("notify:write"), notifyHandler.EnableConfig)

		// 通知对象（事件源开关）
		notifyGroup.GET("/sources", notifyHandler.ListSources)
		notifyGroup.POST("/sources", middleware.RequirePermission("notify:write"), notifyHandler.SetSourceEnabled)

		// 测试和发送
		notifyGroup.POST("/test", middleware.RequirePermission("notify:write"), notifyHandler.TestConfig)
		notifyGroup.POST("/send", middleware.RequirePermission("notify:write"), notifyHandler.SendNotification)

		// 历史记录
		notifyGroup.GET("/history", notifyHandler.GetHistory)

		// 站内通知（铃铛）
		notifyGroup.GET("/notifications", notifyHandler.ListNotifications)
		notifyGroup.GET("/notifications/unread-count", notifyHandler.UnreadCount)
		notifyGroup.POST("/notifications/read-all", notifyHandler.MarkAllNotificationsRead)
		notifyGroup.POST("/notifications/:id/read", notifyHandler.MarkNotificationRead)
	}
}

func registerNucleiRoutes(protected *gin.RouterGroup) {
	// Nuclei POC 扫描
	nucleiHandler := api.NewNucleiHandler()
	nucleiGroup := protected.Group("/nuclei")
	{
		// 模板管理
		nucleiGroup.GET("/templates", nucleiHandler.GetTemplates)
		nucleiGroup.GET("/templates/:id", nucleiHandler.GetTemplate)
		nucleiGroup.POST("/templates", middleware.RequirePermission("poc:write"), nucleiHandler.UploadTemplate)
		nucleiGroup.DELETE("/templates/:id", middleware.RequirePermission("poc:write"), nucleiHandler.DeleteTemplate)

		// 统计和管理
		nucleiGroup.GET("/tags", nucleiHandler.GetTags)
		nucleiGroup.GET("/statistics", nucleiHandler.GetStatistics)
		nucleiGroup.POST("/reload", middleware.RequirePermission("poc:write"), nucleiHandler.ReloadTemplates)
		nucleiGroup.POST("/validate", nucleiHandler.ValidateTemplate)

		// 扫描：真实执行 nuclei 打目标，与任务同权限
		nucleiGroup.POST("/scan", middleware.RequirePermission("task:write"), nucleiHandler.ScanTarget)

		// 模板调试台：单模板 × 单目标，经 pocengine 进程内引擎执行（30s 墙钟在服务层注入）。
		// body 里的模板 YAML 不可信、target 会真实发包：先过元数据守卫（与 /api/scan/* 同款），
		// 再按 task:write 与 /scan 同档放行。
		nucleiGroup.POST("/workbench/debug", middleware.MetadataTargetGuard(), middleware.RequirePermission("task:write"), nucleiHandler.DebugWorkbench)

		// PoC 引擎状态：进程内 neutron 引擎，模板来自模板仓同步进 PoC 库，
		// 扫描前自动物化。路径沿用 /runtime/status（设置页在用），没有
		// 二进制可下载 / 更新，所以不存在 ensure / update / settings 接口。
		nucleiGroup.GET("/runtime/status", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"code":    0,
				"message": "success",
				"data":    service.PoCEngineStatus(c.Request.Context()),
			})
		})

		// 误报黑名单：按 template-id 排除，KV 层可运行时增删
		scannerDenyHandler := api.NewScannerDenylistHandler()
		nucleiGroup.GET("/denylist", scannerDenyHandler.GetNucleiDenylist)
		nucleiGroup.PUT("/denylist", middleware.RequirePermission("poc:write"), scannerDenyHandler.UpdateNucleiDenylist)

		// 全局禁扫黑名单（config 只读展示）
		protected.GET("/scanner/denylist", scannerDenyHandler.GetScannerDenylist)
	}
}

func registerToolRuntimeRoutes(protected *gin.RouterGroup) {
	// 工具运行时（gogo/spray/katana/rem 的版本与更新管理）
	toolHandler := api.NewToolRuntimeHandler()
	toolsGroup := protected.Group("/tools")
	{
		toolsGroup.GET("", toolHandler.List)
		toolsGroup.GET("/installed", toolHandler.Installed)
		toolsGroup.POST("/ensure-installed", middleware.AdminMiddleware(), toolHandler.Ensure)
		toolsGroup.POST("/:name/check", middleware.AdminMiddleware(), toolHandler.Check)
		toolsGroup.POST("/:name/update", middleware.AdminMiddleware(), toolHandler.Update)
		toolsGroup.POST("/:name/rollback", middleware.AdminMiddleware(), toolHandler.Rollback)
		toolsGroup.GET("/:name/history", toolHandler.History)
		toolsGroup.PUT("/:name/settings", middleware.AdminMiddleware(), toolHandler.UpdateSettings)
	}
}

func registerSentinelRoutes(protected *gin.RouterGroup) {
	// 提交哨兵（CommitSentinel）：采集公开仓库提交，判定是否为安全修复
	sentinelHandler := api.NewSentinelHandler()
	sentinelGroup := protected.Group("/sentinel")
	{
		sentinelGroup.GET("/overview", middleware.RequirePermission("sentinel:read"), sentinelHandler.Overview)

		sentinelGroup.GET("/repos", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListRepos)
		sentinelGroup.POST("/repos", middleware.RequirePermission("sentinel:write"), sentinelHandler.CreateRepo)
		sentinelGroup.POST("/repos/import-archive", middleware.RequirePermission("sentinel:write"), sentinelHandler.ImportArchive)
		sentinelGroup.PUT("/repos/:id", middleware.RequirePermission("sentinel:write"), sentinelHandler.UpdateRepo)
		sentinelGroup.DELETE("/repos/:id", middleware.RequirePermission("sentinel:write"), sentinelHandler.DeleteRepo)
		sentinelGroup.POST("/repos/:id/collect", middleware.RequirePermission("sentinel:write"), sentinelHandler.CollectRepo)

		sentinelGroup.GET("/commits", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListCommits)
		sentinelGroup.GET("/commits/:id", middleware.RequirePermission("sentinel:read"), sentinelHandler.GetCommit)
		sentinelGroup.POST("/commits/:id/judge", middleware.RequirePermission("sentinel:write"), sentinelHandler.JudgeCommit)

		// 产物：判定命中后落地的发现（跨仓库分页）
		sentinelGroup.GET("/findings", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListFindings)
		// 发现报告导出（md / pdf）：静态段需注册在 /findings/:id 之前，gin 静态优先
		sentinelGroup.GET("/findings/export", middleware.RequirePermission("sentinel:read"), sentinelHandler.ExportFindings)
		// 高危漏洞工作台：统计卡数据源
		sentinelGroup.GET("/findings/summary", middleware.RequirePermission("sentinel:read"), sentinelHandler.FindingsSummary)
		// POC 靶场验证（Tier 3b）：状态查询 + 手动触发（verified python-poc 自动入队之外的人工通道）
		sentinelGroup.GET("/findings/:id/poc-verify", middleware.RequirePermission("sentinel:read"), sentinelHandler.GetPocVerifyStatus)
		sentinelGroup.POST("/findings/:id/poc-verify", middleware.RequirePermission("sentinel:write"), sentinelHandler.VerifyPoc)
		// 发现生命周期 + 产物链（§11.8）：状态流转 / 产物 CRUD / AI 生成 / 下载闸门 / 发布 PoC 库
		sentinelGroup.PATCH("/findings/:id", middleware.RequirePermission("sentinel:write"), sentinelHandler.PatchFinding)
		sentinelGroup.POST("/findings/:id/repro", middleware.RequirePermission("sentinel:write"), sentinelHandler.ReproFinding)
		sentinelGroup.GET("/findings/:id/artifacts", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListFindingArtifacts)
		sentinelGroup.POST("/findings/:id/artifacts", middleware.RequirePermission("sentinel:write"), sentinelHandler.CreateFindingArtifact)
		sentinelGroup.POST("/findings/:id/generate-nuclei", middleware.RequirePermission("sentinel:write"), sentinelHandler.GenerateFindingNuclei)
		sentinelGroup.PUT("/artifacts/:id/status", middleware.RequirePermission("sentinel:write"), sentinelHandler.SetArtifactStatus)
		sentinelGroup.GET("/artifacts/:id/download", middleware.RequirePermission("sentinel:read"), sentinelHandler.DownloadArtifact)
		sentinelGroup.POST("/artifacts/:id/publish", middleware.RequirePermission("sentinel:write"), sentinelHandler.PublishArtifact)

		sentinelGroup.GET("/commits/:id/ai-events", middleware.RequirePermission("sentinel:read"), sentinelHandler.GetCommitAIEvents)
		sentinelGroup.GET("/runs", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListRuns)
		sentinelGroup.GET("/runs/:id/events", middleware.RequirePermission("sentinel:read"), sentinelHandler.ListRunEvents)

		// 仓级 AI 审计（审计任务工作区，契约 sentinel-audit.md §3）：
		// 会话 → 单元 → 链路三层；文件树/文件读取供详情页代码查看与 MCP 复用。
		// 静态段（judgments）需注册在 /commits/:id 语义冲突之外——gin 静态优先，
		// /commits/:id/judgments 是独立子路径，无顺序问题。
		sentinelAuditHandler := api.NewSentinelAuditHandler()
		sentinelGroup.POST("/audit/sessions", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.CreateSession)
		sentinelGroup.GET("/audit/sessions", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.ListSessions)
		sentinelGroup.GET("/audit/sessions/:id", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.GetSession)
		sentinelGroup.GET("/audit/sessions/:id/units", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.ListSessionUnits)
		sentinelGroup.GET("/audit/sessions/:id/chains", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.ListSessionChains)
		sentinelGroup.GET("/audit/sessions/:id/events", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.ListSessionEvents)
		sentinelGroup.POST("/audit/sessions/:id/approve", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.ApproveSession)
		sentinelGroup.POST("/audit/sessions/:id/pause", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.TransitionSession("pause"))
		sentinelGroup.POST("/audit/sessions/:id/resume", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.TransitionSession("resume"))
		sentinelGroup.POST("/audit/sessions/:id/cancel", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.TransitionSession("cancel"))
		sentinelGroup.POST("/audit/sessions/:id/chains/:chainId/requeue", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.RequeueChain)
		sentinelGroup.POST("/audit/sessions/:id/chains/:chainId/recheck", middleware.RequirePermission("sentinel:write"), sentinelAuditHandler.RecheckChain)
		sentinelGroup.GET("/repos/:id/tree", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.RepoTree)
		sentinelGroup.GET("/repos/:id/file", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.RepoFile)
		sentinelGroup.GET("/commits/:id/judgments", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.ListCommitJudgments)
		// 静态段在 /findings/:id 之后注册无冲突（路径多一段 audit-chains）
		sentinelGroup.GET("/findings/:id/audit-chains", middleware.RequirePermission("sentinel:read"), sentinelAuditHandler.FindingAuditChains)

		// 对话工作台：会话持久化 + SSE 流式回答 + 附件解析 + 技能库。
		// 权限码与路径冻结不变（对话模块方案 §2.6）：本组沿用 sentinel:read/write，
		// 界面已整体切到 /api/chat/*（同批 handler 方法、同一服务实现），旧路径只
		// 留给既有脚本；行为随服务演进——会话消息路径同样进入 adk 工具循环并受
		// 每日 token 额度约束，会话列表升级为置顶优先＋分页（响应向后兼容）。
		sentinelChatHandler := api.NewSentinelChatHandler()
		chatHandler := api.NewChatHandler()

		sentinelGroup.GET("/skills", middleware.RequirePermission("sentinel:read"), sentinelChatHandler.Skills)
		sentinelGroup.GET("/skills/manage", middleware.RequirePermission("sentinel:read"), chatHandler.ListSkills)
		sentinelGroup.GET("/skills/usage", middleware.RequirePermission("sentinel:read"), chatHandler.SkillUsage)
		sentinelGroup.POST("/skills/import", middleware.RequirePermission("sentinel:write"), chatHandler.ImportSkill)
		sentinelGroup.POST("/skills", middleware.RequirePermission("sentinel:write"), chatHandler.SaveSkill)
		sentinelGroup.DELETE("/skills/:id", middleware.RequirePermission("sentinel:write"), chatHandler.DeleteSkill)

		sentinelGroup.GET("/conversations", middleware.RequirePermission("sentinel:read"), chatHandler.ListConversations)
		sentinelGroup.POST("/conversations", middleware.RequirePermission("sentinel:write"), chatHandler.CreateConversation)
		sentinelGroup.GET("/conversations/:id", middleware.RequirePermission("sentinel:read"), chatHandler.GetConversation)
		sentinelGroup.PATCH("/conversations/:id", middleware.RequirePermission("sentinel:write"), chatHandler.PatchConversation)
		sentinelGroup.DELETE("/conversations/:id", middleware.RequirePermission("sentinel:write"), chatHandler.DeleteConversation)
		sentinelGroup.POST("/conversations/:id/messages", middleware.RequirePermission("sentinel:write"), chatHandler.StreamMessage)
		sentinelGroup.POST("/uploads", middleware.RequirePermission("sentinel:write"), chatHandler.Upload)

		// 兼容旧版单轮调用与脚本（对话模块定案：不进工具循环、无每日额度闸，
		// 继续服务纯文本调用方；模型调用照统一口径写 llm_usage）。
		sentinelGroup.POST("/chat", middleware.RequirePermission("sentinel:write"), sentinelChatHandler.Chat)
	}
}

func registerChatRoutes(protected *gin.RouterGroup) {
	// 对话独立模块（侧栏第 2 项「对话」的后端，UI-DESIGN §3）：对话是个人数据，
	// 登录即可（不挂 RequirePermission），一切读写带 user_id 约束、跨用户 404。
	// 与旧 /api/sentinel/conversations* 挂同一批 handler 方法、同一个服务实现，
	// 行为随服务演进；助手可用工具按角色给（viewer/user 只读，方案 §2.1）。
	// 写操作闸门（对话模块方案 §2.11）：设置读写挂 settings:write（改动经
	// service/chat_settings.go 校验并写操作日志）；confirm / deny 端点按台账行 id
	// 定位（行 id＋会话＋用户三键）。confirm 不接受任何新参数，重新复核
	// scope/开关/边界后按台账 args 原样执行；deny 同构记 denied（「拒绝同理记
	// denied」，不复核——拦下不想执行的操作永远安全），拒绝原因随回执消息落库。
	chatHandler := api.NewChatHandler()
	g := protected.Group("/chat")
	{
		g.GET("/conversations", chatHandler.ListConversations)
		g.POST("/conversations", chatHandler.CreateConversation)
		g.GET("/conversations/:id", chatHandler.GetConversation)
		g.PATCH("/conversations/:id", chatHandler.PatchConversation)
		g.DELETE("/conversations/:id", chatHandler.DeleteConversation)
		g.POST("/conversations/:id/messages", chatHandler.StreamMessage)
		g.POST("/conversations/:id/tools/:callId/confirm", chatHandler.ConfirmToolCall)
		g.POST("/conversations/:id/tools/:callId/deny", chatHandler.DenyToolCall)
		g.POST("/uploads", chatHandler.Upload)
		g.GET("/settings", middleware.RequirePermission("settings:write"), chatHandler.GetAssistantSettings)
		g.PUT("/settings", middleware.RequirePermission("settings:write"), chatHandler.SaveAssistantSettings)
	}
}

// registerScheduleRoutes 计划与调度门面（只读聚合视图）。档位取三源中较严者：
// 巡航源（GET /cruises）只受登录态约束，但巡检计划（GET /plans，governance:read）
// 与采集计划（GET /collection/plans，task:read）的源端点都挂了权限码，user/viewer
// 两角色只有 project:read + asset:read（docs/sql/migration_rbac_roles.sql）——
// 聚合端点若只挂登录态，等于把这两源的行（含种子值等授权目标信息）降级给全角色。
// 故挂 governance:read OR task:read 的组合校验：能读任一受保护源的账号才进得来；
// 巡航源无独立权限码，不构成更严约束。启停 / 立即执行等变更由前端直调各源既有
// API（cruise:write 等档位不变），不经过这里。
func registerScheduleRoutes(protected *gin.RouterGroup) {
	scheduleHandler := api.NewScheduleHandler()
	protected.GET("/schedule", middleware.RequireAnyPermission("governance:read", "task:read"), scheduleHandler.List)
}

func registerCruiseAndQueueRoutes(protected *gin.RouterGroup) {
	// 自动化巡航任务
	cruiseHandler := api.NewCruiseHandler()
	cruiseGroup := protected.Group("/cruises")
	{
		// 基本 CRUD
		cruiseGroup.GET("", cruiseHandler.ListCruises)
		cruiseGroup.GET("/stats", cruiseHandler.GetCruiseStats)
		cruiseGroup.GET("/preview-targets", cruiseHandler.PreviewProjectTargets)
		cruiseGroup.POST("", middleware.RequirePermission("cruise:write"), cruiseHandler.CreateCruise)
		cruiseGroup.POST("/batch", middleware.RequirePermission("cruise:write"), cruiseHandler.BatchCruiseOps)
		cruiseGroup.GET("/:id", cruiseHandler.GetCruise)
		cruiseGroup.PUT("/:id", middleware.RequirePermission("cruise:write"), cruiseHandler.UpdateCruise)
		cruiseGroup.DELETE("/:id", middleware.RequirePermission("cruise:write"), cruiseHandler.DeleteCruise)

		// 控制操作
		cruiseGroup.POST("/:id/enable", middleware.RequirePermission("cruise:write"), cruiseHandler.EnableCruise)
		cruiseGroup.POST("/:id/disable", middleware.RequirePermission("cruise:write"), cruiseHandler.DisableCruise)
		cruiseGroup.POST("/:id/run", middleware.RequirePermission("cruise:write"), cruiseHandler.RunNow)

		// 执行日志
		cruiseGroup.GET("/:id/logs", cruiseHandler.GetCruiseLogs)
	}

	// 分布式任务队列（存储为 PostgreSQL 的 task_jobs，无外部依赖）。
	// worker 数吃并发预算的 TaskQueue 项：此前预算在这里被夹紧却没人消费
	//（worker 直接取 cfg.Scanner.WorkerCount），max_conns 紧张时日志声称
	// 「已夹紧」而实际并发没变。
	cfg := config.GetConfig()
	budget := service.ComputeConcurrencyBudget(cfg)
	queueConfig := &queue.QueueConfig{
		QueueName:   "moon-gazing-tower",
		Workers:     budget.TaskQueue,
		TaskTimeout: time.Duration(cfg.Scanner.Timeout) * time.Second,
		MaxRetries:  cfg.Scanner.RetryCount,
	}

	log.Printf("[Router] Initializing queue on PostgreSQL")
	queueHandler, err := api.NewQueueHandler(queueConfig)
	if err == nil {
		log.Printf("[Router] Queue handler initialized successfully")
		queueGroup := protected.Group("/queue")
		{
			queueGroup.GET("/stats", queueHandler.GetStats)
			queueGroup.GET("/types", queueHandler.GetTaskTypes)
			queueGroup.GET("/workers", queueHandler.GetWorkerStatus)
			queueGroup.GET("/tasks/:id/result", middleware.RequirePermission("task:read"), queueHandler.GetTaskResult)
			queueGroup.GET("/tasks/pending", middleware.RequirePermission("task:read"), queueHandler.GetPendingTasks)
			queueGroup.GET("/publish/log", middleware.RequirePermission("task:read"), queueHandler.GetPocPublishLog)
			queueGroup.GET("/tasks/river", middleware.RequirePermission("task:read"), queueHandler.GetRiverJobs)
			queueGroup.GET("/tasks/processing", middleware.RequirePermission("task:read"), queueHandler.GetProcessingTasks)
			queueGroup.GET("/tasks/deadletter", middleware.RequirePermission("task:read"), queueHandler.GetDeadLetterTasks)
			queueGroup.POST("/tasks/deadletter/:id/retry", middleware.RequirePermission("task:write"), queueHandler.RetryDeadLetterTask)
			queueGroup.DELETE("/tasks/deadletter", middleware.RequirePermission("task:write"), queueHandler.ClearDeadLetter)
		}
	} else {
		log.Printf("[Router] Queue handler not available: %v", err)
	}
}

// registerQueueCapacityRoutes 队列并发热调（P4）：运行期改各队列的 MaxWorkers。
// 读挂登录态即可（容量状态不含敏感数据）；写仅 admin——容量关乎全平台吞吐与
// pgxpool 连接预算，不给操作员。River 队列由 main 装配的 QueueCapacityManager
// 处理；通用队列（task_jobs，进程内 worker 池）不是 River，在这里把它的
// SetWorkers 闭包挂进管理器（数据层未就绪 / 管理器未装配时跳过，其余组照常）。
func registerQueueCapacityRoutes(protected *gin.RouterGroup) {
	capHandler := api.NewQueueCapacityHandler()
	capGroup := protected.Group("/queue/capacity")
	{
		capGroup.GET("", capHandler.Get)
		capGroup.PUT("", middleware.AdminMiddleware(), capHandler.Put)
	}

	if h := api.DefaultQueueHandler(); h != nil && h.GetTaskQueue() != nil {
		if mgr := service.DefaultQueueCapacityManager(); mgr != nil {
			tq := h.GetTaskQueue()
			mgr.RegisterLegacyQueueCapacity(
				func(n int) error { tq.SetWorkers(n); return nil },
				func() int { return tq.Workers() },
			)
		}
	}
}

func SetupRouterWithWebSocket(hub *api.Hub, nodeHub *api.NodeHub) *gin.Engine {
	r := setupRouter(nodeHub)

	// Register WebSocket routes
	RegisterWebSocketRoutes(r, hub)

	return r
}

// SetupNodeGatewayRouter 是节点专用 HTTPS 监听：只暴露 /api/node/*，
// 不包含 Web UI、用户 API 或管理接口。由 main 用独立端口 + TLS 启动。
func SetupNodeGatewayRouter(nodeHub *api.NodeHub, binaryHandler *api.NodeBinaryHandler) *gin.Engine {
	r := gin.New()
	// 与主 Web 同一套边界：脱敏日志 + 请求体上限 + Recovery。网关暴露的是
	// 节点接单/回传面，没有日志与体积上限时流量零审计、慢攻击无成本。
	r.Use(middleware.SanitizedLogger(), middleware.MaxBodyLimit(32<<20), gin.Recovery())
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "scope": "node-gateway"})
	})

	nodeGateway := api.NewNodeGatewayHandler(nodeHub)
	toolsHandler := api.NewNodeToolsHandler()
	nodeAPI := r.Group("/api/node")
	nodeAPI.Use(api.NodeAuthMiddleware(service.NewNodeService()))
	{
		nodeAPI.GET("/ws", nodeGateway.WS)
		nodeAPI.GET("/binary", binaryHandler.Download)
		// 版本探测（纯文本，解压后内容的 sha256 前 12 位）：瘦安装引导脚本用它
		// 判断本地 worker 是否需要重新自取，避免整包下载只为比对版本。
		nodeAPI.GET("/binary/version", binaryHandler.VersionNode)
		nodeAPI.GET("/tools", toolsHandler.List)
		nodeAPI.GET("/tools/:name", toolsHandler.Download)
		nodeAPI.GET("/tasks/:id", nodeGateway.GetTask)
		nodeAPI.PUT("/tasks/:id", nodeGateway.UpdateTask)
		nodeAPI.PUT("/tasks/:id/touch", nodeGateway.TouchTask)
		nodeAPI.POST("/tasks/:id/results", nodeGateway.PostResults)
		nodeAPI.POST("/tasks/:id/claim", nodeGateway.ClaimTask)
		nodeAPI.POST("/tasks/:id/logs", nodeGateway.AddTaskLog)
		nodeAPI.POST("/tasks/:id/assets", nodeGateway.PostAssets)
		nodeAPI.POST("/tasks/:id/cdn", nodeGateway.PostCDN)
		nodeAPI.POST("/tasks/:id/dict-learning", nodeGateway.PostDictLearning)
		nodeAPI.GET("/pocs", nodeGateway.ListPOCs)
	}
	return r
}

func RegisterWebSocketRoutes(router *gin.Engine, hub *api.Hub) {
	// WebSocket endpoint for real-time data
	router.GET("/api/ws", hub.WebSocketHandler)
}

// serveFrontend 托管前端构建产物，并为 SPA 路由做 index.html 回退。
//
// 查找顺序：ZRE_FRONTEND_DIST → ../frontend/dist → ./frontend/dist → ./dist。
// 一个都找不到时静默跳过——本地开发通常用 vite dev server（5173 代理 /api），
// 生产一般交给 nginx；这里托管只是为了单进程也能直接打开。
func serveFrontend(r *gin.Engine) {
	dir := frontendDist()
	if dir == "" {
		return
	}
	index := filepath.Join(dir, "index.html")

	// 静态产物挂 /static：/assets 让给前端的资产页路由，否则直接访问资产页会被静态目录劫持成白屏。
	// 挂 dist 根目录而不是 dist/assets —— 构建产物引用的是 /static/assets/xxx.js，
	// 挂子目录会变成 /static/assets/assets/xxx.js，全部落到 SPA 兜底返回 index.html。
	r.Static("/static", dir)

	serveFile := func(c *gin.Context, rel string) bool {
		// 只接受挂在 dir 下的路径，避免 ../ 穿越。
		clean := filepath.Clean("/" + rel)
		full := filepath.Join(dir, clean)
		absDir, err1 := filepath.Abs(dir)
		absFull, err2 := filepath.Abs(full)
		if err1 != nil || err2 != nil || !strings.HasPrefix(absFull, absDir) {
			return false
		}
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			return false
		}
		if clean == "/index.html" {
			// 构建后 assets 文件名会变，index.html 不能缓存，否则旧 chunk 会 404。
			c.Header("Cache-Control", "no-cache, no-store, must-revalidate")
		}
		c.File(full)
		return true
	}

	r.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		// /api 下的未知路径仍然按 API 404 返回，不要被 SPA 回退吞掉。
		if path == "/api" || strings.HasPrefix(path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"code": 404, "message": "not found"})
			return
		}
		// 只有 GET/HEAD 才回退到 SPA。此前任意方法（公网扫描器的 POST/HEAD/CONNECT）
		// 都会拿到 200 + index.html，既误导客户端，也污染访问与操作审计。
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.Header("Allow", "GET, HEAD")
			c.JSON(http.StatusMethodNotAllowed, gin.H{"code": 405, "message": "method not allowed"})
			return
		}
		// 缺失的静态资源不要回退成 index.html，否则浏览器按 JS/CSS 解码会报 MIME 错误。
		if strings.HasPrefix(path, "/static/") {
			c.JSON(http.StatusNotFound, gin.H{"code": 404, "message": "not found"})
			return
		}
		if serveFile(c, path) {
			return
		}
		c.Header("Cache-Control", "no-cache, no-store, must-revalidate")
		c.File(index)
	})

	log.Printf("[Router] 前端静态资源: %s", dir)
}

func frontendDist() string {
	candidates := []string{os.Getenv("ZRE_FRONTEND_DIST")}
	candidates = append(candidates,
		"../frontend/dist", "./frontend/dist", "./dist")
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !st.IsDir() {
			return dir
		}
	}
	return ""
}
