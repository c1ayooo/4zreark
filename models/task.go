package models

import (
	"time"

	"github.com/c1ayooo/4zreark/oid"
)

// TaskType represents different types of scan tasks
type TaskType string

const (
	TaskTypeAssetDiscovery TaskType = "asset_discovery"
	TaskTypePortScan       TaskType = "port_scan"
	TaskTypeFingerprint    TaskType = "fingerprint"
	TaskTypeVulnScan       TaskType = "vuln_scan"
	TaskTypeSubdomain      TaskType = "subdomain"
	TaskTypeTakeover       TaskType = "takeover" // 子域名接管检测
	TaskTypeDirScan        TaskType = "dir_scan"
	TaskTypeCrawler        TaskType = "crawler"
	TaskTypeBruteforce     TaskType = "bruteforce"
	TaskTypeMonitor        TaskType = "monitor"
	TaskTypeFull           TaskType = "full"
	TaskTypeCustom         TaskType = "custom" // 用户自定义多种扫描类型组合
	// TaskTypeCollection 是「信息收集」预设：除漏洞验证外默认全跑。
	// asset_discovery 保留兼容，语义与 collection 接近但不含接管/JS/接口探测。
	TaskTypeCollection TaskType = "collection"

	// 协议识别与无凭据暴露面（reconkit T5）。
	// service_detect 是前端历史值，语义与 service_identify 相同。
	TaskTypeServiceID     TaskType = "service_identify"
	TaskTypeServiceDetect TaskType = "service_detect"
	TaskTypeExposure      TaskType = "exposure_scan"

	// 存量线索（reconkit T7）：Wayback 遗留端点 / CDN 源站 / 云资源 / SaaS。
	TaskTypeClueHunt TaskType = "clue_hunt"
)

// TaskStatus represents task execution status
type TaskStatus string

const (
	TaskStatusPending   TaskStatus = "pending"
	TaskStatusRunning   TaskStatus = "running"
	TaskStatusCompleted TaskStatus = "completed"
	TaskStatusFailed    TaskStatus = "failed"
	TaskStatusPaused    TaskStatus = "paused"
	TaskStatusCancelled TaskStatus = "cancelled"
)

// Task represents a scan task
type Task struct {
	ID          oid.ObjectID `json:"id" bson:"_id,omitempty"`
	WorkspaceID oid.ObjectID `json:"workspace_id" bson:"workspace_id"`
	// ProjectID 是资产归属项目（projects.id）。0 = 未归属：历史任务兼容，
	// 这类任务的扫描结果不会自动并入资产域。
	ProjectID   int64      `json:"project_id" bson:"project_id"`
	Name        string     `json:"name" bson:"name"`
	Description string     `json:"description" bson:"description"`
	Type        TaskType   `json:"type" bson:"type"`
	Status      TaskStatus `json:"status" bson:"status"`

	// Target Configuration
	Targets    []string `json:"targets" bson:"targets"`         // IPs, domains, URLs
	TargetType string   `json:"target_type" bson:"target_type"` // ip, domain, url, cidr

	// Task Configuration
	Config TaskConfig `json:"config" bson:"config"`

	// Schedule Configuration
	IsScheduled bool   `json:"is_scheduled" bson:"is_scheduled"`
	CronExpr    string `json:"cron_expr,omitempty" bson:"cron_expr,omitempty"`

	// Execution Info
	Progress        int                    `json:"progress" bson:"progress"`                                     // 0-100
	ProgressDetails map[string]interface{} `json:"progress_details,omitempty" bson:"progress_details,omitempty"` // 详细进度信息
	NodeID          string                 `json:"node_id" bson:"node_id"`                                       // assigned scanner node
	// 信息收集分阶段编排：父计划 / 阶段 / 父任务。
	// 普通任务这些字段为空，行为与改造前完全一致。
	PlanID         string    `json:"plan_id,omitempty" bson:"plan_id,omitempty"`
	ParentID       string    `json:"parent_id,omitempty" bson:"parent_id,omitempty"`
	Stage          string    `json:"stage,omitempty" bson:"stage,omitempty"`
	CollectionMode string    `json:"collection_mode,omitempty" bson:"collection_mode,omitempty"`
	StartedAt      time.Time `json:"started_at,omitempty" bson:"started_at,omitempty"`
	CompletedAt    time.Time `json:"completed_at,omitempty" bson:"completed_at,omitempty"`
	// EgressID 是任务指定的出口（proxy_nodes.id）；0 = 未指定，跟随三域策略。
	// 只是个引用——出口 URL 含凭据，只经派发指令（内存态）下发，绝不进本结构。
	EgressID int64 `json:"egress_id,omitempty" bson:"egress_id,omitempty"`
	// RunEpoch 是任务执行代际（单调递增）。每次派单/暂停/取消/重试/重跑都会推进；
	// 远程 worker 的上报必须携带当前代际，旧执行器的迟到写入由节点网关拒收。
	RunEpoch int64 `json:"run_epoch,omitempty" bson:"run_epoch,omitempty"`
	// AutoRecoveries 是本轮任务被 watchdog/孤儿回收自动重投的次数（人工启动/重试/重跑会清零）。
	// 达到上限后不再无限恢复，任务明确置为 failed 并记录原因。
	AutoRecoveries int `json:"auto_recoveries,omitempty" bson:"auto_recoveries,omitempty"`

	// Results Summary
	ResultStats TaskResultStats `json:"result_stats" bson:"result_stats"`

	// Retry Info
	RetryCount int    `json:"retry_count" bson:"retry_count"`
	LastError  string `json:"last_error,omitempty" bson:"last_error,omitempty"`

	// Metadata
	CreatedBy oid.ObjectID `json:"created_by" bson:"created_by"`
	Tags      []string     `json:"tags" bson:"tags"`
	CreatedAt time.Time    `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time    `json:"updated_at" bson:"updated_at"`
}

// TaskConfig represents task configuration options
// TaskThrottle 是运行中可调整的节奏覆盖项；nil 表示沿用任务创建时的配置。
// 管理面事实源在 app_settings，任务 config 里只保存同一份非敏感执行快照，
// 让远程 worker 也能通过既有任务读取通道收到变更。
type TaskThrottle struct {
	RatePerSec             *int `json:"rate_per_sec,omitempty" bson:"rate_per_sec,omitempty"`
	ModuleConcurrency      *int `json:"module_concurrency,omitempty" bson:"module_concurrency,omitempty"`
	TargetDelayMs          *int `json:"target_delay_ms,omitempty" bson:"target_delay_ms,omitempty"`
	HostConcurrency        *int `json:"host_concurrency,omitempty" bson:"host_concurrency,omitempty"`
	ToolProcessLimit       *int `json:"tool_process_limit,omitempty" bson:"tool_process_limit,omitempty"`
	ToolThreads            *int `json:"tool_threads,omitempty" bson:"tool_threads,omitempty"`
	FingerprintConcurrency *int `json:"fingerprint_concurrency,omitempty" bson:"fingerprint_concurrency,omitempty"`
	FingerprintDelayMs     *int `json:"fingerprint_delay_ms,omitempty" bson:"fingerprint_delay_ms,omitempty"`
}

type TaskConfig struct {
	// Scan Types (pipeline)
	ScanTypes []string `json:"scan_types,omitempty" bson:"scan_types,omitempty"` // port_scan, subdomain, fingerprint, vuln_scan, crawler, dir_scan

	// Port Scan Config
	PortScanMode string `json:"port_scan_mode,omitempty" bson:"port_scan_mode,omitempty"` // quick, full, top1000, custom
	PortRange    string `json:"port_range,omitempty" bson:"port_range,omitempty"`         // e.g., "1-1000", "top100"

	// Subdomain Config
	SubdomainDict string `json:"subdomain_dict,omitempty" bson:"subdomain_dict,omitempty"`
	// SubdomainDictID 指向前端配置的子域字典（dictionaries.id）；设置后覆盖内置词表。
	SubdomainDictID string `json:"subdomain_dict_id,omitempty" bson:"subdomain_dict_id,omitempty"`
	UsePassive      bool   `json:"use_passive,omitempty" bson:"use_passive,omitempty"`
	// 指针类型：nil 表示「未显式配置」→ 默认开启；显式 false 才关闭。
	SubdomainPermute   *bool `json:"subdomain_permute,omitempty" bson:"subdomain_permute,omitempty"`
	SubdomainArtifacts *bool `json:"subdomain_artifacts,omitempty" bson:"subdomain_artifacts,omitempty"`

	// Third-party API Config (for subdomain enumeration)
	UseThirdParty     bool     `json:"use_thirdparty,omitempty" bson:"use_thirdparty,omitempty"`         // 是否使用第三方 API
	ThirdPartySources []string `json:"thirdparty_sources,omitempty" bson:"thirdparty_sources,omitempty"` // fofa, hunter, quake, crtsh, securitytrails
	// EngineQueryMaxPerEngine 单任务内每引擎查询上限（防烧额度）。
	// master 建任务时按「当日引擎余额」收紧后下发；0=用流水线默认。
	EngineQueryMaxPerEngine int    `json:"engine_query_max_per_engine,omitempty" bson:"engine_query_max_per_engine,omitempty"`
	FofaKey                 string `json:"fofa_key,omitempty" bson:"fofa_key,omitempty"`
	HunterKey               string `json:"hunter_key,omitempty" bson:"hunter_key,omitempty"`
	QuakeKey                string `json:"quake_key,omitempty" bson:"quake_key,omitempty"`
	// ZoomeyeKey / ShodanKey 同上三键：master 建任务时盖章随任务下发，
	// worker 离线执行时 activeScanner 的 KeyResolver 直接消费任务级值。
	ZoomeyeKey string `json:"zoomeye_key,omitempty" bson:"zoomeye_key,omitempty"`
	ShodanKey  string `json:"shodan_key,omitempty" bson:"shodan_key,omitempty"`
	// SecurityTrailsKey 不是 spacemap 引擎，只作为被动子域源
	//（internal/recon/subdomain 的 Options.SecurityTrailsKey）；
	// 同样盖章下发，否则 worker 上被动源拿不到 key。
	SecurityTrailsKey string `json:"securitytrails_key,omitempty" bson:"securitytrails_key,omitempty"`

	// Fingerprint Config
	EnableFingerprint bool `json:"enable_fingerprint,omitempty" bson:"enable_fingerprint,omitempty"`

	// Vuln Scan Config
	POCIDs         []string `json:"poc_ids,omitempty" bson:"poc_ids,omitempty"`
	POCTags        []string `json:"poc_tags,omitempty" bson:"poc_tags,omitempty"`
	SeverityFilter []string `json:"severity_filter,omitempty" bson:"severity_filter,omitempty"`
	// DenyTemplateIDs 是 nuclei 误报黑名单（template-id）：master 创建任务时把
	// 全局生效值盖章随任务下发——worker 不连数据库，读不到平台侧设置。
	DenyTemplateIDs []string `json:"deny_template_ids,omitempty" bson:"deny_template_ids,omitempty"`

	// Dir Scan Config
	DirDict string `json:"dir_dict,omitempty" bson:"dir_dict,omitempty"`
	// DirDictID 指向前端配置的目录字典（dictionaries.id）；设置后覆盖 spray 默认词表。
	DirDictID  string `json:"dir_dict_id,omitempty" bson:"dir_dict_id,omitempty"`
	Extensions string `json:"extensions,omitempty" bson:"extensions,omitempty"`

	// Wordlists 是 master 派单前物化好的词表内容。
	// 节点不连数据库，只有把条目随任务下发，任务级字典才能在分布式下生效。
	SubdomainWordlist []string `json:"subdomain_wordlist,omitempty" bson:"subdomain_wordlist,omitempty"`
	DirWordlist       []string `json:"dir_wordlist,omitempty" bson:"dir_wordlist,omitempty"`
	// LearnedSubdomainWords / LearnedPaths 是字典自学习晋升的热词（派单时从
	// dict_learning 读取），执行端只做追加，不替代内置词表与任务级字典。
	LearnedSubdomainWords []string `json:"learned_subdomain_words,omitempty" bson:"learned_subdomain_words,omitempty"`
	LearnedPaths          []string `json:"learned_paths,omitempty" bson:"learned_paths,omitempty"`

	// Bruteforce Config
	// UserDict/PassDict 指向字典库的凭据字典（dictionaries.id，类型
	// username/password）；UserWordlist/PassWordlist 是 master 派单前物化好的
	// 词表内容——worker 不连数据库，只消费随任务下发的词表（与
	// SubdomainWordlist/DirWordlist 同机制）。弱口令验证（WeakCred）默认关，
	// 只有 scan_types 显式勾选 weak_pwd/bruteforce 的任务才消费这些词表。
	ServiceType  string   `json:"service_type,omitempty" bson:"service_type,omitempty"`
	UserDict     string   `json:"user_dict,omitempty" bson:"user_dict,omitempty"`
	PassDict     string   `json:"pass_dict,omitempty" bson:"pass_dict,omitempty"`
	UserWordlist []string `json:"user_wordlist,omitempty" bson:"user_wordlist,omitempty"`
	PassWordlist []string `json:"pass_wordlist,omitempty" bson:"pass_wordlist,omitempty"`

	// Crawler Config
	MaxDepth int `json:"max_depth,omitempty" bson:"max_depth,omitempty"`
	// WatchCrawl 标记任务来自站点巡检的「变更慢爬」：executor 按最轻配置执行
	//（不带端口扫描/指纹/子域），配合 RatePerSec/MaxPages 的保守值把对目标
	// 的压力压到最低。
	WatchCrawl     bool `json:"watch_crawl,omitempty" bson:"watch_crawl,omitempty"`
	MaxPages       int  `json:"max_pages,omitempty" bson:"max_pages,omitempty"`
	FollowRedirect bool `json:"follow_redirect,omitempty" bson:"follow_redirect,omitempty"`

	// Rate Control 节奏控制（除漏洞扫描外全模块生效；0 表示用默认值）
	RatePerSec    int `json:"rate_per_sec,omitempty" bson:"rate_per_sec,omitempty"`       // 每秒请求上限
	TargetDelayMs int `json:"target_delay_ms,omitempty" bson:"target_delay_ms,omitempty"` // 单目标间隔（毫秒）
	// Throttle 是运行期覆盖快照；只改节奏，不改变授权范围与启用模块。
	Throttle *TaskThrottle `json:"throttle,omitempty" bson:"throttle,omitempty"`

	// SkipCDN 任务级「跳过 CDN」开关（UI-DESIGN §6.6 策略页「端口与服务」面板）。
	// nil = 未显式配置，沿用调用方分支的预设（历史行为：各任务类型与 custom
	// 默认都跳过）；显式 false = 不跳过 CDN，探测会直达 CDN 边缘节点——请求量
	// 与误报显著放大，只有策略页「深度全量」档经二次确认后才写 false。
	SkipCDN *bool `json:"skip_cdn,omitempty" bson:"skip_cdn,omitempty"`

	// General Config
	Threads     int      `json:"threads,omitempty" bson:"threads,omitempty"`
	Timeout     int      `json:"timeout,omitempty" bson:"timeout,omitempty"`
	Proxy       string   `json:"proxy,omitempty" bson:"proxy,omitempty"`
	VerifySSL   bool     `json:"verify_ssl,omitempty" bson:"verify_ssl,omitempty"`
	ExcludeList []string `json:"exclude_list,omitempty" bson:"exclude_list,omitempty"`

	// 资产入库开关。nil = 按 scanTypes 推导：
	//   端口扫描 -> 端口；爬虫/目录 -> URL；指纹/服务识别 -> 技术栈与图标。
	IngestPorts        *bool `json:"ingest_ports,omitempty" bson:"ingest_ports,omitempty"`
	IngestURLs         *bool `json:"ingest_urls,omitempty" bson:"ingest_urls,omitempty"`
	IngestFingerprints *bool `json:"ingest_fingerprints,omitempty" bson:"ingest_fingerprints,omitempty"`
	IngestIcons        *bool `json:"ingest_icons,omitempty" bson:"ingest_icons,omitempty"`

	// UASeed 是任务级 UA 会话种子。master 建任务时按项目派生并随任务下发，
	// worker 不持库也能在同一站点的所有 HTTP 出口复现同一个伪装 UA。
	// 为空时执行器会按 host 用固定盐兜底（仍保持同站一致）。
	UASeed string `json:"ua_seed,omitempty" bson:"ua_seed,omitempty"`

	// CollectionMode 是任务级信息收集模式（auto/full/staged）。
	// 空 = 用全局 collection.mode；显式值覆盖全局。
	CollectionMode string `json:"collection_mode,omitempty" bson:"collection_mode,omitempty"`

	// NodeProfile 是平台派单时按执行节点硬件/负载推导的扫描力度基线（非用户输入）。
	// 远程 worker 不连库，只能通过任务 config 收到该画像；为空时执行端按本机
	// 采集值推导（scanner.auto_profile=false 可关闭）。
	NodeProfile *ScanProfile `json:"node_profile,omitempty" bson:"node_profile,omitempty"`
}

func (c TaskConfig) hasScanType(name string) bool {
	for _, t := range c.ScanTypes {
		if t == name {
			return true
		}
	}
	return false
}

// WantsPorts 决定端口结果是否进资产域。
func (c TaskConfig) WantsPorts(taskType TaskType) bool {
	if c.IngestPorts != nil {
		return *c.IngestPorts
	}
	if c.hasScanType("port_scan") {
		return true
	}
	switch taskType {
	case TaskTypePortScan, TaskTypeFull, TaskTypeAssetDiscovery, TaskTypeCollection:
		return true
	}
	return false
}

// WantsURLs 决定爬虫/目录扫描发现的 URL 是否进资产域。
func (c TaskConfig) WantsURLs(taskType TaskType) bool {
	if c.IngestURLs != nil {
		return *c.IngestURLs
	}
	if c.hasScanType("crawler") || c.hasScanType("dir_scan") {
		return true
	}
	switch taskType {
	case TaskTypeCrawler, TaskTypeDirScan, TaskTypeFull:
		return true
	// asset_discovery / collection 执行器分支固定开爬虫：跑了爬虫却不收 URL，等于白爬。
	case TaskTypeAssetDiscovery, TaskTypeCollection:
		return true
	}
	return false
}

// WantsFingerprints 决定技术栈/指纹是否随资产回写。爬虫和目录扫描会自动开指纹阶段。
func (c TaskConfig) WantsFingerprints(taskType TaskType) bool {
	if c.IngestFingerprints != nil {
		return *c.IngestFingerprints
	}
	if c.hasScanType("fingerprint") || c.hasScanType("service_detect") ||
		c.hasScanType("crawler") || c.hasScanType("dir_scan") {
		return true
	}
	switch taskType {
	case TaskTypeFingerprint, TaskTypeServiceID, TaskTypeServiceDetect,
		TaskTypeCrawler, TaskTypeDirScan, TaskTypeFull:
		return true
	// asset_discovery / collection 执行器分支固定开指纹（含图标跟随）：同样不该扫了不收。
	case TaskTypeAssetDiscovery, TaskTypeCollection:
		return true
	}
	return false
}

// WantsIcons 默认跟随指纹阶段；也可以单独关闭图标入库。
func (c TaskConfig) WantsIcons(taskType TaskType) bool {
	if c.IngestIcons != nil {
		return *c.IngestIcons
	}
	return c.WantsFingerprints(taskType)
}

// TaskResultStats represents task result statistics
type TaskResultStats struct {
	TotalTargets     int `json:"total_targets" bson:"total_targets"`
	ScannedTargets   int `json:"scanned_targets" bson:"scanned_targets"`
	DiscoveredAssets int `json:"discovered_assets" bson:"discovered_assets"`
	DiscoveredVulns  int `json:"discovered_vulns" bson:"discovered_vulns"`
	DiscoveredPorts  int `json:"discovered_ports" bson:"discovered_ports"`
	// 用于断点续扫 - 记录已完成扫描的目标索引
	LastScannedIndex int `json:"last_scanned_index" bson:"last_scanned_index"`
	// 记录已完成的扫描阶段（用于 full 类型任务）
	CompletedStages []string `json:"completed_stages,omitempty" bson:"completed_stages,omitempty"`
}

// TaskTemplate represents reusable task templates
type TaskTemplate struct {
	ID          oid.ObjectID `json:"id" bson:"_id,omitempty"`
	WorkspaceID oid.ObjectID `json:"workspace_id" bson:"workspace_id"`
	Name        string       `json:"name" bson:"name"`
	Description string       `json:"description" bson:"description"`
	Type        TaskType     `json:"type" bson:"type"`
	Config      TaskConfig   `json:"config" bson:"config"`
	IsPublic    bool         `json:"is_public" bson:"is_public"`
	CreatedBy   oid.ObjectID `json:"created_by" bson:"created_by"`
	CreatedAt   time.Time    `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at" bson:"updated_at"`
}

// TaskLog represents task execution logs
type TaskLog struct {
	// id 在 PG 里是 bigserial，用字符串承载，响应体里仍是字符串
	ID        string       `json:"id" bson:"_id,omitempty"`
	TaskID    oid.ObjectID `json:"task_id" bson:"task_id"`
	Level     string       `json:"level" bson:"level"` // info, warn, error
	Message   string       `json:"message" bson:"message"`
	Detail    string       `json:"detail,omitempty" bson:"detail,omitempty"`
	CreatedAt time.Time    `json:"created_at" bson:"created_at"`
}

// Collection names for tasks
const (
	CollectionTasks         = "tasks"
	CollectionTaskTemplates = "task_templates"
	CollectionTaskLogs      = "task_logs"
)
