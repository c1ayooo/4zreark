package service

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// 任务进度矩阵（目标 × 扫描阶段）的后端聚合。
//
// 事实来源：
//   - 目标清单：任务输入 models.Task.Targets + scan_results.Data 中可提取的主机；
//   - 阶段启用：与执行器一致 —— Task.Config.ScanTypes 非空时按 ModuleSetFromScanTypes
//     求值，否则按任务类型预设（task_executor.go 的 switch 快照）；
//   - 阶段计数与最近时间：仅按 scan_results 的 type/source 与主机归并，不伪造开始/结束时间；
//   - 任务状态：models.Task.Status。
//
// 本文件除 GetTaskProgressMatrix 外均为纯函数，便于单测覆盖。

// 阶段状态取值（给前端展示用）。
const (
	TaskProgressStatusDone    = "done"
	TaskProgressStatusRunning = "running"
	TaskProgressStatusSkipped = "skipped"
	TaskProgressStatusPending = "pending"
	TaskProgressStatusFailed  = "failed"
)

// 阶段分组。
const (
	TaskProgressGroupDiscovery = "资产发现"
	TaskProgressGroupContent   = "内容与接口"
	TaskProgressGroupRisk      = "风险与判定"
)

// 固定的阶段 ID（与前端矩阵列一一对应，顺序由 TaskProgressStages 决定）。
const (
	TaskProgressStageSubdomain   = "subdomain"
	TaskProgressStageTakeover    = "takeover"
	TaskProgressStagePort        = "port"
	TaskProgressStageService     = "service"
	TaskProgressStageCrawler     = "crawler"
	TaskProgressStageAPIProbe    = "api_probe"
	TaskProgressStageJSClue      = "js_clue"
	TaskProgressStageDirScan     = "dirscan"
	TaskProgressStageSensitive   = "sensitive"
	TaskProgressStageFileLeak    = "fileleak"
	TaskProgressStageVhost       = "vhost"
	TaskProgressStageVuln        = "vuln"
	TaskProgressStageExposure    = "exposure"
	TaskProgressStageClue        = "clue"
	TaskProgressStageSiteVerdict = "site_verdict"
)

// 进度矩阵的容量上限（默认值 / 硬上限）。低配服务器上避免一次请求聚合过多数据。
const (
	DefaultTaskProgressMaxTargets = 200
	MaxTaskProgressMaxTargets     = 500
	DefaultTaskProgressMaxResults = 50000
	MaxTaskProgressMaxResults     = 200000
)

// TaskProgressOptions 限制单次聚合的目标行数与结果扫描条数（<=0 用默认值，超过硬上限按硬上限）。
type TaskProgressOptions struct {
	MaxTargets int
	MaxResults int
}

// StageDef 阶段静态定义（固定有序）。
type StageDef struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Group string `json:"group"`
}

// StageCell 某个目标在某个阶段上的状态单元。
//
// 时间字段：
//   - LastSeenAt：该目标该阶段最新一条结果的 created_at（UTC RFC3339），无结果时省略；
//   - StartedAt/FinishedAt：当前结果与日志中都没有「每目标每阶段」的结构化起止时间，
//     因此恒为空并省略，不猜测、不伪造。保留字段供未来接入结构化阶段事件后填充。
type StageCell struct {
	Status     string  `json:"status"`
	Count      int     `json:"count"`
	StartedAt  *string `json:"started_at,omitempty"`
	FinishedAt *string `json:"finished_at,omitempty"`
	LastSeenAt *string `json:"last_seen_at,omitempty"`
	Detail     string  `json:"detail,omitempty"`
}

// TargetProgress 矩阵的一行：一个目标 × 所有阶段（未启用阶段为 skipped，也一并返回）。
type TargetProgress struct {
	Target string               `json:"target"`
	Stages map[string]StageCell `json:"stages"`
}

// TaskProgressMatrix 接口响应体（外层仍由 utils.Success 包装为 {code,message,data}）。
type TaskProgressMatrix struct {
	TaskID       string           `json:"task_id"`
	TaskStatus   string           `json:"task_status"`
	GeneratedAt  string           `json:"generated_at"`
	Truncated    bool             `json:"truncated"`
	Targets      []TargetProgress `json:"targets"`
	Stages       []StageDef       `json:"stages"`
	Unattributed map[string]int   `json:"unattributed,omitempty"`
}

// taskProgressStages 固定顺序：资产发现 → 内容与接口 → 风险与判定。
var taskProgressStages = []StageDef{
	{ID: TaskProgressStageSubdomain, Label: "子域发现", Group: TaskProgressGroupDiscovery},
	{ID: TaskProgressStageTakeover, Label: "接管检测", Group: TaskProgressGroupDiscovery},
	{ID: TaskProgressStagePort, Label: "端口扫描", Group: TaskProgressGroupDiscovery},
	{ID: TaskProgressStageService, Label: "存活/指纹", Group: TaskProgressGroupDiscovery},
	{ID: TaskProgressStageCrawler, Label: "爬虫", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageAPIProbe, Label: "接口探测", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageJSClue, Label: "JS 线索", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageDirScan, Label: "目录扫描", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageSensitive, Label: "敏感信息", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageFileLeak, Label: "文件泄露", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageVhost, Label: "虚拟主机", Group: TaskProgressGroupContent},
	{ID: TaskProgressStageVuln, Label: "漏洞扫描", Group: TaskProgressGroupRisk},
	{ID: TaskProgressStageExposure, Label: "暴露面", Group: TaskProgressGroupRisk},
	{ID: TaskProgressStageClue, Label: "存量线索", Group: TaskProgressGroupRisk},
	{ID: TaskProgressStageSiteVerdict, Label: "站点判定", Group: TaskProgressGroupRisk},
}

// TaskProgressStages 返回固定有序的阶段定义副本。
func TaskProgressStages() []StageDef {
	out := make([]StageDef, len(taskProgressStages))
	copy(out, taskProgressStages)
	return out
}

// 存储抽象：默认实现直接调用 repo.Default() 上的新增方法（不改 repo.Repo 接口聚合），
// 单测可注入 fake。
type TaskProgressStore interface {
	GetTaskForProgress(ctx context.Context, taskID string) (*models.Task, error)
	ListTaskProgressResults(ctx context.Context, taskID string, maxResults int) ([]repo.TaskProgressResult, bool, error)
}

type taskProgressStoreFuncs struct {
	getTask     func(ctx context.Context, taskID string) (*models.Task, error)
	listResults func(ctx context.Context, taskID string, maxResults int) ([]repo.TaskProgressResult, bool, error)
}

func (f *taskProgressStoreFuncs) GetTaskForProgress(ctx context.Context, taskID string) (*models.Task, error) {
	return f.getTask(ctx, taskID)
}

func (f *taskProgressStoreFuncs) ListTaskProgressResults(ctx context.Context, taskID string, maxResults int) ([]repo.TaskProgressResult, bool, error) {
	return f.listResults(ctx, taskID, maxResults)
}

var (
	// ErrTaskProgressMissingTaskID 任务 ID 为空（handler 映射为 400）。
	ErrTaskProgressMissingTaskID = errors.New("任务 ID 不能为空")
	// ErrTaskProgressStoreNotReady 数据层未初始化（handler 映射为业务错误 1007）。
	ErrTaskProgressStoreNotReady = errors.New("任务进度数据层未初始化")
)

// TaskProgressService 任务进度矩阵服务。
type TaskProgressService struct {
	store TaskProgressStore
	now   func() time.Time
}

// NewTaskProgressService 构造默认服务：每次请求惰性取 repo.Default()，不持有连接池。
func NewTaskProgressService() *TaskProgressService {
	return &TaskProgressService{
		store: &taskProgressStoreFuncs{
			getTask: func(ctx context.Context, taskID string) (*models.Task, error) {
				r := repo.Default()
				if r == nil {
					return nil, ErrTaskProgressStoreNotReady
				}
				return r.GetTaskForProgress(ctx, taskID)
			},
			listResults: func(ctx context.Context, taskID string, maxResults int) ([]repo.TaskProgressResult, bool, error) {
				r := repo.Default()
				if r == nil {
					return nil, false, ErrTaskProgressStoreNotReady
				}
				return r.ListTaskProgressResults(ctx, taskID, maxResults)
			},
		},
		now: time.Now,
	}
}

// GetTaskProgressMatrix 返回任务进度矩阵；任务不存在时透传 repo.ErrNotFound。
func (s *TaskProgressService) GetTaskProgressMatrix(ctx context.Context, taskID string, opts TaskProgressOptions) (*TaskProgressMatrix, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, ErrTaskProgressMissingTaskID
	}
	if s == nil || s.store == nil {
		return nil, ErrTaskProgressStoreNotReady
	}
	options := normalizeTaskProgressOptions(opts)
	task, err := s.store.GetTaskForProgress(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, repo.ErrNotFound
	}
	results, resultsTruncated, err := s.store.ListTaskProgressResults(ctx, taskID, options.MaxResults)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	return BuildTaskProgressMatrix(taskID, task, results, resultsTruncated, options, now()), nil
}

func normalizeTaskProgressOptions(opts TaskProgressOptions) TaskProgressOptions {
	out := opts
	if out.MaxTargets <= 0 {
		out.MaxTargets = DefaultTaskProgressMaxTargets
	}
	if out.MaxTargets > MaxTaskProgressMaxTargets {
		out.MaxTargets = MaxTaskProgressMaxTargets
	}
	if out.MaxResults <= 0 {
		out.MaxResults = DefaultTaskProgressMaxResults
	}
	if out.MaxResults > MaxTaskProgressMaxResults {
		out.MaxResults = MaxTaskProgressMaxResults
	}
	return out
}

// ---------------------------------------------------------------------------
// 阶段映射
// ---------------------------------------------------------------------------

// effectiveProgressModuleSet 依据任务配置求值「计划启用了哪些模块」：
//   - ScanTypes 非空：与执行器 applyScanTypes 一致，直接 ModuleSetFromScanTypes（完全覆盖预设）；
//   - ScanTypes 为空：按任务类型预设快照（与 task_executor.go 执行前配置一致），
//     额外任务类型（exposure_scan / clue_hunt / service_identify / service_detect）不在此处，
//     由 enabledStagesForTask 按任务类型补充。
func effectiveProgressModuleSet(task *models.Task) pipeline.ModuleSet {
	if task == nil {
		return pipeline.ModuleSet{}
	}
	if len(task.Config.ScanTypes) > 0 {
		return pipeline.ModuleSetFromScanTypes(task.Config.ScanTypes)
	}
	switch task.Type {
	case models.TaskTypeFull:
		return pipeline.ModuleSet{
			Subdomain:   true,
			Takeover:    true,
			HTTPProbe:   true,
			PortScan:    true,
			Fingerprint: true,
			VulnScan:    true,
			Crawler:     true,
			DirScan:     true,
			Sensitive:   true,
			APIProbe:    true,
		}
	case models.TaskTypeCollection:
		return pipeline.CollectionModuleSet()
	case models.TaskTypeSubdomain:
		return pipeline.ModuleSet{Subdomain: true, HTTPProbe: true}
	case models.TaskTypeAssetDiscovery:
		return pipeline.ModuleSet{Subdomain: true, HTTPProbe: true, PortScan: true, Fingerprint: true, Crawler: true, APIProbe: true}
	case models.TaskTypeTakeover:
		return pipeline.ModuleSet{Subdomain: true, Takeover: true, HTTPProbe: true}
	case models.TaskTypePortScan:
		return pipeline.ModuleSet{PortScan: true, Fingerprint: true}
	case models.TaskTypeFingerprint:
		return pipeline.ModuleSet{PortScan: true, Fingerprint: true}
	case models.TaskTypeVulnScan:
		return pipeline.ModuleSet{PortScan: true, Fingerprint: true, VulnScan: true}
	case models.TaskTypeDirScan:
		return pipeline.ModuleSet{PortScan: true, Fingerprint: true, DirScan: true}
	case models.TaskTypeCrawler:
		if task.Config.WatchCrawl {
			return pipeline.ModuleSet{Crawler: true}
		}
		return pipeline.ModuleSet{PortScan: true, Fingerprint: true, Crawler: true}
	default:
		return pipeline.ModuleSet{}
	}
}

// enabledStagesForTask 返回「计划启用」的阶段集合。site_verdict 是爬虫/目录扫描前的
// 站点抗扫形态判定结果，因此随 Crawler 或 DirScan 启用；vuln 同时覆盖 GogoPOC。
// exposure / clue / service_identify(service_detect) 是独立执行器的任务类型，按类型补充。
func enabledStagesForTask(task *models.Task) map[string]bool {
	ms := effectiveProgressModuleSet(task)
	enabled := map[string]bool{
		TaskProgressStageSubdomain:   ms.Subdomain,
		TaskProgressStageTakeover:    ms.Takeover,
		TaskProgressStagePort:        ms.PortScan,
		TaskProgressStageService:     ms.HTTPProbe || ms.Fingerprint,
		TaskProgressStageCrawler:     ms.Crawler,
		TaskProgressStageAPIProbe:    ms.APIProbe,
		TaskProgressStageJSClue:      ms.JSAudit,
		TaskProgressStageDirScan:     ms.DirScan,
		TaskProgressStageSensitive:   ms.Sensitive,
		TaskProgressStageFileLeak:    ms.FileLeak,
		TaskProgressStageVhost:       ms.Vhost,
		TaskProgressStageVuln:        ms.VulnScan || ms.GogoPOC,
		TaskProgressStageSiteVerdict: ms.Crawler || ms.DirScan,
	}
	if task != nil {
		switch task.Type {
		case models.TaskTypeExposure:
			enabled[TaskProgressStageExposure] = true
		case models.TaskTypeClueHunt:
			enabled[TaskProgressStageClue] = true
		case models.TaskTypeServiceID, models.TaskTypeServiceDetect:
			enabled[TaskProgressStageService] = true
		}
	}
	return enabled
}

// ProgressStageForResult 把一条 scan_result 映射到矩阵阶段；返回空串表示该结果类型
// 不归属任何阶段（例如 app / miniapp / monitor 等），聚合时直接忽略。
func ProgressStageForResult(resultType, source string) string {
	t := strings.ToLower(strings.TrimSpace(resultType))
	s := strings.ToLower(strings.TrimSpace(source))
	switch t {
	case "subdomain":
		return TaskProgressStageSubdomain
	case "takeover":
		return TaskProgressStageTakeover
	case "port":
		return TaskProgressStagePort
	case "service":
		return TaskProgressStageService
	case "crawler":
		return TaskProgressStageCrawler
	case "dirscan":
		return TaskProgressStageDirScan
	case "sensitive":
		return TaskProgressStageSensitive
	case "fileleak":
		return TaskProgressStageFileLeak
	case "vhost":
		return TaskProgressStageVhost
	case "vuln":
		return TaskProgressStageVuln
	case "exposure":
		return TaskProgressStageExposure
	case "clue":
		return TaskProgressStageClue
	case "site_verdict":
		return TaskProgressStageSiteVerdict
	case "url":
		// UrlResult 按 source 分类：crawler/url/dirscan，以及 wih / js_env_host / js_auth_hint。
		switch s {
		case "katana", "crawler":
			return TaskProgressStageCrawler
		case "dirscan":
			return TaskProgressStageDirScan
		case "wih", "api_probe":
			return TaskProgressStageAPIProbe
		case "js_env_host", "js_auth_hint":
			return TaskProgressStageJSClue
		}
	}
	return ""
}

// progressHostFields 返回按优先级排列的 Data 主机字段名。
// 依据执行器写入 Data 的实际字段顺序选取（见 service/task_executor.go 等）：
//   - url + js_*：target/input 是「页面目标」（归属行），host 是 env 主机，放后面；
//   - url + wih：target/url 是接口探测目标；
//   - crawler/dirscan/url：url 是结果 URL，优先取 url；
//   - subdomain/takeover：subdomain 优先，其后 host/url/ip/domain；
//   - 其余按 target/url/host/input/ip/domain/... 兜底。
func progressHostFields(resultType, source string) []string {
	t := strings.ToLower(strings.TrimSpace(resultType))
	s := strings.ToLower(strings.TrimSpace(source))
	switch t {
	case "subdomain", "takeover":
		return []string{"subdomain", "host", "url", "ip", "domain", "root_domain", "origin"}
	case "port":
		return []string{"host", "ip", "target", "url"}
	case "service":
		return []string{"host", "url", "target", "ip"}
	case "site_verdict":
		return []string{"host", "origin", "url", "target", "ip"}
	case "exposure":
		return []string{"host", "target", "ip", "url"}
	case "clue":
		return []string{"domain", "host", "target", "url"}
	case "vhost":
		return []string{"host", "domain", "url", "target", "ip"}
	case "url":
		switch s {
		case "js_env_host", "js_auth_hint":
			return []string{"target", "input", "url", "host", "origin", "domain", "ip"}
		case "wih", "api_probe":
			return []string{"target", "url", "input", "host", "domain", "ip"}
		default:
			return []string{"url", "target", "input", "host", "origin", "domain", "ip"}
		}
	default:
		// vuln / sensitive / fileleak 等
		return []string{"target", "url", "host", "input", "ip", "domain", "root_domain", "origin", "subdomain"}
	}
}

// ExtractProgressResultHost 按字段优先级从 Data 中取第一个可归一化的主机键；
// 取不到返回空串（调用方计入 unattributed，不把结果硬塞进某一行）。
func ExtractProgressResultHost(resultType, source string, data map[string]interface{}) string {
	if len(data) == 0 {
		return ""
	}
	for _, field := range progressHostFields(resultType, source) {
		v, ok := data[field]
		if !ok {
			continue
		}
		raw, ok := v.(string)
		if !ok {
			continue
		}
		if key := NormalizeProgressTargetKey(raw); key != "" {
			return key
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// 主机键归一化与归并
// ---------------------------------------------------------------------------

// NormalizeProgressTargetKey 把任意目标/结果主机字符串归一为稳定的行键：
// 小写、去协议/用户信息/路径/查询/片段/端口、去尾点与前导通配符 "*."、IP 取规范形式，
// CIDR 取掩码后的网络地址；无法识别（空、含空白或非法字符）时返回空串。
// IP 与 CIDR 均保留，不丢弃。
func NormalizeProgressTargetKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	} else if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// 方括号 IPv6（可带端口）：[::1]:8080
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end <= 0 {
			return ""
		}
		addr, err := netip.ParseAddr(s[1:end])
		if err != nil {
			return ""
		}
		return addr.String()
	}
	// 纯 IPv4 / IPv6
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String()
	}
	// host:port —— 仅当只有一个冒号且冒号后全为数字
	if idx := strings.LastIndex(s, ":"); idx > 0 && !strings.Contains(s[:idx], ":") {
		port := s[idx+1:]
		if port != "" && allASCIIDigits(port) {
			s = s[:idx]
			if addr, err := netip.ParseAddr(s); err == nil {
				return addr.String()
			}
		}
	}
	s = strings.TrimSuffix(s, ".")
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	if s == "" || !isValidProgressHostname(s) {
		return ""
	}
	return s
}

func allASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isValidProgressHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// progressCIDRRow 是一个以 CIDR 形式给出的输入目标行。
type progressCIDRRow struct {
	prefix netip.Prefix
	key    string
}

// progressTargetResolver 把结果主机名归并到目标行：
//  1. 精确匹配输入目标（归一化后）；
//  2. 最长域名后缀匹配：host 是输入域名的子域（按标签边界，a.example.com → example.com）；
//  3. 最长 CIDR 前缀包含匹配：host 是输入 CIDR 内的 IP；
//  4. 都未命中：ok=false，由调用方生成额外目标行。
//
// 输入目标是 IP 时只做精确匹配，不做后缀/CIDR 猜测；输入目标是域名时不把父域结果并入子域行。
type progressTargetResolver struct {
	exact   map[string]string
	domains []string
	cidrs   []progressCIDRRow
}

func newProgressTargetResolver(keys []string) *progressTargetResolver {
	res := &progressTargetResolver{exact: make(map[string]string, len(keys))}
	for _, k := range keys {
		res.exact[k] = k
	}
	for _, k := range keys {
		if strings.Contains(k, "/") {
			continue
		}
		if _, err := netip.ParseAddr(k); err == nil {
			continue
		}
		if !strings.Contains(k, ".") {
			continue
		}
		res.domains = append(res.domains, k)
	}
	sort.Slice(res.domains, func(i, j int) bool {
		li, lj := strings.Count(res.domains[i], "."), strings.Count(res.domains[j], ".")
		if li != lj {
			return li > lj
		}
		if len(res.domains[i]) != len(res.domains[j]) {
			return len(res.domains[i]) > len(res.domains[j])
		}
		return res.domains[i] < res.domains[j]
	})
	for _, k := range keys {
		if !strings.Contains(k, "/") {
			continue
		}
		p, err := netip.ParsePrefix(k)
		if err != nil {
			continue
		}
		res.cidrs = append(res.cidrs, progressCIDRRow{prefix: p, key: k})
	}
	sort.Slice(res.cidrs, func(i, j int) bool {
		if res.cidrs[i].prefix.Bits() != res.cidrs[j].prefix.Bits() {
			return res.cidrs[i].prefix.Bits() > res.cidrs[j].prefix.Bits()
		}
		return res.cidrs[i].key < res.cidrs[j].key
	})
	return res
}

func (r *progressTargetResolver) resolve(host string) (string, bool) {
	if key, ok := r.exact[host]; ok {
		return key, true
	}
	for _, d := range r.domains {
		if len(host) > len(d)+1 && strings.HasSuffix(host, "."+d) {
			return r.exact[d], true
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, c := range r.cidrs {
			if c.prefix.Contains(addr) {
				return c.key, true
			}
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// 状态推导与聚合
// ---------------------------------------------------------------------------

// deriveProgressCell 由「是否启用、该行该阶段结果数、最近结果时间、任务状态」推导单元。
//
// 状态语义：
//   - skipped：任务计划里未启用该阶段；或任务已取消且该阶段未产出；
//   - done：任务已完成（含 0 产出，detail 说明）；或任务已失败/取消但已有部分产出（detail 说明不完整）；
//   - failed：任务已失败且该阶段从未产出；
//   - running：任务未结束（running/paused）但该阶段已有产出（detail 说明可能仍有新增）；
//   - pending：任务未结束且该阶段尚无产出。
func deriveProgressCell(enabled bool, count int, lastSeen time.Time, taskStatus string) StageCell {
	cell := StageCell{Count: count}
	if !enabled {
		cell.Status = TaskProgressStatusSkipped
		cell.Detail = "未启用"
		return cell
	}
	switch taskStatus {
	case string(models.TaskStatusCompleted):
		cell.Status = TaskProgressStatusDone
		if count == 0 {
			cell.Detail = "任务已完成，该阶段无产出"
		}
	case string(models.TaskStatusFailed):
		if count > 0 {
			cell.Status = TaskProgressStatusDone
			cell.Detail = "任务已失败，已有部分产出，结果可能不完整"
		} else {
			cell.Status = TaskProgressStatusFailed
			cell.Detail = "任务已失败，该阶段无产出"
		}
	case string(models.TaskStatusCancelled):
		if count > 0 {
			cell.Status = TaskProgressStatusDone
			cell.Detail = "任务已取消，已有部分产出，结果可能不完整"
		} else {
			cell.Status = TaskProgressStatusSkipped
			cell.Detail = "任务已取消，该阶段未产出"
		}
	case string(models.TaskStatusPaused):
		if count > 0 {
			cell.Status = TaskProgressStatusRunning
			cell.Detail = "任务已暂停，已有部分产出，可能仍有新增"
		} else {
			cell.Status = TaskProgressStatusPending
			cell.Detail = "任务已暂停，尚无产出"
		}
	default:
		if count > 0 {
			cell.Status = TaskProgressStatusRunning
			cell.Detail = "任务进行中，已有部分产出，可能仍有新增"
		} else {
			cell.Status = TaskProgressStatusPending
		}
	}
	if !lastSeen.IsZero() {
		ts := lastSeen.UTC().Format(time.RFC3339)
		cell.LastSeenAt = &ts
	}
	return cell
}

// progressTargetRow 是聚合过程中的一行目标。
type progressTargetRow struct {
	key      string
	counts   map[string]int
	lastSeen map[string]time.Time
}

func newProgressTargetRow(key string) *progressTargetRow {
	return &progressTargetRow{
		key:      key,
		counts:   make(map[string]int, len(taskProgressStages)),
		lastSeen: make(map[string]time.Time, len(taskProgressStages)),
	}
}

func (r *progressTargetRow) add(stage string, at time.Time) {
	r.counts[stage]++
	if at.After(r.lastSeen[stage]) {
		r.lastSeen[stage] = at
	}
}

// BuildTaskProgressMatrix 纯函数聚合：输入任务、结果集与截断标记，输出矩阵。
//
// 归并规则：
//   - 目标行：先按任务输入 targets 顺序（归一化、去重、非法/空丢弃），再追加「额外行」——
//     结果主机既未精确命中输入、也不是输入域名的子域、也不在输入 CIDR 内时，以该主机键
//     单独成行（按字典序稳定排序）。例如输入根域 example.com 时，子域结果 a.example.com
//     归到 example.com 行；输入 a.example.com 时，结果 example.com 不会反向并入。
//   - 阶段证据覆盖：某阶段只要在全任务任意结果中出现过，所有行的该阶段按「已启用」参与
//     状态推导（证明实际执行过，避免配置快照与真实执行不一致时误标 skipped）。
//   - 结果无主机可提取时计入 Unattributed[stage]，不影响任何行。
//   - 行数超过 MaxTargets 或结果被截断时 Truncated=true，超出容量的结果计入 Unattributed。
func BuildTaskProgressMatrix(taskID string, task *models.Task, results []repo.TaskProgressResult, resultsTruncated bool, opts TaskProgressOptions, now time.Time) *TaskProgressMatrix {
	options := normalizeTaskProgressOptions(opts)
	enabled := enabledStagesForTask(task)
	taskStatus := ""
	var rawTargets []string
	if task != nil {
		taskStatus = strings.ToLower(strings.TrimSpace(string(task.Status)))
		rawTargets = task.Targets
	}
	truncated := resultsTruncated

	inputKeys := make([]string, 0, len(rawTargets))
	rows := make(map[string]*progressTargetRow, len(rawTargets))
	rowOrder := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		key := NormalizeProgressTargetKey(raw)
		if key == "" {
			continue
		}
		if _, exists := rows[key]; exists {
			continue
		}
		if len(rowOrder) >= options.MaxTargets {
			truncated = true
			break
		}
		rows[key] = newProgressTargetRow(key)
		inputKeys = append(inputKeys, key)
		rowOrder = append(rowOrder, key)
	}

	resolver := newProgressTargetResolver(inputKeys)
	autoRows := make(map[string]*progressTargetRow)
	autoKeys := make([]string, 0)
	unattributed := make(map[string]int)

	for _, result := range results {
		stage := ProgressStageForResult(string(result.Type), result.Source)
		if stage == "" {
			continue
		}
		host := ExtractProgressResultHost(string(result.Type), result.Source, result.Data)
		if host == "" {
			unattributed[stage]++
			continue
		}
		var row *progressTargetRow
		if key, ok := resolver.resolve(host); ok {
			row = rows[key]
		} else {
			row = autoRows[host]
			if row == nil {
				if len(rowOrder)+len(autoKeys) >= options.MaxTargets {
					truncated = true
					unattributed[stage]++
					continue
				}
				row = newProgressTargetRow(host)
				autoRows[host] = row
				autoKeys = append(autoKeys, host)
			}
		}
		enabled[stage] = true
		row.add(stage, result.CreatedAt)
	}

	sort.Strings(autoKeys)
	for _, key := range autoKeys {
		rowOrder = append(rowOrder, key)
		rows[key] = autoRows[key]
	}

	targets := make([]TargetProgress, 0, len(rowOrder))
	for _, key := range rowOrder {
		row := rows[key]
		stages := make(map[string]StageCell, len(taskProgressStages))
		for _, def := range taskProgressStages {
			stages[def.ID] = deriveProgressCell(enabled[def.ID], row.counts[def.ID], row.lastSeen[def.ID], taskStatus)
		}
		targets = append(targets, TargetProgress{Target: key, Stages: stages})
	}

	matrix := &TaskProgressMatrix{
		TaskID:      taskID,
		TaskStatus:  taskStatus,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Truncated:   truncated,
		Targets:     targets,
		Stages:      TaskProgressStages(),
	}
	if len(unattributed) > 0 {
		matrix.Unattributed = unattributed
	}
	return matrix
}
