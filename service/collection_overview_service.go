package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 资产组详情页聚合（契约 docs/contracts/project-detail.md §1–§2）：
// 头部五个数字、采集进度条四个阶段、最近任务、巡航摘要一次取齐，另给「端口」页签一条聚合查询。
//
// 四个阶段各读各的表、各自判状态：企业采集（enterprise_jobs）、备案查询（icp_queries）、
// 发现轮与收集队列（discovery_runs / seed_collection_jobs）、信息收集任务（tasks）彼此并行，
// 箭头只是展示顺序。任一数据源读失败即整体失败——头部宁可显示「—」让用户重试，
// 也不能因为某个子查询挂了把数字显示成 0。

// 采集阶段状态（前端四态渲染：呼吸点 / 静态点 / 失败点 / 空心点）。
const (
	CollectionStageRunning = "running"
	CollectionStageError   = "error"
	CollectionStageDone    = "done"
	CollectionStageIdle    = "idle"
)

// 阶段键与中文名，固定顺序输出。
const (
	CollectionStageEnterprise = "enterprise"
	CollectionStageICP        = "icp"
	CollectionStageEngine     = "engine"
	CollectionStageDomain     = "domain"
)

var overviewStageOrder = []struct{ Key, Label string }{
	{CollectionStageEnterprise, "企业征信"},
	{CollectionStageICP, "备案"},
	{CollectionStageEngine, "测绘引擎"},
	{CollectionStageDomain, "子域"},
}

// CollectionOverviewStore 是聚合接口需要的全部读操作；生产实现是 *repo.Repo，
// 单测用假实现替换（service 层测试不连库）。
type CollectionOverviewStore interface {
	ProjectExists(ctx context.Context, projectID int64) (bool, error)
	GetCollectionOverviewCounts(ctx context.Context, projectID int64) (*repo.CollectionOverviewCounts, error)
	GetEnterpriseStageStats(ctx context.Context, projectID int64) (*repo.EnterpriseStageStats, error)
	GetICPStageStats(ctx context.Context, projectID int64) (*repo.ICPStageStats, error)
	GetDiscoveryStageStats(ctx context.Context, projectID int64) (*repo.DiscoveryStageStats, error)
	GetTaskStageStats(ctx context.Context, projectID int64) (*repo.TaskStageStats, error)
	ListRecentTasks(ctx context.Context, projectID int64, limit int) ([]*repo.CollectionTaskRow, error)
	ListCruisesByProject(ctx context.Context, projectID int64) ([]*models.CruiseTask, error)
	ListProjectPorts(ctx context.Context, projectID int64, portPrefix string, page, pageSize int) ([]*repo.ProjectPortRow, int64, error)
}

// CollectionStage 是进度条上的一个阶段。
type CollectionStage struct {
	Key         string     `json:"key"`
	Label       string     `json:"label"`
	Status      string     `json:"status"`
	Found       int64      `json:"found"`
	RunningJobs int64      `json:"running_jobs"`
	Detail      string     `json:"detail"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

// CollectionCruiseSummary 是巡航摘要：刻意不带 targets / config / digital——
// 这里只要节奏与状态，编辑前前端仍走 GET /cruises/:id 取全量。
type CollectionCruiseSummary struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	CronExpr      string     `json:"cron_expr"`
	ScheduleLabel string     `json:"schedule_label"`
	Kind          string     `json:"kind"`
	TaskType      string     `json:"task_type"`
	TargetSource  string     `json:"target_source"`
	LastRunAt     *time.Time `json:"last_run_at"`
	NextRunAt     *time.Time `json:"next_run_at"`
	LastStatus    string     `json:"last_status"`
	LastTaskID    string     `json:"last_task_id"`
}

// CollectionOverview 是 GET /api/projects/:id/collection-overview 的响应体。
type CollectionOverview struct {
	ProjectID int64                          `json:"project_id"`
	Counts    *repo.CollectionOverviewCounts `json:"counts"`
	Stages    []CollectionStage              `json:"stages"`
	Tasks     []*repo.CollectionTaskRow      `json:"tasks"`
	Cruises   []CollectionCruiseSummary      `json:"cruises"`
	// Running 任一阶段进行中；前端据此决定是否每 5 秒轮询。
	Running bool `json:"running"`
}

// CollectionOverviewService 编排聚合读模型。
type CollectionOverviewService struct {
	// storeFn 延迟取仓储：处理器在路由注册时构造，那时数据库可能还没 Open。
	storeFn func() CollectionOverviewStore
}

func NewCollectionOverviewService() *CollectionOverviewService {
	return &CollectionOverviewService{storeFn: func() CollectionOverviewStore { return repo.Default() }}
}

// NewCollectionOverviewServiceWithStore 注入仓储（单测用）。
func NewCollectionOverviewServiceWithStore(store CollectionOverviewStore) *CollectionOverviewService {
	return &CollectionOverviewService{storeFn: func() CollectionOverviewStore { return store }}
}

func (s *CollectionOverviewService) store() (CollectionOverviewStore, error) {
	st := s.storeFn()
	if st == nil {
		return nil, errors.New("数据层未初始化")
	}
	return st, nil
}

// recentTaskLimit 进度条只列最近几条任务，完整列表在任务管理页。
const recentTaskLimit = 5

// Build 组装聚合响应。
func (s *CollectionOverviewService) Build(ctx context.Context, projectID int64) (*CollectionOverview, error) {
	if projectID <= 0 {
		return nil, fmt.Errorf("%w: 非法资产组 ID", ErrProjectInput)
	}
	st, err := s.store()
	if err != nil {
		return nil, err
	}
	exists, err := st.ProjectExists(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, repo.ErrNotFound
	}

	counts, err := st.GetCollectionOverviewCounts(ctx, projectID)
	if err != nil {
		return nil, err
	}
	ent, err := st.GetEnterpriseStageStats(ctx, projectID)
	if err != nil {
		return nil, err
	}
	icp, err := st.GetICPStageStats(ctx, projectID)
	if err != nil {
		return nil, err
	}
	disc, err := st.GetDiscoveryStageStats(ctx, projectID)
	if err != nil {
		return nil, err
	}
	task, err := st.GetTaskStageStats(ctx, projectID)
	if err != nil {
		return nil, err
	}
	tasks, err := st.ListRecentTasks(ctx, projectID, recentTaskLimit)
	if err != nil {
		return nil, err
	}
	cruises, err := st.ListCruisesByProject(ctx, projectID)
	if err != nil {
		return nil, err
	}

	out := &CollectionOverview{
		ProjectID: projectID,
		Counts:    counts,
		Stages:    make([]CollectionStage, 0, len(overviewStageOrder)),
		Tasks:     tasks,
		Cruises:   make([]CollectionCruiseSummary, 0, len(cruises)),
	}
	if out.Tasks == nil {
		out.Tasks = []*repo.CollectionTaskRow{}
	}
	for _, def := range overviewStageOrder {
		var stage CollectionStage
		switch def.Key {
		case CollectionStageEnterprise:
			stage = enterpriseStage(ent)
		case CollectionStageICP:
			stage = icpStage(icp)
		case CollectionStageEngine:
			stage = engineStage(disc)
		case CollectionStageDomain:
			// 子域阶段的「已发现」＝站点去重 host 数，与头部「子域名」同一口径。
			stage = domainStage(task, counts.Domains)
		}
		stage.Key = def.Key
		stage.Label = def.Label
		if stage.Status == CollectionStageRunning {
			out.Running = true
		}
		out.Stages = append(out.Stages, stage)
	}
	for _, c := range cruises {
		out.Cruises = append(out.Cruises, CruiseSummary(c))
	}
	return out, nil
}

// Ports 「端口」页签：按 (port, scheme) 聚合本组入口。
func (s *CollectionOverviewService) Ports(ctx context.Context, projectID int64, rawPrefix string, page, pageSize int) ([]*repo.ProjectPortRow, int64, error) {
	if projectID <= 0 {
		return nil, 0, fmt.Errorf("%w: 非法资产组 ID", ErrProjectInput)
	}
	st, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	return st.ListProjectPorts(ctx, projectID, NormalizePortPrefix(rawPrefix), page, pageSize)
}

// stageStatus 四态判定，优先级：进行中 > 最近一次失败 > 有成功记录 > 从未跑过。
// 最近一次失败优先于历史成功——用户要看的是「现在有没有问题」，不是「历史上成功过」。
func stageStatus(running int64, lastStatus string, done int64) string {
	switch {
	case running > 0, lastStatus == "running", lastStatus == "queued":
		return CollectionStageRunning
	case lastStatus == "error":
		return CollectionStageError
	case done > 0, lastStatus == "done", lastStatus == "canceled":
		return CollectionStageDone
	default:
		return CollectionStageIdle
	}
}

func enterpriseStage(e *repo.EnterpriseStageStats) CollectionStage {
	stage := CollectionStage{
		Status:      stageStatus(e.Running, e.LastStatus, e.Done),
		Found:       e.Entities,
		RunningJobs: e.Running,
		Detail:      e.LastError,
		UpdatedAt:   e.LastAt,
	}
	if stage.Status != CollectionStageError {
		stage.Detail = ""
	}
	return stage
}

func icpStage(s *repo.ICPStageStats) CollectionStage {
	stage := CollectionStage{
		Status:      stageStatus(s.Running, s.LastStatus, s.Done),
		Found:       s.Filings,
		RunningJobs: s.Running,
		Detail:      s.LastError,
		UpdatedAt:   s.LastAt,
	}
	if stage.Status != CollectionStageError {
		stage.Detail = ""
	}
	return stage
}

func engineStage(s *repo.DiscoveryStageStats) CollectionStage {
	// 发现轮是同步调用、只记完成结果，没有「进行中」行；进行中只能看收集队列。
	stage := CollectionStage{
		Status:      stageStatus(s.ActiveCollect, lastStatusFromError(s.Runs, s.LastError), s.Runs),
		Found:       s.Candidates,
		RunningJobs: s.ActiveCollect,
		Detail:      s.LastError,
		UpdatedAt:   s.LastAt,
	}
	if stage.Status == CollectionStageRunning {
		stage.Detail = fmt.Sprintf("收集队列 %d 个作业", s.ActiveCollect)
	} else if stage.Status != CollectionStageError {
		stage.Detail = ""
	}
	return stage
}

// lastStatusFromError 把发现轮的「跑过且最近一次带错误」折成 lastStatus 语义，复用 stageStatus。
func lastStatusFromError(runs int64, lastErr string) string {
	if runs > 0 && lastErr != "" {
		return "error"
	}
	if runs > 0 {
		return "done"
	}
	return ""
}

func domainStage(s *repo.TaskStageStats, domains int64) CollectionStage {
	// 排队中的任务也算进行中：它们已经建出来、等着节点领取，用户关心的是「还没完」。
	// tasks 表的失败态叫 failed（企业 / 备案表叫 error），判状态前先折成同一套词，
	// 否则最近一条任务失败会被历史成功盖成 done。
	stage := CollectionStage{
		Status:      stageStatus(s.Running+s.Pending, normalizeTaskStageStatus(s.LastStatus), s.Completed),
		Found:       domains,
		RunningJobs: s.Running + s.Pending,
		UpdatedAt:   s.LastAt,
	}
	switch stage.Status {
	case CollectionStageError:
		stage.Detail = s.LastError
	case CollectionStageRunning:
		stage.Detail = s.CurrentModule
	default:
		stage.Detail = ""
	}
	return stage
}

// normalizeTaskStageStatus 把 tasks.status 折成 stageStatus 认识的词：failed → error；
// cancelled / paused 既不算进行中也不算成功记录，折成空串交给「有没有 completed」判定；
// 其余（pending / running / completed）原样返回。
func normalizeTaskStageStatus(status string) string {
	switch status {
	case "failed":
		return "error"
	case "cancelled", "paused":
		return ""
	default:
		return status
	}
}

// CruiseSummary 巡航任务 → 摘要（不带目标与配置）。
func CruiseSummary(c *models.CruiseTask) CollectionCruiseSummary {
	if c == nil {
		return CollectionCruiseSummary{}
	}
	sum := CollectionCruiseSummary{
		ID:            c.ID.Hex(),
		Name:          c.Name,
		Status:        string(c.Status),
		CronExpr:      c.CronExpr,
		ScheduleLabel: CronScheduleLabel(c.CronExpr),
		Kind:          normalizeCruiseKind(c.Kind),
		TaskType:      string(c.TaskType),
		TargetSource:  c.TargetSource,
		LastStatus:    c.LastStatus,
		LastTaskID:    c.LastTaskID,
	}
	if !c.LastRunAt.IsZero() {
		t := c.LastRunAt
		sum.LastRunAt = &t
	}
	if !c.NextRunAt.IsZero() {
		t := c.NextRunAt
		sum.NextRunAt = &t
	}
	return sum
}

// NormalizePortPrefix 清洗端口前缀：只保留数字、最多 5 位；没有数字的输入得到空串（不过滤）。
// 端口号不会超过 5 位，截断只是防御；repo 侧据此拼 LIKE 'prefix%'，前缀里不会有通配符。
func NormalizePortPrefix(raw string) string {
	var b strings.Builder
	for _, ch := range raw {
		if ch >= '0' && ch <= '9' {
			b.WriteRune(ch)
		}
		if b.Len() >= 5 {
			break
		}
	}
	return b.String()
}

// CronScheduleLabel 把 5 段 cron 表达式折成中文节奏摘要，供详情页头部「巡航 每天 02:00」使用。
// 只认常见形态（每天 / 每周X / 每月D日 / 每小时 / 每 N 小时 / 每 N 分钟），其余原样返回表达式——
// 翻译错了比不翻译更糟。
func CronScheduleLabel(expr string) string {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return expr
	}
	minute, hour, dom, month, dow := fields[0], fields[1], fields[2], fields[3], fields[4]
	hm, ok := clockLabel(hour, minute)
	switch {
	case minute == "0" && hour == "*" && dom == "*" && month == "*" && dow == "*":
		return "每小时"
	case minute == "0" && strings.HasPrefix(hour, "*/") && dom == "*" && month == "*" && dow == "*":
		if n := strings.TrimPrefix(hour, "*/"); isDigits(n) {
			if n == "1" {
				return "每小时"
			}
			return "每 " + n + " 小时"
		}
	case strings.HasPrefix(minute, "*/") && hour == "*" && dom == "*" && month == "*" && dow == "*":
		if n := strings.TrimPrefix(minute, "*/"); isDigits(n) {
			if n == "1" {
				return "每分钟"
			}
			return "每 " + n + " 分钟"
		}
	case dom == "*" && month == "*" && dow == "*" && ok:
		return "每天 " + hm
	case dom == "*" && month == "*" && !strings.ContainsAny(dow, ",-*") && ok:
		if wd := weekdayLabel(dow); wd != "" {
			return "每周" + wd + " " + hm
		}
	case dow == "*" && month == "*" && !strings.ContainsAny(dom, ",-*") && ok && isDigits(dom):
		return "每月 " + dom + " 日 " + hm
	}
	return expr
}

// clockLabel 时:分 → "HH:MM"；时或分不是纯数字（区间、列表）即不认。
func clockLabel(hour, minute string) (string, bool) {
	if !isDigits(hour) || !isDigits(minute) {
		return "", false
	}
	return fmt.Sprintf("%02s:%02s", hour, minute), true
}

var cronWeekdays = map[string]string{
	"0": "日", "7": "日", "1": "一", "2": "二", "3": "三", "4": "四", "5": "五", "6": "六",
	"SUN": "日", "MON": "一", "TUE": "二", "WED": "三", "THU": "四", "FRI": "五", "SAT": "六",
}

func weekdayLabel(dow string) string {
	return cronWeekdays[strings.ToUpper(dow)]
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}
