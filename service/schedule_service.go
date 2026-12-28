package service

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 计划与调度门面（arl-baseline §2 task_schedule）：把三套并列的调度源——
// 自动巡航（cruise_tasks）、站点巡检计划（monitoring_plans + runs）、
// 采集计划（collection_plans）——聚合成一张只读清单。
//
// 表不合并、无跨表 JOIN：各源一次全量查询（配置/编排行，量级各 ≤ 数千），
// 内存里映射成统一 ScheduleRow 后做筛选、排序与分页；变更（启停/立即执行）
// 仍走各源既有 API，本门面只读。
const (
	// ScheduleSourceCruise 自动巡航：cruise_tasks。
	ScheduleSourceCruise = "cruise"
	// ScheduleSourceCycle 站点巡检计划：治理域 monitoring_plans + runs。
	ScheduleSourceCycle = "cycle"
	// ScheduleSourceCollection 采集计划：collection_plans。
	ScheduleSourceCollection = "collection"
)

// 统一状态词汇。各源映射见 scheduleStatusMatch 与三源映射注释。
const (
	scheduleStatusEnabled   = "enabled"
	scheduleStatusDisabled  = "disabled"
	scheduleStatusRunning   = "running"
	scheduleStatusCompleted = "completed"
	scheduleStatusFailed    = "failed"
	scheduleStatusPending   = "pending"
	scheduleStatusCancelled = "cancelled"
)

// ScheduleFilter 是统一计划表的查询条件。
type ScheduleFilter struct {
	// Type 调度源筛选：空 = 全部；cruise | cycle | collection。
	Type string
	// Status 状态筛选：空 = 全部；enabled（启用）/ disabled（停用）/ failed（异常，
	// 即最近执行失败）为筛选芯片口径；其余取统一状态值精确匹配。
	Status string
	Page   int
	// PageSize 默认 10、上限 100，与全站分页口径一致。
	PageSize int
}

// ScheduleRow 是三源聚合后的统一计划行。
// id 是「source 内的原始主键」：cruise/collection 为 24 位 hex，cycle 为
// monitoring_plans 自增 ID 的十进制字符串；前端用 (source, id) 定位到既有
// 变更 API（本门面只读，不提供变更端点）。
type ScheduleRow struct {
	ID           string     `json:"id"`
	Source       string     `json:"source"` // cruise | cycle | collection
	Name         string     `json:"name"`
	Kind         string     `json:"kind"` // 巡航类型 / 巡检触发方式 / 采集编排模式（原始值）
	TargetDesc   string     `json:"target_desc"`
	ScheduleDesc string     `json:"schedule_desc"` // 无定时概念（采集计划）为空串
	Status       string     `json:"status"`
	NextRun      *time.Time `json:"next_run"`
	LastRun      *time.Time `json:"last_run"`
	LastTaskID   string     `json:"last_task_id"`
	ProjectID    int64      `json:"project_id"`

	// lastFailed 最近执行是否失败（巡航 last_status ∈ failed/timeout、
	// 巡检最近批次 failed、采集计划 failed）。仅服务筛选「异常」芯片用，
	// 未导出即不出现在 JSON 里；对外仍以 status 单字段呈现。
	lastFailed bool
}

// ScheduleService 计划与调度门面。
type ScheduleService struct{}

func NewScheduleService() *ScheduleService { return &ScheduleService{} }

// List 聚合三源计划行，按筛选条件过滤后「最近执行倒序、未跑过的排最后」分页返回。
// 任一源读取失败即整体失败：门面是聚合视图，静默丢源会让「共 N 条」失真。
func (s *ScheduleService) List(ctx context.Context, f ScheduleFilter) ([]*ScheduleRow, int64, error) {
	rows := make([]*ScheduleRow, 0, 64)

	// 类型筛选在拉取前做：少拉不需要的源。
	if f.Type == "" || f.Type == ScheduleSourceCruise {
		cruises, err := s.cruiseRows(ctx)
		if err != nil {
			return nil, 0, err
		}
		rows = append(rows, cruises...)
	}
	if f.Type == "" || f.Type == ScheduleSourceCycle {
		cycleRows, err := s.cycleRows(ctx)
		if err != nil {
			return nil, 0, err
		}
		rows = append(rows, cycleRows...)
	}
	if f.Type == "" || f.Type == ScheduleSourceCollection {
		collectionRows, err := s.collectionRows(ctx)
		if err != nil {
			return nil, 0, err
		}
		rows = append(rows, collectionRows...)
	}

	rows = filterScheduleRows(rows, f.Status)
	sortScheduleRows(rows)

	total := int64(len(rows))
	page, pageSize := normalizeSchedulePage(f.Page, f.PageSize)
	start := (page - 1) * pageSize
	if start >= len(rows) {
		return []*ScheduleRow{}, total, nil
	}
	end := start + pageSize
	if end > len(rows) {
		end = len(rows)
	}
	return rows[start:end], total, nil
}

// cruiseRows 巡航任务 → 统一行。
// 字段映射：id=cruise_tasks.id(hex)｜name=name｜kind=巡航类型（列未落库，空按
// normalizeCruiseKind 语义归为 scan）｜target_desc=固定目标或项目派生｜
// schedule_desc=cron 表达式＋中文描述｜status=enabled/disabled/running｜
// next_run=next_run_at｜last_run=last_run_at｜last_task_id=last_task_id。
func (s *ScheduleService) cruiseRows(ctx context.Context) ([]*ScheduleRow, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	cruises, err := r.Cruises().ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取巡航任务失败: %w", err)
	}

	rows := make([]*ScheduleRow, 0, len(cruises))
	for _, c := range cruises {
		// 常见表达式给中文描述（GetCronDescription 对陌生表达式原样返回，
		// 此时只显示表达式本身，避免「0 */3 * * * · 0 */3 * * *」式的重复）。
		schedule := c.CronExpr
		if desc := models.GetCronDescription(c.CronExpr); desc != c.CronExpr {
			schedule = c.CronExpr + " · " + desc
		}
		row := &ScheduleRow{
			ID:           c.ID.Hex(),
			Source:       ScheduleSourceCruise,
			Name:         c.Name,
			Kind:         normalizeCruiseKind(c.Kind),
			TargetDesc:   cruiseTargetDesc(c),
			ScheduleDesc: schedule,
			Status:       string(c.Status),
			NextRun:      scheduleTime(c.NextRunAt),
			LastRun:      scheduleTime(c.LastRunAt),
			LastTaskID:   c.LastTaskID,
			ProjectID:    c.ProjectID,
			// 异常＝最近执行失败：last_status ∈ failed / timeout。
			lastFailed: c.LastStatus == "failed" || c.LastStatus == "timeout",
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// cycleRows 巡检计划 → 统一行。
// 字段映射：id=monitoring_plans.id(十进制)｜name=种子值（治理页同款，计划本身
// 无名字）｜kind=trigger_mode｜target_desc=种子类型：种子值｜schedule_desc=
// 每 N 小时 · 触发方式｜status=enabled/disabled｜next_run=next_run_at｜
// last_run=last_run_at｜last_task_id=最近批次 runs.id（无批次为空）。
func (s *ScheduleService) cycleRows(ctx context.Context) ([]*ScheduleRow, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	plans, err := r.Seeds().ListPlans(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("读取巡检计划失败: %w", err)
	}
	latestRuns, err := r.Runs().LatestRunsByPlan(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取巡检批次失败: %w", err)
	}

	rows := make([]*ScheduleRow, 0, len(plans))
	for _, p := range plans {
		row := &ScheduleRow{
			ID:     strconv.FormatInt(p.ID, 10),
			Source: ScheduleSourceCycle,
			Name:   p.SeedValue,
			Kind:   p.TriggerMode,
			TargetDesc: fmt.Sprintf("%s：%s", cycleSeedKindLabel(p.SeedKind),
				p.SeedValue),
			ScheduleDesc: fmt.Sprintf("每 %d 小时 · %s", p.IntervalHours,
				cycleTriggerLabel(p.TriggerMode)),
			NextRun:    p.NextRunAt,
			LastRun:    p.LastRunAt,
			LastTaskID: cycleLastRunID(latestRuns[p.ID]),
			ProjectID:  p.ProjectID,
			// 异常＝最近批次 failed。
			lastFailed: latestRuns[p.ID] != nil && latestRuns[p.ID].Status == "failed",
		}
		if p.Enabled {
			row.Status = scheduleStatusEnabled
		} else {
			row.Status = scheduleStatusDisabled
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// collectionRows 采集计划 → 统一行。
// 字段映射：id=collection_plans.id(hex)｜name=计划 ID 前缀（计划本身无名字，
// 挂任务名展示见任务详情页）｜kind=mode(auto/full/staged)｜target_desc=建计划
// 的种子或当前阶段｜schedule_desc 空（一次性编排，无定时概念）｜status=
// pending/running/completed/failed/cancelled｜next_run 恒空｜last_run=
// updated_at（阶段推进即刷新，是计划的「最近活动时间」）｜last_task_id=
// 父任务 ID（stage='plan'，供「查看」跳任务详情）。
func (s *ScheduleService) collectionRows(ctx context.Context) ([]*ScheduleRow, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	store := repo.NewCollectionRepo()
	if store == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	plans, err := store.ListAllPlans(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取采集计划失败: %w", err)
	}

	planIDs := make([]string, 0, len(plans))
	for _, p := range plans {
		planIDs = append(planIDs, p.ID)
	}
	taskIDs, err := store.PlanTaskIDs(ctx, planIDs)
	if err != nil {
		return nil, fmt.Errorf("读取采集计划父任务失败: %w", err)
	}

	rows := make([]*ScheduleRow, 0, len(plans))
	for _, p := range plans {
		rows = append(rows, &ScheduleRow{
			ID:           p.ID,
			Source:       ScheduleSourceCollection,
			Name:         collectionPlanName(p.ID),
			Kind:         p.Mode,
			TargetDesc:   collectionTargetDesc(p),
			ScheduleDesc: "",
			Status:       p.Status,
			NextRun:      nil,
			LastRun:      scheduleTime(p.UpdatedAt),
			LastTaskID:   taskIDs[p.ID],
			ProjectID:    p.ProjectID,
			lastFailed:   p.Status == scheduleStatusFailed,
		})
	}
	return rows, nil
}

// filterScheduleRows 按统一状态筛选。芯片口径见 ScheduleFilter.Status 注释。
func filterScheduleRows(rows []*ScheduleRow, status string) []*ScheduleRow {
	if strings.TrimSpace(status) == "" {
		return rows
	}
	out := make([]*ScheduleRow, 0, len(rows))
	for _, row := range rows {
		if scheduleStatusMatch(row, status) {
			out = append(out, row)
		}
	}
	return out
}

// scheduleStatusMatch 统一状态是否落在筛选值口径内：
//   - enabled（启用）＝会继续调度的活跃态：巡航 enabled/running、巡检计划
//     enabled、采集计划 running（一次性编排无启停概念，进行中即活跃）；
//   - disabled（停用）＝巡航 disabled、巡检计划 disabled；采集计划不落此口径；
//   - failed（异常）＝最近执行失败（lastFailed），与当前是否启用无关；
//   - 其余取统一状态精确匹配（running / completed / pending / cancelled）。
func scheduleStatusMatch(row *ScheduleRow, want string) bool {
	switch want {
	case scheduleStatusEnabled:
		switch row.Source {
		case ScheduleSourceCollection:
			return row.Status == scheduleStatusRunning
		default:
			return row.Status == scheduleStatusEnabled || row.Status == scheduleStatusRunning
		}
	case scheduleStatusDisabled:
		return row.Status == scheduleStatusDisabled
	case scheduleStatusFailed:
		return row.lastFailed
	default:
		return row.Status == want
	}
}

// sortScheduleRows 最近执行倒序；都没跑过的按 source 固定序（cruise → cycle →
// collection）稳定排列，保证翻页不抖动。
func sortScheduleRows(rows []*ScheduleRow) {
	sourceOrder := map[string]int{
		ScheduleSourceCruise:     0,
		ScheduleSourceCycle:      1,
		ScheduleSourceCollection: 2,
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		at, bt := a.lastRunOrZero(), b.lastRunOrZero()
		if !at.Equal(bt) {
			// 未跑过（零值）排最后；其余按时间倒序。
			if at.IsZero() || bt.IsZero() {
				return bt.IsZero() && !at.IsZero()
			}
			return at.After(bt)
		}
		return sourceOrder[a.Source] < sourceOrder[b.Source]
	})
}

// normalizeSchedulePage 全站分页口径：page ≥ 1，page_size 默认 10、上限 100。
func normalizeSchedulePage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func (r *ScheduleRow) lastRunOrZero() time.Time {
	if r.LastRun == nil {
		return time.Time{}
	}
	return *r.LastRun
}

// scheduleTime 零值时间折叠为 nil（JSON 里输出 null，前端显示「—」）。
func scheduleTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// cruiseTargetDesc 巡航目标摘要：项目派生说明来源，固定目标给前几个值与总数。
func cruiseTargetDesc(c *models.CruiseTask) string {
	if c.TargetSource == models.CruiseTargetSourceProject {
		return "资产组整体资产派生"
	}
	if len(c.Targets) == 0 {
		return "未配置固定目标"
	}
	preview := strings.Join(c.Targets, "、")
	if len(c.Targets) > 3 {
		preview = strings.Join(c.Targets[:3], "、") + " 等"
	}
	return fmt.Sprintf("%s × %d 个目标", preview, len(c.Targets))
}

// cycleSeedKindLabel 种子类型中文（与前端 seedKindLabel 同表）。
func cycleSeedKindLabel(kind string) string {
	switch kind {
	case "domain":
		return "域名"
	case "cidr":
		return "网段"
	case "cert":
		return "证书组织"
	case "company":
		return "公司(ICP)"
	case "repo":
		return "代码仓库"
	case "app":
		return "应用"
	case "dict":
		return "字典"
	default:
		if kind == "" {
			return "种子"
		}
		return kind
	}
}

// cycleTriggerLabel 触发方式中文（与前端 planTriggerModeLabel 同表）。
func cycleTriggerLabel(mode string) string {
	switch mode {
	case "interval":
		return "固定周期"
	case "on_change":
		return "资产变化"
	case "both":
		return "周期 + 变化"
	default:
		if mode == "" {
			return "固定周期"
		}
		return mode
	}
}

// cycleLastRunID 最近批次 ID 的十进制字符串；无批次为空串。
func cycleLastRunID(run *repo.Run) string {
	if run == nil {
		return ""
	}
	return strconv.FormatInt(run.ID, 10)
}

// collectionPlanName 采集计划名：计划行本身没有名字，用编号前缀做可读标识；
// 任务名与阶段时间线在任务详情页（last_task_id 即跳转入口）。
func collectionPlanName(planID string) string {
	if len(planID) > 8 {
		planID = planID[:8]
	}
	return "采集计划 " + planID
}

// collectionTargetDesc 采集目标摘要：建计划的种子优先，缺省退到当前阶段。
func collectionTargetDesc(p *repo.CollectionPlan) string {
	if p.Seed != "" {
		return p.Seed
	}
	if p.CurrentStage != "" {
		return "当前阶段：" + collectionStageLabel(p.CurrentStage)
	}
	return "未记录目标"
}

// collectionStageLabel 阶段名中文（S1–S5，见 collection_plan_service.go 的阶段表）。
func collectionStageLabel(stage string) string {
	switch stage {
	case CollectionStagePlan:
		return "编排"
	case CollectionStageDomains:
		return "S1 子域枚举"
	case CollectionStageProbe:
		return "S2 探活"
	case CollectionStageCrawl:
		return "S3a 爬虫"
	case CollectionStagePorts:
		return "S3b 端口"
	case CollectionStageEnrich:
		return "S4 刻画"
	default:
		return stage
	}
}
