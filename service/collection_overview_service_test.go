package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// 聚合接口 service 层单测：仓储用假实现替换，不连库（AGENTS §6.4）。
// 重点盯三件事——四阶段固定顺序与四态判定、任一数据源失败即整体失败（不能显示成 0）、
// 巡航摘要不带目标。

// fakeOverviewStore 是 CollectionOverviewStore 的假实现：每个方法各回各的字段，
// err 字段非 nil 时一律返回该错误，用来模拟「某个数据源读失败」。
type fakeOverviewStore struct {
	exists     bool
	counts     *repo.CollectionOverviewCounts
	ent        *repo.EnterpriseStageStats
	icp        *repo.ICPStageStats
	disc       *repo.DiscoveryStageStats
	task       *repo.TaskStageStats
	tasks      []*repo.CollectionTaskRow
	cruises    []*models.CruiseTask
	ports      []*repo.ProjectPortRow
	portsTotal int64
	err        error
	errStep    string // 只在某一步失败：counts / enterprise / icp / discovery / task / tasks / cruises / ports

	gotProject   int64
	gotTaskLimit int
	gotPortArgs  []any
}

func (f *fakeOverviewStore) fail(step string) error {
	if f.err != nil && (f.errStep == "" || f.errStep == step) {
		return f.err
	}
	return nil
}

func (f *fakeOverviewStore) ProjectExists(ctx context.Context, projectID int64) (bool, error) {
	f.gotProject = projectID
	return f.exists, nil
}

func (f *fakeOverviewStore) GetCollectionOverviewCounts(ctx context.Context, projectID int64) (*repo.CollectionOverviewCounts, error) {
	if err := f.fail("counts"); err != nil {
		return nil, err
	}
	return f.counts, nil
}

func (f *fakeOverviewStore) GetEnterpriseStageStats(ctx context.Context, projectID int64) (*repo.EnterpriseStageStats, error) {
	if err := f.fail("enterprise"); err != nil {
		return nil, err
	}
	return f.ent, nil
}

func (f *fakeOverviewStore) GetICPStageStats(ctx context.Context, projectID int64) (*repo.ICPStageStats, error) {
	if err := f.fail("icp"); err != nil {
		return nil, err
	}
	return f.icp, nil
}

func (f *fakeOverviewStore) GetDiscoveryStageStats(ctx context.Context, projectID int64) (*repo.DiscoveryStageStats, error) {
	if err := f.fail("discovery"); err != nil {
		return nil, err
	}
	return f.disc, nil
}

func (f *fakeOverviewStore) GetTaskStageStats(ctx context.Context, projectID int64) (*repo.TaskStageStats, error) {
	if err := f.fail("task"); err != nil {
		return nil, err
	}
	return f.task, nil
}

func (f *fakeOverviewStore) ListRecentTasks(ctx context.Context, projectID int64, limit int) ([]*repo.CollectionTaskRow, error) {
	if err := f.fail("tasks"); err != nil {
		return nil, err
	}
	f.gotTaskLimit = limit
	return f.tasks, nil
}

func (f *fakeOverviewStore) ListCruisesByProject(ctx context.Context, projectID int64) ([]*models.CruiseTask, error) {
	if err := f.fail("cruises"); err != nil {
		return nil, err
	}
	return f.cruises, nil
}

func (f *fakeOverviewStore) ListProjectPorts(ctx context.Context, projectID int64, portPrefix string, page, pageSize int) ([]*repo.ProjectPortRow, int64, error) {
	if err := f.fail("ports"); err != nil {
		return nil, 0, err
	}
	f.gotPortArgs = []any{portPrefix, page, pageSize}
	return f.ports, f.portsTotal, nil
}

func healthyStore() *fakeOverviewStore {
	return &fakeOverviewStore{
		exists: true,
		counts: &repo.CollectionOverviewCounts{Sites: 120, Domains: 45, Endpoints: 300, Vulns: 7, Pending: 3},
		ent:    &repo.EnterpriseStageStats{Running: 1, Done: 2, Entities: 32},
		icp:    &repo.ICPStageStats{Running: 0, Done: 1, Filings: 18},
		disc:   &repo.DiscoveryStageStats{Runs: 4, Candidates: 240},
		task:   &repo.TaskStageStats{Running: 1, Completed: 3, CurrentModule: "子域枚举"},
	}
}

func stageByKey(t *testing.T, out *CollectionOverview, key string) CollectionStage {
	t.Helper()
	for _, s := range out.Stages {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("响应里没有阶段 %s", key)
	return CollectionStage{}
}

func TestCollectionOverviewBuildAssemblesFourStagesInOrder(t *testing.T) {
	st := healthyStore()
	st.tasks = []*repo.CollectionTaskRow{{ID: "a", Name: "t1", Status: "running", Progress: 45}}
	st.cruises = []*models.CruiseTask{{
		ID:           oid.MustObjectIDFromHex("670000000000000000000001"),
		ProjectID:    12,
		Name:         "每日资产巡航",
		Status:       models.CruiseStatusEnabled,
		CronExpr:     "0 2 * * *",
		TargetSource: models.CruiseTargetSourceProject,
		Targets:      []string{"secret.internal"},
		LastRunAt:    time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC),
	}}

	out, err := NewCollectionOverviewServiceWithStore(st).Build(context.Background(), 12)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if st.gotProject != 12 {
		t.Errorf("仓储收到的 project_id = %d，want 12", st.gotProject)
	}
	if st.gotTaskLimit != recentTaskLimit {
		t.Errorf("最近任务 limit = %d，want %d", st.gotTaskLimit, recentTaskLimit)
	}
	if out.ProjectID != 12 || *out.Counts != *st.counts {
		t.Errorf("头部计数没有原样透出：got %+v", out)
	}

	wantOrder := []struct{ key, label string }{
		{CollectionStageEnterprise, "企业征信"},
		{CollectionStageICP, "备案"},
		{CollectionStageEngine, "测绘引擎"},
		{CollectionStageDomain, "子域"},
	}
	if len(out.Stages) != len(wantOrder) {
		t.Fatalf("阶段数 = %d，want %d", len(out.Stages), len(wantOrder))
	}
	for i, w := range wantOrder {
		if out.Stages[i].Key != w.key || out.Stages[i].Label != w.label {
			t.Errorf("Stages[%d] = %s/%s，want %s/%s", i, out.Stages[i].Key, out.Stages[i].Label, w.key, w.label)
		}
	}
	if !out.Running {
		t.Errorf("企业采集与信息收集任务都在跑，Running 应为 true")
	}

	// 各阶段「已发现」口径：实体数 / 备案数 / 候选数 / 站点去重 host 数
	if got := stageByKey(t, out, CollectionStageEnterprise); got.Status != CollectionStageRunning || got.Found != 32 || got.RunningJobs != 1 {
		t.Errorf("企业征信阶段 = %+v", got)
	}
	if got := stageByKey(t, out, CollectionStageICP); got.Status != CollectionStageDone || got.Found != 18 {
		t.Errorf("备案阶段 = %+v", got)
	}
	if got := stageByKey(t, out, CollectionStageEngine); got.Status != CollectionStageDone || got.Found != 240 {
		t.Errorf("测绘引擎阶段 = %+v", got)
	}
	// 子域阶段进行中时 detail 带当前模块；「已发现」＝站点去重 host 数，与头部「子域名」同口径
	if got := stageByKey(t, out, CollectionStageDomain); got.Status != CollectionStageRunning || got.Found != 45 || got.Detail != "子域枚举" || got.RunningJobs != 1 {
		t.Errorf("子域阶段 = %+v", got)
	}

	if len(out.Tasks) != 1 || out.Tasks[0].Name != "t1" {
		t.Errorf("最近任务没有透出：%+v", out.Tasks)
	}
	if len(out.Cruises) != 1 {
		t.Fatalf("巡航摘要条数 = %d，want 1", len(out.Cruises))
	}
	c := out.Cruises[0]
	if c.ID != "670000000000000000000001" || c.Name != "每日资产巡航" || c.ScheduleLabel != "每天 02:00" {
		t.Errorf("巡航摘要 = %+v", c)
	}
	if c.TargetSource != models.CruiseTargetSourceProject || c.LastRunAt.IsZero() {
		t.Errorf("巡航摘要缺目标来源或最近执行时间：%+v", c)
	}
	// 摘要只给节奏与状态：没有 targets / config / digital 字段，编辑前前端走 GET /cruises/:id 取全量
	if c.LastTaskID != "" || c.LastStatus != "" {
		t.Errorf("巡航摘要多带了执行字段：%+v", c)
	}
}

func TestCollectionOverviewIdleProjectIsNotRunning(t *testing.T) {
	st := &fakeOverviewStore{
		exists: true,
		counts: &repo.CollectionOverviewCounts{},
		ent:    &repo.EnterpriseStageStats{},
		icp:    &repo.ICPStageStats{},
		disc:   &repo.DiscoveryStageStats{},
		task:   &repo.TaskStageStats{},
	}
	out, err := NewCollectionOverviewServiceWithStore(st).Build(context.Background(), 3)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if out.Running {
		t.Errorf("什么都没跑过，Running 应为 false")
	}
	for _, s := range out.Stages {
		if s.Status != CollectionStageIdle {
			t.Errorf("阶段 %s 状态 = %s，want idle", s.Key, s.Status)
		}
		if s.Found != 0 || s.Detail != "" || s.UpdatedAt != nil {
			t.Errorf("idle 阶段不该带计数 / 详情 / 时间：%+v", s)
		}
	}
	// 空列表回 [] 而不是 null，前端 map 才不会炸
	if out.Tasks == nil || out.Cruises == nil {
		t.Errorf("Tasks / Cruises 应为非 nil 空切片：%v %v", out.Tasks, out.Cruises)
	}
}

func TestCollectionOverviewBuildNotFoundAndBadID(t *testing.T) {
	st := healthyStore()
	st.exists = false
	if _, err := NewCollectionOverviewServiceWithStore(st).Build(context.Background(), 99); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("资产组不存在应回 repo.ErrNotFound，got %v", err)
	}
	if _, err := NewCollectionOverviewServiceWithStore(healthyStore()).Build(context.Background(), 0); !errors.Is(err, ErrProjectInput) {
		t.Errorf("非法 ID 应回 ErrProjectInput，got %v", err)
	}
	if _, _, err := NewCollectionOverviewServiceWithStore(healthyStore()).Ports(context.Background(), -1, "", 1, 20); !errors.Is(err, ErrProjectInput) {
		t.Errorf("Ports 非法 ID 应回 ErrProjectInput，got %v", err)
	}
}

// 任一数据源读失败即整体失败：头部宁可显示「—」让用户重试，也不能因为某个子查询挂了
// 把数字显示成 0（UI-DESIGN §5.5）。
func TestCollectionOverviewBuildFailsWhenAnySourceFails(t *testing.T) {
	for _, step := range []string{"counts", "enterprise", "icp", "discovery", "task", "tasks", "cruises"} {
		st := healthyStore()
		st.err = errors.New("连接被重置")
		st.errStep = step
		out, err := NewCollectionOverviewServiceWithStore(st).Build(context.Background(), 12)
		if err == nil {
			t.Errorf("%s 读失败时 Build 应回错，got %+v", step, out)
			continue
		}
		if out != nil {
			t.Errorf("%s 读失败时不该回半截响应：%+v", step, out)
		}
	}
}

// 最近一次失败优先于历史成功：用户要看的是「现在有没有问题」，不是「历史上成功过」。
func TestCollectionOverviewStageStatusPriority(t *testing.T) {
	cases := []struct {
		name       string
		running    int64
		lastStatus string
		done       int64
		want       string
	}{
		{"进行中压过一切", 1, "error", 0, CollectionStageRunning},
		{"最近一条是 running", 0, "running", 0, CollectionStageRunning},
		{"最近一条是 queued", 0, "queued", 0, CollectionStageRunning},
		{"最近失败压过历史成功", 0, "error", 5, CollectionStageError},
		{"有成功记录", 0, "", 3, CollectionStageDone},
		{"最近一条已完成", 0, "done", 0, CollectionStageDone},
		{"最近一条被取消也算跑过", 0, "canceled", 0, CollectionStageDone},
		{"从未跑过", 0, "", 0, CollectionStageIdle},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := stageStatus(c.running, c.lastStatus, c.done); got != c.want {
				t.Errorf("stageStatus(%d, %q, %d) = %s, want %s", c.running, c.lastStatus, c.done, got, c.want)
			}
		})
	}
}

func TestCollectionOverviewStageDetails(t *testing.T) {
	// 失败原因只在 error 态带出；进行中 / 已完成不带历史错误
	e := enterpriseStage(&repo.EnterpriseStageStats{Running: 0, LastStatus: "error", LastError: "会话过期"})
	if e.Status != CollectionStageError || e.Detail != "会话过期" {
		t.Errorf("企业征信 error 态应带失败原因：%+v", e)
	}
	e = enterpriseStage(&repo.EnterpriseStageStats{Running: 2, LastStatus: "error", LastError: "旧错误"})
	if e.Status != CollectionStageRunning || e.Detail != "" || e.RunningJobs != 2 {
		t.Errorf("企业征信 running 态不该带旧错误：%+v", e)
	}

	// 测绘引擎：发现轮只记完成结果，进行中只能看收集队列；队列活跃时 detail 给作业数
	d := engineStage(&repo.DiscoveryStageStats{Runs: 3, ActiveCollect: 2})
	if d.Status != CollectionStageRunning || d.Detail != "收集队列 2 个作业" || d.RunningJobs != 2 {
		t.Errorf("测绘引擎 running 态：%+v", d)
	}
	// 最近一轮带错误 → error 态并带原因（runs=0 时没有「最近一轮」，不能凭 error 文本判失败）
	d = engineStage(&repo.DiscoveryStageStats{Runs: 1, LastError: "测绘引擎查询失败"})
	if d.Status != CollectionStageError || d.Detail != "测绘引擎查询失败" {
		t.Errorf("测绘引擎 error 态：%+v", d)
	}
	d = engineStage(&repo.DiscoveryStageStats{Runs: 0, LastError: "残留错误"})
	if d.Status != CollectionStageIdle {
		t.Errorf("没跑过发现轮应为 idle，哪怕带着残留错误文本：%+v", d)
	}

	// 子域：排队中的任务也算进行中
	s := domainStage(&repo.TaskStageStats{Pending: 2, Running: 1}, 45)
	if s.Status != CollectionStageRunning || s.RunningJobs != 3 || s.Found != 45 || s.Detail != "" {
		t.Errorf("子域阶段含排队任务：%+v", s)
	}
	s = domainStage(&repo.TaskStageStats{LastStatus: "failed", LastError: "节点离线", Completed: 2}, 9)
	if s.Status != CollectionStageError || s.Detail != "节点离线" {
		t.Errorf("子域 error 态应带最近一次失败原因：%+v", s)
	}
	// tasks 表的取消态拼作 cancelled：既不算进行中也不算成功记录——只有一条任务且被取消时是 idle，
	// 有已完成任务才算 done（否则会亮绿点让人以为这一轮跑成了）
	s = domainStage(&repo.TaskStageStats{LastStatus: "cancelled", Completed: 0}, 9)
	if s.Status != CollectionStageIdle {
		t.Errorf("最近一条任务被取消且无成功记录应为 idle，got %s", s.Status)
	}
	s = domainStage(&repo.TaskStageStats{LastStatus: "cancelled", Completed: 2}, 9)
	if s.Status != CollectionStageDone {
		t.Errorf("最近一条被取消但有历史成功记录应为 done，got %s", s.Status)
	}
	if got := normalizeTaskStageStatus("running"); got != "running" {
		t.Errorf("running 应原样返回，got %q", got)
	}
	if got := normalizeTaskStageStatus("paused"); got != "" {
		t.Errorf("paused 应折成空串，got %q", got)
	}
}

func TestCollectionOverviewCruiseSummaryOmitsTargets(t *testing.T) {
	if (CruiseSummary(nil)) != (CollectionCruiseSummary{}) {
		t.Errorf("nil 巡航应回零值摘要")
	}
	c := &models.CruiseTask{
		ID:           oid.MustObjectIDFromHex("670000000000000000000002"),
		Name:         "每周巡检",
		Status:       models.CruiseStatusDisabled,
		CronExpr:     "0 8 * * 1",
		Kind:         "",
		TaskType:     models.TaskTypeVulnScan,
		TargetSource: models.CruiseTargetSourceStatic,
		Targets:      []string{"10.0.0.0/8"},
		Config:       models.TaskConfig{ScanTypes: []string{"subdomain"}},
		LastTaskID:   "t-1",
		LastStatus:   "success",
	}
	s := CruiseSummary(c)
	if s.ScheduleLabel != "每周一 08:00" {
		t.Errorf("schedule_label = %q，want 每周一 08:00", s.ScheduleLabel)
	}
	// 存量巡航 kind 为空 → 归一成 scan
	if s.Kind != models.CruiseKindScan {
		t.Errorf("空 kind 应归一成 scan，got %q", s.Kind)
	}
	if s.TaskType != string(models.TaskTypeVulnScan) || s.TargetSource != models.CruiseTargetSourceStatic {
		t.Errorf("类型 / 目标来源没有透出：%+v", s)
	}
	if s.LastRunAt != nil || s.NextRunAt != nil {
		t.Errorf("没跑过不该带时间：%+v", s)
	}
	if s.LastTaskID != "t-1" || s.LastStatus != "success" {
		t.Errorf("最近执行字段没有透出：%+v", s)
	}
}

func TestCronScheduleLabel(t *testing.T) {
	cases := map[string]string{
		"0 2 * * *":    "每天 02:00",
		"30 8 * * *":   "每天 08:30",
		"0 8 * * 1":    "每周一 08:00",
		"0 0 * * 0":    "每周日 00:00",
		"0 0 * * 7":    "每周日 00:00",
		"0 0 * * SUN":  "每周日 00:00",
		"0 0 1 * *":    "每月 1 日 00:00",
		"0 * * * *":    "每小时",
		"0 */6 * * *":  "每 6 小时",
		"0 */1 * * *":  "每小时",
		"*/15 * * * *": "每 15 分钟",
		"  0 2 * * * ": "每天 02:00",
		// 认不出的形态原样返回——翻译错了比不翻译更糟
		"0 2,14 * * *":    "0 2,14 * * *",
		"0 2 1,15 * *":    "0 2 1,15 * *",
		"0 2 * * 1-5":     "0 2 * * 1-5",
		"0 2 * * MON,FRI": "0 2 * * MON,FRI",
		"@daily":          "@daily",
		"":                "",
	}
	for expr, want := range cases {
		if got := CronScheduleLabel(expr); got != want {
			t.Errorf("CronScheduleLabel(%q) = %q, want %q", expr, got, want)
		}
	}
}

func TestNormalizePortPrefix(t *testing.T) {
	cases := map[string]string{
		"":         "",
		"443":      "443",
		"80":       "80",
		"8x0":      "80",
		"1 OR 1=1": "111",
		"65535":    "65535",
		"655360":   "65536", // 最多 5 位，防御性截断
		"%_":       "",
	}
	for in, want := range cases {
		if got := NormalizePortPrefix(in); got != want {
			t.Errorf("NormalizePortPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCollectionOverviewPortsDelegatesToStore(t *testing.T) {
	st := healthyStore()
	st.ports = []*repo.ProjectPortRow{{Port: 443, Scheme: "https", Hosts: 120, Sites: 130}}
	st.portsTotal = 3
	rows, total, err := NewCollectionOverviewServiceWithStore(st).Ports(context.Background(), 12, "4x4", 2, 50)
	if err != nil {
		t.Fatalf("Ports: %v", err)
	}
	if total != 3 || len(rows) != 1 || rows[0].Port != 443 {
		t.Errorf("Ports 结果 = %+v / %d", rows, total)
	}
	// 前缀经清洗后才进仓储：LIKE 模式里不会出现通配符
	if len(st.gotPortArgs) != 3 || st.gotPortArgs[0] != "44" || st.gotPortArgs[1] != 2 || st.gotPortArgs[2] != 50 {
		t.Errorf("仓储收到参数 = %v，want [44 2 50]", st.gotPortArgs)
	}
}

func TestCollectionOverviewUninitializedStore(t *testing.T) {
	svc := &CollectionOverviewService{storeFn: func() CollectionOverviewStore { return nil }}
	if _, err := svc.Build(context.Background(), 1); err == nil {
		t.Errorf("数据层未初始化时 Build 应回错")
	}
	if _, _, err := svc.Ports(context.Background(), 1, "", 1, 20); err == nil {
		t.Errorf("数据层未初始化时 Ports 应回错")
	}
}
