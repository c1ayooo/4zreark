package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/scope"
	"github.com/c1ayooo/4zreark/service/pipeline"

	"github.com/c1ayooo/4zreark/oid"
)

// TaskService 负责任务的增删改查、状态流转与入队。
// 数据全部走 repo，本文件不出现任何 SQL 或驱动调用。
type TaskService struct{}

// taskCancelNotifier 由 main 注入 NodeHub.CancelTask；worker 不在本进程时自然 no-op。
// 放在包级别是为了让 TaskService（暂停/取消）和 StaleTaskReaper 都能通知远端节点。
var taskCancelNotifier func(taskID string)

func SetTaskCancelNotifier(fn func(taskID string)) {
	taskCancelNotifier = fn
}

// NotifyTaskCancel 通知正在执行该任务的 worker 取消扫描 context。
func NotifyTaskCancel(taskID string) {
	if taskCancelNotifier != nil {
		taskCancelNotifier(taskID)
	}
}

func NewTaskService() *TaskService {
	return &TaskService{}
}

func (s *TaskService) stores() (repo.TaskRepo, repo.JobRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, nil, errors.New("数据层未初始化")
	}
	return r.Tasks(), r.Jobs(), nil
}

// jobPayload 是扫描作业的载荷：worker 靠它知道该跑哪种流水线。
func jobPayload(taskType models.TaskType) map[string]any {
	return map[string]any{"type": string(taskType)}
}

// validateScanTargets 拦下「绝无可能被扫描」的目标（公司名、备注文本等）：
// 这类目标此前会静默走完流水线并零产出，用户还以为扫过了。形状校验与
// 流水线侧的 IsPlausibleDomainTarget 同源，这里是创建时的第一道闸。
func validateScanTargets(targets []string) error {
	if len(targets) == 0 {
		return errors.New("至少需要一个扫描目标")
	}
	bad := make([]string, 0, 2)
	for _, t := range targets {
		if !pipeline.IsPlausibleDomainTarget(t) {
			bad = append(bad, t)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("目标不是有效的域名/IP/网段/URL：%s（公司类型目标请添加到资产组种子走企业采集）",
			strings.Join(bad, "、"))
	}
	return nil
}

// deniedTargets 返回命中全局禁扫黑名单（scanner.deny_*）的目标。
// 黑名单与项目种子授权边界独立生效：命中即拒绝；CIDR 目标与禁扫网段
// 存在交集（含部分重叠）也拒绝——端口扫描把整个网段交给 gogo，扫描期
// 无法逐主机剔除，部分重叠放行就意味着会向禁扫网段发包。
// DeniedTargets 返回命中全局禁扫黑名单的目标，供手动扫描入口复用。
func DeniedTargets(targets []string) []string { return deniedTargets(targets) }

func deniedTargets(targets []string) []string {
	deny := scope.ParseDenyList(
		config.GetConfig().Scanner.DenyDomainSuffixes,
		config.GetConfig().Scanner.DenyCIDRs,
	)
	bad := make([]string, 0, 2)
	for _, t := range targets {
		if deny.DeniesHost(t) {
			bad = append(bad, t)
			continue
		}
		if strings.Contains(t, "/") {
			if prefix, err := netip.ParsePrefix(t); err == nil && deny.OverlapsPrefix(prefix) {
				bad = append(bad, t)
			}
		}
	}
	return bad
}

// stampEngineKeys 把测绘引擎 key 盖章进任务配置（fofa/hunter/quake/zoomeye/shodan
// 五个 spacemap 引擎 + securitytrails 被动子域源）。worker 不连数据库，
// engineSourcesForTask 在 worker 上只能拿到任务级 key，不盖章的话引擎枚举
// 会静默退化成只认全局配置。任务级显式值优先：用户在任务里单独填的 key
// 不被 sources 表/全局配置覆盖；本地 master 执行时重复解析一次无副作用。

// engineKeysForStamp 与 seed_expand 的 companyEngineKeys 同风格：包级变量
// 便于单测替换解析结果（无库测试不用起 PG）。
var engineKeysForStamp = func(ctx context.Context) map[string]string {
	return NewSourceService().EngineKeys(ctx)
}

// StampEngineKeysForDelivery 节点网关下发任务前现场盖章测绘引擎 key：
// worker 不连库，key 必须随任务下发；但盖章发生在响应序列化时而不是建任务时，
// 平台解析出的 key 就不会明文落进 tasks.config（凭据不落盘，硬规则 6）。
func StampEngineKeysForDelivery(ctx context.Context, cfg *models.TaskConfig) {
	stampEngineKeys(ctx, cfg)
}

func stampEngineKeys(ctx context.Context, cfg *models.TaskConfig) {
	resolved := engineKeysForStamp(ctx)
	fields := map[string]*string{
		"fofa":           &cfg.FofaKey,
		"hunter":         &cfg.HunterKey,
		"quake":          &cfg.QuakeKey,
		"zoomeye":        &cfg.ZoomeyeKey,
		"shodan":         &cfg.ShodanKey,
		"securitytrails": &cfg.SecurityTrailsKey,
	}
	for provider, field := range fields {
		if strings.TrimSpace(*field) != "" {
			continue
		}
		if v := strings.TrimSpace(resolved[provider]); v != "" {
			*field = v
		}
	}
}

// CreateTask creates a new task.
//
// 归属规则：一个任务必须属于且只属于一个项目；项目可以有多个任务。
// project_id 是扫描结果自动并入资产域（sites/raw_records）的依据，不能为空。
func (s *TaskService) CreateTask(task *models.Task) error {
	if err := validateTaskModules(task); err != nil {
		return err
	}
	// collection 父任务会同步做企业自动补域（最长 enterpriseAutoBudget），10 秒的
	// dbCtx 撑不到补域结束——ctx 过期后补域返回，后续 DB 操作全部报 deadline，
	// 任务创建必然失败（只要配了企业会话就会踩）。这类任务放宽预算。
	budget := dbTimeout
	if task.Type == models.TaskTypeCollection && strings.TrimSpace(task.Stage) == "" {
		budget = enterpriseAutoBudget + 2*dbTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	// 任务出口（c 代理型节点）：带 egress_id 时出口节点必须存在且是 socks5——
	// 三个外挂工具经它出网，gogo 只收 socks5 代理。控制面创建路径都过这里。
	if task.EgressID > 0 {
		if _, err := NewProxyPoolService().ValidateTaskEgress(ctx, task.EgressID); err != nil {
			return err
		}
	}

	tasks, jobs, err := s.stores()
	if err != nil {
		return err
	}

	if task.ProjectID <= 0 {
		return errors.New("必须选择归属资产组（project_id）")
	}
	projectName := ""
	if r := repo.Default(); r != nil {
		project, err := repo.NewAssetRepo().GetProject(ctx, task.ProjectID)
		if err != nil {
			return errors.New("归属资产组不存在")
		}
		projectName = project.Name
	}

	// 创建 collection 任务前自动查企业数据源：企业实体名优先，没有实体用项目名。
	// 同步执行，查到的关联域名直接并入本次 targets；失败只记日志，不阻断任务。
	autoAdded := 0
	autoWarnings := []string{}
	if task.Type == models.TaskTypeCollection && strings.TrimSpace(task.Stage) == "" {
		before := len(task.Targets)
		enriched, warnings := AutoEnrichCollectionTargets(ctx, task.ProjectID, projectName, task.Targets)
		task.Targets = enriched
		autoAdded = len(enriched) - before
		autoWarnings = warnings
		if autoAdded > 0 {
			log.Printf("[EnterpriseAuto] 自动补充 %d 个企业关联域名（原 %d 个目标）", autoAdded, before)
		}
		for _, w := range warnings {
			log.Printf("[EnterpriseAuto] %s", w)
		}
	}

	if err := validateScanTargets(task.Targets); err != nil {
		return err
	}
	// 全局禁扫黑名单：命中即拒绝，无论目标是否在项目种子的授权范围内。
	if denied := deniedTargets(task.Targets); len(denied) > 0 {
		return fmt.Errorf("目标命中全局禁扫黑名单，拒绝创建任务：%s", strings.Join(denied, "、"))
	}

	// 信息收集父任务：交给计划服务拆成阶段子任务，父任务本身不入 River 队列。
	// 阶段子任务带 Stage，不会再次进入这个分支。放自动扩域之后，按实际目标数判定。
	if task.Type == models.TaskTypeCollection && strings.TrimSpace(task.Stage) == "" &&
		config.GetConfig().Collection.Enabled {
		env := EvaluateCollectionEnv(len(task.Targets), task.Config.CollectionMode)
		if env.Stage {
			log.Printf("[Collection] 切分阶段执行: %v", env.Reasons)
			return GetCollectionPlanService().CreatePlan(ctx, task)
		}
		log.Printf("[Collection] 环境正常，走单链流式执行")
	}

	// nuclei 误报黑名单：把平台生效值盖章随任务下发（worker 不读平台设置）。
	task.Config.DenyTemplateIDs = ResolveNucleiDenyTemplateIDs(ctx)

	// 测绘引擎 key 不在这里盖章落库（凭据不落盘）：本地执行路径在 processTask
	// 里经 engineSourcesForTask 现场解析；worker 路径由节点网关下发任务时经
	// StampEngineKeysForDelivery 现场盖章。任务行里只剩用户显式填写的任务级 key。
	// UA 会话种子必须由 master 物化：worker 不持库，只消费随任务下发的内容。
	// 同一项目共享 seed，站点键（host）在请求侧再参与 HMAC，因此不同站仍不同 UA。
	if strings.TrimSpace(task.Config.UASeed) == "" {
		task.Config.UASeed = useragent.DeriveSeed(useragent.Secret(), task.ProjectID)
	}

	// 字典必须在创建时物化：worker 节点不连数据库，只消费随任务下发的词表。
	if _, err := materializeTaskConfigDictionaries(ctx, task); err != nil {
		return errors.New("准备任务字典失败: " + err.Error())
	}

	// 节点选择：显式指定 > 默认节点 > 空（任意在线节点）。
	if task.NodeID = NewNodeSelectionService().ResolveTaskNode(ctx, task.NodeID); task.NodeID != "" {
		node, err := NewNodeService().GetNodeByID(task.NodeID)
		if err != nil {
			return errors.New("指定的扫描节点不存在")
		}
		if err := CheckNodeUsable(node); err != nil {
			return errors.New("指定的扫描节点不可用: " + err.Error())
		}
	}

	// 引擎查询额度收紧：按当日各引擎余额压低单任务查询上限（只收紧不放宽）。
	// 流水线默认每引擎 10 次；余额不足 10 的按余额走，余额耗尽压到 1
	//（0 会被流水线当成「用默认」处理，压不下去，属已知取舍）。
	if budget := GetEngineBudgetService(); budget.CanAccount() {
		engines := task.Config.ThirdPartySources
		if len(engines) == 0 {
			engines = []string{"fofa", "hunter", "quake", "zoomeye", "shodan"}
		}
		cap := 10
		for _, raw := range engines {
			e := strings.ToLower(strings.TrimSpace(raw))
			remaining, tracked := budget.RemainingToday(ctx, e)
			if tracked && remaining >= 0 && remaining < cap {
				cap = remaining
			}
		}
		if cap < 10 {
			if cap < 1 {
				cap = 1
			}
			task.Config.EngineQueryMaxPerEngine = cap
		}
	}

	if task.ID.IsZero() {
		task.ID = oid.NewObjectID()
	}
	task.Status = models.TaskStatusPending
	task.Progress = 0
	now := time.Now()
	task.CreatedAt = now
	task.UpdatedAt = now

	if err := tasks.Create(ctx, task); err != nil {
		return errors.New("创建任务失败: " + err.Error())
	}

	if err := s.enqueueScan(ctx, task, jobs); err != nil {
		// 任务已落库但没有作业，worker 不会执行它；这属于必须让调用方知道的状态
		log.Printf("[TaskService] 任务 %s 入队失败: %v", task.ID.Hex(), err)
		return errors.New("任务创建成功但入队失败: " + err.Error())
	}

	log.Printf("[TaskService] 任务 %s 已创建并入队", task.ID.Hex())
	// 动作日志：任务创建（功能分类 = 任务类型）
	if err := tasks.AddLogCategory(ctx, task.ID.Hex(), string(task.Type), "info",
		fmt.Sprintf("任务已创建：%d 个目标", len(task.Targets)), ""); err != nil {
		log.Printf("[TaskService] 任务日志写入失败: %v", err)
	}
	if autoAdded > 0 || len(autoWarnings) > 0 {
		msg := fmt.Sprintf("企业自动扩域：新增 %d 个关联域名", autoAdded)
		if len(autoWarnings) > 0 {
			msg += "；" + strings.Join(autoWarnings, "；")
		}
		if err := tasks.AddLogCategory(ctx, task.ID.Hex(), "system", "info", msg, ""); err != nil {
			log.Printf("[TaskService] 企业自动扩域日志写入失败: %v", err)
		}
	}
	return nil
}

// validateTaskModules 在创建时拒绝起不来的任务。自定义组合（custom）按 scan_types 装配
// 流水线：一个流水线模块都没有的任务建得出来但起不来，执行时才报
// 「流水线启动失败: no entry module available」。服务识别 / 暴露面探测 / 存量线索是
// 独立执行器类型，不进流水线，只勾它们的 custom 任务同样起不来。
// 阶段子任务的模块由计划服务给定，不在这里重复检查。
func validateTaskModules(task *models.Task) error {
	if task == nil || task.Type != models.TaskTypeCustom || strings.TrimSpace(task.Stage) != "" {
		return nil
	}
	if pipeline.ModuleSetFromScanTypes(task.Config.ScanTypes).AnyModule() {
		return nil
	}
	if len(task.Config.ScanTypes) == 0 {
		return errors.New("自定义组合任务至少要选择一个模块")
	}
	return errors.New("所选模块都不进入流水线（服务识别 / 暴露面探测 / 存量线索是独立执行器，请把任务类型选为对应类型）；请至少选择一个流水线模块")
}

// GetTaskByID retrieves task by ID
func (s *TaskService) GetTaskByID(taskID string) (*models.Task, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, err
	}

	task, err := tasks.GetByID(ctx, taskID)
	if errors.Is(err, repo.ErrNotFound) {
		// 包一层 ErrNotFound 哨兵：调用方（如 checkRunningTasks）要能区分
		// 「任务已删除」和「查询失败」，后者绝不能当成删除处理。
		return nil, fmt.Errorf("任务不存在: %w", repo.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("查询任务失败: %w", err)
	}
	return task, nil
}

// ListTasks lists tasks with filtering and pagination
func (s *TaskService) ListTasksCursor(workspaceID, taskType, status string, projectID int64, cursor string, pageSize int) ([]*models.Task, string, bool, error) {
	ctx, cancel := dbCtx()
	defer cancel()
	tasks, _, err := s.stores()
	if err != nil {
		return nil, "", false, err
	}
	list, next, hasMore, err := tasks.ListCursor(ctx, workspaceID, taskType, status, projectID, cursor, pageSize)
	if err != nil {
		return nil, "", false, errors.New("查询任务列表失败: " + err.Error())
	}
	return list, next, hasMore, nil
}

func (s *TaskService) ListTasks(workspaceID string, taskType string, status string, projectID int64, page, pageSize int) ([]*models.Task, int64, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, 0, err
	}

	list, total, err := tasks.List(ctx, workspaceID, taskType, status, projectID, page, pageSize)
	if err != nil {
		return nil, 0, errors.New("查询任务列表失败: " + err.Error())
	}
	return list, total, nil
}

// UpdateTask updates a task
func (s *TaskService) UpdateTask(taskID string, updates map[string]interface{}) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	fields, err := normalizeTaskUpdates(updates)
	if err != nil {
		return err
	}
	if len(fields) == 0 {
		return nil
	}
	// 改出口与建任务同一道校验：出口节点必须存在且是 socks5（0 / nil = 清除出口）。
	if raw, ok := fields["egress_id"]; ok {
		var id int64
		switch v := raw.(type) {
		case nil:
		case int:
			id = int64(v)
		case int64:
			id = v
		case float64:
			id = int64(v)
		case string:
			n, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if perr != nil {
				return fmt.Errorf("egress_id 取值非法: %q", v)
			}
			id = n
		default:
			return fmt.Errorf("egress_id 取值非法: %T", raw)
		}
		if id > 0 {
			if _, err := NewProxyPoolService().ValidateTaskEgress(ctx, id); err != nil {
				return err
			}
		} else if id < 0 {
			return fmt.Errorf("egress_id 取值非法: %d", id)
		}
	}

	if err := tasks.UpdateFields(ctx, taskID, fields); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("任务不存在")
		}
		return errors.New("更新任务失败: " + err.Error())
	}
	return nil
}

// TouchTask 只推进 updated_at（活性心跳）。仅对 running 任务生效。
func (s *TaskService) TouchTask(taskID string) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}
	if err := tasks.TouchUpdated(ctx, taskID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("任务不存在或已结束")
		}
		return errors.New("更新任务心跳失败: " + err.Error())
	}
	return nil
}

// normalizeTaskUpdates 把调用方传进来的松散 map 归一成 tasks 表的列键。
// 旧版把 result_stats 当一个嵌套对象存，PG 里是拆开的列，所以这里要摊平。
func normalizeTaskUpdates(in map[string]interface{}) (map[string]any, error) {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch k {
		case "result_stats":
			for col, val := range flattenResultStats(v) {
				out[col] = val
			}
		case "error":
			// 旧版 failTask 写的键名是 error，实际列是 last_error
			out["last_error"] = v
		case "result_count":
			// 旧版写了个没有对应列的派生值，故意丢弃
		default:
			out[k] = v
		}
	}
	return out, nil
}

// flattenResultStats 兼容两种入参：models.TaskResultStats 结构体，或 map[string]interface{} 之类
// 的松散 map（pipeline 里用的就是后者，键名还不完全一样）。
func flattenResultStats(v any) map[string]any {
	out := map[string]any{}
	put := func(col string, val any) {
		if val != nil {
			out[col] = val
		}
	}

	switch stats := v.(type) {
	case models.TaskResultStats:
		put("total_targets", stats.TotalTargets)
		put("scanned_targets", stats.ScannedTargets)
		put("discovered_assets", stats.DiscoveredAssets)
		put("discovered_vulns", stats.DiscoveredVulns)
		put("discovered_ports", stats.DiscoveredPorts)
		put("last_scanned_index", stats.LastScannedIndex)
		put("completed_stages", stats.CompletedStages)
	case *models.TaskResultStats:
		if stats != nil {
			return flattenResultStats(*stats)
		}
	case map[string]any:
		for k, val := range stats {
			switch k {
			// 旧版 map[string]interface{} 里有 result_stats 内层键；只有能对上列名的才落库
			case "total_targets", "scanned_targets", "discovered_assets",
				"discovered_vulns", "discovered_ports", "last_scanned_index":
				put(k, val)
			case "completed_stages":
				put("completed_stages", val)
			}
		}
	case map[string]int:
		for k, val := range stats {
			switch k {
			case "total_targets", "scanned_targets", "discovered_assets",
				"discovered_vulns", "discovered_ports", "last_scanned_index":
				put(k, val)
			}
		}
	}
	return out
}

// DeleteTask deletes a task
func (s *TaskService) DeleteTask(taskID string) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	// 运行中的任务先取消，避免 worker 还在跑而记录已被删
	if task, err := tasks.GetByID(ctx, taskID); err == nil && task.Status == models.TaskStatusRunning {
		_ = s.CancelTask(taskID)
	}

	if err := tasks.Delete(ctx, taskID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("任务不存在")
		}
		return errors.New("删除任务失败: " + err.Error())
	}
	return nil
}

// StartTask starts a pending task
func (s *TaskService) StartTask(taskID string) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status != models.TaskStatusPending && task.Status != models.TaskStatusPaused {
		return errors.New("任务状态不允许启动")
	}

	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}
	if err := s.UpdateTask(taskID, map[string]interface{}{
		"status":          models.TaskStatusRunning,
		"started_at":      time.Now(),
		"auto_recoveries": 0,
	}); err != nil {
		return err
	}

	task.Status = models.TaskStatusRunning
	s.enqueueTask(task)

	return nil
}

// PauseTask pauses a running task
func (s *TaskService) PauseTask(taskID string) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status != models.TaskStatusRunning {
		return errors.New("只能暂停正在运行的任务")
	}

	// 推进代际：暂停后仍在跑的 worker 即使稍后上报结果/心跳，也会被网关拒收。
	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}
	if err := s.UpdateTask(taskID, map[string]interface{}{
		"status": models.TaskStatusPaused,
	}); err != nil {
		return err
	}
	s.discardQueued(taskID)
	return nil
}

// ResumeTask resumes a paused task
func (s *TaskService) ResumeTask(taskID string) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status != models.TaskStatusPaused {
		return errors.New("只能恢复已暂停的任务")
	}

	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}
	if err := s.UpdateTask(taskID, map[string]interface{}{
		"status":          models.TaskStatusRunning,
		"auto_recoveries": 0,
	}); err != nil {
		return err
	}

	task.Status = models.TaskStatusRunning
	s.enqueueTask(task)
	return nil
}

// CancelTask cancels a task
func (s *TaskService) CancelTask(taskID string) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status == models.TaskStatusCompleted {
		return errors.New("已完成的任务不能取消")
	}

	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}
	if err := s.UpdateTask(taskID, map[string]interface{}{
		"status": models.TaskStatusCancelled,
	}); err != nil {
		return err
	}
	s.discardQueued(taskID)
	return nil
}

// RetryTask retries a failed or cancelled task (继续从断点处扫描)
func (s *TaskService) RetryTask(taskID string) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status != models.TaskStatusFailed && task.Status != models.TaskStatusCancelled {
		return errors.New("只能重试失败或已取消的任务")
	}

	// 保留已有的扫描进度，从断点继续；进度快照必须清零重计——否则重试
	// 后任务页一直显示上一轮的模块进度（分子分母都是旧的），误导排查。
	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}
	if err := s.UpdateTask(taskID, map[string]interface{}{
		"status":           models.TaskStatusPending,
		"retry_count":      task.RetryCount + 1,
		"last_error":       "",
		"progress":         0,
		"progress_details": map[string]interface{}{},
		"auto_recoveries":  0,
	}); err != nil {
		return err
	}

	task.Status = models.TaskStatusPending
	s.enqueueTask(task)
	return nil
}

// TaskBatchItem 批量操作的单项结果：ok=false 时 error 为中文原因。
type TaskBatchItem struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// TaskBatchMaxIDs 一次批量操作的任务数上限：批量条来自页面勾选，超过上限几乎必是误用。
const TaskBatchMaxIDs = 100

// BatchTaskAction 对一组任务执行同一动作（pause|cancel|delete|retry），逐项复用既有
// 单任务操作——状态守卫与错误文案完全同源（running 不可删等由各操作自带），批量层不做
// 任何额外状态判断，避免与单任务口径分叉；单项失败不中断其余项。
func (s *TaskService) BatchTaskAction(action string, ids []string) (okCount, failedCount int, items []TaskBatchItem) {
	var fn func(string) error
	switch action {
	case "pause":
		fn = s.PauseTask
	case "cancel":
		fn = s.CancelTask
	case "delete":
		fn = s.DeleteTask
	case "retry":
		fn = s.RetryTask
	}

	items = make([]TaskBatchItem, 0, len(ids))
	for _, id := range ids {
		item := TaskBatchItem{ID: id, OK: true}
		if fn == nil {
			item.OK, item.Error = false, "不支持的动作: "+action
		} else if err := fn(id); err != nil {
			item.OK, item.Error = false, err.Error()
		}
		if item.OK {
			okCount++
		} else {
			failedCount++
		}
		items = append(items, item)
	}
	return okCount, failedCount, items
}

// RescanTask 重新扫描已完成的任务（从头开始或继续未完成部分）
func (s *TaskService) RescanTask(taskID string, fromScratch bool) error {
	task, err := s.GetTaskByID(taskID)
	if err != nil {
		return err
	}

	if task.Status != models.TaskStatusCompleted && task.Status != models.TaskStatusFailed && task.Status != models.TaskStatusCancelled {
		return errors.New("只能重新扫描已完成、失败或已取消的任务")
	}

	updates := map[string]interface{}{
		"status":          models.TaskStatusPending,
		"retry_count":     task.RetryCount + 1,
		"last_error":      "",
		"auto_recoveries": 0,
	}
	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return err
	}

	if fromScratch {
		// 从头开始扫描，重置所有进度
		updates["progress"] = 0
		updates["result_stats"] = models.TaskResultStats{
			TotalTargets:     len(task.Targets),
			ScannedTargets:   0,
			DiscoveredAssets: 0,
			DiscoveredVulns:  0,
			DiscoveredPorts:  0,
			LastScannedIndex: 0,
			CompletedStages:  []string{},
		}
	}

	if err := s.UpdateTask(taskID, updates); err != nil {
		return err
	}

	task.Status = models.TaskStatusPending
	s.enqueueTask(task)
	return nil
}

// UpdateTaskProgress updates task progress
func (s *TaskService) UpdateTaskProgress(taskID string, progress int, stats models.TaskResultStats) error {
	updates := map[string]interface{}{
		"progress":     progress,
		"result_stats": stats,
	}

	if progress >= 100 {
		updates["status"] = models.TaskStatusCompleted
		updates["completed_at"] = time.Now()
	}

	return s.UpdateTask(taskID, updates)
}

// FailTask marks a task as failed
func (s *TaskService) FailTask(taskID string, errorMsg string) error {
	return s.UpdateTask(taskID, map[string]interface{}{
		"status":     models.TaskStatusFailed,
		"last_error": errorMsg,
	})
}

// GetTaskStats returns task statistics
func (s *TaskService) GetTaskStats(workspaceID string) (map[string]interface{}, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, err
	}

	counts, err := tasks.StatusCounts(ctx, workspaceID)
	if err != nil {
		return nil, errors.New("统计失败: " + err.Error())
	}

	total := 0
	for _, n := range counts {
		total += n
	}

	stats := map[string]interface{}{
		"total":     total,
		"running":   counts[string(models.TaskStatusRunning)],
		"completed": counts[string(models.TaskStatusCompleted)],
		"failed":    counts[string(models.TaskStatusFailed)],
		"pending":   counts[string(models.TaskStatusPending)],
		"by_status": counts,
	}
	return stats, nil
}

// ResetTaskRun 清理某个任务上次未完成的结果，用于服务重启后的重跑。
// 只按 task_id 删除结果类行，不动 sites/seeds/projects。
func (s *TaskService) ResetTaskRun(taskID string) error {
	ctx, cancel := dbCtx()
	defer cancel()
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return nil
	}
	tx, err := r.Pool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	statements := []string{
		`delete from zre.result_dedup where task_id = $1`,
		`delete from zre.scan_results where task_id = $1`,
		`delete from zre.raw_records where task_id = $1`,
	}
	for _, q := range statements {
		if _, err := tx.Exec(ctx, q, taskID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// maxTaskAutoRecoveries 是同一轮任务允许被自动重投的次数（首次执行之外）。
// 与 River 的 MaxAttempts 叠加为兜底：自动恢复必须有限，超过上限明确失败。
const maxTaskAutoRecoveries = 2

func autoRecoveryExhausted(recoveries int) bool {
	return recoveries >= maxTaskAutoRecoveries
}

// RequeueOrphanedScanJobs 把服务重启后遗留的 running River 作业重新置为 available。
// 只处理任务状态仍为 running 且超过 olderThan 没有心跳的作业，避免抢占正在跑的任务。
// 置 available 时清空 unique_key：旧的唯一键仍被原作业占用，直接改状态会撞唯一索引。
//
// 每次自动重投都会把 tasks.auto_recoveries +1；达到 maxTaskAutoRecoveries 后
// 不再重置 River attempt，而是把任务置为 failed 并取消队列作业，避免进程反复
// 崩溃/任务反复僵死时被无限重投。人工重试/重跑会清零计数。
func (s *TaskService) RequeueOrphanedScanJobs(ctx context.Context, olderThan time.Duration) (int64, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return 0, nil
	}
	if olderThan < time.Minute {
		olderThan = time.Minute
	}
	secs := int(olderThan.Seconds())

	// 已达自动恢复上限的孤儿任务：明确失败并取消其 River 作业。
	exhaustedRows, err := r.Pool().Query(ctx, `
		select t.id
		  from zre.river_job j
		  join zre.tasks t on j.args->>'task_id' = t.id::text
		 where j.kind = 'scan_task'
		   and j.state = 'running'
		   and t.status = 'running'
		   and t.updated_at < now() - ($1::int * interval '1 second')
		   and t.auto_recoveries >= $2`, secs, maxTaskAutoRecoveries)
	if err != nil {
		return 0, err
	}
	var exhausted []string
	for exhaustedRows.Next() {
		var id string
		if err := exhaustedRows.Scan(&id); err != nil {
			exhaustedRows.Close()
			return 0, err
		}
		exhausted = append(exhausted, id)
	}
	exhaustedRows.Close()
	if err := exhaustedRows.Err(); err != nil {
		return 0, err
	}
	for _, id := range exhausted {
		msg := fmt.Sprintf("自动恢复已达上限（%d 次）：任务持续僵死/失联，停止自动重投并置为失败", maxTaskAutoRecoveries)
		_, _ = s.BumpRunEpoch(id)
		if err := s.UpdateTask(id, map[string]interface{}{
			"status":          models.TaskStatusFailed,
			"last_error":      msg,
			"completed_at":    time.Now(),
			"auto_recoveries": maxTaskAutoRecoveries,
		}); err != nil {
			log.Printf("[TaskService] 标记孤儿任务 %s 失败失败: %v", id, err)
			continue
		}
		s.discardQueued(id)
		if ts, _, terr := s.stores(); terr == nil {
			_ = ts.AddLogCategory(ctx, id, "system", "error", msg, "")
		}
		log.Printf("[TaskService] 任务 %s 自动恢复已达上限，已置为失败", id)
	}

	// 领取本次允许重投的 running 作业：同一条语句里推进任务自动恢复计数、
	// 清理旧执行认领、把 River 作业放回 available。返回实际重投的 River 作业数。
	tag, err := r.Pool().Exec(ctx, `
		with recovered as (
			update zre.tasks t
			   set auto_recoveries = t.auto_recoveries + 1,
			       run_epoch = t.run_epoch + 1,
			       executor_id = '',
			       updated_at = now()
			 where t.status = 'running'
			   and t.updated_at < now() - ($1::int * interval '1 second')
			   and t.auto_recoveries < $2
			   and exists (
			       select 1 from zre.river_job j
			        where j.kind = 'scan_task'
			          and j.state = 'running'
			          and j.args->>'task_id' = t.id::text
			   )
			 returning t.id
		)
		update zre.river_job j
		   set unique_key = null,
		       state = 'available',
		       attempt = 0,
		       errors = null,
		       attempted_at = null,
		       finalized_at = null,
		       scheduled_at = now()
		  from recovered t
		 where j.kind = 'scan_task'
		   and j.state = 'running'
		   and j.args->>'task_id' = t.id::text`,
		secs, maxTaskAutoRecoveries)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// RequeueStalledTask 是 watchdog 的恢复动作：保留已有结果，把任务置回 pending
// 并重新入队，让新执行器从断点结果续跑。连续恢复 3 次仍无进展才判失败。
func (s *TaskService) RequeueStalledTask(ctx context.Context, taskID, reason string) (int, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return 0, nil
	}
	var revives int
	if err := r.Pool().QueryRow(ctx,
		`select coalesce(auto_recoveries, 0) from zre.tasks where id = $1`, taskID).Scan(&revives); err != nil {
		return 0, err
	}
	if autoRecoveryExhausted(revives) {
		msg := fmt.Sprintf("watchdog: 自动恢复已达上限（%d 次）仍无模块进展，停止重试并置为失败", maxTaskAutoRecoveries)
		_, _ = s.BumpRunEpoch(taskID)
		if err := s.UpdateTask(taskID, map[string]interface{}{
			"status":       models.TaskStatusFailed,
			"last_error":   msg,
			"completed_at": time.Now(),
		}); err != nil {
			return revives, err
		}
		s.discardQueued(taskID)
		_ = r.Tasks().AddLogCategory(ctx, taskID, "system", "error", msg, "")
		return revives, nil
	}

	// 先推进代际，再重置任务/队列状态：旧执行器在恢复窗口内的任何迟到写入
	// 都会被网关拒绝，而不是等新执行器真正领取任务后才被拦。
	if _, err := s.BumpRunEpoch(taskID); err != nil {
		return revives, err
	}
	tx, err := r.Pool().Begin(ctx)
	if err != nil {
		return revives, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx,
		`update zre.tasks
		    set status='pending', executor_id='', auto_recoveries = auto_recoveries + 1, updated_at = now()
		  where id=$1`, taskID); err != nil {
		return revives, err
	}
	if _, err := tx.Exec(ctx, `
		update zre.river_job
		   set unique_key=null, state='available', attempt=0, errors=null,
		       attempted_at=null, finalized_at=null, scheduled_at=now()
		 where kind='scan_task' and args->>'task_id'=$1`, taskID); err != nil {
		return revives, err
	}
	if err := tx.Commit(ctx); err != nil {
		return revives, err
	}
	_ = r.Tasks().AddLogCategory(ctx, taskID, "system", "warn",
		fmt.Sprintf("watchdog 重启恢复 #%d：%s", revives+1, reason), "")
	log.Printf("[TaskService] 任务 %s 已重新入队恢复（第 %d 次）：%s", taskID, revives+1, reason)
	return revives + 1, nil
}

// enqueueScan 把扫描任务放进 River。River 未初始化时退回旧的 task_jobs 实现，
// 仅用于测试/工具进程；生产启动时 main 会保证 ScanQueue 就绪。
func (s *TaskService) enqueueScan(ctx context.Context, task *models.Task, jobs repo.JobRepo) error {
	if q := DefaultScanQueue(); q != nil {
		return q.Enqueue(ctx, task.ID.Hex(), 100)
	}
	log.Printf("[TaskService] 扫描队列未初始化，任务 %s 回退到 task_jobs", task.ID.Hex())
	_, err := jobs.Enqueue(ctx, repo.EnqueueJobInput{
		TaskID:   task.ID.Hex(),
		Kind:     repo.JobKindScan,
		Priority: 100,
		Payload:  jobPayload(task.Type),
	})
	return err
}

// enqueueTask 把任务重新放进扫描队列。失败只记日志：这里是状态流转的收尾，
// 调用方拿到的错误应该反映状态变更本身是否成功。
func (s *TaskService) enqueueTask(task *models.Task) {
	ctx, cancel := dbCtx()
	defer cancel()

	_, jobs, err := s.stores()
	if err != nil {
		log.Printf("[TaskService] 入队失败（数据层未就绪）: %v", err)
		return
	}
	if err := s.enqueueScan(ctx, task, jobs); err != nil {
		log.Printf("[TaskService] 任务 %s 入队失败: %v", task.ID.Hex(), err)
		return
	}
	log.Printf("[TaskService] 任务 %s 已入队", task.ID.Hex())
}

// discardQueued 在暂停/取消时清掉还没被领取的作业，避免取消后又被执行。
func (s *TaskService) discardQueued(taskID string) {
	ctx, cancel := dbCtx()
	defer cancel()

	// River 是扫描作业的主队列；running 也一起取消，避免暂停/取消后留下僵尸 job。
	if q := DefaultScanQueue(); q != nil {
		if n, err := q.CancelAll(ctx, taskID); err != nil {
			log.Printf("[TaskService] 取消任务 %s 的 River 作业失败: %v", taskID, err)
		} else if n > 0 {
			log.Printf("[TaskService] 任务 %s 已取消 %d 个 River 作业（含运行中）", taskID, n)
		}
	}

	_, jobs, err := s.stores()
	if err != nil {
		return
	}
	if n, err := jobs.DiscardQueuedForTask(ctx, taskID); err != nil {
		log.Printf("[TaskService] 清理任务 %s 的旧排队作业失败: %v", taskID, err)
	} else if n > 0 {
		log.Printf("[TaskService] 任务 %s 已丢弃 %d 个旧排队作业", taskID, n)
	}
	NotifyTaskCancel(taskID)
}

// CreateTaskTemplate creates a task template
func (s *TaskService) CreateTaskTemplate(template *models.TaskTemplate) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	if template.ID.IsZero() {
		template.ID = oid.NewObjectID()
	}
	template.CreatedAt = time.Now()
	template.UpdatedAt = time.Now()

	if err := tasks.CreateTemplate(ctx, template); err != nil {
		return errors.New("创建任务模板失败: " + err.Error())
	}
	return nil
}

// ListTaskTemplates lists task templates
func (s *TaskService) ListTaskTemplates(workspaceID string, isPublic *bool) ([]*models.TaskTemplate, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, err
	}

	list, err := tasks.ListTemplates(ctx, workspaceID, isPublic)
	if err != nil {
		return nil, errors.New("查询任务模板失败: " + err.Error())
	}
	return list, nil
}

// GetTaskTemplate gets a task template by ID
func (s *TaskService) GetTaskTemplate(templateID string) (*models.TaskTemplate, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, err
	}

	t, err := tasks.GetTemplate(ctx, templateID)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, errors.New("模板不存在")
	}
	if err != nil {
		return nil, errors.New("查询模板失败: " + err.Error())
	}
	return t, nil
}

// UpdateTaskTemplate updates an existing task template
func (s *TaskService) UpdateTaskTemplate(templateID string, patch *models.TaskTemplate) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	existing, err := tasks.GetTemplate(ctx, templateID)
	if errors.Is(err, repo.ErrNotFound) {
		return errors.New("模板不存在")
	}
	if err != nil {
		return errors.New("查询模板失败: " + err.Error())
	}

	existing.Name = patch.Name
	existing.Description = patch.Description
	existing.Type = patch.Type
	existing.Config = patch.Config
	existing.IsPublic = patch.IsPublic
	existing.UpdatedAt = time.Now()

	if err := tasks.UpdateTemplate(ctx, existing); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("模板不存在")
		}
		return errors.New("更新任务模板失败: " + err.Error())
	}
	return nil
}

// DeleteTaskTemplate deletes a task template
func (s *TaskService) DeleteTaskTemplate(templateID string) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	if err := tasks.DeleteTemplate(ctx, templateID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("模板不存在")
		}
		return errors.New("删除模板失败: " + err.Error())
	}
	return nil
}

// AddLogsBatch 批量写运行明细日志（master 直写 / worker 经网关批量上报）。
func (s *TaskService) AddLogsBatch(ctx context.Context, taskID string, rows []repo.TaskLogInsert) error {
	tasks, _, err := s.stores()
	if err != nil {
		return err
	}
	return tasks.AddLogsBatch(ctx, taskID, rows)
}

// ClaimExecution 执行认领：原子抢占 executor_id，已被认领返回 false。
func (s *TaskService) ClaimExecution(ctx context.Context, taskID, executorID, claimNodeID string) (bool, error) {
	tasks, _, err := s.stores()
	if err != nil {
		return false, err
	}
	return tasks.ClaimExecution(ctx, taskID, executorID, claimNodeID)
}

// BumpRunEpoch 推进任务执行代际，返回新代际。暂停/取消/重试或重新派单时调用；
// 旧 worker 的迟到结果由节点网关联同该值拒收（见 NodeGatewayHandler）。
func (s *TaskService) BumpRunEpoch(taskID string) (int64, error) {
	ctx, cancel := dbCtx()
	defer cancel()
	tasks, _, err := s.stores()
	if err != nil {
		return 0, err
	}
	epoch, err := tasks.BumpRunEpoch(ctx, taskID)
	if errors.Is(err, repo.ErrNotFound) {
		return 0, errors.New("任务不存在")
	}
	if err != nil {
		return 0, errors.New("推进任务执行代际失败: " + err.Error())
	}
	return epoch, nil
}

// ReleaseExecution 释放执行认领。
func (s *TaskService) ReleaseExecution(ctx context.Context, taskID string) error {
	tasks, _, err := s.stores()
	if err != nil {
		return err
	}
	return tasks.ReleaseExecution(ctx, taskID)
}

// AddLogCategory 带功能分类的动作日志（worker 经网关上报 / master 侧埋点共用）。
func (s *TaskService) AddLogCategory(ctx context.Context, taskID, category, level, message, detail string) error {
	tasks, _, err := s.stores()
	if err != nil {
		return err
	}
	return tasks.AddLogCategory(ctx, taskID, category, level, message, detail)
}

// AddTaskLog adds a log entry for a task
func (s *TaskService) AddTaskLog(taskID string, level string, message string, detail string) error {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return err
	}

	if err := tasks.AddLog(ctx, taskID, level, message, detail); err != nil {
		return errors.New("添加日志失败: " + err.Error())
	}
	return nil
}

// GetTaskLogs gets logs for a task
func (s *TaskService) GetTaskLogs(taskID string, page, pageSize int) ([]*models.TaskLog, int64, error) {
	ctx, cancel := dbCtx()
	defer cancel()

	tasks, _, err := s.stores()
	if err != nil {
		return nil, 0, err
	}

	logs, total, err := tasks.ListLogs(ctx, taskID, page, pageSize)
	if err != nil {
		return nil, 0, errors.New("查询日志失败: " + err.Error())
	}
	return logs, total, nil
}
