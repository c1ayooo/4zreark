package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// create_task 的幂等：同一项目、同一任务类型、同一目标集合在窗口内只创建一次。
//
// 为什么需要：MCP 是无状态 JSON-RPC，agent 的 HTTP 客户端超时后会原样重发 create_task，
// 而第一次可能已经落库并入队（CreateTask 最慢的一段——企业自动扩域——要 90 秒），
// 每次重发都会让同一目标被再扫一遍（契约 docs/contracts/arl-baseline.md：同目标 10 分钟幂等）。
//
// 存储：进程内 map ＋ 写时清扫，不建表、不落 app_settings。
//   - 前提是 master 单实例（AGENTS.md §4.2：只有 master 持库并提供 MCP），所以不需要跨实例共享；
//     多实例部署时各实例各管各的，幂等只在实例内成立。
//   - 重启即清空，后果只是重启后 10 分钟内的重复调用可能多建一个任务——幂等是防 agent
//     重试风暴的运营护栏，不是正确性边界，为此落库多一次往返换不来什么。
//   - 清扫沿用 mcp_rate_limits 分钟桶的做法（repo/mcp_governance_repo.go ConsumeQuota）：
//     每次写入顺带删掉过期项，不起后台协程；读路径按过期时间判断，过期项即使还没被清扫也算未命中。
//
// 为什么不用现成库（AGENTS.md §2.13）：纯 TTL 缓存（patrickmn/go-cache 一类）要自己拼
// singleflight 才能防并发重复创建；带 loader 去重的缓存库（samber/hot、Otter）是 cache-aside
// 备忘录模型，并发等待方拿到的是创建方那一份结果，分不清谁是创建者、谁是重复方，也表达不了
// 「既有任务已删除则作废键」「force 覆盖」。这里要的是「查重 → 占位 → 创建 → 回填 / 撤销」
// 这一个状态机，自写百余行，不引依赖。

const (
	// taskCreateIdempotencyTTL 是幂等窗口，从「创建成功那一刻」起算。
	taskCreateIdempotencyTTL = 10 * time.Minute

	// taskCreateInflightWaitMax 是并发的同参调用等待「正在创建的那一个」的上限。
	// CreateTask 最慢的一段是企业自动扩域（enterpriseAutoBudget，90 秒），这里再留余量。
	taskCreateInflightWaitMax = 2 * time.Minute
)

// mcpTaskCreates 是 master 进程内唯一的 create_task 幂等缓存；
// 包级变量便于单测替换（注入可控时钟），与 mcpGovernance 同一模式。
var mcpTaskCreates = newTaskCreateCache()

// mcpTaskStore 是 create_task 幂等路径用到的数据层动作：建任务（落库并入队）与按 ID 回查。
// *TaskService 天然满足。
type mcpTaskStore interface {
	CreateTask(task *models.Task) error
	GetTaskByID(taskID string) (*models.Task, error)
}

// mcpTaskStoreFor 取 create_task 用的数据层；包级变量便于单测替换（无库测试不用起 PG）。
var mcpTaskStoreFor = func(s *MCPService) mcpTaskStore { return s.tasks }

// normalizeTaskTargets 把目标集合规范化：去空白、转小写、去重、排序，空白目标丢弃。
// 只用于「是否等价」的判定，不改写任务本身——落库的 targets 仍是调用方给的原样。
func normalizeTaskTargets(targets []string) []string {
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, raw := range targets {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// taskCreateIdemKey 由 (project_id, task_type, 规范化目标) 算出幂等键（sha256 十六进制）。
//
// 不参与判重：name / description / config / tags / target_type。agent 重试时这些字段常被微调
// （换个名字、补个标签），而决定「是不是同一次扫描」的是扫什么（目标集合）与怎么扫（任务类型）；
// 同目标但确实要换配置再扫，用 force=true。
// 目标按「长度:内容」编码后拼接，含换行的目标不会与两个目标撞键。
func taskCreateIdemKey(projectID int64, taskType models.TaskType, targets []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d\x00%s\x00", projectID, strings.ToLower(strings.TrimSpace(string(taskType))))
	for _, t := range normalizeTaskTargets(targets) {
		fmt.Fprintf(&b, "%d:%s", len(t), t)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// taskCreateEntry 是幂等缓存的一行。
// 创建进行中：taskID 为空、done 未关闭；创建结束（成功或失败）后 done 关闭，
// 等待方据此醒来再读一次——成功则读到 taskID，失败则占位已撤销、由等待方接手创建。
type taskCreateEntry struct {
	key     string
	taskID  string
	expires time.Time
	done    chan struct{}
	woken   bool // done 已关闭；每项只关一次
}

// taskCreateHit 是一次命中的快照（值拷贝，读它不需要再进锁）。
type taskCreateHit struct {
	entry *taskCreateEntry // 供 forget 精确作废这一项
	// taskID 为空表示另一个同参请求正在创建，done 在它结束时关闭。
	taskID string
	done   <-chan struct{}
}

// taskCreateCache 是 create_task 的进程内幂等缓存，读写都在锁内，锁内不做 I/O。
type taskCreateCache struct {
	mu      sync.Mutex
	entries map[string]*taskCreateEntry
	ttl     time.Duration
	waitMax time.Duration
	now     func() time.Time // 可注入时钟，单测不靠 sleep
}

func newTaskCreateCache() *taskCreateCache {
	return &taskCreateCache{
		entries: make(map[string]*taskCreateEntry),
		ttl:     taskCreateIdempotencyTTL,
		waitMax: taskCreateInflightWaitMax,
		now:     time.Now,
	}
}

// reserve 原子地完成「查窗口内既有项，没有则占位」，查与占位之间没有缝，
// 并发的同参请求只有一个拿到占位。两种返回互斥：
//   - reserved != nil：占位成功，调用方创建后必须 complete（成功）或 abandon（失败）；
//   - hit != nil：命中窗口内既有项；hit.taskID 为空说明另一个同参请求正在创建。
func (c *taskCreateCache) reserve(key string) (reserved *taskCreateEntry, hit *taskCreateHit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.sweepLocked(now)
	if e, ok := c.entries[key]; ok {
		return nil, &taskCreateHit{entry: e, taskID: e.taskID, done: e.done}
	}
	e := &taskCreateEntry{key: key, expires: now.Add(c.ttl), done: make(chan struct{})}
	c.entries[key] = e
	return e, nil
}

// complete 登记创建成功：填入任务 ID，窗口从创建完成时刻起算，唤醒等待方。
func (c *taskCreateCache) complete(e *taskCreateEntry, taskID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	e.taskID = taskID
	e.expires = now.Add(c.ttl)
	if _, ok := c.entries[e.key]; !ok {
		c.entries[e.key] = e // 占位期间被清扫：补回去，这次创建不能从幂等缓存里丢掉
		// 已被 force 创建顶替时键上有更新的那一项，保留它，这里只唤醒等待方。
	}
	c.wakeLocked(e)
}

// abandon 撤销占位（创建失败或 panic），同参的下一次调用可以重新创建。
func (c *taskCreateCache) abandon(e *taskCreateEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[e.key] == e {
		delete(c.entries, e.key)
	}
	c.wakeLocked(e)
}

// forget 作废一个已完成项：命中的既有任务已被删除，窗口内没有可比对的任务了。
func (c *taskCreateCache) forget(h *taskCreateHit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[h.entry.key] == h.entry {
		delete(c.entries, h.entry.key)
	}
}

// put 直接写入 / 覆盖键（force=true 创建成功后刷新幂等键：指向最新任务，窗口重新计时）。
// 被顶替的项若是进行中的占位，唤醒它的等待方去读新值。
func (c *taskCreateCache) put(key, taskID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.sweepLocked(now)
	if old, ok := c.entries[key]; ok {
		c.wakeLocked(old)
	}
	e := &taskCreateEntry{key: key, taskID: taskID, expires: now.Add(c.ttl), done: make(chan struct{})}
	c.wakeLocked(e) // 已是完成态
	c.entries[key] = e
}

// sweepLocked 删除已到期的项。调用方持锁。
func (c *taskCreateCache) sweepLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
}

// wakeLocked 结束一项的「进行中」状态；重复调用无副作用。调用方持锁。
func (c *taskCreateCache) wakeLocked(e *taskCreateEntry) {
	if !e.woken {
		close(e.done)
		e.woken = true
	}
}

// taskCreateResult 是 create_task 创建步骤的结果。
type taskCreateResult struct {
	taskID string
	// task 是落库后的任务行：新建的（创建后按 ID 回查；回查失败时是传给 CreateTask 的那一份），
	// 或回查成功的既有任务；既有任务回查失败时为 nil。
	task      *models.Task
	duplicate bool // true：返回的是窗口内既有任务，本次没有创建
}

// errTaskCreateInFlight：同参请求正在创建，本次等待被中断（调用方取消或超过等待上限）。
var errTaskCreateInFlight = errors.New("同参数任务正在创建中")

// createTaskIdempotent 是 create_task 的创建步骤，保证一个幂等键在窗口内只创建一次：
//
//   - force：不查重直接创建，成功后刷新幂等键（指向新任务，窗口重新计时）；
//   - 命中窗口内既有任务：直接返回（duplicate=true），不调用 CreateTask、不入队；
//   - 未命中：先占位再创建。查重与占位在同一个临界区，并发的同参请求只有一个真正创建，
//     其余等它结束后拿到同一个任务；创建失败则撤销占位，同参的下一次调用可以重试。
//
// newTask 只构造任务行，落库并入队统一经 mcpTaskStore，这里是 CreateTask 的唯一调用点。
func (s *MCPService) createTaskIdempotent(ctx context.Context, idemKey string, force bool, newTask func() *models.Task) (taskCreateResult, error) {
	store := mcpTaskStoreFor(s)
	cache := mcpTaskCreates
	build := func() (*models.Task, error) {
		task := newTask()
		if err := store.CreateTask(task); err != nil {
			return nil, err
		}
		// 创建成功后按 ID 回查一次，拿落库后的那一行。type=collection 走分阶段计划时
		// （CollectionPlanService.CreatePlan）落库的是一份置为 running 的副本，传进去的
		// 指针不会带回这个状态；调用方要据实告诉 agent 任务在不在跑。回查不到（库抖动）
		// 就用手里这一份，不把一次已经成功的创建报成失败。
		if fresh, err := store.GetTaskByID(task.ID.Hex()); err == nil {
			return fresh, nil
		}
		return task, nil
	}

	if force {
		task, err := build()
		if err != nil {
			return taskCreateResult{}, err
		}
		cache.put(idemKey, task.ID.Hex())
		return taskCreateResult{taskID: task.ID.Hex(), task: task}, nil
	}

	for {
		reserved, hit := cache.reserve(idemKey)
		if hit == nil {
			return createTaskReserved(cache, reserved, build)
		}
		if hit.taskID == "" {
			if err := waitTaskCreate(ctx, cache, hit); err != nil {
				return taskCreateResult{}, err
			}
			continue // 那一次创建已结束：成功则这次读到 taskID，失败则这次轮到自己占位
		}
		task, err := store.GetTaskByID(hit.taskID)
		if err == nil {
			return taskCreateResult{taskID: hit.taskID, task: task, duplicate: true}, nil
		}
		if errors.Is(err, repo.ErrNotFound) {
			cache.forget(hit) // 既有任务已被删除：照常创建
			continue
		}
		// 回查失败（库抖动）：键还在就按命中处理，宁可让 agent 用 get_task 再看一眼，也不冒险二次入队。
		return taskCreateResult{taskID: hit.taskID, duplicate: true}, nil
	}
}

// createTaskReserved 执行占位后的创建：成功回填任务 ID，失败（含 panic 冒泡）撤销占位。
func createTaskReserved(cache *taskCreateCache, reserved *taskCreateEntry, build func() (*models.Task, error)) (taskCreateResult, error) {
	finished := false
	defer func() {
		if !finished {
			cache.abandon(reserved)
		}
	}()
	task, err := build()
	if err != nil {
		return taskCreateResult{}, err
	}
	cache.complete(reserved, task.ID.Hex())
	finished = true
	return taskCreateResult{taskID: task.ID.Hex(), task: task}, nil
}

// waitTaskCreate 等进行中的那次创建结束；本次调用被取消或超过等待上限时返回 errTaskCreateInFlight。
func waitTaskCreate(ctx context.Context, c *taskCreateCache, hit *taskCreateHit) error {
	timer := time.NewTimer(c.waitMax)
	defer timer.Stop()
	select {
	case <-hit.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w，本次等待已取消", errTaskCreateInFlight)
	case <-timer.C:
		return fmt.Errorf("%w，已等待 %s", errTaskCreateInFlight, c.waitMax)
	}
}

// taskCreateStatus 是 create_task 返回体里的 status：任务行未知（回查失败）或状态为空时给
// nil（序列化成 null＝未知），不拿 pending 冒充——agent 据此决定要不要调 start_task。
func taskCreateStatus(task *models.Task) any {
	if task == nil || strings.TrimSpace(string(task.Status)) == "" {
		return nil
	}
	return task.Status
}

// taskCreatedNote 按落库后的状态告诉 agent 新建任务的下一步。CreateTask 落库后立即入队，
// 任务会自动开跑（type=collection 走分阶段计划时父任务一落库就是 running，阶段子任务自动推进），
// 所以任何状态下都不该回「调用 start_task」——agent 照做只会多一次失败调用。状态未知时先让它用 get_task 看。
func taskCreatedNote(task *models.Task) string {
	switch {
	case task == nil || strings.TrimSpace(string(task.Status)) == "":
		return "任务已创建并入队，但未能读回它当前的状态：先用 get_task 查看，再用 wait_task 等待"
	case task.Status == models.TaskStatusRunning:
		return "任务已在执行（分阶段采集计划：父任务只承载计划状态、不入队，阶段子任务自动推进），用 wait_task 等待结束，不要再调用 start_task"
	case task.Status == models.TaskStatusCompleted, task.Status == models.TaskStatusFailed, task.Status == models.TaskStatusCancelled:
		return "任务已结束（" + string(task.Status) + "），用 get_task_results 读取结果"
	default:
		return "任务已创建并入队，会自动开始执行，用 wait_task 等待结束，不需要调用 start_task"
	}
}

// taskDuplicateNote 按既有任务的状态告诉 agent 下一步做什么；回查失败时退化为通用提示。
func taskDuplicateNote(task *models.Task) string {
	const head = "10 分钟内已有同资产组、同类型、同目标的任务，本次未重复创建"
	if task == nil {
		return head + "；用 get_task 查看它的状态，确需再建请传 force=true"
	}
	switch task.Status {
	case models.TaskStatusPending:
		return head + "；该任务在排队等待执行，用 wait_task 等待结束；长时间不动再调用 start_task"
	case models.TaskStatusRunning:
		return head + "；该任务正在执行，用 wait_task 等待结束"
	case models.TaskStatusPaused:
		return head + "；该任务已暂停，调用 resume_task 继续"
	default:
		return head + "；该任务已结束（" + string(task.Status) + "），确需重扫请传 force=true 或调用 rescan_task"
	}
}
