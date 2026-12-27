package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// 队列并发热调（PUT /api/queue/capacity）的可调队列键。
// scan/collection_gate/sentinel_collect/sentinel_judge/intel 是 River 队列，
// generic 是 task_jobs 通用队列（进程内 worker 池，moon-gazing-tower）。
const (
	QueueCapKeyScan            = "scan"
	QueueCapKeyGate            = "collection_gate"
	QueueCapKeySentinelCollect = "sentinel_collect"
	QueueCapKeySentinelJudge   = "sentinel_judge"
	QueueCapKeyIntel           = "intel"
	QueueCapKeyGeneric         = "generic"
)

const (
	// queueCapRemoveWindow 是换容量时给 Queues().Remove 的窗口：队列里没有在跑
	// 作业时 Remove 秒级返回；有在跑作业时 River 的语义是「等它们全部收尾」，
	// 逐队列 Remove+Add 的方案在窗口内等不到，就转后台续办（见 drainApplyRiver）。
	queueCapRemoveWindow = 10 * time.Second
	// queueCapQuietPoll 是扩容等空窗的轮询间隔。扩容不走排水：Remove 的排空
	// 语义会让队列在在跑作业收尾前停止领取，反而降低吞吐——宁可等一个空窗。
	queueCapQuietPoll = 30 * time.Second
)

// capacityGroup 是一个可调队列组：预算里的一个字段 ↔ 一组 River 队列（或通用队列）。
// intel 是六队列共用一个预算聚合，spread 把聚合值摊回各队列的 MaxWorkers。
type capacityGroup struct {
	key   string
	label string
	// 预算字段读写（scan→b.Scan、gate→b.Gate、intel→b.Intel…）。
	budgetGet func(b *ConcurrencyBudget) int
	budgetSet func(b *ConcurrencyBudget, v int)
	// river 队列名 → 所属客户端；legacyApply 非空表示进程内队列（generic）。
	river       map[string]*river.Client[pgx.Tx]
	legacyApply func(n int) error
	legacyGet   func() int
	// spread 把组的值摊成各 River 队列的 MaxWorkers。
	spread func(v int) map[string]int
	// minLimit 是请求下限（intel 聚合为六队列各 1 的地板，其余为 1）。
	minLimit int
}

// QueueCapacityManager 运行期热调各队列并发。
//
// River 队列换容量的唯一手段是 Queues().Remove + Add（v0.49 没有 in-place 修改）。
// Remove 的语义是「停止领取 + 等在跑作业收尾」，运行中作业不受影响（不会被取消），
// 但 Remove 调用本身要等到收尾——对 scan（作业可达 24h）不能同步干等。因此：
//   - 空窗（无在跑作业）：Remove+Add 同步完成，新容量立即生效；
//   - 有在跑作业：扩容转后台等空窗再换（期间按旧容量继续跑，吞吐不降）；
//     缩容转后台直接 Remove 排水（在跑作业不受影响地跑完，期间该队列暂停领取），
//     收尾后 Add 上新容量。
//
// 所有请求先过 ComputeConcurrencyBudget 钳制（超出 pgxpool 上限时按
// Gate→情报队列→通用队列→探测 压减，scan 不动），应用失败回滚本次已应用的
// 队列并报中文错误。管理器只在 master/all 进程装配；worker 不连数据库也不开
// Web 面，天然不可达。
type QueueCapacityManager struct {
	cfg      *config.Config
	executor *TaskExecutor // 可为 nil；用于 scan 扩容时抬高执行器容量上限

	mu        sync.Mutex
	groups    map[string]*capacityGroup
	desired   map[string]int  // 每组期望并发（含排空中待生效的值）
	riverCur  map[string]int  // 每个 River 队列当前生效的 MaxWorkers
	legacyCur map[string]int  // 每个进程内队列当前生效的并发
	draining  map[string]bool // River 队列名 → 有后台续办在途

	// applyMu 串行化 SetCapacities 的 plan+apply：applyTargets 在组间释放 m.mu
	// （River Remove 会等），不串行的话两个并发请求各按自己的 desired 基线 plan，
	// 失败回滚又按「本次应用前的旧值」覆写 desired，会把对方刚写入的值回拨成陈旧值。
	// TryLock：占用即拒绝（ErrQueueCapacityBusy → 409），不排队。
	applyMu sync.Mutex
}

// ErrQueueCapacityBusy 表示已有一轮容量调整在执行，本次没有受理——重试即可（管理器
// 串行化 plan+apply 的并发冲突）。处理器映射为 HTTP 409。
var ErrQueueCapacityBusy = errors.New("已有队列容量调整在执行，请稍后重试")

// riverRunningScanLimit 是单次在跑作业统计的读取上限。单队列在跑作业数受 MaxWorkers
// 约束（本管理器钳在 MaxNodeWorkers 以内），取其十倍留足余量；真到上限说明有管理器
// 之外的客户端在同队列跑作业，此时按「N+」报告下界，不谎报精确值。
const riverRunningScanLimit = 10 * MaxNodeWorkers

var (
	queueCapacityMu  sync.Mutex
	queueCapacityMgr *QueueCapacityManager
)

// InitQueueCapacityManager 装配进程级队列热调管理器（main 在全部队列启动后、
// 路由注册前调用一次）。各 River 客户端从进程级 Default 取，功能关闭时的 nil
// 客户端对应组自动缺席。worker 角色不会走到这里。
func InitQueueCapacityManager(cfg *config.Config, budget ConcurrencyBudget, executor *TaskExecutor) *QueueCapacityManager {
	m := newQueueCapacityManager(cfg, budget, executor)
	queueCapacityMu.Lock()
	queueCapacityMgr = m
	queueCapacityMu.Unlock()
	return m
}

// DefaultQueueCapacityManager 返回进程级管理器；未装配（worker / 测试）时为 nil。
func DefaultQueueCapacityManager() *QueueCapacityManager {
	queueCapacityMu.Lock()
	defer queueCapacityMu.Unlock()
	return queueCapacityMgr
}

// NewQueueCapacityManagerForTest 构造不挂进程级 Default 的管理器（处理器单测注入用；
// 生产装配走 InitQueueCapacityManager）。
func NewQueueCapacityManagerForTest(cfg *config.Config, budget ConcurrencyBudget) *QueueCapacityManager {
	return newQueueCapacityManager(cfg, budget, nil)
}

// LockApplyForTest 占住调整互斥位，仅供处理器并发冲突（409）单测使用。
func (m *QueueCapacityManager) LockApplyForTest() { m.applyMu.Lock() }

// UnlockApplyForTest 释放 LockApplyForTest 占用的互斥位。
func (m *QueueCapacityManager) UnlockApplyForTest() { m.applyMu.Unlock() }

// newQueueCapacityManager 构造管理器并登记全部可调组。测试可直接构造（无 River 客户端）。
func newQueueCapacityManager(cfg *config.Config, budget ConcurrencyBudget, executor *TaskExecutor) *QueueCapacityManager {
	m := &QueueCapacityManager{
		cfg:       cfg,
		executor:  executor,
		groups:    make(map[string]*capacityGroup),
		desired:   make(map[string]int),
		riverCur:  make(map[string]int),
		legacyCur: make(map[string]int),
		draining:  make(map[string]bool),
	}

	intelSpread := func(v int) map[string]int {
		w := ConcurrencyBudget{Intel: v}.IntelWorkers()
		return map[string]int{
			IntelIngestQueueName:   w.Ingest,
			IntelSignalQueueName:   w.Signal,
			IntelReportQueueName:   w.Report,
			PocAuditQueueName:      w.Audit,
			WatchMatchQueueName:    w.Watch,
			NotifyDeliverQueueName: w.Deliver,
		}
	}
	register := func(key, label string, get func(*ConcurrencyBudget) int, set func(*ConcurrencyBudget, int), g *capacityGroup, initial int) {
		g.key = key
		g.label = label
		g.budgetGet = get
		g.budgetSet = set
		if g.minLimit == 0 {
			g.minLimit = 1 // 组字面量里未声明的默认下限 1（intel 组自带 6 的地板）
		}
		m.groups[key] = g
		m.desired[key] = initial
		for name, w := range g.spread(initial) {
			if name != "" {
				m.riverCur[name] = w
			}
		}
		if g.legacyApply != nil {
			m.legacyCur[key] = initial
		}
	}

	// 组全部登记（客户端未装配的组 river 为空，应用时按「未启用」跳过，GET 能
	// 看到全部可调队列）；随后把进程级 Default 客户端挂上去。
	register(QueueCapKeyScan, "侦察扫描",
		func(b *ConcurrencyBudget) int { return b.Scan },
		func(b *ConcurrencyBudget, v int) { b.Scan = v },
		&capacityGroup{
			spread: func(v int) map[string]int { return map[string]int{ScanQueueName: v} },
		}, budget.Scan)
	register(QueueCapKeyGate, "采集 AI 影子判定",
		func(b *ConcurrencyBudget) int { return b.Gate },
		func(b *ConcurrencyBudget, v int) { b.Gate = v },
		&capacityGroup{
			spread: func(v int) map[string]int { return map[string]int{CollectionGateQueueName: v} },
		}, budget.Gate)
	register(QueueCapKeySentinelCollect, "哨兵采集",
		func(b *ConcurrencyBudget) int { return b.Collect },
		func(b *ConcurrencyBudget, v int) { b.Collect = v },
		&capacityGroup{
			spread: func(v int) map[string]int { return map[string]int{SentinelCollectQueueName: v} },
		}, budget.Collect)
	register(QueueCapKeySentinelJudge, "哨兵判定",
		func(b *ConcurrencyBudget) int { return b.Judge },
		func(b *ConcurrencyBudget, v int) { b.Judge = v },
		&capacityGroup{
			spread: func(v int) map[string]int { return map[string]int{SentinelJudgeQueueName: v} },
		}, budget.Judge)
	register(QueueCapKeyIntel, "情报队列（归并/研判/审计/匹配/投递/信号）",
		func(b *ConcurrencyBudget) int { return b.Intel },
		func(b *ConcurrencyBudget, v int) { b.Intel = v },
		&capacityGroup{
			spread:   intelSpread,
			minLimit: intelBudgetFloor,
		}, budget.Intel)
	// 通用队列（task_jobs）：进程内 worker 池，由路由装配把 SetWorkers 挂进来
	//（RegisterLegacyQueueCapacity）；没挂上时按「未启用」跳过。
	register(QueueCapKeyGeneric, "通用队列（task_jobs）",
		func(b *ConcurrencyBudget) int { return b.TaskQueue },
		func(b *ConcurrencyBudget, v int) { b.TaskQueue = v },
		&capacityGroup{
			spread: func(v int) map[string]int { return map[string]int{"": v} },
		}, budget.TaskQueue)

	attach := func(key string, client *river.Client[pgx.Tx], names ...string) {
		if client == nil {
			return
		}
		g := m.groups[key]
		g.river = make(map[string]*river.Client[pgx.Tx], len(names))
		for _, name := range names {
			g.river[name] = client
		}
	}
	attach(QueueCapKeyScan, DefaultScanQueue().RiverClient(), ScanQueueName)
	attach(QueueCapKeyGate, DefaultCollectionGateQueue().RiverClient(), CollectionGateQueueName)
	sentinel := DefaultSentinelQueue().RiverClient()
	if sentinel != nil {
		attach(QueueCapKeySentinelCollect, sentinel, SentinelCollectQueueName)
		attach(QueueCapKeySentinelJudge, sentinel, SentinelJudgeQueueName)
	}
	attach(QueueCapKeyIntel, DefaultIntelQueue().RiverClient(),
		IntelIngestQueueName, IntelSignalQueueName, IntelReportQueueName,
		PocAuditQueueName, WatchMatchQueueName, NotifyDeliverQueueName)

	if executor != nil {
		executor.SetCapacityRaiser(m.RaiseScanCapacity)
	}
	return m
}

// RegisterLegacyQueueCapacity 给 generic 组挂上进程内队列的在线改法（路由装配时调用；
// 数据层未就绪导致通用队列不存在时不挂，该组在应用时按「队列未启用」跳过）。
func (m *QueueCapacityManager) RegisterLegacyQueueCapacity(apply func(n int) error, get func() int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.groups[QueueCapKeyGeneric]
	if g == nil {
		return
	}
	g.legacyApply = apply
	g.legacyGet = get
	if v := get(); v > 0 {
		m.legacyCur[QueueCapKeyGeneric] = v
		m.desired[QueueCapKeyGeneric] = v
	}
}

// ErrQueueCapacityApply 标记「预算校验通过，但落到队列时失败」——参数没错，
// 是运行态问题；handler 据此把这类失败映射为 500 而不是 400。
var ErrQueueCapacityApply = errors.New("队列容量应用失败")

// queueCapacityApplyError 包装 applyTargets 的错误：消息原样透出（已是中文），
// errors.Is 可识别哨兵。
type queueCapacityApplyError struct{ err error }

func (e *queueCapacityApplyError) Error() string        { return e.err.Error() }
func (e *queueCapacityApplyError) Unwrap() error        { return e.err }
func (e *queueCapacityApplyError) Is(target error) bool { return target == ErrQueueCapacityApply }

// sortedGroupKeys 返回按 key 排序的组键，保证多队列应用顺序确定（可回滚、可复现）。
func (m *QueueCapacityManager) sortedGroupKeys() []string {
	keys := make([]string, 0, len(m.groups))
	for k := range m.groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// plan 把请求值代入预算做钳制，返回每组的生效值与被钳制说明。纯计算，可单测。
// 基线代入 desired（上次热调只改了运行态，config 还是旧数，不代入会算错总预算），
// 再代入请求值，重算 Total 后按既有顺序夹紧。
func (m *QueueCapacityManager) plan(req map[string]int) (map[string]int, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.planLocked(req)
}

func (m *QueueCapacityManager) planLocked(req map[string]int) (map[string]int, []string, error) {
	b := ComputeConcurrencyBudget(m.cfg)
	for _, key := range m.sortedGroupKeys() {
		if v := m.desired[key]; v > 0 {
			m.groups[key].budgetSet(&b, v)
		}
	}

	notes := make([]string, 0, 4)
	for key, v := range req {
		g := m.groups[key]
		if g == nil {
			return nil, nil, fmt.Errorf("不支持的队列 %q（可调：%s）", key, strings.Join(m.sortedGroupKeys(), "、"))
		}
		if v < 1 {
			return nil, nil, fmt.Errorf("队列 %s 并发至少为 1", key)
		}
		if v > MaxNodeWorkers {
			notes = append(notes, fmt.Sprintf("%s 请求并发 %d 超过单进程上限 %d，已钳到上限", key, v, MaxNodeWorkers))
			v = MaxNodeWorkers
		}
		if v < g.minLimit {
			notes = append(notes, fmt.Sprintf("%s 并发下限为 %d（River 队列不接受 0 worker），已从 %d 抬到下限", key, g.minLimit, v))
			v = g.minLimit
		}
		g.budgetSet(&b, v)
	}

	b.Total = b.budgetTotal()
	b.clampToMaxConns()
	notes = append(notes, b.Warnings...)

	targets := make(map[string]int, len(m.groups))
	for _, key := range m.sortedGroupKeys() {
		targets[key] = m.groups[key].budgetGet(&b)
	}
	return targets, notes, nil
}

// SetCapacities 应用一组队列容量请求。返回每组生效值（含排水中的待生效值）、
// 被钳制说明；任一队列应用失败时回滚本次已应用的队列并返回中文错误。
// plan+apply 整体串行：已有一轮在执行即返回 ErrQueueCapacityBusy（不排队）。
func (m *QueueCapacityManager) SetCapacities(ctx context.Context, req map[string]int) (map[string]int, []string, error) {
	if m == nil {
		return nil, nil, errors.New("队列热调管理器未装配（仅 master/all 角色可用）")
	}
	if !m.applyMu.TryLock() {
		return nil, nil, ErrQueueCapacityBusy
	}
	defer m.applyMu.Unlock()
	m.mu.Lock()
	targets, notes, err := m.planLocked(req)
	m.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}

	effective, applyNotes, err := m.applyTargets(ctx, targets)
	if err != nil {
		return nil, nil, err
	}
	return effective, append(notes, applyNotes...), nil
}

// applyTargets 把目标值落到各队列（m.mu 不持有：River Remove 会等）。应用顺序按
// 组键排序；任一组失败即回滚已应用组并返回中文错误。
func (m *QueueCapacityManager) applyTargets(ctx context.Context, targets map[string]int) (map[string]int, []string, error) {
	notes := make([]string, 0, 4)
	type done struct {
		key string
		old int
	}
	var applied []done

	m.mu.Lock()
	for _, key := range m.sortedGroupKeys() {
		target := targets[key]
		if target == m.desired[key] {
			continue
		}
		old := m.desired[key]
		m.mu.Unlock()

		note, err := m.applyGroup(ctx, m.groups[key], target)
		notes = append(notes, note...)

		m.mu.Lock()
		if err != nil {
			// 回滚本次已应用的组（含当前组）：把期望值拨回去并按同一路径落盘。
			var rolledBack, failed []string
			for i := len(applied) - 1; i >= 0; i-- {
				rk := applied[i].key
				m.desired[rk] = applied[i].old
				if _, rerr := m.applyGroupLocked(context.Background(), m.groups[rk], applied[i].old); rerr != nil {
					failed = append(failed, rk)
				} else {
					rolledBack = append(rolledBack, rk)
				}
			}
			m.desired[key] = old
			if _, rerr := m.applyGroupLocked(context.Background(), m.groups[key], old); rerr != nil {
				failed = append(failed, key)
			} else {
				rolledBack = append(rolledBack, key)
			}
			msg := fmt.Errorf("调整队列并发失败（%s）：%w", key, err)
			if len(rolledBack) > 0 {
				msg = fmt.Errorf("调整队列并发失败（%s）：%w；已回滚：%s", key, err, strings.Join(rolledBack, "、"))
			}
			if len(failed) > 0 {
				msg = fmt.Errorf("%w；回滚失败（需人工核对）：%s", msg, strings.Join(failed, "、"))
			}
			effective := m.snapshotDesiredLocked()
			m.mu.Unlock()
			return effective, notes, &queueCapacityApplyError{err: msg}
		}
		applied = append(applied, done{key: key, old: old})
	}
	effective := m.snapshotDesiredLocked()
	m.mu.Unlock()
	return effective, notes, nil
}

// snapshotDesiredLocked 返回各组期望值的快照（含排空中待生效的值）。
func (m *QueueCapacityManager) snapshotDesiredLocked() map[string]int {
	out := make(map[string]int, len(m.desired))
	for k, v := range m.desired {
		out[k] = v
	}
	return out
}

// applyGroup 应用单组（不持锁）；返回说明与错误。
func (m *QueueCapacityManager) applyGroup(ctx context.Context, g *capacityGroup, target int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyGroupLocked(ctx, g, target)
}

func (m *QueueCapacityManager) applyGroupLocked(ctx context.Context, g *capacityGroup, target int) ([]string, error) {
	notes := []string{}
	prevDesired := m.desired[g.key]

	// 期望值先落账：后台续办（排水/等空窗）结束时按 desired 落 River，回滚改
	// desired 即可让在途续办自动落回旧值。
	m.desired[g.key] = target

	if g.legacyApply != nil {
		if err := g.legacyApply(target); err != nil {
			return notes, fmt.Errorf("调整 %s worker 数失败: %w", g.label, err)
		}
		if g.legacyGet != nil {
			m.legacyCur[g.key] = g.legacyGet()
		} else {
			m.legacyCur[g.key] = target
		}
		return notes, nil
	}
	if len(g.river) == 0 {
		// 未启用（客户端未装配）：不登记期望值——预算基线维持 config 值，
		// GET 也不显示虚假的 pending；说明里写清楚这次请求没有落点。
		m.desired[g.key] = prevDesired
		notes = append(notes, fmt.Sprintf("%s 当前未启用（客户端未装配），本次请求不生效", g.label))
		return notes, nil
	}

	spread := g.spread(target)
	names := make([]string, 0, len(spread))
	for name := range spread {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		client := g.river[name]
		newWorkers := spread[name]
		curWorkers := m.riverCur[name]
		if newWorkers == curWorkers || client == nil {
			continue
		}
		if m.draining[name] {
			// 已有后台续办在途：desired 已更新，它会落到新值。
			notes = append(notes, fmt.Sprintf("%s 队列已在后台换容量，本次请求将在其完成后生效", name))
			continue
		}

		running, err := riverRunningJobs(client, name)
		if err != nil {
			return notes, fmt.Errorf("查询 %s 在跑作业失败: %w", name, err)
		}
		if running == 0 {
			// 空窗：同步换。Remove 窗口内若恰好有作业被领取，Remove 会转入排水，
			// 窗口超时后落到下面的后台续办。
			rmCtx, cancel := context.WithTimeout(ctx, queueCapRemoveWindow)
			rmErr := client.Queues().Remove(rmCtx, name)
			cancel()
			removed := rmErr == nil || isQueueNotFound(rmErr) // 未注册＝上一轮已移除，等同成功
			switch {
			case removed:
				if err := client.Queues().Add(name, river.QueueConfig{MaxWorkers: newWorkers}); err != nil {
					// Add 失败：把旧容量加回去（尽力），再报错触发回滚。
					if addErr := client.Queues().Add(name, river.QueueConfig{MaxWorkers: curWorkers}); addErr != nil {
						log.Printf("[QueueCapacity] 恢复 %s 旧容量 %d 失败: %v", name, curWorkers, addErr)
					}
					return notes, fmt.Errorf("重设 %s 队列容量失败: %w", name, err)
				}
				m.riverCur[name] = newWorkers
				m.afterScanCapacityLocked(g, target)
				continue
			case errors.Is(rmErr, context.DeadlineExceeded), errors.Is(rmErr, context.Canceled):
				// 有作业在跑：转后台。扩容等空窗（不降当前吞吐），缩容直接排水。
			default:
				return notes, fmt.Errorf("移除 %s 生产者失败: %w", name, rmErr)
			}
		}
		waitQuiet := newWorkers > curWorkers
		// running 是真实在跑数（上限见 riverRunningScanLimit），提示里如实插值。
		if waitQuiet {
			notes = append(notes, fmt.Sprintf("%s 有 %s 个在跑作业，扩容将在空窗自动生效（期间按旧容量继续领取）", name, runningJobsText(running)))
		} else {
			notes = append(notes, fmt.Sprintf("%s 有 %s 个在跑作业，缩容将在作业收尾后生效（期间该队列暂停领取新作业，在跑作业不受影响）", name, runningJobsText(running)))
		}
		m.draining[name] = true
		GoSafe("queue-capacity-"+name, func() { m.drainApplyRiver(g, name, waitQuiet) })
	}
	return notes, nil
}

// drainApplyRiver 是换容量的后台续办：waitQuiet=true（扩容）轮询等空窗再 Remove+Add；
// waitQuiet=false（缩容）直接 Remove 排水，River 保证在跑作业不受影响地跑完。
// 结束后按 desired 落容量——中途的回滚 / 新请求改了 desired 也会被正确跟上。
func (m *QueueCapacityManager) drainApplyRiver(g *capacityGroup, name string, waitQuiet bool) {
	defer func() {
		m.mu.Lock()
		delete(m.draining, name)
		m.mu.Unlock()
	}()

	client := g.river[name]
	if client == nil {
		return
	}
	if waitQuiet {
		// 扩容等空窗：避免 Remove 的排空语义让队列在在跑作业收尾前停止领取。
		// 最多等 1 小时（120 × 30s）；还不空就走 Remove 排水路径——在跑作业
		// 不受影响地跑完，只是期间队列暂停领取（与缩容同语义）。
		for attempt := 0; attempt < 120; attempt++ {
			running, err := riverRunningJobs(client, name)
			if err == nil && running == 0 {
				break
			}
			if err != nil {
				log.Printf("[QueueCapacity] %s 空窗查询失败（%d/120）: %v", name, attempt+1, err)
			}
			time.Sleep(queueCapQuietPoll)
		}
	}
	// Remove 用不限时上下文：有作业在跑就等它收尾（River 保证运行中作业不受影响）。
	// QueueNotFoundError＝队列已注销（前一轮已移除），等同成功直接补 Add。
	var rmErr error
	for attempt := 0; attempt < 3; attempt++ {
		if rmErr = client.Queues().Remove(context.Background(), name); rmErr == nil || isQueueNotFound(rmErr) {
			rmErr = nil
			break
		}
		log.Printf("[QueueCapacity] %s 移除生产者失败（第 %d 次）: %v", name, attempt+1, rmErr)
		time.Sleep(5 * time.Second)
	}
	if rmErr != nil {
		log.Printf("[QueueCapacity] %s 换容量放弃：移除生产者连续失败 %v（队列停在排空状态，重启或重试热调可恢复）", name, rmErr)
		return
	}

	// 新容量按最新 desired 计算（回滚 / 并发请求都能正确落回）。
	m.mu.Lock()
	workers := g.spread(m.desired[g.key])[name]
	m.mu.Unlock()

	var addErr error
	for attempt := 0; attempt < 3; attempt++ {
		if addErr = client.Queues().Add(name, river.QueueConfig{MaxWorkers: workers}); addErr == nil {
			break
		}
		log.Printf("[QueueCapacity] %s 重设容量 %d 失败（第 %d 次）: %v", name, workers, attempt+1, addErr)
		time.Sleep(5 * time.Second)
	}
	if addErr != nil {
		log.Printf("[QueueCapacity] %s 换容量失败：新容量 %d 未生效（%v），请重新发起热调", name, workers, addErr)
		return
	}

	m.mu.Lock()
	m.riverCur[name] = workers
	m.afterScanCapacityLocked(g, m.desired[g.key])
	m.mu.Unlock()
	log.Printf("[QueueCapacity] %s 队列容量已生效：MaxWorkers=%d", name, workers)
}

// afterScanCapacityLocked 在 scan 容量实际变化后同步执行器上限，保证 all 模式
// 本地并发（执行器信号量）跟得上 River 的新闸门。master 派单只受 River 闸门
// 约束，不受信号量影响。
func (m *QueueCapacityManager) afterScanCapacityLocked(g *capacityGroup, target int) {
	if g.key != QueueCapKeyScan || m.executor == nil {
		return
	}
	m.executor.RaiseCapacityCeiling(target)
}

// RaiseScanCapacity 把 scan 队列容量热调到 requested（过预算钳制），返回 River
// 接受的容量值（可能是等空窗 / 排水中待生效的值——River 闸门尚未抬高，但请求
// 已被接受）。管理器未装配或失败返回 0，调用方回退「夹回启动容量」旧行为。
// 由 TaskExecutor.SetMaxTasks 在节点心跳里调用，只处理扩容；撞上正在执行的另一轮
// 调整（ErrQueueCapacityBusy）同样返回 0，下一次心跳自然重试。
func (m *QueueCapacityManager) RaiseScanCapacity(requested int) int {
	if m == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	effective, _, err := m.SetCapacities(ctx, map[string]int{QueueCapKeyScan: requested})
	if err != nil {
		log.Printf("[QueueCapacity] 扫描队列扩容到 %d 失败，维持现有并发: %v", requested, err)
		return 0
	}
	return effective[QueueCapKeyScan]
}

// isQueueNotFound 识别「队列生产者不存在」：Remove 对已注销的队列报此错，
// 换容量续办把它当作已完成的 Remove。
func isQueueNotFound(err error) bool {
	var notFound *river.QueueNotFoundError
	return errors.As(err, &notFound)
}

// riverRunningJobs 统计某队列当前 running 的作业数（>0 即有在跑）。读取上限
// riverRunningScanLimit：到达上限返回的就是下界（调用方按「N+」展示）。
func riverRunningJobs(client *river.Client[pgx.Tx], queue string) (int, error) {
	res, err := client.JobList(context.Background(),
		river.NewJobListParams().Queues(queue).States(rivertype.JobStateRunning).First(riverRunningScanLimit))
	if err != nil {
		return 0, err
	}
	return len(res.Jobs), nil
}

// runningJobsText 在跑作业数的展示文本：到达读取上限时带「+」表明是下界。
func runningJobsText(n int) string {
	if n >= riverRunningScanLimit {
		return fmt.Sprintf("%d+", n)
	}
	return strconv.Itoa(n)
}

// QueueCapacityView 是单个可调队列的当前状态。
type QueueCapacityView struct {
	Queue   string `json:"queue"`
	Label   string `json:"label"`
	Current int    `json:"current"` // 当前生效并发
	Pending int    `json:"pending"` // 排空中待生效的增量（>0 表示有后台换容量在途）
	Min     int    `json:"min"`     // 请求下限
	Max     int    `json:"max"`     // 请求上限（单进程硬上限）
	Paused  bool   `json:"paused"`  // River 队列是否处于换容量排水 / 等空窗
}

// QueueBudgetView 是预算快照：代入当前期望值后的总额与 pgxpool 上限。
type QueueBudgetView struct {
	Total    int `json:"total"`
	MaxConns int `json:"max_conns"`
}

// QueueCapacityStatus 是 GET /api/queue/capacity 的响应体。
type QueueCapacityStatus struct {
	Queues []QueueCapacityView `json:"queues"`
	Budget QueueBudgetView     `json:"budget"`
}

// Status 汇总当前生效值、排空中的待生效值与预算快照。
func (m *QueueCapacityManager) Status() *QueueCapacityStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	status := &QueueCapacityStatus{Queues: make([]QueueCapacityView, 0, len(m.groups))}
	for _, key := range m.sortedGroupKeys() {
		g := m.groups[key]
		view := QueueCapacityView{
			Queue:  key,
			Label:  g.label,
			Min:    g.minLimit,
			Max:    MaxNodeWorkers,
			Paused: false,
		}
		if g.legacyApply != nil {
			view.Current = m.legacyCur[key]
		} else if len(g.river) > 0 {
			cur := 0
			for name := range g.river {
				cur += m.riverCur[name]
				if m.draining[name] {
					view.Paused = true
				}
			}
			view.Current = cur
		}
		// 未启用的组（river 空、无 legacy）Current/Pending 保持 0；已启用的组
		// Pending = 期望 − 当前生效（>0 表示有后台换容量在途）。
		if len(g.river) > 0 || g.legacyApply != nil {
			view.Pending = m.desired[key] - view.Current
			if view.Pending < 0 {
				view.Pending = 0
			}
		}
		status.Queues = append(status.Queues, view)
	}

	// 预算快照：无请求的 plan 即当前基线的钳制结果。
	targets, _, err := m.planLocked(nil)
	if err == nil {
		b := ComputeConcurrencyBudget(m.cfg)
		for _, key := range m.sortedGroupKeys() {
			m.groups[key].budgetSet(&b, targets[key])
		}
		b.Total = b.budgetTotal()
		status.Budget = QueueBudgetView{Total: b.Total, MaxConns: b.MaxConns}
	}
	return status
}
