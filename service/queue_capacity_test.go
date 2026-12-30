package service

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// TestQueueCapacitySetCapacitiesSerializesConcurrentApplies 并发调整串行化：
// 一轮调整停在应用阶段时，并发请求被拒（ErrQueueCapacityBusy → 409）而不是带着
// 陈旧基线进去；那轮完成后重试成功，且以其落账的值为基线（期望值不被回拨）。
func TestQueueCapacitySetCapacitiesSerializesConcurrentApplies(t *testing.T) {
	m := newTestCapacityManager(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	genericWorkers := 10
	m.groups[QueueCapKeyGeneric].legacyApply = func(n int) error {
		if n == 7 { // 第一轮的应用停在里头，把「组间释放 m.mu」的窗口撑开
			once.Do(func() {
				close(entered)
				<-release
			})
		}
		genericWorkers = n
		return nil
	}
	m.groups[QueueCapKeyGeneric].legacyGet = func() int { return genericWorkers }

	done := make(chan error, 1)
	go func() {
		_, _, err := m.SetCapacities(context.Background(), map[string]int{QueueCapKeyGeneric: 7})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("第一轮调整未进入应用阶段")
	}

	// 第一轮持有调整互斥位：并发请求立即被拒，不动任何期望值
	if _, _, err := m.SetCapacities(context.Background(), map[string]int{QueueCapKeyGeneric: 6}); !errors.Is(err, ErrQueueCapacityBusy) {
		t.Fatalf("并发调整应返回 ErrQueueCapacityBusy，得到 %v", err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("第一轮调整应成功: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("第一轮调整未返回")
	}

	// 位已归还：重试成功，基线是第一轮落账的 7，最终落 6
	effective, _, err := m.SetCapacities(context.Background(), map[string]int{QueueCapKeyGeneric: 6})
	if err != nil {
		t.Fatalf("位归还后重试应成功: %v", err)
	}
	if effective[QueueCapKeyGeneric] != 6 || genericWorkers != 6 || m.desired[QueueCapKeyGeneric] != 6 {
		t.Fatalf("重试应落到 6: effective=%d workers=%d desired=%d",
			effective[QueueCapKeyGeneric], genericWorkers, m.desired[QueueCapKeyGeneric])
	}
}

// TestRunningJobsText 在跑作业数展示：未到读取上限如实给数字，到了上限带「+」表明是下界。
func TestRunningJobsText(t *testing.T) {
	if got := runningJobsText(0); got != "0" {
		t.Errorf("0 → %q", got)
	}
	if got := runningJobsText(3); got != "3" {
		t.Errorf("3 → %q", got)
	}
	if got := runningJobsText(riverRunningScanLimit); got != "640+" {
		t.Errorf("到达上限应带 +，得到 %q", got)
	}
}

// newTestCapacityManager 构造无 River 客户端的管理器：组全登记（客户端缺席按
// 「未启用」处理），预算钳制逻辑与生产一致。基线总额恰好 52 = max_conns（含仓级审计 2），
// 留零余量便于构造超预算场景。
func newTestCapacityManager(t *testing.T) *QueueCapacityManager {
	t.Helper()
	cfg := &config.Config{}
	cfg.Node.MaxTasks = 5
	cfg.Collection.GateWorkers = 4
	cfg.Sentinel.CollectWorkers = 4
	cfg.Sentinel.JudgeWorkers = 8
	cfg.Scanner.WorkerCount = 10
	cfg.Postgres.MaxConns = 52 // 总额 52：含仓级审计队列 audit=2
	return newQueueCapacityManager(cfg, ComputeConcurrencyBudget(cfg), nil)
}

func TestQueueCapacityPlanWithinBudget(t *testing.T) {
	m := newTestCapacityManager(t)
	// 基线总额 52 = max_conns：scan +3 必须挤其他队列，这里改用带余量的请求
	// 单独验证「预算内不动别人」。先放大 max_conns 制造余量。
	m.cfg.Postgres.MaxConns = 80
	targets, notes, err := m.plan(map[string]int{QueueCapKeyScan: 8, QueueCapKeyGate: 4})
	if err != nil {
		t.Fatalf("预算内请求不应报错: %v", err)
	}
	if targets[QueueCapKeyScan] != 8 {
		t.Fatalf("scan 应为请求值 8: %d", targets[QueueCapKeyScan])
	}
	if targets[QueueCapKeyGate] != 4 {
		t.Fatalf("预算充足时其他队列不应被压减: gate=%d", targets[QueueCapKeyGate])
	}
	if len(notes) != 0 {
		t.Fatalf("预算内不应产生钳制说明: %v", notes)
	}
}

func TestQueueCapacityPlanSqueezesAuxWhenOverBudget(t *testing.T) {
	m := newTestCapacityManager(t)
	// scan 5→60 推高总额超 max_conns=52：夹紧顺序 Gate→情报队列→仓级审计→通用队列→探测，scan 不动。
	targets, notes, err := m.plan(map[string]int{QueueCapKeyScan: 60})
	if err != nil {
		t.Fatalf("不应报错: %v", err)
	}
	if targets[QueueCapKeyScan] != 60 {
		t.Fatalf("scan 不应被夹紧（预算口径 scan 不动）: %d", targets[QueueCapKeyScan])
	}
	if targets[QueueCapKeyGate] >= 4 {
		t.Fatalf("应先压 Gate: gate=%d", targets[QueueCapKeyGate])
	}
	if targets[QueueCapKeyIntel] < intelBudgetFloor {
		t.Fatalf("情报队列夹紧不应击穿地板: intel=%d", targets[QueueCapKeyIntel])
	}
	if len(notes) == 0 {
		t.Fatal("被钳制时必须给出说明")
	}
}

func TestQueueCapacityPlanScanClampedToHardLimit(t *testing.T) {
	m := newTestCapacityManager(t)
	m.cfg.Postgres.MaxConns = 500
	targets, notes, err := m.plan(map[string]int{QueueCapKeyScan: 999})
	if err != nil {
		t.Fatalf("不应报错: %v", err)
	}
	if targets[QueueCapKeyScan] != MaxNodeWorkers {
		t.Fatalf("scan 应钳到单进程上限 %d: %d", MaxNodeWorkers, targets[QueueCapKeyScan])
	}
	if !slices.Contains(notes, "scan 请求并发 999 超过单进程上限 64，已钳到上限") {
		t.Fatalf("应有钳制说明: %v", notes)
	}
}

func TestQueueCapacityPlanIntelFloor(t *testing.T) {
	m := newTestCapacityManager(t)
	m.cfg.Postgres.MaxConns = 500
	targets, notes, err := m.plan(map[string]int{QueueCapKeyIntel: 2})
	if err != nil {
		t.Fatalf("不应报错: %v", err)
	}
	if targets[QueueCapKeyIntel] != intelBudgetFloor {
		t.Fatalf("intel 汇总应抬到下限 %d: %d", intelBudgetFloor, targets[QueueCapKeyIntel])
	}
	if len(notes) == 0 {
		t.Fatal("抬到下限时必须给出说明")
	}
}

func TestQueueCapacityPlanKeepsPreviousTuneAsBaseline(t *testing.T) {
	m := newTestCapacityManager(t)
	// 先热调 generic 到 7（legacy 应用成功 → desired 落账），再单独请求 scan=8：
	// 基线必须代入 desired（generic=7）而非 config（generic=10），否则总额算成
	// 55 会把 Gate 挤到 1。正确代入时总额 52 ≤ max_conns，gate 保持 4。
	genericWorkers := 10
	m.groups[QueueCapKeyGeneric].legacyApply = func(n int) error {
		genericWorkers = n
		return nil
	}
	m.groups[QueueCapKeyGeneric].legacyGet = func() int { return genericWorkers }

	if _, _, err := m.SetCapacities(context.Background(), map[string]int{QueueCapKeyGeneric: 7}); err != nil {
		t.Fatalf("预热调失败: %v", err)
	}
	if genericWorkers != 7 {
		t.Fatalf("预热调应生效: %d", genericWorkers)
	}
	targets, _, err := m.plan(map[string]int{QueueCapKeyScan: 8})
	if err != nil {
		t.Fatalf("不应报错: %v", err)
	}
	if targets[QueueCapKeyGate] != 4 {
		t.Fatalf("基线应代入上次热调值（generic=7），gate 不应被挤: gate=%d", targets[QueueCapKeyGate])
	}
}

func TestQueueCapacityPlanRejectsInvalidRequest(t *testing.T) {
	m := newTestCapacityManager(t)
	if _, _, err := m.plan(map[string]int{"no_such_queue": 3}); err == nil {
		t.Fatal("未知队列应报错")
	}
	if _, _, err := m.plan(map[string]int{QueueCapKeyScan: 0}); err == nil {
		t.Fatal("并发 <1 应报错")
	}
}

func TestQueueCapacityApplyLegacyAndSkipDisabled(t *testing.T) {
	// generic 走 legacy 落盘；scan 客户端缺席按「未启用」跳过且不登记期望值。
	m := newTestCapacityManager(t)
	genericWorkers := 10
	m.groups[QueueCapKeyGeneric].legacyApply = func(n int) error {
		genericWorkers = n
		return nil
	}
	m.groups[QueueCapKeyGeneric].legacyGet = func() int { return genericWorkers }

	targets, notes, err := m.SetCapacities(context.Background(), map[string]int{
		QueueCapKeyGeneric: 7,
		QueueCapKeyScan:    9,
	})
	if err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	if genericWorkers != 7 {
		t.Fatalf("legacy 队列 worker 数应改为 7: %d", genericWorkers)
	}
	if targets[QueueCapKeyGeneric] != 7 {
		t.Fatalf("生效值应为 7: %d", targets[QueueCapKeyGeneric])
	}
	if targets[QueueCapKeyScan] != 5 {
		t.Fatalf("未启用的 scan 不应登记期望值（保持基线 5）: %d", targets[QueueCapKeyScan])
	}
	if len(notes) == 0 {
		t.Fatal("未启用队列应留说明")
	}
}

func TestQueueCapacityApplyFailureRollsBack(t *testing.T) {
	m := newTestCapacityManager(t)
	calls := 0
	genericWorkers := 10
	boom := errors.New("boom")
	apply := func(n int) error {
		calls++
		// 第 1 次：generic=7 应用成功；第 2 次：scan=9 失败 → 触发回滚；
		// 回滚第 3 次：generic 回 10。
		if calls == 2 {
			return boom
		}
		genericWorkers = n
		return nil
	}
	m.groups[QueueCapKeyGeneric].legacyApply = apply
	m.groups[QueueCapKeyGeneric].legacyGet = func() int { return genericWorkers }
	m.groups[QueueCapKeyScan].legacyApply = apply

	_, _, err := m.SetCapacities(context.Background(), map[string]int{
		QueueCapKeyGeneric: 7,
		QueueCapKeyScan:    9,
	})
	if err == nil {
		t.Fatal("应用失败必须报错")
	}
	if !errors.Is(err, ErrQueueCapacityApply) {
		t.Fatalf("失败应标记为运行态错误: %v", err)
	}
	if m.desired[QueueCapKeyGeneric] != 10 || m.legacyCur[QueueCapKeyGeneric] != 10 {
		t.Fatalf("generic 应回滚到原值 10: desired=%d legacy=%d",
			m.desired[QueueCapKeyGeneric], m.legacyCur[QueueCapKeyGeneric])
	}
	if m.desired[QueueCapKeyScan] != 5 {
		t.Fatalf("scan 应回滚到原值 5: %d", m.desired[QueueCapKeyScan])
	}
}

func TestQueueCapacityStatusShape(t *testing.T) {
	m := newTestCapacityManager(t)
	s := m.Status()
	if s == nil {
		t.Fatal("Status 不应为 nil")
	}
	keys := make([]string, 0, len(s.Queues))
	for _, q := range s.Queues {
		keys = append(keys, q.Queue)
	}
	for _, want := range []string{QueueCapKeyScan, QueueCapKeyGate, QueueCapKeySentinelCollect, QueueCapKeySentinelJudge, QueueCapKeyIntel, QueueCapKeyGeneric} {
		if !slices.Contains(keys, want) {
			t.Fatalf("状态缺队列 %s: %v", want, keys)
		}
	}
	if s.Budget.MaxConns != 52 {
		t.Fatalf("预算上限应为 52: %d", s.Budget.MaxConns)
	}
}

func TestTaskExecutorSetMaxTasksRaiseViaRaiser(t *testing.T) {
	e := NewTaskExecutor(5)
	// 管理器不可用：夹回启动容量（旧行为，即 12-16 报告 §3.7 的「调大被夹回」）。
	if got := e.SetMaxTasks(10); got != 5 {
		t.Fatalf("无 raiser 时应夹回 5: %d", got)
	}
	// raiser 接受 12：容量与返回值都到 12。
	e.SetCapacityRaiser(func(n int) int { return 12 })
	if got := e.SetMaxTasks(15); got != 12 {
		t.Fatalf("raiser 接受 12，应返回 12: %d", got)
	}
	if e.maxTasks.Load() != 12 {
		t.Fatalf("maxTasks 应为 12: %d", e.maxTasks.Load())
	}
	// 请求低于新容量：直接生效，不动 raiser。
	if got := e.SetMaxTasks(3); got != 3 || e.maxTasks.Load() != 3 {
		t.Fatalf("调低应即时生效: got=%d maxTasks=%d", got, e.maxTasks.Load())
	}
	// RaiseCapacityCeiling：maxTasks 已被手动调低（3 != 旧容量 12），保持不跟随。
	e.RaiseCapacityCeiling(20)
	if e.maxTasks.Load() != 3 {
		t.Fatalf("maxTasks 被手动调低后不应跟随上限抬高: %d", e.maxTasks.Load())
	}
	// 未手动调低的执行器：上限抬 high 时 maxTasks 跟随。
	e2 := NewTaskExecutor(5)
	e2.RaiseCapacityCeiling(20)
	if e2.maxTasks.Load() != 20 {
		t.Fatalf("未手动调低时 maxTasks 应跟随上限: %d", e2.maxTasks.Load())
	}
}
