package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/backup"
)

// 更新互斥的进程内部分：CAS 冲突、维护互斥位（备份/恢复 ↔ 自更新）与 KV 标记残留
// 判定。KV 读写依赖数据库，单测不打库——repo.Default() 为 nil 时读写全部退化为
// no-op（已在实现里兜住）。

// setStageForTest 置更新阶段（进程内 CAS 的互斥位），测试结束还原为 Idle。
func setStageForTest(t *testing.T, st UpdateState) {
	t.Helper()
	restore := SetUpdateStageForTest(st)
	t.Cleanup(restore)
}

// waitUntil 轮询等待异步条件成立（上限 5 秒）；超限按测试失败处理。
func waitUntil(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等待超时：%s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestStartSelfUpdateConflictBusy CAS 第一道保险：stage 处于过渡态时再次触发
// 返回 ErrUpdateInProgress（处理器映射为真实 HTTP 409），且不启动更新协程。
func TestStartSelfUpdateConflictBusy(t *testing.T) {
	updateMu.Lock()
	old := updateState
	updateState = UpdateState{Stage: UpdateDownloading, StartedAt: "2026-01-02 15:04:05"}
	updateMu.Unlock()
	t.Cleanup(func() {
		updateMu.Lock()
		updateState = old
		updateMu.Unlock()
	})

	_, busy, err := StartSelfUpdate("v9.9.9")
	if !errors.Is(err, ErrUpdateInProgress) {
		t.Fatalf("在途再次触发应返回 ErrUpdateInProgress，得到 %v", err)
	}
	if busy.Known {
		t.Errorf("数据层未初始化时 busy.Known 应为 false")
	}
	updateMu.Lock()
	defer updateMu.Unlock()
	if updateState.Stage != UpdateDownloading {
		t.Errorf("冲突路径不应改动 stage，实际 %s", updateState.Stage)
	}
}

// TestStartSelfUpdateRefusedWhileBackupBusy 备份/恢复在途时触发自更新：拒绝
// （处理器映射 409），stage 不被置位，互斥位仍归在途的备份/恢复持有。
func TestStartSelfUpdateRefusedWhileBackupBusy(t *testing.T) {
	setStageForTest(t, UpdateState{Stage: UpdateIdle})
	maintenanceMu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			maintenanceMu.Unlock()
		}
	})

	_, _, err := StartSelfUpdate("v9.9.9")
	if !errors.Is(err, ErrUpdateInProgress) {
		t.Fatalf("处理器按 ErrUpdateInProgress 映射 409，得到 %v", err)
	}
	if !errors.Is(err, ErrBackupBusy) {
		t.Errorf("占用方是备份/恢复，应同时可识别为 ErrBackupBusy，得到 %v", err)
	}
	if st, _ := updateInProgress(); st.Stage != UpdateIdle {
		t.Fatalf("被拒绝的触发不应置位 stage，实际 %s", st.Stage)
	}
	if maintenanceMu.TryLock() {
		maintenanceMu.Unlock()
		t.Fatal("被拒绝的触发不得动备份/恢复持有的互斥位")
	}
	maintenanceMu.Unlock()
	locked = false
	if !maintenanceMu.TryLock() {
		t.Fatal("备份结束后互斥位应可再取")
	}
	maintenanceMu.Unlock()
}

// TestSelfUpdateHoldsMaintenanceLockUntilDone 自更新放行后全程持有维护互斥位：
// 在途期间备份/恢复被拒（409 语义，两个哨兵都可识别），更新收尾（失败终态）后归还。
func TestSelfUpdateHoldsMaintenanceLockUntilDone(t *testing.T) {
	setStageForTest(t, UpdateState{Stage: UpdateIdle})
	s := testBackupService(t)
	// 目标取值显式注入：同包有用例会加载全局配置，不能靠「配置缺失」这一路径断言
	// 「已过准入闸」——这里用桩目标的明确报错来区分「被互斥拒绝」与「放行后继续」。
	s.targetFn = func() (backup.Target, error) {
		return backup.Target{}, errors.New("数据库连接信息缺失（测试桩）")
	}

	started := make(chan struct{})
	release := make(chan struct{})
	oldJob := selfUpdateJob
	selfUpdateJob = func(_ context.Context, _ string) {
		close(started)
		<-release
		setUpdateState(UpdateError, 0, 0, 0, "v9.9.9", "桩：测试结束")
	}
	t.Cleanup(func() { selfUpdateJob = oldJob })

	if _, _, err := StartSelfUpdate("v9.9.9"); err != nil {
		t.Fatalf("空闲时触发应被受理: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("更新协程未启动")
	}

	ops := map[string]func() error{
		"Create":  func() error { _, err := s.Create(t.Context(), "", false); return err },
		"Restore": func() error { _, err := s.Restore(t.Context(), RestoreOptions{Name: "zre-x"}); return err },
	}
	for name, fn := range ops {
		err := fn()
		if !errors.Is(err, ErrUpdateInProgress) || !errors.Is(err, ErrBackupBusy) {
			t.Errorf("更新在途时 %s 应被拒（409 语义），得到 %v", name, err)
		}
		if !strings.Contains(err.Error(), "更新已在进行中") {
			t.Errorf("拒绝文案应指明占用方是更新: %v", err)
		}
	}
	if maintenanceMu.TryLock() {
		maintenanceMu.Unlock()
		t.Fatal("更新在途期间维护互斥位应由更新持有")
	}

	close(release)
	waitUntil(t, func() bool { return maintenanceMu.TryLock() }, "更新结束后归还维护互斥位")
	maintenanceMu.Unlock()
	// 位已归还且 stage 是终态：备份/恢复重新可准入（走到配置校验而不是 409）。
	if _, err := s.Create(t.Context(), "", false); err == nil || !strings.Contains(err.Error(), "数据库连接信息缺失") {
		t.Errorf("更新结束后备份应恢复可用（配置缺失的明确报错），得到 %v", err)
	}
}

// TestBackupServiceRefusedDuringUpdate 本进程更新在途：备份/恢复一律拒绝，文案指明
// 占用方，且不动更新的 stage。
func TestBackupServiceRefusedDuringUpdate(t *testing.T) {
	inFlight := UpdateState{Stage: UpdateDownloading, StartedAt: "2026-01-02 15:04:05", TargetVersion: "v9.9.9"}
	setStageForTest(t, inFlight)
	s := testBackupService(t)

	expectRefused := func(name string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrUpdateInProgress) || !errors.Is(err, ErrBackupBusy) {
				t.Errorf("%s 应被更新在途拒绝（两个哨兵都可识别 → 409），得到 %v", name, err)
			}
			if err != nil && !strings.Contains(err.Error(), "平台更新已在进行中") {
				t.Errorf("%s 拒绝文案应指明占用方是更新: %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s 未立即返回（互斥应立即拒绝而不是排队）", name)
		}
	}
	expectRefused("Create", func() error { _, err := s.Create(t.Context(), "", false); return err })
	expectRefused("Restore", func() error { _, err := s.Restore(t.Context(), RestoreOptions{Name: "zre-x"}); return err })

	if st, _ := updateInProgress(); st.Stage != UpdateDownloading {
		t.Errorf("拒绝路径不应改动更新 stage，实际 %s", st.Stage)
	}
}

// TestIsMarkerResidue KV 标记残留判定（实例标识口径，不看 pid）：
//   - 同实例（调用方已赢下进程内 CAS，本进程无在途更新）→ 残留，清掉放行；
//   - 异实例且未过期 → 不是残留（另一实例可能在途，触发侧 409）——即便 pid 相同
//     （容器里两个实例都是 1 号）；
//   - 异实例且超过 TTL → 残留（正常退出会主动清标记，只剩异常死亡残留）；
//   - 旧格式标记（只有 pid、没有 instance）→ 按异实例走 TTL；
//   - 时间戳损坏 → 按残留处理，保证标记总能自愈。
func TestIsMarkerResidue(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	stale := now.Add(-updateMarkerTTL - time.Minute).UTC().Format(time.RFC3339)
	other := "other-node@2026-01-01T00:00:00Z"

	cases := []struct {
		label string
		m     *updateMarker
		want  bool
	}{
		{"同实例未过期（上次清理失败的残迹）", &updateMarker{Instance: updateInstanceID(), StartedAt: fresh}, true},
		{"异实例未过期（另一实例在途）", &updateMarker{Instance: other, StartedAt: fresh}, false},
		{"异实例已过期", &updateMarker{Instance: other, StartedAt: stale}, true},
		{"时间戳损坏", &updateMarker{Instance: other, StartedAt: "not-a-time"}, true},
		{"旧格式标记（仅 pid）未过期", &updateMarker{StartedAt: fresh}, false},
		{"旧格式标记（仅 pid）已过期", &updateMarker{StartedAt: stale}, true},
		{"空标记", nil, true},
	}
	for _, tc := range cases {
		if got := isMarkerResidue(tc.m, now); got != tc.want {
			t.Errorf("%s: isMarkerResidue = %v, want %v", tc.label, got, tc.want)
		}
	}
}

// TestUpdateInstanceIDStable 实例标识启动即定：同一进程内多次取值一致，形如
// 「节点@启动时间戳」。两个进程即便节点 ID 相同，启动时间戳也不同——这正是
// 取代 pid 的理由。
func TestUpdateInstanceIDStable(t *testing.T) {
	id := updateInstanceID()
	if id != updateInstanceID() {
		t.Fatal("实例标识在进程内必须稳定")
	}
	node, started, ok := strings.Cut(id, "@")
	if !ok || node == "" || started == "" {
		t.Fatalf("实例标识应形如 节点@启动时间戳，得到 %q", id)
	}
	if _, err := time.Parse(time.RFC3339Nano, started); err != nil {
		t.Fatalf("启动时间戳应可解析，得到 %q: %v", started, err)
	}
}

// TestTaskBusyHint 前置检提示：有占用才出文案，界面不堆字。
func TestTaskBusyHint(t *testing.T) {
	if h := (TaskBusyInfo{Queued: 0, Running: 0, Known: true}).Hint(); h != "" {
		t.Errorf("无占用应返回空提示，得到 %q", h)
	}
	h := (TaskBusyInfo{Queued: 2, Running: 1, Known: true}).Hint()
	if h == "" {
		t.Fatal("有占用应返回提示")
	}
	if h := (TaskBusyInfo{Queued: 2, Running: 1, Known: false}).Hint(); h != "" {
		t.Errorf("统计不可用（Known=false）应返回空提示，得到 %q", h)
	}
}
