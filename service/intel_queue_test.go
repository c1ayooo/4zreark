package service

// 情报队列的离线单测：队列未装配时生产者是 no-op（worker 角色 / 单测不能因为
// 「队列不在」而失败）、job kind 固定（契约 §C.11）、预算摊回五个队列。
// 真正的入队 / 消费在 test/ 的集成测试里用真实 River 跑。

import (
	"context"
	"testing"

	"github.com/riverqueue/river/rivertype"
)

func TestIntelQueueEnqueueWithoutQueueIsNoop(t *testing.T) {
	SetDefaultIntelQueue(nil)
	SetDefaultPocPublishQueue(nil)
	t.Cleanup(func() { SetDefaultIntelQueue(nil) })

	ctx := context.Background()
	if err := EnqueueIntelIngest(ctx); err != nil {
		t.Fatalf("队列未装配时入队应为 no-op，实际报错: %v", err)
	}
	if err := EnqueueIntelReport(ctx); err != nil {
		t.Fatalf("EnqueueIntelReport: %v", err)
	}
	if err := EnqueueWatchMatch(ctx, "u1"); err != nil {
		t.Fatalf("EnqueueWatchMatch: %v", err)
	}
	if err := EnqueuePocAudit(ctx, 1, false); err != nil {
		t.Fatalf("EnqueuePocAudit: %v", err)
	}
	if err := EnqueueNotifyDeliver(ctx, 1); err != nil {
		t.Fatalf("EnqueueNotifyDeliver: %v", err)
	}
	// 非法 id 直接吞掉，不进队列。
	if err := EnqueuePocAudit(ctx, 0, false); err != nil {
		t.Fatalf("pocID=0 应被忽略: %v", err)
	}
	if err := EnqueueNotifyDeliver(ctx, -1); err != nil {
		t.Fatalf("intelID<0 应被忽略: %v", err)
	}
	queued, err := EnqueuePublish(ctx, 1, "VP-2026-000001")
	if err != nil || queued {
		t.Fatalf("发布队列未装配时应返回 (false, nil)，实际 (%v, %v)", queued, err)
	}
}

func TestIntelJobKindsAreStable(t *testing.T) {
	// job kind 一旦落库就固定：改名会让已排队的作业找不到 worker（契约 §C.11）。
	cases := map[string]interface{ Kind() string }{
		IntelIngestJobKind:   IntelIngestArgs{},
		IntelReportJobKind:   IntelReportArgs{},
		PocAuditJobKind:      PocAuditArgs{},
		WatchMatchJobKind:    WatchMatchArgs{},
		NotifyDeliverJobKind: NotifyDeliverArgs{},
	}
	want := map[string]string{
		IntelIngestJobKind: "intel_ingest_merge", IntelReportJobKind: "intel_report_analyze",
		PocAuditJobKind: "poc_audit_artifact", WatchMatchJobKind: "watch_match_run",
		NotifyDeliverJobKind: "notify_deliver_hit",
	}
	for name, args := range cases {
		if args.Kind() != want[name] {
			t.Errorf("%s: Kind() = %q, want %q", name, args.Kind(), want[name])
		}
	}
	for q, kind := range map[string]string{
		IntelIngestQueueName: IntelIngestJobKind, IntelReportQueueName: IntelReportJobKind,
		PocAuditQueueName: PocAuditJobKind, WatchMatchQueueName: WatchMatchJobKind,
		NotifyDeliverQueueName: NotifyDeliverJobKind,
	} {
		if q == kind {
			t.Errorf("队列名不应与 job kind 同名（River 里两者是不同的命名空间）: %s", q)
		}
	}
}

func TestIntelWorkersFollowBudget(t *testing.T) {
	full := ConcurrencyBudget{Intel: DefaultIntelQueueWorkers().Total()}
	if w := full.IntelWorkers(); w != DefaultIntelQueueWorkers() {
		t.Fatalf("预算充足时应取默认并发: %+v", w)
	}
	// 下限 = 五个队列各 1（River 不接受 MaxWorkers=0）；低于下限的预算也压不到 0。
	floor := ConcurrencyBudget{Intel: intelBudgetFloor}
	w := floor.IntelWorkers()
	if w.Total() != intelBudgetFloor {
		t.Fatalf("下限预算应摊成每队列 1 个 worker: total=%d budget=%d", w.Total(), intelBudgetFloor)
	}
	// 中间档：预算 8 时先压投递与审计（结果可延后），归并与关注匹配保到最后。
	mid := ConcurrencyBudget{Intel: 8}.IntelWorkers()
	if mid.Total() > 8 || mid.Watch != 2 || mid.Ingest != 2 {
		t.Fatalf("预算 8 时应先压投递 / 审计: %+v", mid)
	}
	// 预算为 0（异常配置）也不能出现 0 worker 的队列（River 拒绝 MaxWorkers=0）。
	zero := ConcurrencyBudget{Intel: 0}.IntelWorkers()
	if zero.Total() == 0 || zero.Watch <= 0 || zero.Ingest <= 0 {
		t.Fatalf("预算为 0 时仍应保证每个队列至少 1 个 worker: %+v", zero)
	}
}

func TestIntelActiveStatesSatisfyRiver(t *testing.T) {
	// River 的 UniqueOpts 校验：available / pending / running / scheduled 缺一个，
	// Insert 就报错「ByState must contain all required states」——作业根本入不了队。
	for _, st := range []rivertype.JobState{
		rivertype.JobStateAvailable, rivertype.JobStatePending,
		rivertype.JobStateRunning, rivertype.JobStateScheduled,
	} {
		found := false
		for _, have := range intelActiveStates {
			if have == st {
				found = true
			}
		}
		if !found {
			t.Fatalf("参数去重状态集合缺少 River 必需的 %s", st)
		}
	}
}
