package test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// TestTaskPlanFieldsRoundTrip 锁住分阶段编排的生命线：
// tasks.Create 必须把 plan_id / parent_id / stage / collection_mode 落库。
// 这四列一旦缺失，阶段完成钩子 OnStageDone 与 30s 对账器读到的任务没有
// 计划身份（PlanID/Stage 均为空），分阶段信息收集计划会永远停在第一个阶段，
// 连 180 分钟阶段超时路径也无法推进（2026-12-16 复现的确定性故障）。
func TestTaskPlanFieldsRoundTrip(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// tasks.project_id 有指向 projects 的外键，先建一个专用项目
	//（AssetService 走 repo.Default()，openTestRepo 里的 repo.Open 已设置）。
	project, err := service.NewAssetService().CreateProject(ctx, repo.ProjectInput{
		Code: fmt.Sprintf("plan-fields-%d", time.Now().UnixNano()),
		Name: "分阶段字段回环测试",
	})
	if err != nil {
		t.Fatalf("创建资产组失败: %v", err)
	}

	now := time.Now()
	task := &models.Task{
		ID:        oid.NewObjectID(),
		ProjectID: project.ID,
		Name:      "plan-fields-roundtrip",
		// custom 在 tasks_type_chk 的新旧两份约束清单里都存在，
		// 保证本测试只针对「列没落库」这一处故障。
		Type:           models.TaskTypeCustom,
		Status:         models.TaskStatusPending,
		Targets:        []string{"example.com"},
		TargetType:     "domain",
		PlanID:         oid.NewObjectID().Hex(),
		ParentID:       oid.NewObjectID().Hex(),
		Stage:          "s2_probe",
		CollectionMode: "staged",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := r.Tasks().Create(ctx, task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	t.Cleanup(func() { _ = r.Tasks().Delete(ctx, task.ID.Hex()) })

	got, err := r.Tasks().GetByID(ctx, task.ID.Hex())
	if err != nil {
		t.Fatalf("回读任务失败: %v", err)
	}
	if got.PlanID != task.PlanID {
		t.Fatalf("plan_id 未落库: got %q want %q", got.PlanID, task.PlanID)
	}
	if got.ParentID != task.ParentID {
		t.Fatalf("parent_id 未落库: got %q want %q", got.ParentID, task.ParentID)
	}
	if got.Stage != task.Stage {
		t.Fatalf("stage 未落库: got %q want %q", got.Stage, task.Stage)
	}
	if got.CollectionMode != task.CollectionMode {
		t.Fatalf("collection_mode 未落库: got %q want %q", got.CollectionMode, task.CollectionMode)
	}
}
