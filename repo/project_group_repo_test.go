package repo

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// 集团仓储的带库 CRUD 验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过，风格照
// notify_cooldown_repo_test.go）。除 CRUD 主链路外，专门压两条红线：
//   - (workspace_id, name) 唯一性只在同工作区内生效；
//   - 跨工作区读写一律 ErrNotFound（AGENTS.md 硬规则 7 的工作区版）。
func TestProjectGroupRepoCRUD(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	groups := r.ProjectGroups()
	ws := "000000000000000000000000"
	ws2 := "111111111111111111111111"
	marker := "pgroup-crud-" + time.Now().Format("01021504.000000000")

	// 清场：按 marker 前缀删测试数据（group 先删，项目挂在上面会挡 FK）
	cleanup := func() {
		_, _ = r.pool.Exec(ctx, `DELETE FROM projects WHERE code LIKE $1`, marker+"%")
		_, _ = r.pool.Exec(ctx, `DELETE FROM project_groups WHERE name LIKE $1`, marker+"%")
	}
	cleanup()
	t.Cleanup(cleanup)

	// ---- Create + Get ----
	g1, err := groups.Create(ctx, ws, marker+"-甲", "第一个集团")
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}
	if g1.ID <= 0 || g1.Name != marker+"-甲" || g1.Description != "第一个集团" || g1.WorkspaceID != ws {
		t.Fatalf("Create 返回值不符: %+v", g1)
	}
	got, err := groups.Get(ctx, ws, g1.ID)
	if err != nil {
		t.Fatalf("Get 失败: %v", err)
	}
	if got.Name != g1.Name || !got.CreatedAt.Equal(g1.CreatedAt) {
		t.Fatalf("Get 回读不一致: got=%+v want=%+v", got, g1)
	}

	// ---- 同工作区同名 → ErrDuplicate；不同工作区同名 → 放行（隔离红线）----
	if _, err := groups.Create(ctx, ws, marker+"-甲", ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("同工作区同名应 ErrDuplicate，实际 %v", err)
	}
	g1ws2, err := groups.Create(ctx, ws2, marker+"-甲", "别的租户同名集团")
	if err != nil {
		t.Fatalf("不同工作区同名不应冲突: %v", err)
	}
	t.Cleanup(func() { _, _ = r.pool.Exec(ctx, `DELETE FROM project_groups WHERE id = $1`, g1ws2.ID) })

	// ---- 改派与计数 ----
	var projectID int64
	if err := r.pool.QueryRow(ctx,
		`INSERT INTO projects (code, name, workspace_id) VALUES ($1, $2, $3) RETURNING id`,
		marker+"-proj", "集团测试资产组", ws).Scan(&projectID); err != nil {
		t.Fatalf("造资产组失败: %v", err)
	}
	if err := groups.SetProjectGroup(ctx, ws, projectID, g1.ID); err != nil {
		t.Fatalf("SetProjectGroup 失败: %v", err)
	}
	if n, err := groups.CountProjects(ctx, ws, g1.ID); err != nil || n != 1 {
		t.Fatalf("CountProjects = %d, %v，期望 1", n, err)
	}
	if got, err = groups.Get(ctx, ws, g1.ID); err != nil || got.ProjectCount != 1 {
		t.Fatalf("Get 的 project_count = %v（err=%v），期望 1", got.ProjectCount, err)
	}

	// 跨工作区改派必须拒绝：项目与集团不同工作区 → ErrNotFound
	if err := groups.SetProjectGroup(ctx, ws2, projectID, g1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区改派应 ErrNotFound，实际 %v", err)
	}

	// ---- List + ListProjectsByGroup ----
	items, total, err := groups.List(ctx, ws, 1, 10)
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	found := false
	for _, it := range items {
		if it.ID == g1.ID {
			found = true
		}
		// ws2 的同名集团不允许漏进来（工作区隔离红线）
		if it.WorkspaceID != ws {
			t.Fatalf("List 混入其它工作区的集团: %+v", it)
		}
	}
	if !found {
		t.Fatalf("List 未包含新建集团 g1（共 %d 条）", total)
	}

	plist, ptotal, err := groups.ListProjectsByGroup(ctx, ws, g1.ID, 1, 10)
	if err != nil {
		t.Fatalf("ListProjectsByGroup 失败: %v", err)
	}
	if ptotal != 1 || len(plist) != 1 || plist[0].ID != projectID {
		t.Fatalf("ListProjectsByGroup = %d 条 %+v，期望恰好该资产组", ptotal, plist)
	}

	// ---- Update ----
	upd, err := groups.Update(ctx, ws, g1.ID, marker+"-乙", "改名后的集团")
	if err != nil {
		t.Fatalf("Update 失败: %v", err)
	}
	if upd.Name != marker+"-乙" || upd.Description != "改名后的集团" {
		t.Fatalf("Update 返回值不符: %+v", upd)
	}
	// 改成工作区里另一个已有名 → ErrDuplicate（g2 在后面建，这里先建占位）
	g2, err := groups.Create(ctx, ws, marker+"-丙", "")
	if err != nil {
		t.Fatalf("Create g2 失败: %v", err)
	}
	if _, err := groups.Update(ctx, ws, g2.ID, marker+"-乙", ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("Update 撞名应 ErrDuplicate，实际 %v", err)
	}

	// ---- 删除：非空拒绝（与 FK NO ACTION 兜底一致）----
	if err := groups.Delete(ctx, ws, g1.ID); !errors.Is(err, ErrGroupNotEmpty) {
		t.Fatalf("非空集团删除应 ErrGroupNotEmpty，实际 %v", err)
	}
	// 真删过守门：确认集团还在（拒绝删除不能误伤）
	if _, err := groups.Get(ctx, ws, g1.ID); err != nil {
		t.Fatalf("拒绝删除后集团应仍在: %v", err)
	}

	// ---- 解绑后可删 ----
	if err := groups.SetProjectGroup(ctx, ws, projectID, 0); err != nil {
		t.Fatalf("解绑失败: %v", err)
	}
	if n, _ := groups.CountProjects(ctx, ws, g1.ID); n != 0 {
		t.Fatalf("解绑后 CountProjects = %d，期望 0", n)
	}
	if err := groups.Delete(ctx, ws, g1.ID); err != nil {
		t.Fatalf("空集团删除失败: %v", err)
	}
	if _, err := groups.Get(ctx, ws, g1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除后 Get 应 ErrNotFound，实际 %v", err)
	}

	// ---- 跨工作区读 / 删一律 ErrNotFound ----
	if _, err := groups.Get(ctx, ws2, g2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区 Get 应 ErrNotFound，实际 %v", err)
	}
	if err := groups.Delete(ctx, ws2, g2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区 Delete 应 ErrNotFound，实际 %v", err)
	}
	if err := groups.Delete(ctx, ws, g2.ID); err != nil {
		t.Fatalf("删除 g2 失败: %v", err)
	}
}
