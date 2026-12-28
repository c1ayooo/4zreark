package test

// 路径发布候选链的带库用例（2026-12-28）：验证迁移表上的 SQL 真实可跑——
// unnest text[]→jsonb cast、LATERAL 样例聚合、状态机与 dict_learning 驳回回写。
// 未设置 ZRE_PG_PASSWORD 时整组跳过（scripts/ci_db.sh test 提供）。

import (
	"context"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

func TestDictPathCandidatePipeline(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cands := r.DictPathCandidates()

	// 造 dict_learning 晋升热词（路径候选的事实源）。
	if _, err := r.DictLearning().RecordBatch(ctx, repo.DictKindPath,
		[]string{"/admin/login", "/api/v1/user", "/backup.zip"}, 9001, 1); err != nil {
		t.Fatalf("RecordBatch: %v", err)
	}
	// 再来一个任务凑 hits=2。
	if _, err := r.DictLearning().RecordBatch(ctx, repo.DictKindPath,
		[]string{"/admin/login"}, 9002, 1); err != nil {
		t.Fatalf("RecordBatch 2: %v", err)
	}
	entries, err := r.DictLearning().PromotedEntries(ctx, repo.DictKindPath, 100)
	if err != nil {
		t.Fatalf("PromotedEntries: %v", err)
	}
	if len(entries) < 2 {
		t.Fatalf("晋升热词应有 ≥2 条，got %d", len(entries))
	}

	// 生成候选（site_routes 无数据：host_count=0 是合法状态）。
	svc := service.NewDictPublishCandidateService()
	sum, err := svc.Generate(ctx)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if sum.Promoted == 0 || sum.Upserted == 0 {
		t.Fatalf("生成回执异常: %+v", sum)
	}

	// 重复生成幂等：统计刷新、状态不动。
	if _, err := svc.Generate(ctx); err != nil {
		t.Fatalf("Generate 幂等轮: %v", err)
	}

	// 列表与分类。
	items, total, err := svc.List(ctx, "pending", "", 1, 50)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if total < 2 {
		t.Fatalf("候选应 ≥2 条，got %d", total)
	}
	byValue := map[string]*repo.DictPathCandidate{}
	for _, it := range items {
		byValue[it.Value] = it
	}
	if c := byValue["/admin/login"]; c == nil || c.Category != "admin" {
		t.Errorf("/admin/login 分类 = %v, want admin", c)
	}
	if c := byValue["/backup.zip"]; c == nil || c.Category != "backup" {
		t.Errorf("/backup.zip 分类 = %v, want backup", c)
	}

	// 驳回回写 dict_learning.denied。
	var rejectIDs []int64
	for _, it := range items {
		if it.Value == "/backup.zip" {
			rejectIDs = append(rejectIDs, it.ID)
		}
	}
	if _, err := svc.Reject(ctx, rejectIDs); err != nil {
		t.Fatalf("Reject: %v", err)
	}
	entries, _ = r.DictLearning().PromotedEntries(ctx, repo.DictKindPath, 100)
	for _, e := range entries {
		if e.Value == "/backup.zip" {
			t.Errorf("驳回的 /backup.zip 仍在晋升热词里（denied 未回写）")
		}
	}

	// 批准其余候选；PathStats 聚合查询可跑（空集也必须是合法 map）。
	var approveIDs []int64
	for _, it := range items {
		if it.Value != "/backup.zip" {
			approveIDs = append(approveIDs, it.ID)
		}
	}
	if _, err := svc.Approve(ctx, approveIDs); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	stats, err := cands.PathStats(ctx, []string{"/admin/login", "/api/v1/user"})
	if err != nil {
		t.Fatalf("PathStats: %v", err)
	}
	if len(stats) != 2 {
		t.Fatalf("PathStats 应返回 2 条，got %d", len(stats))
	}

	// 发布闸门：功能默认关时返回 skipped（不碰 git）。
	pub := service.NewIntelPublishService()
	res, err := pub.PublishDictPaths(ctx, "")
	if err != nil {
		t.Fatalf("PublishDictPaths（开关关）: %v", err)
	}
	if res.SkippedReason == "" {
		t.Errorf("poc_publish 默认关时应返回 skipped_reason，got %+v", res)
	}

	// 清理测试行（按值精确拉黑，不碰真实数据；晋升状态留给阈值自然衰减）。
	_, _ = r.DictLearning().SetDeniedByValue(ctx, repo.DictKindPath,
		[]string{"/admin/login", "/api/v1/user", "/backup.zip"}, true)
}
