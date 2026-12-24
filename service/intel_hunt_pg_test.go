package service

// intel_hunt_pg_test.go：高危待捕检索一轮的端到端（真 PG，缺 ZRE_PG_PASSWORD 跳过）。
//
// 造几个紧迫度拉满的 critical / T0 夹具实体 → 检索一轮（检索动作换成假实现，
// 不打 GitHub，由它往 vuln_pocs 写线索）→ 断言线索进了载体索引、实体到 T1、
// hunted_at 已标记、没轮到查的不标记、下一轮从它继续。全程自建自清，不碰共享
// 开发库里的真实实体：取「补索引」名单的缝也换成只认夹具。

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/repo"
)

func TestIntelHuntRoundPG(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 轮转列与索引（幂等；老库没跑迁移时靠它补上）。
	if err := r.Intels().EnsureHuntingSchema(ctx); err != nil {
		t.Fatalf("EnsureHuntingSchema: %v", err)
	}

	// 开关：临时打开 PoC 检索，结束后还原成原来的值（没落过库就删键）。
	const pocKey = "intel.kernel.poc_enabled"
	before, err := r.Intels().GetSettings(ctx)
	if err != nil {
		t.Fatalf("读设置失败: %v", err)
	}
	prev, hadPrev := before[pocKey]
	if err := r.Intels().SetSetting(ctx, pocKey, "true"); err != nil {
		t.Fatalf("打开 PoC 检索开关失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		if hadPrev {
			_ = r.Intels().SetSetting(cctx, pocKey, prev)
			return
		}
		_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_settings WHERE key = $1`, pocKey)
	})

	// 上次异常退出留下的夹具紧迫度也是 100，会占住队列头部：先清一遍
	//（一小时前的、编号落在夹具段内的实体）。
	stale, err := r.Pool().Query(ctx, `SELECT id FROM vuln_intel
		WHERE unique_key LIKE 'cve:CVE-2099-9%' AND created_at < now() - interval '1 hour'`)
	if err != nil {
		t.Fatalf("查陈旧夹具失败: %v", err)
	}
	var staleIDs []int64
	for stale.Next() {
		var id int64
		if err := stale.Scan(&id); err != nil {
			t.Fatalf("读陈旧夹具失败: %v", err)
		}
		staleIDs = append(staleIDs, id)
	}
	stale.Close()
	purgeIntelRows(ctx, r, staleIDs)

	// ---- 夹具：3 个 critical / T0 实体。
	// 编号必须是合法 CVE 形态（检索与归一都按 ^CVE-\d{4}-\d{4,}$ 校验）：
	// 2099 年 + 7 位流水，带纳秒时间戳，不会与真实 CVE 撞号。
	tag := time.Now().UnixNano() % 1000000
	cves := []string{
		fmt.Sprintf("CVE-2099-9%06d", tag*10),
		fmt.Sprintf("CVE-2099-9%06d", tag*10+1),
		fmt.Sprintf("CVE-2099-9%06d", tag*10+2),
	}
	merge := NewIntelMergeService()
	rows := make([]*repo.IntelRow, 0, len(cves))
	for i, cve := range cves {
		row, err := merge.EnsureCVEEntity(ctx, cve, EntitySeed{
			Title: fmt.Sprintf("zz 待捕测试 %d", i), Severity: "critical", Source: "sentinel", SourceName: "代码审计哨兵",
		})
		if err != nil {
			t.Fatalf("建夹具实体失败: %v", err)
		}
		rows = append(rows, row)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_pocs WHERE cve_id = ANY($1)`, cves)
		purgeIntelRows(cctx, r, intelIDs(rows))
	})

	// ---- 仓储语义：真实 ListHuntingDue 按「没查过的在前、紧迫度降序」取夹具。
	// 把夹具紧迫度拉到 100，保证它们排在共享库里真实实体的前面。
	if _, err := r.Pool().Exec(ctx, `UPDATE vuln_intel SET urgency = 100 WHERE id = ANY($1)`, intelIDs(rows)); err != nil {
		t.Fatalf("设置夹具紧迫度失败: %v", err)
	}
	weekAgo := time.Now().Add(-huntingRecheckInterval)
	due, err := r.Intels().ListHuntingDue(ctx, 3, weekAgo)
	if err != nil {
		t.Fatalf("ListHuntingDue: %v", err)
	}
	if len(due) != 3 || !sameIDs(due, rows) {
		t.Fatalf("到期的应恰是 3 个夹具（按 id 升序）: %v", intelIDs(due))
	}
	if err := r.Intels().MarkHunted(ctx, intelIDs(rows[:2]), time.Now()); err != nil {
		t.Fatalf("MarkHunted: %v", err)
	}
	due, err = r.Intels().ListHuntingDue(ctx, 3, weekAgo)
	if err != nil || len(due) == 0 || due[0].ID != rows[2].ID {
		t.Fatalf("标记过的应排到后面，首元素应是第 3 个夹具: err=%v ids=%v", err, intelIDs(due))
	}
	// 还原：让下面的检索轮次从「全部没查过」开始。
	if _, err := r.Pool().Exec(ctx, `UPDATE vuln_intel SET hunted_at = NULL WHERE id = ANY($1)`, intelIDs(rows)); err != nil {
		t.Fatalf("还原夹具 hunted_at 失败: %v", err)
	}

	// ---- 检索动作换成假实现：记下名单，给查过的每个 CVE 写一条 GitHub 线索。
	// leadRepo 是 GitHub 仓库线索，RunPipeline 会把它归成 github 载体。
	var got [][]string
	doneFirst := 0 // >0 时只「查」名单的前 N 个（模拟限速 / 预算用完提前收工）
	prevHunt, prevDue, prevBackfill := huntPoCs, huntListDue, huntListBackfill
	huntPoCs = func(_ context.Context, pool kernel.PgxPool, _ kernel.KernelSyncConfig, list []string) (kernel.HuntResult, error) {
		got = append(got, append([]string(nil), list...))
		done := list
		if doneFirst > 0 && len(done) > doneFirst {
			done = done[:doneFirst]
		}
		for _, cve := range done {
			url := fmt.Sprintf("https://github.com/zz-hunt/zz-%s", strings.ToLower(cve))
			if _, err := pool.Exec(ctx, `INSERT INTO vuln_pocs (cve_id, source, url, title, kind, stars)
				VALUES ($1, 'github', $2, 'zz 待捕测试线索', 'poc', 3)
				ON CONFLICT (source, url) DO NOTHING`, cve, url); err != nil {
				return kernel.HuntResult{}, err
			}
		}
		stopped := ""
		if len(done) < len(list) {
			stopped = "rate_limited"
		}
		return kernel.HuntResult{Looked: len(done), Found: len(done), Done: done, Stopped: stopped}, nil
	}
	// 取「到期名单」走真实仓储，但只认夹具；「补索引」名单只认夹具里的第 3 个。
	huntListDue = func(ctx context.Context, rp *repo.Repo, limit int, since time.Time) ([]*repo.IntelRow, error) {
		ids, err := rp.Pool().Query(ctx, `SELECT id FROM vuln_intel
			WHERE id = ANY($1) AND (hunted_at IS NULL OR hunted_at < $2)
			ORDER BY coalesce(hunted_at, '-infinity'::timestamptz) ASC, urgency DESC, id ASC LIMIT $3`,
			intelIDs(rows), since, limit)
		if err != nil {
			return nil, err
		}
		defer ids.Close()
		byID := map[int64]*repo.IntelRow{}
		for _, row := range rows {
			byID[row.ID] = row
		}
		out := []*repo.IntelRow{}
		for ids.Next() {
			var id int64
			if err := ids.Scan(&id); err != nil {
				return nil, err
			}
			out = append(out, byID[id])
		}
		return out, ids.Err()
	}
	huntListBackfill = func(_ context.Context, _ *repo.Repo, _ int, _ time.Time) ([]*repo.IntelRow, error) {
		return []*repo.IntelRow{rows[2]}, nil
	}
	defer func() { huntPoCs, huntListDue, huntListBackfill = prevHunt, prevDue, prevBackfill }()
	defer func() { huntingLastAt = time.Time{} }()

	svc := NewIntelPocService()
	huntingLastAt = time.Time{}

	// ---- 第 1 轮：限速，只查到名单第 1 个。
	doneFirst = 1
	res, err := svc.Hunt(ctx, len(rows))
	if err != nil {
		t.Fatalf("第 1 轮检索失败: %v", err)
	}
	if res.Skipped != "" || res.Due != 3 || res.Looked != 1 || res.Stopped != "rate_limited" {
		t.Fatalf("第 1 轮结果不符: %+v", res)
	}
	if len(got) != 1 || !sameStrings(got[0], cves) {
		t.Fatalf("检索名单应是 3 个夹具 CVE: %v", got)
	}
	assertHunted(t, r, rows[0], true)
	assertHunted(t, r, rows[1], false) // 没轮到查：不标记
	// 补索引名单里的第 3 个夹具没有线索可补，但管道跑了、按补索引规则标记。
	assertHunted(t, r, rows[2], true)
	fresh, _ := r.Intels().GetByVPID(ctx, rows[0].VPID)
	if fresh.Maturity != "T1" {
		t.Fatalf("有 github 线索的实体应到 T1: %s", fresh.Maturity)
	}
	pocs, total, err := r.IntelPocs().ListPocs(ctx, rows[0].ID, repo.IntelPocFilter{Kind: "script", Page: 1, PageSize: 10})
	if err != nil || total != 1 || pocs[0].Origin != "github" || pocs[0].RepoFullName != "zz-hunt/zz-"+strings.ToLower(cves[0]) {
		t.Fatalf("线索应落成 github 载体: total=%d err=%v pocs=%+v", total, err, pocs)
	}

	// ---- 紧接着再跑：限频，直接让路，不发请求。
	if res, err = svc.Hunt(ctx, len(rows)); err != nil || res.Skipped != "throttled" || len(got) != 1 {
		t.Fatalf("限频内应跳过: %+v err=%v calls=%d", res, err, len(got))
	}

	// ---- 第 2 轮：查剩下的 1 个到期实体（第 2 个夹具），已标记的不重复查。
	huntingLastAt = time.Time{}
	doneFirst = 0
	if res, err = svc.Hunt(ctx, len(rows)); err != nil {
		t.Fatalf("第 2 轮检索失败: %v", err)
	}
	if res.Due != 1 || res.Looked != 1 || res.Stopped != "" || len(got) != 2 || !sameStrings(got[1], cves[1:2]) {
		t.Fatalf("第 2 轮应只查没标记的那 1 个: %+v calls=%v", res, got)
	}
	assertHunted(t, r, rows[1], true)
	if fresh, _ = r.Intels().GetByVPID(ctx, rows[1].VPID); fresh.Maturity != "T1" {
		t.Fatalf("第 2 个夹具也应到 T1: %s", fresh.Maturity)
	}

	// ---- 全部查过：队列空，不再发请求。
	huntingLastAt = time.Time{}
	if res, err = svc.Hunt(ctx, len(rows)); err != nil || res.Due != 0 || res.Looked != 0 || len(got) != 2 {
		t.Fatalf("没有到期实体时不应检索: %+v err=%v calls=%d", res, err, len(got))
	}

	// ---- 开关关掉：整个检索不运行。
	if err := r.Intels().SetSetting(ctx, pocKey, "false"); err != nil {
		t.Fatalf("关闭开关失败: %v", err)
	}
	if res, err = svc.Hunt(ctx, len(rows)); err != nil || res.Skipped != "disabled" || len(got) != 2 {
		t.Fatalf("功能关闭时应直接返回: %+v err=%v", res, err)
	}
}

// purgeIntelRows 连同载体 / 审计 / 别名一起删掉一批夹具实体；空名单 no-op。
func purgeIntelRows(ctx context.Context, r *repo.Repo, ids []int64) {
	if len(ids) == 0 {
		return
	}
	_, _ = r.Pool().Exec(ctx, `DELETE FROM vuln_intel_poc_audits WHERE poc_id IN (SELECT id FROM vuln_intel_pocs WHERE intel_id = ANY($1))`, ids)
	_, _ = r.Pool().Exec(ctx, `DELETE FROM vuln_intel_pocs WHERE intel_id = ANY($1)`, ids)
	_, _ = r.Pool().Exec(ctx, `DELETE FROM vuln_intel_aliases WHERE intel_id = ANY($1)`, ids)
	_, _ = r.Pool().Exec(ctx, `DELETE FROM vuln_intel WHERE id = ANY($1)`, ids)
}

func intelIDs(rows []*repo.IntelRow) []int64 {
	out := make([]int64, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.ID)
	}
	return out
}

func sameIDs(a, b []*repo.IntelRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func assertHunted(t *testing.T, r *repo.Repo, row *repo.IntelRow, want bool) {
	t.Helper()
	var hunted *time.Time
	if err := r.Pool().QueryRow(context.Background(),
		`SELECT hunted_at FROM vuln_intel WHERE id = $1`, row.ID).Scan(&hunted); err != nil {
		t.Fatalf("读 hunted_at 失败: %v", err)
	}
	if (hunted != nil) != want {
		t.Fatalf("实体 %s hunted_at 应为「已标记=%v」，实际 %v", row.VPID, want, hunted)
	}
}
