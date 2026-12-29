package test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 泛解析一票否决（2026-12-29）的带库验证：假解析把 wild.test 判成泛解析
// （随机子域全命中）、clean.test 判成非泛解析，锁住四件事——
//  1. 候选转正：泛解析候选翻回拒绝（不建种子、不入资产），正常候选照常转正；
//  2. 记录入库：泛解析根域的记录在 ImportRecords 入口被整条丢弃（站点唯一生成点）；
//  3. 站点：泛解析 host 不产生任何站点行；
//  4. 守卫缓存：同一根域第二次判定不再发探测（解析计数不变）。
//
// 真实背景：美团项目 2026-12-28 单日被 mtdpgames.com / mtdpgame.com / moshu.host
// 三个泛解析根灌了 2.4 万条无主站点（brute 层有 wildcard 过滤，但候选转正与
// 记录入库两条链没有）。
func TestWildcardVeto(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	probes := 0
	restore := service.SetWildcardResolveForTest(func(_ context.Context, name string) (bool, error) {
		probes++
		return strings.Contains(name, ".wild.test"), nil
	})
	defer restore()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	project, err := service.NewAssetService().CreateProject(ctx, repo.ProjectInput{
		Code: "wcveto" + suffix, Name: "wildcard veto test",
	})
	if err != nil {
		t.Fatalf("创建测试资产组失败: %v", err)
	}
	pid := project.ID
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `DELETE FROM projects WHERE id = $1`, pid)
	})

	wildValue, cleanValue := "a.wild.test", "a.clean.test"
	var wildID, cleanID int64
	for i, v := range []string{wildValue, cleanValue} {
		var id int64
		if err := r.Pool().QueryRow(ctx,
			`INSERT INTO asset_candidates (project_id, kind, value, source, confidence, status)
			 VALUES ($1, 'domain', $2, 'crtsh', 60, 'pending') RETURNING id`, pid, v).Scan(&id); err != nil {
			t.Fatalf("插入候选 %s 失败: %v", v, err)
		}
		if i == 0 {
			wildID = id
		} else {
			cleanID = id
		}
	}

	// 1) 候选转正：泛解析候选应翻回拒绝，正常候选照常 accepted + 建种子 + 建站点。
	if _, err := service.GetDiscoveryService().AcceptOrReject(ctx, pid, []int64{wildID, cleanID}, true); err != nil {
		t.Fatalf("候选转正失败: %v", err)
	}
	assertCandidateStatus(t, r, ctx, pid, wildValue, "rejected")
	assertCandidateStatus(t, r, ctx, pid, cleanValue, "accepted")
	assertNoRows(t, r, ctx, "seeds", pid, wildValue)
	assertHasRows(t, r, ctx, "seeds", pid, cleanValue)
	assertNoRows(t, r, ctx, "sites", pid, wildValue)
	assertHasRows(t, r, ctx, "sites", pid, cleanValue)

	// 2) 记录入库：泛解析 host 的记录在入口被整条丢弃，正常记录照常建站。
	res, err := service.NewAssetService().ImportRecords(ctx, pid, "test", []repo.RawRecord{
		{Source: "test", Host: "b.wild.test", Value: "https://b.wild.test"},
		{Source: "test", Host: "b.clean.test", Value: "https://b.clean.test"},
	})
	if err != nil {
		t.Fatalf("记录入库失败: %v", err)
	}
	if res.Records != 1 {
		t.Fatalf("泛解析记录应被丢弃、只剩 1 条入库，实得 %+v", res)
	}
	assertNoRows(t, r, ctx, "sites", pid, "b.wild.test")
	assertHasRows(t, r, ctx, "sites", pid, "b.clean.test")

	// 3) 缓存：同一根域反复判定不再发探测（解析计数守恒；正负两个方向都验）。
	before := probes
	for i := 0; i < 5; i++ {
		_ = service.IsWildcardRoot(ctx, "x.wild.test")
		_ = service.IsWildcardRoot(ctx, "y.clean.test")
	}
	if probes != before {
		t.Fatalf("命中缓存的根域不应再发探测：探测计数 %d → %d", before, probes)
	}
}

func assertCandidateStatus(t *testing.T, r *repo.Repo, ctx context.Context, pid int64, value, want string) {
	t.Helper()
	var got string
	if err := r.Pool().QueryRow(ctx,
		`SELECT status FROM asset_candidates WHERE project_id = $1 AND value = $2`, pid, value).Scan(&got); err != nil {
		t.Fatalf("读候选 %s 状态失败: %v", value, err)
	}
	if got != want {
		t.Fatalf("候选 %s 状态应为 %s，实得 %s", value, want, got)
	}
}

func assertNoRows(t *testing.T, r *repo.Repo, ctx context.Context, table string, pid int64, value string) {
	t.Helper()
	col := "value"
	if table == "sites" {
		col = "host"
	}
	var n int
	if err := r.Pool().QueryRow(ctx,
		`SELECT count(*) FROM `+table+` WHERE project_id = $1 AND `+col+` = $2`, pid, value).Scan(&n); err != nil {
		t.Fatalf("count %s 失败: %v", table, err)
	}
	if n != 0 {
		t.Fatalf("%s 里不应出现泛解析行 %s，实得 %d 行", table, value, n)
	}
}

func assertHasRows(t *testing.T, r *repo.Repo, ctx context.Context, table string, pid int64, value string) {
	t.Helper()
	col := "value"
	if table == "sites" {
		col = "host"
	}
	var n int
	if err := r.Pool().QueryRow(ctx,
		`SELECT count(*) FROM `+table+` WHERE project_id = $1 AND `+col+` = $2`, pid, value).Scan(&n); err != nil {
		t.Fatalf("count %s 失败: %v", table, err)
	}
	if n == 0 {
		t.Fatalf("%s 里应出现 %s，实得 0 行", table, value)
	}
}
