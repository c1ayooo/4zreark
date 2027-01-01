package repo

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestVulnCoverageAutoFixIntegration 需要真实 PostgreSQL（已按 docs/sql/apply_all.sh
// 迁移），通过 ZRE_TEST_PG_DSN 注入；未设置时跳过，不阻塞常规单测。
func TestVulnCoverageAutoFixIntegration(t *testing.T) {
	dsn := os.Getenv("ZRE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZRE_TEST_PG_DSN 未设置")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pool.Close()
	r := &Repo{pool: pool}
	store := r.Vulns()
	ws := oid.NewObjectID().Hex()
	taskID := oid.NewObjectID().Hex()
	target := "https://a.vuln-coverage.test"
	now := time.Now().UTC()

	insertVuln := func(tpl, tgt, status string) {
		id := oid.NewObjectID().Hex()
		_, err := pool.Exec(ctx, `insert into vulnerabilities (id, workspace_id, name, severity, status, template_id, target, created_at, updated_at)
			values ($1,$2,$3,'high',$4,$5,$6,$7,$7)`, id, ws, "tpl "+tpl, status, tpl, tgt, now)
		if err != nil {
			t.Fatalf("insert vuln %s: %v", tpl, err)
		}
	}
	insertVuln("tpl-confirmed", target, "confirmed")
	insertVuln("tpl-hit", target, "new")
	insertVuln("tpl-ignored", target, "ignored")
	insertVuln("tpl-other-target", "https://b.vuln-coverage.test", "new")
	insertVuln("tpl-incomplete", "https://c.vuln-coverage.test", "new")
	insertVuln("tpl-fixed-before", target, "fixed")

	// 该模板本轮再次命中 → 不能自动关闭。
	_, err = pool.Exec(ctx, `insert into scan_results (id, task_id, type, data, created_at)
		values ($1,$2,'vuln','{"vuln_id":"tpl-hit","target":"https://a.vuln-coverage.test"}'::jsonb,now())`,
		oid.NewObjectID().Hex(), taskID)
	if err != nil {
		t.Fatalf("insert scan result: %v", err)
	}

	cover := func(tgt string, complete bool, templates []string) {
		if err := store.UpsertCoverage(ctx, &models.VulnScanCoverage{
			WorkspaceID: ws, ProjectID: 9, TaskID: taskID, Target: tgt, TemplateIDs: templates,
			PairsTotal: len(templates), PairsExecuted: len(templates), Complete: complete,
		}); err != nil {
			t.Fatalf("upsert coverage: %v", err)
		}
	}
	cover(target, true, []string{"tpl-confirmed", "tpl-hit", "tpl-ignored", "tpl-fixed-before"})
	cover("https://b.vuln-coverage.test", true, []string{"tpl-missing-from-coverage"})
	cover("https://c.vuln-coverage.test", false, []string{"tpl-incomplete"})

	fixes, err := store.AutoFixUnreproduced(ctx, ws, taskID)
	if err != nil {
		t.Fatalf("AutoFixUnreproduced: %v", err)
	}
	if len(fixes) != 1 || fixes[0].TemplateID != "tpl-confirmed" || fixes[0].OldStatus != models.VulnStatusConfirmed {
		t.Fatalf("只应自动关闭完整覆盖且未复现的 confirmed 工单，实际 %+v", fixes)
	}
	check := func(tpl, tgt, want string) {
		v, err := store.GetByTemplateTarget(ctx, ws, tpl, tgt)
		if err != nil {
			t.Fatalf("GetByTemplateTarget(%s): %v", tpl, err)
		}
		if string(v.Status) != want {
			t.Errorf("%s 状态 = %s，期望 %s", tpl, v.Status, want)
		}
	}
	check("tpl-confirmed", target, "fixed")
	check("tpl-hit", target, "new")
	check("tpl-ignored", target, "ignored")
	check("tpl-other-target", "https://b.vuln-coverage.test", "new")
	check("tpl-incomplete", "https://c.vuln-coverage.test", "new")
	check("tpl-fixed-before", target, "fixed")

	// 再次执行幂等，不重复关闭。
	fixes, err = store.AutoFixUnreproduced(ctx, ws, taskID)
	if err != nil || len(fixes) != 0 {
		t.Fatalf("第二次自动关闭应为空: fixes=%+v err=%v", fixes, err)
	}

	rows, err := store.ListCoverage(ctx, 9, taskID, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("ListCoverage: rows=%d err=%v", len(rows), err)
	}
	foundComplete, foundIncomplete := false, false
	for _, row := range rows {
		if row.Target == target && row.Complete && len(row.TemplateIDs) == 4 {
			foundComplete = true
		}
		if row.Target == "https://c.vuln-coverage.test" && !row.Complete {
			foundIncomplete = true
		}
	}
	if !foundComplete || !foundIncomplete {
		t.Fatalf("覆盖账本内容不符: %+v", rows)
	}
}
