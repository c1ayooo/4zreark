package test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// insertExpressionRule 按 kernel 同步的形态落一条 expression-only 规则：condition_tree 为 SQL NULL、
// rules 为默认 '[]'（不走 UpsertRule——它会把 nil 条件树写成 JSON null，ListRules 仍会取到）。
func insertExpressionRule(t *testing.T, ctx context.Context, r *repo.Repo, name, expression string, enabled bool) string {
	t.Helper()
	id := oid.NewObjectID().Hex()
	if _, err := r.Pool().Exec(ctx, `
		INSERT INTO fingerprint_rules (id, name, category, expression, enabled, source)
		VALUES ($1, $2, 'WebServer', $3, $4, 'test')`, id, name, expression, enabled); err != nil {
		t.Fatalf("写入 expression 规则 %s 失败: %v", name, err)
	}
	return id
}

// 探测侧 expression 通道与 tech_status 口径（修复 2 / 2b，带库）。
//
// 探活复核（AutoVerify → VerifyService → ApplyToSite）是扫描侧之外 fingerprint_hits 的第二个写入方，
// 此前它的规则加载器只取条件树规则、Match 也只评估条件树，而库内规则几乎全是 expression-only——
// 探测每轮都跑、每轮 0 命中。这里锁住：
//  1. ListExpressionRules 只取 expression 非空的规则（受 enabled 过滤），ListRules 口径不变；
//  2. Match 对 expression 规则求值：命中按 rule_id 回报，universe 含参与判定的 expression 规则；
//  3. ApplyToSite 把 expression 命中写成 dsl_probe 行、合并 sites.tech，并置 tech_status='done'；
//  4. 零命中探测不抹既有技术栈、不翻 tech_status；
//  5. 探测侧清理不碰扫描侧写的命中（source 边界），哪怕 universe 里多出几千条 expression 规则。
func TestProbeMatchEvaluatesExpressionRules(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	marker := "fpprobe-" + suffix
	exprName := marker + "-openresty"
	treeName := marker + "-tree"
	offName := marker + "-disabled"

	project, err := service.NewAssetService().CreateProject(ctx, repo.ProjectInput{
		Code: "fpprobe" + suffix, Name: "probe expression test",
	})
	if err != nil {
		t.Fatalf("创建测试资产组失败: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `DELETE FROM fingerprint_rules WHERE source = 'test' AND name LIKE $1`, marker+"%")
		_, _ = r.Pool().Exec(bg,
			`DELETE FROM fingerprint_hits WHERE site_id IN (SELECT id FROM sites WHERE project_id = $1)`, project.ID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM raw_records WHERE project_id = $1`, project.ID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM sites WHERE project_id = $1`, project.ID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM projects WHERE id = $1`, project.ID)
		service.NewFingerprintService().Invalidate()
	})

	exprID := insertExpressionRule(t, ctx, r, exprName, `header = "`+marker+`"`, true)
	offID := insertExpressionRule(t, ctx, r, offName, `header = "never-"`+marker+`"`, false)
	treeID := oid.NewObjectID().Hex()
	if err := r.Fingerprints().UpsertRule(ctx, &repo.FpRule{
		ID: treeID, Name: treeName, Enabled: true, DSLVersion: 2, Source: "test",
		Condition: &repo.Condition{Type: "title", Op: "contains", Value: marker},
	}); err != nil {
		t.Fatalf("写入条件树规则失败: %v", err)
	}

	t.Run("ListExpressionRules 与 ListRules 口径分开", func(t *testing.T) {
		expr, err := r.Fingerprints().ListExpressionRules(ctx, true)
		if err != nil {
			t.Fatalf("ListExpressionRules 失败: %v", err)
		}
		ids := make([]string, 0, len(expr))
		for _, rule := range expr {
			if strings.TrimSpace(rule.Expression) == "" {
				t.Errorf("ListExpressionRules 返回了 expression 为空的规则 %q", rule.Name)
			}
			ids = append(ids, rule.ID)
		}
		if !slices.Contains(ids, exprID) {
			t.Errorf("启用的 expression 规则应被取到，实际 %d 条里没有 %s", len(ids), exprID)
		}
		if slices.Contains(ids, offID) {
			t.Errorf("停用的 expression 规则不应被取到")
		}
		tree, err := r.Fingerprints().ListRules(ctx, false)
		if err != nil {
			t.Fatalf("ListRules 失败: %v", err)
		}
		treeIDs := make([]string, 0, len(tree))
		for _, rule := range tree {
			treeIDs = append(treeIDs, rule.ID)
		}
		if !slices.Contains(treeIDs, treeID) {
			t.Errorf("ListRules 应包含条件树规则 %s，实际 %v", treeID, treeIDs)
		}
		if slices.Contains(treeIDs, exprID) {
			t.Errorf("ListRules 不应包含 expression-only 规则（旧治理列表与组件 CVE 依赖这个口径）")
		}
	})

	svc := service.NewFingerprintService()
	svc.Invalidate()
	hitSnapshot := service.ResponseSnapshot{
		StatusCode: 200, Title: "探活页 " + marker,
		Server:  marker,
		Headers: map[string]string{"server": marker},
	}
	missSnapshot := service.ResponseSnapshot{StatusCode: 200, Title: "无关页面", Server: "other"}

	t.Run("Match 求值两条通道", func(t *testing.T) {
		ids, tech, universe, err := svc.Match(ctx, hitSnapshot)
		if err != nil {
			t.Fatalf("Match 失败: %v", err)
		}
		if !slices.Contains(ids, exprID) || !slices.Contains(ids, treeID) {
			t.Errorf("expression 与条件树规则都应命中，实际 ids=%v", ids)
		}
		if !slices.Contains(tech, exprName) || !slices.Contains(tech, treeName) {
			t.Errorf("tech 应含两条规则名，实际 %v", tech)
		}
		if !slices.Contains(universe, exprID) || !slices.Contains(universe, treeID) {
			t.Errorf("universe 应含两条参与判定的规则，实际 %d 条里没有", len(universe))
		}
		if slices.Contains(universe, offID) {
			t.Errorf("停用规则不得进 universe")
		}
		ids, _, universe, err = svc.Match(ctx, missSnapshot)
		if err != nil {
			t.Fatalf("Match 失败: %v", err)
		}
		if slices.Contains(ids, exprID) || slices.Contains(ids, treeID) {
			t.Errorf("无关快照不应命中测试规则，实际 ids=%v", ids)
		}
		if !slices.Contains(universe, exprID) {
			t.Errorf("未命中也要进 universe（否则 PruneHits 清不掉它的旧命中），实际 %d 条里没有", len(universe))
		}
	})

	t.Run("ApplyToSite 落命中并翻 tech_status", func(t *testing.T) {
		host := "probe-" + suffix + ".example.com"
		if _, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200},
		}); err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		siteID, err := repo.NewAssetRepo().SiteIDByHost(ctx, project.ID, host)
		if err != nil {
			t.Fatal(err)
		}
		var status string
		if err := r.Pool().QueryRow(ctx, `SELECT tech_status FROM sites WHERE id = $1`, siteID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			t.Fatalf("前置：未识别过的站点 tech_status 应为 pending，实际 %q", status)
		}

		if _, _, err := svc.ApplyToSite(ctx, siteID, hitSnapshot, nil); err != nil {
			t.Fatalf("ApplyToSite 失败: %v", err)
		}
		// 库里若还有别的规则（同步过的 fingers 快照等）命中同一快照也属正常，只断言测试规则的两行。
		hits := hitRows(t, ctx, r, siteID)
		if !slices.Contains(hits, exprID+"|dsl_probe") || !slices.Contains(hits, treeID+"|dsl_probe") {
			t.Errorf("命中行应含 expression 与条件树规则各一行且标记 dsl_probe，实际 %v", hits)
		}
		var techRaw []byte
		if err := r.Pool().QueryRow(ctx, `SELECT tech::text, tech_status FROM sites WHERE id = $1`, siteID).Scan(&techRaw, &status); err != nil {
			t.Fatal(err)
		}
		var tech []string
		_ = json.Unmarshal(techRaw, &tech)
		if !slices.Contains(tech, exprName) || !slices.Contains(tech, treeName) {
			t.Errorf("sites.tech 应合并两条规则名，实际 %v", tech)
		}
		if status != "done" {
			t.Errorf("tech_status = %q，期望 done（探测路径命中后也要翻状态）", status)
		}
	})

	t.Run("零命中不抹技术栈也不翻状态", func(t *testing.T) {
		host := "zero-" + suffix + ".example.com"
		if _, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200, Tech: []string{marker + "-kept"}},
		}); err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		siteID, err := repo.NewAssetRepo().SiteIDByHost(ctx, project.ID, host)
		if err != nil {
			t.Fatal(err)
		}
		// 先把状态压回 pending，模拟「扫描侧写了技术栈但还没翻状态」的存量站点。
		if _, err := r.Pool().Exec(ctx, `UPDATE sites SET tech_status = 'pending' WHERE id = $1`, siteID); err != nil {
			t.Fatal(err)
		}
		if _, tech, err := svc.ApplyToSite(ctx, siteID, missSnapshot, nil); err != nil {
			t.Fatalf("ApplyToSite 失败: %v", err)
		} else if slices.Contains(tech, exprName) || slices.Contains(tech, treeName) {
			t.Fatalf("无关快照不应命中测试规则，实际 %v", tech)
		}
		var techRaw []byte
		var status string
		if err := r.Pool().QueryRow(ctx, `SELECT tech::text, tech_status FROM sites WHERE id = $1`, siteID).Scan(&techRaw, &status); err != nil {
			t.Fatal(err)
		}
		var tech []string
		_ = json.Unmarshal(techRaw, &tech)
		if !slices.Contains(tech, marker+"-kept") {
			t.Errorf("零命中探测不得抹掉既有技术栈，实际 %v", tech)
		}
		if status != "pending" {
			t.Errorf("零命中探测不应翻 tech_status，实际 %q", status)
		}
	})

	t.Run("探测侧清理不碰扫描侧命中", func(t *testing.T) {
		host := "scan-side-" + suffix + ".example.com"
		// 扫描侧按规则名写命中（evidence.source = scan），条件树规则命中。
		if _, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200, Fingerprints: []string{treeName}},
		}); err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		siteID, err := repo.NewAssetRepo().SiteIDByHost(ctx, project.ID, host)
		if err != nil {
			t.Fatal(err)
		}
		// 探测侧这一轮没命中它：universe 里现在有几千条 expression 规则，清理边界仍然只认 dsl_probe。
		if _, _, err := svc.ApplyToSite(ctx, siteID, missSnapshot, nil); err != nil {
			t.Fatalf("ApplyToSite 失败: %v", err)
		}
		if hits := hitRows(t, ctx, r, siteID); !slices.Contains(hits, treeID+"|scan") {
			t.Errorf("扫描侧写的命中不得被探测侧清掉，实际 %v", hits)
		}
	})
}

func hitRows(t *testing.T, ctx context.Context, r *repo.Repo, siteID int64) []string {
	t.Helper()
	rows, err := r.Pool().Query(ctx, `
		SELECT fh.rule_id, coalesce(fh.evidence->>'source', '')
		  FROM fingerprint_hits fh WHERE fh.site_id = $1`, siteID)
	if err != nil {
		t.Fatalf("读取命中失败: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, src string
		if err := rows.Scan(&id, &src); err != nil {
			t.Fatal(err)
		}
		out = append(out, id+"|"+src)
	}
	return out
}

// 存量回填走结果回灌（修复 3，带库）：scan_results 里一直存着 technologies / fingerprints，
// 修复前丢的只是资产域这一份。POST /api/governance/replay-results（ReplayService.Replay）对
// WantsFingerprints 的任务类型会把它们带回 ImportRecords——不需要另写 SQL 绕过资产域唯一写入口。
func TestReplayBackfillsFingerprintHits(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	code := "fpreplay-" + suffix
	// 规则库是小写名；流水线历史结果里存的是扫描器当时报的显示名（大小写不一致）。
	ruleName := "openresty-" + suffix
	ruleID := insertExpressionRule(t, ctx, r, ruleName, `header = "openresty"`, true)

	var projectID int64
	if err := r.Pool().QueryRow(ctx,
		`INSERT INTO projects (code, name) VALUES ($1,$2) RETURNING id`, code, code).Scan(&projectID); err != nil {
		t.Fatalf("建资产组失败: %v", err)
	}
	taskSvc := service.NewTaskService()
	task := &models.Task{
		// collection 类型建任务时会自动查企业数据源（AutoEnrichCollectionTargets），测试用 full：
		// WantsFingerprints 同样为 true，走的是同一条回灌分支。
		ProjectID: projectID, Name: "fpreplay-task", Type: models.TaskTypeFull,
		Targets: []string{code + ".test"}, TargetType: "domain",
	}
	if err := taskSvc.CreateTask(task); err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `DELETE FROM scan_results WHERE task_id=$1`, task.ID.Hex())
		_ = taskSvc.DeleteTask(task.ID.Hex())
		_, _ = r.Pool().Exec(bg,
			`DELETE FROM fingerprint_hits WHERE site_id IN (SELECT id FROM sites WHERE project_id = $1)`, projectID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM raw_records WHERE project_id = $1`, projectID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM sites WHERE project_id = $1`, projectID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM projects WHERE id = $1`, projectID)
		_, _ = r.Pool().Exec(bg, `DELETE FROM fingerprint_rules WHERE id = $1`, ruleID)
	})

	host := "replay-" + suffix + ".example.com"
	resSvc := service.NewResultService()
	results := []models.ScanResult{
		// 流水线指纹模块落结果页的那一份：technologies 与 fingerprints 两份都在（执行器 handleResult）。
		{TaskID: task.ID, WorkspaceID: task.WorkspaceID, Type: models.ResultTypeService, Source: "fingerprint",
			Data: map[string]any{"url": "https://" + host, "host": host, "port": 443, "status_code": 200,
				"title": "存量站点", "server": "openresty",
				"technologies": []string{"OpenResty-" + suffix}, "fingerprints": []string{"OpenResty-" + suffix}}},
		// 没有技术栈的站点：回灌后站点照常建立，不伪造命中。
		{TaskID: task.ID, WorkspaceID: task.WorkspaceID, Type: models.ResultTypeService, Source: "fingerprint",
			Data: map[string]any{"url": "https://plain-" + suffix + ".example.com", "host": "plain-" + suffix + ".example.com",
				"port": 443, "status_code": 200, "title": "无指纹"}},
	}
	for i := range results {
		if err := resSvc.CreateResult(&results[i]); err != nil {
			t.Fatalf("写扫描结果失败: %v", err)
		}
	}

	for round := 1; round <= 2; round++ {
		stats, err := service.NewReplayService().Replay(ctx, projectID, 1000)
		if err != nil {
			t.Fatalf("第 %d 次回放失败: %v", round, err)
		}
		if round == 1 && (stats.Records < 2 || stats.NewSites < 2) {
			t.Fatalf("首次回放统计不符: %+v", stats)
		}
		// Records 只数新建的 raw_records 行：二次回放全部命中既有 dedup_key，应为 0。
		if round == 2 && (stats.Records != 0 || stats.NewSites != 0 || stats.Duplicates < 2) {
			t.Fatalf("二次回放应幂等: %+v", stats)
		}
		siteID, err := repo.NewAssetRepo().SiteIDByHost(ctx, projectID, host)
		if err != nil {
			t.Fatalf("回放后站点应存在: %v", err)
		}
		if hits := hitRows(t, ctx, r, siteID); len(hits) != 1 || hits[0] != ruleID+"|scan" {
			t.Errorf("第 %d 次回放后命中应为 1 行（规则 %s，扫描侧写入），实际 %v", round, ruleID, hits)
		}
		var techRaw []byte
		var status string
		if err := r.Pool().QueryRow(ctx, `SELECT tech::text, tech_status FROM sites WHERE id = $1`, siteID).Scan(&techRaw, &status); err != nil {
			t.Fatal(err)
		}
		var tech []string
		_ = json.Unmarshal(techRaw, &tech)
		if !slices.Contains(tech, "OpenResty-"+suffix) {
			t.Errorf("sites.tech 应含历史结果里的技术栈，实际 %v", tech)
		}
		if status != "done" {
			t.Errorf("tech_status = %q，期望 done", status)
		}
		var recTech []byte
		if err := r.Pool().QueryRow(ctx,
			`SELECT tech::text FROM raw_records WHERE project_id = $1 AND host = $2`, projectID, host).Scan(&recTech); err != nil {
			t.Fatalf("读取 raw_records.tech 失败: %v", err)
		}
		if !strings.Contains(string(recTech), "OpenResty-"+suffix) {
			t.Errorf("raw_records.tech 应回填历史技术栈，实际 %s", recTech)
		}
	}
	plainID, err := repo.NewAssetRepo().SiteIDByHost(ctx, projectID, "plain-"+suffix+".example.com")
	if err != nil {
		t.Fatalf("无指纹站点应存在: %v", err)
	}
	if hits := hitRows(t, ctx, r, plainID); len(hits) != 0 {
		t.Errorf("无技术栈的站点不得伪造命中，实际 %v", hits)
	}
}
