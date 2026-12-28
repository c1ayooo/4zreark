package repo

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/oid"
)

// 攻击面鸟瞰聚合的带库验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过，风格照
// project_group_repo_test.go）。压三件事：
//   - project / group / all 三档的范围隔离——范围外的项目不漏进来；
//   - 各维度的聚合值与排序（指纹 / 端口 / 服务 / WIH 分类 / C 段 / 漏洞摘要）；
//   - 「空范围拒绝」与「group 档缺 GroupID 按空集」两条宁窄勿宽的防御。
func TestAssetSurfaceRepoSummary(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	marker := fmt.Sprintf("srf-%d", time.Now().UnixNano())
	ws := "000000000000000000000000"

	// 清场：按 marker 前缀删测试数据。项目删除级联站点/入口/原始记录，
	// 指纹命中挂在站点上但没有级联，要先行清掉。
	cleanup := func() {
		bg := context.Background()
		_, _ = r.pool.Exec(bg, `DELETE FROM fingerprint_hits WHERE rule_id IN (SELECT id FROM fingerprint_rules WHERE name LIKE $1)`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM fingerprint_rules WHERE name LIKE $1`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM vulnerabilities WHERE task_id IN (SELECT id FROM tasks WHERE name LIKE $1)`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM scan_results WHERE task_id IN (SELECT id FROM tasks WHERE name LIKE $1)`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM tasks WHERE name LIKE $1`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM projects WHERE code LIKE $1`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM project_groups WHERE name LIKE $1`, marker+"%")
	}
	cleanup()
	t.Cleanup(cleanup)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := r.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("准备数据失败: %v\n%s", err, sql)
		}
	}

	// ---- 夹具：集团 G 含项目 P1、P2；P3 不归集团（范围隔离的对照）----
	group, err := r.ProjectGroups().Create(ctx, ws, marker+"-集团", "鸟瞰测试")
	if err != nil {
		t.Fatalf("建集团失败: %v", err)
	}
	mkProject := func(suffix string, groupID int64) int64 {
		var id int64
		exec(`INSERT INTO projects (code, name, workspace_id) VALUES ($1,$2,$3) RETURNING id`,
			marker+"-"+suffix, "鸟瞰资产组-"+suffix, ws)
		if err := r.pool.QueryRow(ctx, `SELECT id FROM projects WHERE code = $1`, marker+"-"+suffix).Scan(&id); err != nil {
			t.Fatalf("读资产组 ID 失败: %v", err)
		}
		if groupID > 0 {
			if err := r.ProjectGroups().SetProjectGroup(ctx, ws, id, groupID); err != nil {
				t.Fatalf("资产组入集团失败: %v", err)
			}
		}
		return id
	}
	p1, p2, p3 := mkProject("p1", group.ID), mkProject("p2", group.ID), mkProject("p3", 0)

	mkSite := func(projectID int64, label, ip, state string) int64 {
		var id int64
		exec(`INSERT INTO sites (project_id, site_key, host, port, protocol, value, ip, http_status, state, discovery_type)
		      VALUES ($1,$2,$3,443,'https','https://'||$3,$4,200,$5,'scan') RETURNING id`, projectID, label, label, ip, state)
		if err := r.pool.QueryRow(ctx, `SELECT id FROM sites WHERE site_key = $1`, label).Scan(&id); err != nil {
			t.Fatalf("读站点 ID 失败: %v", err)
		}
		return id
	}
	siteA := mkSite(p1, "a-"+marker+".test", "203.0.113.10", "reachable")
	siteB := mkSite(p1, "b-"+marker+".test", "203.0.113.11", "lost")
	siteC := mkSite(p2, "c-"+marker+".test", "203.0.113.12", "reachable")
	siteD := mkSite(p3, "d-"+marker+".test", "198.51.100.5", "reachable")

	// 入口：A 三个（https / http / tcp+ssh），B、C、D 各一个。
	exec(`INSERT INTO site_endpoints (site_id, scheme, host, port, service, product, version) VALUES
	      ($1,'https','a',443,'https','nginx',''),
	      ($1,'http','a',80,'http','nginx',''),
	      ($1,'tcp','a',8080,'ssh','',''),
	      ($2,'http','b',80,'','',''),
	      ($3,'https','c',443,'https','nginx',''),
	      ($4,'https','d',443,'https','','')`, siteA, siteB, siteC, siteD)

	// 指纹：规则 1 命中 A/B/C，规则 2 只命中 A。
	rule1, rule2 := oid.NewObjectID().Hex(), oid.NewObjectID().Hex()
	exec(`INSERT INTO fingerprint_rules (id, name, category) VALUES ($1,$2,'Web'),($3,$4,'DB')`,
		rule1, marker+"-nginx", rule2, marker+"-redis")
	exec(`INSERT INTO fingerprint_hits (site_id, rule_id, observed_at) VALUES
	      ($1,$4,now()),($2,$4,now()),($3,$4,now()),($1,$5,now())`, siteA, siteB, siteC, rule1, rule2)

	// 任务：漏洞与扫描结果没有项目列，范围经 task 关联。
	mkTask := func(projectID int64) string {
		id := oid.NewObjectID().Hex()
		exec(`INSERT INTO tasks (id, name, type, status, targets, target_type, node_id, updated_at, project_id)
		      VALUES ($1,$2,'custom','completed',ARRAY['example.com'],'domain','',now(),$3)`,
			id, marker+"-task-"+id[:6], projectID)
		return id
	}
	task1, task2, task3 := mkTask(p1), mkTask(p2), mkTask(p3)

	mkResult := func(taskID, typ, source, ct string, verified bool) {
		data := fmt.Sprintf(`{"content_type":%q,"verified":%t,"method":"GET"}`, ct, verified)
		exec(`INSERT INTO scan_results (id, task_id, type, source, host, url, status_code, data)
		      VALUES ($1,$2,$3,$4,'h.test','https://h.test/x',200,$5::jsonb)`,
			oid.NewObjectID().Hex(), taskID, typ, source, data)
	}
	// WIH：P1 三条（json 已验证 / json 未验证 / html 未验证），P2 一条（json 已验证）；
	// P3 一条普通爬虫 URL 结果——不是 WIH，不能被算进来。
	mkResult(task1, "url", "wih", "application/json", true)
	mkResult(task1, "url", "wih", "application/json; charset=utf-8", false)
	mkResult(task1, "url", "wih", "text/html", false)
	mkResult(task2, "url", "wih", "application/json", true)
	mkResult(task3, "url", "katana", "application/json", true)

	mkVuln := func(taskID, name, severity, status string) {
		exec(`INSERT INTO vulnerabilities (id, task_id, name, severity, status, template_id, target)
		      VALUES ($1,$2,$3,$4,$5,'',$6)`,
			oid.NewObjectID().Hex(), taskID, marker+"-"+name, severity, status, "https://x.example.test")
	}
	mkVuln(task1, "v1", "high", "new")
	mkVuln(task1, "v2", "high", "fixed")
	mkVuln(task1, "v3", "medium", "confirmed")
	mkVuln(task2, "v4", "critical", "new")
	mkVuln(task3, "v5", "low", "new")

	exec(`INSERT INTO raw_records (project_id, site_id, source, host, port, protocol, value, dedup_key)
	      VALUES ($1,$2,'test','a',443,'https','https://a',$3),($1,$2,'test','a',80,'http','http://a',$4)`,
		p1, siteA, marker+"-raw-1", marker+"-raw-2")

	surface := NewAssetSurfaceRepo()
	mustSummary := func(sc ExportScope, topN int, withVulns bool) *SurfaceSummary {
		t.Helper()
		s, err := surface.Summary(ctx, sc, topN, withVulns)
		if err != nil {
			t.Fatalf("Summary 失败: %v", err)
		}
		if len(s.Errors) > 0 {
			t.Fatalf("各段不应失败: %v", s.Errors)
		}
		return s
	}

	// ---- project 档：只有 P1 ----
	s := mustSummary(ExportScope{ProjectID: p1}, 10, true)
	if c := s.Counts; c.Sites != 2 || c.Reachable != 1 || c.Lost != 1 || c.Domains != 2 || c.IPs != 2 || c.Endpoints != 4 || c.Records != 2 {
		t.Fatalf("project 档计数不符: %+v", c)
	}
	if len(s.TopFingerprints) != 2 || s.TopFingerprints[0].RuleID != rule1 || s.TopFingerprints[0].SiteCount != 2 ||
		s.TopFingerprints[1].RuleID != rule2 || s.TopFingerprints[1].SiteCount != 1 ||
		s.TopFingerprints[0].Name != marker+"-nginx" || s.TopFingerprints[0].Category != "Web" {
		t.Fatalf("project 档指纹 TOP 不符: %+v", s.TopFingerprints)
	}
	if len(s.TopPorts) != 3 || s.TopPorts[0].Scheme != "http" || s.TopPorts[0].Port != 80 || s.TopPorts[0].SiteCount != 2 || s.TopPorts[0].NonStandard ||
		s.TopPorts[1].Scheme != "https" || s.TopPorts[1].Port != 443 || s.TopPorts[1].SiteCount != 1 ||
		s.TopPorts[2].Scheme != "tcp" || s.TopPorts[2].Port != 8080 || !s.TopPorts[2].NonStandard {
		t.Fatalf("project 档端口 TOP 不符: %+v", s.TopPorts)
	}
	if len(s.TopServices) != 3 || s.TopServices[0].Service != "http" || s.TopServices[1].Service != "https" || s.TopServices[2].Service != "ssh" {
		t.Fatalf("project 档服务 TOP 不符（B 的入口未识别服务，不应出现）: %+v", s.TopServices)
	}
	if s.WIHTotal != 3 || s.WIHVerified != 1 || len(s.TopWIHClasses) != 2 ||
		s.TopWIHClasses[0].Class != "json" || s.TopWIHClasses[0].Count != 2 || s.TopWIHClasses[0].VerifiedCount != 1 ||
		s.TopWIHClasses[1].Class != "html" || s.TopWIHClasses[1].Count != 1 {
		t.Fatalf("project 档 WIH 分类不符: %+v total=%d verified=%d", s.TopWIHClasses, s.WIHTotal, s.WIHVerified)
	}
	if len(s.TopCSegments) != 1 || s.TopCSegments[0].CIDR != "203.0.113.0/24" || s.TopCSegments[0].IPCount != 2 || s.TopCSegments[0].HostCount != 2 {
		t.Fatalf("project 档 C 段不符: %+v", s.TopCSegments)
	}
	if s.VulnTotal != 3 || s.VulnOpen != 2 || s.VulnsBySeverity["high"] != 2 || s.VulnsBySeverity["medium"] != 1 ||
		s.VulnOpenBySeverity["high"] != 1 || s.VulnOpenBySeverity["medium"] != 1 {
		t.Fatalf("project 档漏洞摘要不符: %+v / %+v", s.VulnsBySeverity, s.VulnOpenBySeverity)
	}

	// ---- group 档：P1 + P2 共 3 个站点（A/B/C），P3 的 D 不进来 ----
	s = mustSummary(ExportScope{GroupID: group.ID, GroupTier: true}, 10, true)
	if c := s.Counts; c.Sites != 3 || c.Reachable != 2 || c.Domains != 3 || c.IPs != 3 || c.Endpoints != 5 || c.Records != 2 {
		t.Fatalf("group 档计数不符（应只含集团内两个资产组）: %+v", c)
	}
	if len(s.TopFingerprints) != 2 || s.TopFingerprints[0].SiteCount != 3 || s.TopFingerprints[1].SiteCount != 1 {
		t.Fatalf("group 档指纹 TOP 不符: %+v", s.TopFingerprints)
	}
	if len(s.TopPorts) != 3 || s.TopPorts[0].SiteCount != 2 || s.TopPorts[1].SiteCount != 2 || s.TopPorts[2].SiteCount != 1 {
		t.Fatalf("group 档端口 TOP 不符: %+v", s.TopPorts)
	}
	if len(s.TopServices) != 3 || s.TopServices[0].Service != "https" || s.TopServices[0].SiteCount != 2 ||
		s.TopServices[1].Service != "http" || s.TopServices[2].Service != "ssh" {
		t.Fatalf("group 档服务 TOP 不符: %+v", s.TopServices)
	}
	if s.WIHTotal != 4 || s.WIHVerified != 2 || s.TopWIHClasses[0].Count != 3 || s.TopWIHClasses[0].VerifiedCount != 2 {
		t.Fatalf("group 档 WIH 分类不符: %+v total=%d verified=%d", s.TopWIHClasses, s.WIHTotal, s.WIHVerified)
	}
	if len(s.TopCSegments) != 1 || s.TopCSegments[0].IPCount != 3 || s.TopCSegments[0].HostCount != 3 {
		t.Fatalf("group 档 C 段不符: %+v", s.TopCSegments)
	}
	if s.VulnTotal != 4 || s.VulnOpen != 3 || s.VulnsBySeverity["critical"] != 1 {
		t.Fatalf("group 档漏洞摘要不符: %+v", s.VulnsBySeverity)
	}

	// ---- all 档：含 P3（D 站点、低危漏洞进来）；库里有别的数据时只断言「不小于夹具值」与 top_n 截断 ----
	s = mustSummary(ExportScope{All: true}, 1, true)
	if s.Counts.Sites < 4 || s.Counts.Endpoints < 6 || s.TopFingerprints[0].RuleID != rule1 || s.TopFingerprints[0].SiteCount < 3 ||
		s.VulnsBySeverity["low"] < 1 || s.VulnOpen < 4 || s.TopCSegments[0].IPCount < 3 {
		t.Fatalf("all 档应覆盖集团外的资产组: %+v", s)
	}
	if len(s.TopFingerprints) != 1 || len(s.TopPorts) != 1 || len(s.TopServices) != 1 || len(s.TopWIHClasses) != 1 || len(s.TopCSegments) != 1 {
		t.Fatalf("top_n=1 时各 TOP 列表应只剩一行: fp=%d ports=%d svc=%d wih=%d cip=%d",
			len(s.TopFingerprints), len(s.TopPorts), len(s.TopServices), len(s.TopWIHClasses), len(s.TopCSegments))
	}
	// top_n 截断不应影响 WIH 总数（总数是全量分类求和，不是截断后的和）。
	if s.WIHTotal < 4 {
		t.Fatalf("WIH 总数不应随 top_n 截断: %d", s.WIHTotal)
	}

	// ---- 不请求漏洞段：零值且不出现 severity 映射 ----
	s = mustSummary(ExportScope{ProjectID: p1}, 10, false)
	if s.VulnTotal != 0 || s.VulnsBySeverity != nil || s.VulnOpenBySeverity != nil {
		t.Fatalf("未请求漏洞段时不应有漏洞数据: %+v", s)
	}

	// ---- 宁窄勿宽的防御 ----
	if _, err := surface.Summary(ctx, ExportScope{}, 10, false); err == nil || !strings.Contains(err.Error(), "缺少范围条件") {
		t.Fatalf("空范围应被拒绝（不放大成全库），实际 %v", err)
	}
	if _, err := surface.Summary(ctx, ExportScope{Managed: true}, 10, false); err == nil {
		t.Fatal("managed 档未开放，应报错")
	}
	if s, err := surface.Summary(ctx, ExportScope{GroupTier: true}, 10, true); err != nil || s.Counts.Sites != 0 || s.WIHTotal != 0 || s.VulnTotal != 0 {
		t.Fatalf("group 档缺 GroupID 应按空集处理，实际 %+v / %v", s, err)
	}
	for in, want := range map[int]int{0: 10, -5: 10, 51: 10, 1: 1, 50: 50, 7: 7} {
		if got := surfaceTopN(in); got != want {
			t.Fatalf("surfaceTopN(%d) = %d，期望 %d", in, got, want)
		}
	}
}
