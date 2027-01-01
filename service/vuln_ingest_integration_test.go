package service

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestIngestVulnerabilitiesRetestIntegration 验证复测回写语义：
// 再次命中刷新证据；fixed 自动重新打开并写 auto 复核记录；ignored / false_positive
// 尊重人工结论不自动改状态。
func TestIngestVulnerabilitiesRetestIntegration(t *testing.T) {
	rawDSN := os.Getenv("ZRE_TEST_PG_DSN")
	if rawDSN == "" {
		t.Skip("ZRE_TEST_PG_DSN 未设置")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	u, err := url.Parse(rawDSN)
	if err != nil || u.Host == "" || u.User == nil {
		t.Fatalf("ZRE_TEST_PG_DSN 需要 URL 形式: %v", err)
	}
	pool, err := pgxpool.New(ctx, rawDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pool.Close()

	host := u.Hostname()
	port := 5432
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	password, _ := u.User.Password()
	prev := repo.Default()
	r, err := repo.Open(ctx, &config.PostgresConfig{
		Host: host, Port: port, User: u.User.Username(), Password: password,
		DBName: strings.TrimPrefix(u.Path, "/"), Schema: "public",
		SSLMode: u.Query().Get("sslmode"), MaxConns: 4,
	})
	if err != nil {
		t.Fatalf("open repo: %v", err)
	}
	defer func() {
		r.Close()
		repo.SetDefaultForTest(prev)
	}()

	ws := oid.NewObjectID()
	task := &models.Task{ID: oid.NewObjectID(), WorkspaceID: ws, Name: "vuln-retest-test"}
	cleanup := func() {
		_, _ = pool.Exec(context.Background(), `delete from vuln_reviews where workspace_id = $1`, ws.Hex())
		_, _ = pool.Exec(context.Background(), `delete from vulnerabilities where workspace_id = $1`, ws.Hex())
	}
	cleanup()
	defer cleanup()

	store := r.Vulns()
	type seed struct {
		tpl    string
		status models.VulnStatus
	}
	seeds := []seed{
		{"retest-confirmed", models.VulnStatusConfirmed},
		{"retest-fixed", models.VulnStatusFixed},
		{"retest-ignored", models.VulnStatusIgnored},
		{"retest-false", models.VulnStatusFalse},
	}
	for _, s := range seeds {
		v := &models.Vulnerability{
			ID: oid.NewObjectID(), WorkspaceID: ws, TaskID: task.ID,
			Name: "旧名称 " + s.tpl, Severity: models.VulnSeverityHigh, Status: s.status,
			Type: "nuclei", TemplateID: s.tpl, Target: "https://" + s.tpl + ".example.test",
			Evidence: "旧证据", Scanner: "nuclei", ReviewCount: 1,
		}
		if err := store.Create(ctx, v); err != nil {
			t.Fatalf("seed %s: %v", s.tpl, err)
		}
		if s.status == models.VulnStatusFixed {
			if err := store.AddReviewWithCount(ctx, &models.VulnReview{
				VulnID: v.ID.Hex(), WorkspaceID: ws.Hex(),
				FromStatus: models.VulnStatusConfirmed, ToStatus: models.VulnStatusFixed,
				Reviewer: "tester", Note: "人工标记已修复",
			}, models.VulnStatusFixed, 2); err != nil {
				t.Fatalf("seed review: %v", err)
			}
		}
	}

	results := []*models.ScanResult{
		{
			Type: models.ResultTypeVuln, Source: "neutron",
			Data: map[string]interface{}{
				"name": "新发现模板命中", "severity": "high", "vuln_id": "retest-new", "vuln_type": "sqli",
				"target": "https://retest-new.example.test", "description": "new", "evidence": "fresh evidence",
				"request": "GET /?id=1 HTTP/1.1", "response": "HTTP/1.1 200 OK",
				"remediation": "参数化查询", "reference": []interface{}{"https://cve.example.test/1"},
			},
		},
	}
	for _, s := range seeds {
		results = append(results, &models.ScanResult{
			Type: models.ResultTypeVuln, Source: "nuclei",
			Data: map[string]interface{}{
				"name": "复测命中 " + s.tpl, "severity": "critical", "vuln_id": s.tpl,
				"target": "https://" + s.tpl + ".example.test", "description": "new description",
				"evidence": "新证据 " + s.tpl, "request": "GET /new", "response": "HTTP/1.1 200",
				"reference": "https://ref.example.test/a,https://ref.example.test/b",
			},
		})
	}
	got, err := IngestVulnerabilitiesFromResults(task, results)
	if err != nil {
		t.Fatalf("IngestVulnerabilitiesFromResults: %v", err)
	}
	// new + confirmed + fixed 三条写入；ignored/false_positive 保留人工结论不计入。
	if got != 3 {
		t.Fatalf("ingested = %d, want 3", got)
	}

	find := func(tpl string) *models.Vulnerability {
		v, err := store.GetByTemplateTarget(ctx, ws.Hex(), tpl, "https://"+tpl+".example.test")
		if err != nil {
			t.Fatalf("GetByTemplateTarget(%s): %v", tpl, err)
		}
		return v
	}
	if v := find("retest-new"); v.Status != models.VulnStatusNew || v.Type != "sqli" || v.Evidence != "fresh evidence" || len(v.References) != 1 {
		t.Errorf("new row = %+v", v)
	}
	if v := find("retest-confirmed"); v.Status != models.VulnStatusConfirmed || v.Evidence != "新证据 retest-confirmed" || v.Severity != models.VulnSeverityCritical || v.ReviewCount != 1 {
		t.Errorf("confirmed row = %+v", v)
	}
	fixed := find("retest-fixed")
	if fixed.Status != models.VulnStatusConfirmed || fixed.Evidence != "新证据 retest-fixed" || fixed.ReviewCount != 3 {
		t.Errorf("fixed row should reopen: %+v", fixed)
	}
	reviews, err := store.ListReviews(ctx, fixed.ID.Hex())
	if err != nil {
		t.Fatalf("ListReviews: %v", err)
	}
	last := reviews[len(reviews)-1]
	if !last.Auto || last.FromStatus != models.VulnStatusFixed || last.ToStatus != models.VulnStatusConfirmed || last.Reviewer != "system" {
		t.Errorf("fixed reopen review = %+v", last)
	}
	for _, tpl := range []string{"retest-ignored", "retest-false"} {
		v := find(tpl)
		if v.Evidence != "旧证据" || v.ReviewCount != 1 {
			t.Errorf("%s human conclusion must keep evidence unchanged: %+v", tpl, v)
		}
	}
	if v := find("retest-ignored"); v.Status != models.VulnStatusIgnored {
		t.Errorf("ignored status changed to %s", v.Status)
	}
	if v := find("retest-false"); v.Status != models.VulnStatusFalse {
		t.Errorf("false_positive status changed to %s", v.Status)
	}
}
