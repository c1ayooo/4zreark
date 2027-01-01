package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
)

func testCoverageTask() *models.Task {
	return &models.Task{ID: oid.NewObjectID(), WorkspaceID: oid.NewObjectID(), ProjectID: 7}
}

func TestVulnCoverageFromResults(t *testing.T) {
	task := testCoverageTask()
	results := []*models.ScanResult{
		{Type: models.ResultTypeVulnCoverage, Data: map[string]interface{}{
			"target": "https://a.example.com", "templates": []string{"tpl-a", "tpl-b"},
			"pairs_total": 2, "pairs_matched": 0, "pairs_clean": 2, "pairs_executed": 2,
			"pairs_failed": 0, "complete": true, "reason": "all_pairs_executed",
		}},
		// 远程 JSON 形态（float64 / []interface{}）
		{Type: models.ResultTypeVulnCoverage, Data: map[string]interface{}{
			"target": "https://b.example.com", "templates": []interface{}{"tpl-x"},
			"pairs_total": float64(1), "pairs_matched": float64(0), "pairs_clean": float64(1),
			"pairs_executed": float64(1), "pairs_failed": float64(0), "complete": true,
		}},
		{Type: models.ResultTypeVuln, Data: map[string]interface{}{"target": "ignored"}},
	}
	rows := vulnCoverageFromResults(task, results)
	if len(rows) != 2 {
		t.Fatalf("应抽出 2 条覆盖账本，实际 %d", len(rows))
	}
	if !rows[0].Complete || rows[0].ProjectID != 7 || rows[0].TaskID != task.ID.Hex() ||
		len(rows[0].TemplateIDs) != 2 || rows[0].PairsClean != 2 {
		t.Fatalf("首条覆盖账本不符: %+v", rows[0])
	}
	if !rows[1].Complete || rows[1].PairsTotal != 1 || len(rows[1].TemplateIDs) != 1 {
		t.Fatalf("JSON 形态覆盖账本不符: %+v", rows[1])
	}
}

func TestVulnCoverageIncompleteAndContradictory(t *testing.T) {
	task := testCoverageTask()
	cases := []struct {
		name string
		data map[string]interface{}
	}{
		{"empty templates", map[string]interface{}{"target": "https://a", "templates": []string{}, "pairs_total": 0, "pairs_executed": 0, "complete": true}},
		{"failed pairs", map[string]interface{}{"target": "https://a", "templates": []string{"t"}, "pairs_total": 1, "pairs_executed": 1, "pairs_failed": 1, "complete": true}},
		{"partial execution", map[string]interface{}{"target": "https://a", "templates": []string{"t1", "t2"}, "pairs_total": 2, "pairs_executed": 1, "complete": true}},
	}
	for _, c := range cases {
		rows := vulnCoverageFromResults(task, []*models.ScanResult{{Type: models.ResultTypeVulnCoverage, Data: c.data}})
		if len(rows) != 1 {
			t.Fatalf("%s: 应产出 1 条", c.name)
		}
		if rows[0].Complete {
			t.Errorf("%s: 覆盖账本自相矛盾时必须降级为 complete=false", c.name)
		}
	}
}

func TestStringSliceFieldAndCoverageDedup(t *testing.T) {
	got := stringSliceField(map[string]interface{}{"r": []interface{}{"a", "b", "a", " ", "c"}}, "r")
	if len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("stringSliceField = %v", got)
	}
	task := testCoverageTask()
	rows := vulnCoverageFromResults(task, []*models.ScanResult{
		{Type: models.ResultTypeVulnCoverage, Data: map[string]interface{}{"target": "https://a", "templates": []string{"t"}, "complete": true}},
		{Type: models.ResultTypeVulnCoverage, Data: map[string]interface{}{"target": "https://A", "templates": []string{"t2"}, "complete": true}},
	})
	if len(rows) != 1 {
		t.Fatalf("同目标大小写应去重，实际 %d", len(rows))
	}
}
