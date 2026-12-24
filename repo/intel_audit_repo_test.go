package repo

import (
	"testing"
	"time"
)

// 审计行的 jsonb hits 序列化往返：[{file,line,rule,snippet}]。
func TestAuditHitsJSONRoundTrip(t *testing.T) {
	in := []IntelAuditHit{
		{File: "cmd.yaml", Line: 12, Rule: "凭据回传", Snippet: "http://oast.example/{{token}}"},
		{File: "run.sh", Line: 3, Rule: "反弹 shell", Snippet: "bash -i >& /dev/tcp"},
	}
	b := []byte(jsonAuditHits(in))
	out := auditHitsFromJSON(b)
	if len(out) != 2 {
		t.Fatalf("往返后应有 2 条: %v", out)
	}
	if out[0].File != "cmd.yaml" || out[0].Line != 12 || out[0].Rule != "凭据回传" {
		t.Fatalf("第一条往返失真: %+v", out[0])
	}
	if out[1].Snippet != "bash -i >& /dev/tcp" {
		t.Fatalf("第二条往返失真: %+v", out[1])
	}
	// 空与坏数据都落空数组（不是 nil），前端 json 序列化才是 [] 而不是 null。
	if got := auditHitsFromJSON(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil 应回空数组: %v", got)
	}
	if got := auditHitsFromJSON([]byte("not-json")); got == nil || len(got) != 0 {
		t.Fatalf("坏 json 应回空数组: %v", got)
	}
}

// intelAuditColumns 与 scanIntelAuditRow 的扫描顺序必须严格一致（11 列，
// poc_id 在首位供 LatestByPoc 折叠）。
func TestScanIntelAuditRowColumnOrder(t *testing.T) {
	created := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	a, pocID, err := scanIntelAuditRow(func(dest ...any) error {
		if len(dest) != 11 {
			t.Fatalf("scanIntelAuditRow 列数 = %d，期望 11", len(dest))
		}
		*(dest[0].(*int64)) = 77
		*(dest[1].(*int64)) = 880
		*(dest[2].(*string)) = "L2"
		*(dest[3].(*string)) = "dangerous"
		*(dest[4].(*int)) = 85
		*(dest[5].(*int)) = 42
		*(dest[6].(*string)) = "C"
		*(dest[7].(*[]byte)) = []byte(`[{"file":"a.py","line":1,"rule":"r","snippet":"s"}]`)
		*(dest[8].(*string)) = "glm-4"
		*(dest[9].(*string)) = "发现凭据回传"
		*(dest[10].(*time.Time)) = created
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pocID != 77 || a.ID != 880 || a.Level != "L2" || a.RiskLevel != "dangerous" {
		t.Fatalf("前 4 列错位: poc=%d %+v", pocID, a)
	}
	if a.PoisonRisk != 85 || a.QualityScore != 42 || a.QualityGrade != "C" {
		t.Fatalf("风险/质量列错位: %+v", a)
	}
	if len(a.Hits) != 1 || a.Hits[0].File != "a.py" || a.Model != "glm-4" || !a.CreatedAt.Equal(created) {
		t.Fatalf("hits/model/created_at 错位: %+v", a)
	}
}
