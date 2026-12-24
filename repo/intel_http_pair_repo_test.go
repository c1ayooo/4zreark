package repo

import (
	"encoding/json"
	"testing"
)

// intelHTTPPairColumns 与 scanIntelHTTPPairRow 的扫描顺序必须严格一致（12 列）。
// variables/match_rules 是 jsonb，poc_id 可空——错位或类型不符都会让
// HTTP 工作台把报文内容渲染到错误字段。
func TestScanIntelHTTPPairRowColumnOrder(t *testing.T) {
	p, err := scanIntelHTTPPairRow(func(dest ...any) error {
		if len(dest) != 12 {
			t.Fatalf("scanIntelHTTPPairRow 列数 = %d，期望 12", len(dest))
		}
		*(dest[0].(*int64)) = 3
		*(dest[1].(*int64)) = 9
		*(dest[2].(*int64)) = 5
		*(dest[4].(*[]byte)) = []byte(`{"marker":"m","vars":{"u":"admin"}}`)
		*(dest[7].(*[]byte)) = []byte(`["status_code == 200","body_contains: ok"]`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != 3 || p.IntelID != 9 || p.PocID != 5 {
		t.Fatalf("id/intel_id/poc_id 错位: %+v", p)
	}
	var vars map[string]any
	if err := json.Unmarshal(p.Variables, &vars); err != nil {
		t.Fatalf("variables 应是合法 jsonb: %v", err)
	}
	if vars["marker"] != "m" {
		t.Fatalf("variables 内容错: %s", string(p.Variables))
	}
	if len(p.MatchRules) != 2 || p.MatchRules[1] != "body_contains: ok" {
		t.Fatalf("match_rules 错位: %v", p.MatchRules)
	}
}

// poc_id 为 NULL 应回 0（语义：未挂载体）。
func TestScanIntelHTTPPairRowNullPoc(t *testing.T) {
	p, err := scanIntelHTTPPairRow(func(dest ...any) error {
		*(dest[2].(*int64)) = 0 // coalesce(poc_id, 0)
		*(dest[4].(*[]byte)) = []byte(`{}`)
		*(dest[7].(*[]byte)) = []byte(`[]`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.PocID != 0 || len(p.MatchRules) != 0 {
		t.Fatalf("空报文行应 poc_id=0、match_rules 空数组: %d %v", p.PocID, p.MatchRules)
	}
}
