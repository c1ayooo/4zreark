package repo

import (
	"strings"
	"testing"
	"time"
)

// intelPocColumns 与 scanIntelPocRow 的扫描顺序必须严格一致（21 列）：
// verified_at 是唯一可空列，其余列错位即整张载体列表字段全体偏移。
func TestScanIntelPocRowColumnOrder(t *testing.T) {
	verifiedAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	p, err := scanIntelPocRow(func(dest ...any) error {
		if len(dest) != 21 {
			t.Fatalf("scanIntelPocRow 列数 = %d，期望 21", len(dest))
		}
		*(dest[0].(*int64)) = 7
		*(dest[1].(*int64)) = 42
		*(dest[2].(*string)) = "nuclei_yaml"
		*(dest[3].(*string)) = "attack"
		*(dest[4].(*string)) = "github"
		*(dest[5].(*string)) = "owner/repo/cmd.yaml"
		*(dest[15].(*bool)) = true
		*(dest[16].(**time.Time)) = &verifiedAt
		*(dest[18].(*bool)) = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != 7 || p.IntelID != 42 || p.Kind != "nuclei_yaml" || p.Purpose != "attack" {
		t.Fatalf("前 6 列错位: %+v", p)
	}
	if p.Origin != "github" || p.ExternalKey != "owner/repo/cmd.yaml" {
		t.Fatalf("origin/external_key 错位: %q %q", p.Origin, p.ExternalKey)
	}
	if !p.Verified || !p.VerifiedAt.Equal(verifiedAt) || !p.Best {
		t.Fatalf("verified/verified_at/best 错位: %v %v %v", p.Verified, p.VerifiedAt, p.Best)
	}
}

// verified_at 为 NULL 应回零值（未验真）。
func TestScanIntelPocRowNullVerifiedAt(t *testing.T) {
	p, err := scanIntelPocRow(func(dest ...any) error {
		*(dest[15].(*bool)) = false
		*(dest[16].(**time.Time)) = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Verified || !p.VerifiedAt.IsZero() {
		t.Fatalf("未验真行应 verified=false、verified_at 零值: %v %v", p.Verified, p.VerifiedAt)
	}
}

// intelPocFilter 只按白名单列拼条件；全空过滤器不带 WHERE。
func TestIntelPocFilterAssembly(t *testing.T) {
	cond, args := intelPocFilter(IntelPocFilter{})
	if cond != "" || len(args) != 0 {
		t.Fatalf("空过滤器不应产生条件: %q %v", cond, args)
	}
	cond, args = intelPocFilter(IntelPocFilter{Kind: "script", Purpose: "verify", AuditState: "pass"})
	for _, want := range []string{"kind = $1", "purpose = $2", "audit_state = $3"} {
		if !strings.Contains(cond, want) {
			t.Fatalf("条件缺片段 %q: %s", want, cond)
		}
	}
	if len(args) != 3 || args[0] != "script" || args[1] != "verify" || args[2] != "pass" {
		t.Fatalf("参数错: %v", args)
	}
}
