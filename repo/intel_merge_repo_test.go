package repo

// 归并器仓储面的纯函数测试：水线的序列化往返（落 vuln_intel_settings 的形态）。
// SQL 路径在 test/ 的集成测试里用真实库跑。

import (
	"testing"
	"time"
)

func TestMergeCursorRoundTrip(t *testing.T) {
	if ParseMergeCursor("") != nil || ParseMergeCursor("garbage") != nil || ParseMergeCursor("2026-01-01T00:00:00Z") != nil {
		t.Fatal("空串 / 非法水线应返回 nil（从头归并）")
	}
	// 微秒精度：PG 的 timestamptz 是微秒，往返不能丢精度，否则水线会回退重复扫行。
	ts := time.Date(2026, 12, 24, 5, 23, 3, 717274000, time.UTC)
	c := MergeCursor{SyncedAt: ts, ID: 42}
	got := ParseMergeCursor(c.String())
	if got == nil || got.ID != 42 || !got.SyncedAt.Equal(ts) {
		t.Fatalf("水线往返不一致: got=%+v want=%+v", got, c)
	}
	if ParseMergeCursor(c.String()).String() != c.String() {
		t.Fatal("水线二次序列化应稳定")
	}
}

func TestNormalizeSeverityToken(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "critical", "高危": "high", "Medium": "medium", "低危": "low",
		"info": "unknown", "": "unknown",
	}
	for in, want := range cases {
		if got := normalizeSeverityToken(in); got != want {
			t.Errorf("normalizeSeverityToken(%q) = %q, want %q", in, got, want)
		}
	}
}
