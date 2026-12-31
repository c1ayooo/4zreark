package repo

import "testing"

func TestSnapshotDedupeKey(t *testing.T) {
	cases := []struct {
		textHash    string
		contentHash string
		want        string
	}{
		{"t-abc", "c-xyz", "t:t-abc"}, // 优先正文 hash：仅换模板/资源不算新快照
		{"t-abc", "", "t:t-abc"},
		{"", "c-xyz", "c:c-xyz"}, // 旧行没有 text_hash 时回退 raw hash
		{"", "", ""},             // 两者都空：调用方应跳过，不应落库
		{"t-same", "c-1", "t:t-same"},
	}
	for _, tc := range cases {
		if got := SnapshotDedupeKey(tc.textHash, tc.contentHash); got != tc.want {
			t.Errorf("SnapshotDedupeKey(%q, %q) = %q, want %q", tc.textHash, tc.contentHash, got, tc.want)
		}
	}
}

func TestNormalizeSnapshotKeep(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{0, DefaultSnapshotKeep},
		{-1, DefaultSnapshotKeep},
		{1, 1},
		{50, 50},
		{MaxSnapshotKeep, MaxSnapshotKeep},
		{MaxSnapshotKeep + 1, MaxSnapshotKeep},
		{99999, MaxSnapshotKeep},
	}
	for _, tc := range cases {
		if got := NormalizeSnapshotKeep(tc.in); got != tc.want {
			t.Errorf("NormalizeSnapshotKeep(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if DefaultSnapshotKeep != 50 {
		t.Errorf("默认保留条数应为 50，实得 %d", DefaultSnapshotKeep)
	}
}

func TestNormalizeSnapshotPage(t *testing.T) {
	cases := []struct {
		limit, offset      int
		wantLimit, wantOff int
	}{
		{0, 0, DefaultSnapshotLimit, 0},
		{-5, -3, DefaultSnapshotLimit, 0},
		{10, 20, 10, 20},
		{MaxSnapshotLimit, 5, MaxSnapshotLimit, 5},
		{MaxSnapshotLimit + 1, 5, MaxSnapshotLimit, 5},
		{1, 0, 1, 0},
	}
	for _, tc := range cases {
		gotLimit, gotOffset := NormalizeSnapshotPage(tc.limit, tc.offset)
		if gotLimit != tc.wantLimit || gotOffset != tc.wantOff {
			t.Errorf("NormalizeSnapshotPage(%d, %d) = (%d, %d), want (%d, %d)",
				tc.limit, tc.offset, gotLimit, gotOffset, tc.wantLimit, tc.wantOff)
		}
	}
	if DefaultSnapshotLimit != 20 || MaxSnapshotLimit != 100 {
		t.Errorf("分页默认值/上限被改动: default=%d max=%d", DefaultSnapshotLimit, MaxSnapshotLimit)
	}
}
