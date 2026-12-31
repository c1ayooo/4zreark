package service

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateSnapshotHTML(t *testing.T) {
	// 低于上限原样返回。
	if got := truncateSnapshotHTML("<html>ok</html>", 1024); got != "<html>ok</html>" {
		t.Fatalf("未超限不应改动: %q", got)
	}
	// ASCII 按字节截断。
	if got := truncateSnapshotHTML("<html>", 4); got != "<htm" {
		t.Fatalf("ASCII 截断不符: %q", got)
	}
	// 多字节字符：limit 落在「中」的第 2 个字节之后，必须回退到 rune 边界。
	// "中文中文" = 中(0-2) 文(3-5) 中(6-8) 文(9-11)
	if got := truncateSnapshotHTML("中文中文", 7); got != "中文" {
		t.Fatalf("UTF-8 边界截断不符: %q (%d bytes)", got, len(got))
	}
	// 8 字节仍是「中」「文」两字（第三个「中」需要到第 9 字节才完整）。
	if got := truncateSnapshotHTML("中文中文", 8); got != "中文" {
		t.Fatalf("UTF-8 边界截断不符: %q", got)
	}
	if got := truncateSnapshotHTML("中文中文", 9); got != "中文中" {
		t.Fatalf("UTF-8 边界截断不符: %q", got)
	}
	if got := truncateSnapshotHTML("中文", 2); got != "" {
		t.Fatalf("limit 小于首字符应得空串，实得 %q", got)
	}
	// 非法 UTF-8 字节替换为 U+FFFD，保证结果可安全写入 PG text 列。
	raw := string([]byte{'a', 0xff, 0xfe, 'b'})
	got := truncateSnapshotHTML(raw, 100)
	if !utf8.ValidString(got) {
		t.Fatalf("结果必须是合法 UTF-8: %q", got)
	}
	if !strings.Contains(got, "a") || !strings.Contains(got, "b") || !strings.Contains(got, "\uFFFD") {
		t.Fatalf("非法字节应被替换而不是丢弃: %q", got)
	}
	// limit<=0 不截断（但仍做 UTF-8 修复）。
	if got := truncateSnapshotHTML("中文中文", 0); got != "中文中文" {
		t.Fatalf("limit<=0 不应截断: %q", got)
	}
	if got := truncateSnapshotHTML(raw, -1); !utf8.ValidString(got) {
		t.Fatalf("limit<=0 也应修复非法 UTF-8: %q", got)
	}
}

func TestExtractSnapshotTitle(t *testing.T) {
	cases := []struct {
		name string
		html string
		want string
	}{
		{"基本提取与实体反转义", `<html><head><TITLE lang="zh">  Hello &amp; 世界 </TITLE></head><body>x</body></html>`, "Hello & 世界"},
		{"无 title", `<html><body>no title here</body></html>`, ""},
		{"空 title", `<title>   </title>`, ""},
		{"空白压平", "<title>第一行\n\t  第二行</title>", "第一行 第二行"},
		{"带属性与换行", "<title\n data-x=\"1\">站点 &lt;标题&gt;</title>", "站点 <标题>"},
		{"自闭合假 title 不匹配内层", `<title/>`, ""},
	}
	for _, tc := range cases {
		if got := extractSnapshotTitle(tc.html); got != tc.want {
			t.Errorf("%s: extractSnapshotTitle(%q) = %q, want %q", tc.name, tc.html, got, tc.want)
		}
	}

	// 超长标题按 512 rune 截断。
	long := strings.Repeat("题", 600)
	got := extractSnapshotTitle("<title>" + long + "</title>")
	if n := len([]rune(got)); n != watchSnapshotTitleMaxRunes {
		t.Fatalf("标题应截到 %d rune，实得 %d", watchSnapshotTitleMaxRunes, n)
	}
	if !strings.HasPrefix(long, got) {
		t.Fatalf("截断后应是原标题的前缀")
	}
}

func TestTruncateSnapshotRunes(t *testing.T) {
	if got := truncateSnapshotRunes("中文测试", 2); got != "中文" {
		t.Fatalf("按 rune 截断不符: %q", got)
	}
	if got := truncateSnapshotRunes("中文测试", 10); got != "中文测试" {
		t.Fatalf("未超限不应改动: %q", got)
	}
	if got := truncateSnapshotRunes("中文测试", 4); got != "中文测试" {
		t.Fatalf("恰好等长不应改动: %q", got)
	}
	if got := truncateSnapshotRunes("abc", 0); got != "abc" {
		t.Fatalf("max<=0 不截断: %q", got)
	}
	if got := truncateSnapshotRunes("", 3); got != "" {
		t.Fatalf("空串应返回空串: %q", got)
	}
}

func TestWatchSnapshotLimit(t *testing.T) {
	cases := []struct {
		env  string
		want int
	}{
		{"", 50},
		{"30", 30},
		{" 7 ", 7},
		{"0", 50},
		{"-3", 50},
		{"abc", 50},
		{"5000", 1000},
	}
	for _, tc := range cases {
		t.Setenv("ZRE_SITEWATCH_SNAPSHOT_LIMIT", tc.env)
		if got := watchSnapshotLimit(); got != tc.want {
			t.Errorf("ZRE_SITEWATCH_SNAPSHOT_LIMIT=%q: got %d, want %d", tc.env, got, tc.want)
		}
	}
}

func TestWatchSnapshotHTMLBytes(t *testing.T) {
	cases := []struct {
		env  string
		want int
	}{
		{"", 2 << 20},
		{"abc", 2 << 20},
		{"-1", 2 << 20},
		{"0", 2 << 20},
		{"1000", 64 << 10},     // 低于下限抬到 64KB
		{"1048576", 1 << 20},   // 合法值原样
		{"999999999", 8 << 20}, // 超上限压到 8MB
		{" 65536 ", 64 << 10},  // 去空白
	}
	for _, tc := range cases {
		t.Setenv("ZRE_SITEWATCH_SNAPSHOT_HTML_BYTES", tc.env)
		if got := watchSnapshotHTMLBytes(); got != tc.want {
			t.Errorf("ZRE_SITEWATCH_SNAPSHOT_HTML_BYTES=%q: got %d, want %d", tc.env, got, tc.want)
		}
	}
}
