package service

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// 巡检文本归一化（误报修复 P3.2）：4 位以上连续数字打平 + 压空白，
// 时间戳/日期/计数器不再让 text hash 抖动。
func TestNormalizeWatchText(t *testing.T) {
	cases := []struct {
		name string
		a, b string // 两次渲染：a 判前，b 判后，归一化后应完全一致
	}{
		{
			name: "年份变化不影响归一化结果",
			a:    "<html><body>Copyright 2024 Example Inc.</body></html>",
			b:    "<html><body>Copyright 2025 Example Inc.</body></html>",
		},
		{
			name: "时间戳页",
			a:    "<div>最后更新 20241216102345</div>",
			b:    "<div>最后更新 20250708000000</div>",
		},
		{
			name: "访问量计数器",
			a:    "<span>访问量 123456 次</span>",
			b:    "<span>访问量 234567 次</span>",
		},
		{
			name: "script 内随机数与注释不算正文",
			a:    "<script>var t=987654;</script><!-- x -->正文",
			b:    "<script>var t=111111;</script><!-- y -->正文",
		},
		{
			name: "空白压缩",
			a:    "<p>a\n\t b</p>",
			b:    "<p>a b</p>",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if normalizeWatchText(c.a) != normalizeWatchText(c.b) {
				t.Fatalf("归一化后不一致:\n  a=%q\n  b=%q", normalizeWatchText(c.a), normalizeWatchText(c.b))
			}
		})
	}
	if got := normalizeWatchText("<p>版权所有 © 2012-2024</p>"); !strings.Contains(got, "#-#") {
		t.Fatalf("年份区间应打平: %q", got)
	}
	if got := normalizeWatchText("<p>单价 3.5 元 共 12 件</p>"); !strings.Contains(got, "3.5 元 共 12 件") {
		t.Fatalf("短数字（<4 位）不应误伤: %q", got)
	}
}

func TestTextTokens(t *testing.T) {
	tokens := textTokens("Hello, World! 2024")
	for _, want := range []string{"hello", "world", "2024"} {
		if !tokens[want] {
			t.Fatalf("缺 token %q: %v", want, tokens)
		}
	}
	// 中文逐字成 token：整段合成一个 token 会让 Jaccard 完全失真
	cn := textTokens("资产巡航")
	if !cn["资"] || !cn["产"] || !cn["巡"] || !cn["航"] {
		t.Fatalf("中文应逐字成 token: %v", cn)
	}
	if len(textTokens("abc ABC abc")) != 1 {
		t.Fatalf("大小写归一后应去重")
	}
	if len(textTokens("")) != 0 {
		t.Fatalf("空文本应无 token")
	}
}

func TestJaccardSimilarity(t *testing.T) {
	a := map[string]bool{"x": true, "y": true, "z": true}
	if got := jaccardSimilarity(a, a); got != 1 {
		t.Fatalf("自相似 = %v, want 1", got)
	}
	if got := jaccardSimilarity(a, map[string]bool{"x": true}); got != float64(1)/float64(3) {
		t.Fatalf("交集1/并集3 = %v, want 0.333..", got)
	}
	if got := jaccardSimilarity(a, map[string]bool{"q": true}); got != 0 {
		t.Fatalf("不相交 = %v, want 0", got)
	}
	if got := jaccardSimilarity(map[string]bool{}, map[string]bool{}); got != 1 {
		t.Fatalf("双空视为相同 = %v, want 1", got)
	}
}

// 变更判定（误报修复 P3.3）：小文本走 hash 严格比较；大文本用 Jaccard，
// 小幅抖动放行、整体改版才报变更。
func TestWatchContentChanged(t *testing.T) {
	// 300 个不同词的大页面样本
	bigBody := func(extra string) string {
		var b strings.Builder
		for i := 0; i < 300; i++ {
			b.WriteString(fmt.Sprintf("w%d ", i))
		}
		b.WriteString(extra)
		return b.String()
	}
	bigA := bigBody("tail-a")
	bigB := bigBody("tail-b")            // 只动一个 token：抖动
	bigC := strings.Repeat("完全不同 ", 400) // 整页改版

	cases := []struct {
		name      string
		oldHash   string
		newHash   string
		oldSample string
		newSample string
		want      bool
	}{
		{name: "首次记录不判变更", oldHash: "", newHash: "h", oldSample: "", newSample: "x", want: false},
		{name: "hash 相同不判变更", oldHash: "h", newHash: "h", oldSample: bigA, newSample: bigA, want: false},
		{name: "小文本 hash 不同即变更", oldHash: "h1", newHash: "h2", oldSample: "tiny page", newSample: "tiny page2", want: true},
		{name: "大文本单 token 抖动放行", oldHash: "h1", newHash: "h2", oldSample: bigA, newSample: bigB, want: false},
		{name: "大文本整页改版判变更", oldHash: "h1", newHash: "h2", oldSample: bigA, newSample: bigC, want: true},
		{name: "没存旧样本退回 hash 严格比较", oldHash: "h1", newHash: "h2", oldSample: "", newSample: bigA, want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := watchContentChanged(c.oldHash, c.newHash, c.oldSample, c.newSample); got != c.want {
				t.Fatalf("watchContentChanged = %v, want %v", got, c.want)
			}
		})
	}
}

func TestTruncateWatchSample(t *testing.T) {
	long := strings.Repeat("汉", watchTextSampleLimit) // 每个 rune 3 字节，远超上限
	got := truncateWatchSample(long)
	if len(got) > watchTextSampleLimit {
		t.Fatalf("截断后超限: %d", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("截断不应切出半个 UTF-8 字符")
	}
	short := "short"
	if truncateWatchSample(short) != short {
		t.Fatal("短文本应原样返回")
	}
}
