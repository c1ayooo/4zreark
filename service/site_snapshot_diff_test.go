package service

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func diffTypes(lines []SnapshotDiffLine) string {
	var b strings.Builder
	for _, l := range lines {
		switch l.Type {
		case DiffLineEqual:
			b.WriteString("=")
		case DiffLineAdd:
			b.WriteString("+")
		case DiffLineDelete:
			b.WriteString("-")
		default:
			b.WriteString("?")
		}
	}
	return b.String()
}

func TestDiffSnapshotTextSame(t *testing.T) {
	oldText := "第一段。\n第二段。\n第三段。"
	newText := "第一段。\n第二段。\n第三段。"
	lines, stats, truncated := DiffSnapshotText(oldText, newText)
	if truncated {
		t.Fatalf("相同文本不应截断")
	}
	if diffTypes(lines) != "===" {
		t.Fatalf("相同文本应全为 eq，实得 %q", diffTypes(lines))
	}
	if stats.Eq != 3 || stats.Add != 0 || stats.Del != 0 {
		t.Fatalf("统计不符: %+v", stats)
	}
	for i, l := range lines {
		if l.Text == "" {
			t.Fatalf("第 %d 行文本为空", i)
		}
		if l.OldLine != i+1 || l.NewLine != i+1 {
			t.Fatalf("第 %d 行行号不符: %+v", i, l)
		}
	}
}

func TestDiffSnapshotTextAdd(t *testing.T) {
	oldText := "第一段。\n第二段。"
	newText := "第一段。\n第二段。\n第三段。"
	lines, stats, truncated := DiffSnapshotText(oldText, newText)
	if truncated {
		t.Fatalf("不应截断")
	}
	if diffTypes(lines) != "==+" {
		t.Fatalf("应为两条 eq + 一条 add，实得 %q", diffTypes(lines))
	}
	if stats.Eq != 2 || stats.Add != 1 || stats.Del != 0 {
		t.Fatalf("统计不符: %+v", stats)
	}
	add := lines[2]
	if add.Type != DiffLineAdd || add.Text != "第三段。" || add.OldLine != 0 || add.NewLine != 3 {
		t.Fatalf("新增行不符: %+v", add)
	}
}

func TestDiffSnapshotTextDelete(t *testing.T) {
	oldText := "第一段。\n第二段。\n第三段。"
	newText := "第一段。\n第三段。"
	lines, stats, truncated := DiffSnapshotText(oldText, newText)
	if truncated {
		t.Fatalf("不应截断")
	}
	if diffTypes(lines) != "=-=" {
		t.Fatalf("应为 eq + del + eq，实得 %q", diffTypes(lines))
	}
	if stats.Eq != 2 || stats.Add != 0 || stats.Del != 1 {
		t.Fatalf("统计不符: %+v", stats)
	}
	del := lines[1]
	if del.Type != DiffLineDelete || del.Text != "第二段。" || del.OldLine != 2 || del.NewLine != 0 {
		t.Fatalf("删除行不符: %+v", del)
	}
}

func TestDiffSnapshotTextChineseModify(t *testing.T) {
	// 巡检的 text_sample 是压平空白后的单行中文，应按句末标点断句再 diff。
	oldText := "第一句。改之前第二句。第三句。"
	newText := "第一句。改之后第二句。第三句。"
	lines, stats, truncated := DiffSnapshotText(oldText, newText)
	if truncated {
		t.Fatalf("不应截断")
	}
	if diffTypes(lines) != "=-+=" {
		t.Fatalf("应为 eq/del/add/eq，实得 %q (%+v)", diffTypes(lines), lines)
	}
	want := []SnapshotDiffLine{
		{Type: DiffLineEqual, Text: "第一句。", OldLine: 1, NewLine: 1},
		{Type: DiffLineDelete, Text: "改之前第二句。", OldLine: 2, NewLine: 0},
		{Type: DiffLineAdd, Text: "改之后第二句。", OldLine: 0, NewLine: 2},
		{Type: DiffLineEqual, Text: "第三句。", OldLine: 3, NewLine: 3},
	}
	if len(lines) != len(want) {
		t.Fatalf("行数不符: %+v", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("第 %d 行不符: got %+v want %+v", i, lines[i], want[i])
		}
	}
	if stats.Eq != 2 || stats.Add != 1 || stats.Del != 1 {
		t.Fatalf("统计不符: %+v", stats)
	}
}

func TestDiffSnapshotTextEmpty(t *testing.T) {
	// 两侧都空：返回空 lines（非 nil）、全零统计、不截断。
	lines, stats, truncated := DiffSnapshotText("", "")
	if lines == nil || len(lines) != 0 {
		t.Fatalf("空文本应返回非 nil 空 lines，实得 %#v", lines)
	}
	if truncated || stats.Add != 0 || stats.Del != 0 || stats.Eq != 0 {
		t.Fatalf("空文本结果不符: %+v truncated=%v", stats, truncated)
	}

	// 旧空 → 新有：全部 add。
	lines, stats, _ = DiffSnapshotText("", "新增内容。")
	if diffTypes(lines) != "+" || stats.Add != 1 || lines[0].NewLine != 1 || lines[0].OldLine != 0 {
		t.Fatalf("空→有 结果不符: %+v %+v", lines, stats)
	}

	// 旧有 → 新空：全部 del。
	lines, stats, _ = DiffSnapshotText("原有内容。", "")
	if diffTypes(lines) != "-" || stats.Del != 1 || lines[0].OldLine != 1 || lines[0].NewLine != 0 {
		t.Fatalf("有→空 结果不符: %+v %+v", lines, stats)
	}
}

func TestDiffSnapshotTextCRLFAndBlankLines(t *testing.T) {
	oldText := "alpha\r\n\r\nbeta\r\n"
	newText := "alpha\nbeta"
	lines, stats, truncated := DiffSnapshotText(oldText, newText)
	if truncated {
		t.Fatalf("不应截断")
	}
	if diffTypes(lines) != "==" {
		t.Fatalf("CRLF / 空行归一后应全等，实得 %q (%+v)", diffTypes(lines), lines)
	}
	if stats.Eq != 2 {
		t.Fatalf("统计不符: %+v", stats)
	}
}

func TestDiffSnapshotTextEnglishSentenceSplit(t *testing.T) {
	oldText := "Hello world. Version 3.14 stays. Bye."
	newText := "Hello world. Version 3.15 stays. Bye."
	lines, _, _ := DiffSnapshotText(oldText, newText)
	if diffTypes(lines) != "=-+=" {
		t.Fatalf("英文句点应断句且不切 3.14，实得 %q (%+v)", diffTypes(lines), lines)
	}
}

func TestDiffSnapshotTextTruncatesInputLines(t *testing.T) {
	oldLines := []string{"l1", "l2", "l3", "l4", "l5"}
	newLines := []string{"l1", "l2", "l3", "l4-changed", "l5-changed"}
	oldText := strings.Join(oldLines, "\n")
	newText := strings.Join(newLines, "\n")
	// 每侧只比较前 3 行：第 4/5 行的差异被截掉，结果全等但 truncated=true。
	lines, stats, truncated := diffSnapshotText(oldText, newText, 3, 0, 100)
	if !truncated {
		t.Fatalf("应有 truncated 标记")
	}
	if diffTypes(lines) != "===" || stats.Eq != 3 || stats.Add != 0 || stats.Del != 0 {
		t.Fatalf("截断比较结果不符: %q %+v", diffTypes(lines), stats)
	}
}

func TestDiffSnapshotTextTruncatesOutputLines(t *testing.T) {
	oldText := "a1.\na2.\na3.\na4.\na5."
	newText := "b1.\nb2.\nb3.\nb4.\nb5."
	// 5 行全不同：5 条 del + 5 条 add；输出上限 4 行 → 只返回前 4 条 del。
	lines, stats, truncated := diffSnapshotText(oldText, newText, 10, 4, 100)
	if !truncated {
		t.Fatalf("应有 truncated 标记")
	}
	if len(lines) != 4 {
		t.Fatalf("应截到 4 行，实得 %d", len(lines))
	}
	if stats.Add != 0 || stats.Del != 4 || stats.Eq != 0 {
		t.Fatalf("统计应为返回行的统计: %+v", stats)
	}
	for i, l := range lines {
		if l.Type != DiffLineDelete || l.OldLine != i+1 {
			t.Fatalf("第 %d 行应为旧侧 del %d: %+v", i, i+1, l)
		}
	}
}

func TestSplitSnapshotDiffLinesHardWrap(t *testing.T) {
	long := strings.Repeat("中", 700) // 无句末标点的超长句
	got := splitSnapshotDiffLines(long, 300)
	if len(got) != 3 {
		t.Fatalf("700 个字符按 300 硬切应得 3 行，实得 %d", len(got))
	}
	lengths := []int{300, 300, 100}
	total := 0
	for i, s := range got {
		if n := len([]rune(s)); n != lengths[i] {
			t.Fatalf("第 %d 段长度应为 %d，实得 %d", i, lengths[i], n)
		}
		if !strings.HasPrefix(long, s) && i == 0 {
			t.Fatalf("首段应是原文前缀")
		}
		total += len([]rune(s))
	}
	if total != 700 {
		t.Fatalf("硬切后总字数不符: %d", total)
	}
	if strings.Join(got, "") != long {
		t.Fatalf("硬切不应丢字")
	}
}

func TestSplitSnapshotDiffLinesTrailingNewlineAndSpaces(t *testing.T) {
	got := splitSnapshotDiffLines("  甲。  乙。  \n  丙。", 300)
	want := []string{"甲。", "乙。", "丙。"}
	if len(got) != len(want) {
		t.Fatalf("断句结果不符: %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 段不符: got %q want %q", i, got[i], want[i])
		}
	}
	// 结尾换行不应产生额外空行。
	if got := splitSnapshotDiffLines("甲。\n", 300); len(got) != 1 {
		t.Fatalf("结尾换行不应多产生一行: %#v", got)
	}
}

// refLCS 教科书 O(n*m) 参考实现，用来校验 Hirschberg 结果。
func refLCS(a, b []string) int {
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			if a[i-1] == b[j-1] {
				dp[i][j] = dp[i-1][j-1] + 1
			} else if dp[i-1][j] >= dp[i][j-1] {
				dp[i][j] = dp[i-1][j]
			} else {
				dp[i][j] = dp[i][j-1]
			}
		}
	}
	return dp[len(a)][len(b)]
}

// TestDiffSnapshotTextRandomAgainstReference 随机序列对拍：diff 必须是最长公共
// 子序列、能把旧文本精确变成新文本、行号连续。
func TestDiffSnapshotTextRandomAgainstReference(t *testing.T) {
	rng := rand.New(rand.NewSource(20261231))
	for iter := 0; iter < 300; iter++ {
		n := rng.Intn(18)
		m := rng.Intn(18)
		oldSeq := make([]string, n)
		newSeq := make([]string, m)
		for i := range oldSeq {
			oldSeq[i] = fmt.Sprintf("w%d", rng.Intn(5))
		}
		for i := range newSeq {
			newSeq[i] = fmt.Sprintf("w%d", rng.Intn(5))
		}
		oldText := strings.Join(oldSeq, "\n")
		newText := strings.Join(newSeq, "\n")
		lines, stats, truncated := DiffSnapshotText(oldText, newText)
		if truncated {
			t.Fatalf("随机小输入不应截断")
		}
		lcs := refLCS(oldSeq, newSeq)
		if stats.Eq != lcs || stats.Add != m-lcs || stats.Del != n-lcs {
			t.Fatalf("iter=%d 统计不符: got %+v lcs=%d n=%d m=%d old=%v new=%v",
				iter, stats, lcs, n, m, oldSeq, newSeq)
		}

		// 重放 diff：del 必须等于旧序列对应行；eq 两侧文本相同；add 必须等于新序列。
		var rebuilt []string
		oi, ni := 0, 0
		for _, l := range lines {
			switch l.Type {
			case DiffLineEqual:
				oi++
				ni++
				if l.OldLine != oi || l.NewLine != ni {
					t.Fatalf("iter=%d eq 行号不连续: %+v oi=%d ni=%d", iter, l, oi, ni)
				}
				if oi > n || ni > m || oldSeq[oi-1] != l.Text || newSeq[ni-1] != l.Text {
					t.Fatalf("iter=%d eq 行文本不符: %+v", iter, l)
				}
				rebuilt = append(rebuilt, l.Text)
			case DiffLineDelete:
				oi++
				if l.OldLine != oi || l.NewLine != 0 || oi > n || oldSeq[oi-1] != l.Text {
					t.Fatalf("iter=%d del 行不符: %+v", iter, l)
				}
			case DiffLineAdd:
				ni++
				if l.NewLine != ni || l.OldLine != 0 || ni > m || newSeq[ni-1] != l.Text {
					t.Fatalf("iter=%d add 行不符: %+v", iter, l)
				}
				rebuilt = append(rebuilt, l.Text)
			default:
				t.Fatalf("iter=%d 未知行类型: %+v", iter, l)
			}
		}
		if oi != n || ni != m {
			t.Fatalf("iter=%d 行号未覆盖全部输入: oi=%d n=%d ni=%d m=%d", iter, oi, n, ni, m)
		}
		if strings.Join(rebuilt, "\n") != newText {
			t.Fatalf("iter=%d 重放结果不等于新文本: got %q want %q", iter, strings.Join(rebuilt, "\n"), newText)
		}
	}
}
