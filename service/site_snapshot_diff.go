package service

// 站点页面监控快照的正文行级 Diff（纯函数，只依赖标准库）。
//
// 为什么自研而不引第三方库：本仓 AGENTS 硬规则要求先评估现成方案，但本功能
// 只需要「行级 LCS + 截断 + JSON 友好结构」，一个外部 diff 库会给离线部署与
// 依赖审计增加负担（与 internal/diffprobe 自实现同口径）；实现采用线性空间
// Hirschberg LCS，内存 O(n+m)，把每侧限制在 5000 行内不会出现 O(n*m) 的
// 回溯矩阵（5000×5000×4B ≈ 100MB）把低配服务器打爆。
//
// 输入是巡检落库的 text_sample（归一化正文）：空白已被压平成单行，所以
// 先按句末标点断句、超长句再在 rune 边界硬切，仍然保持「一行一条 diff」。

import (
	"strings"
	"unicode"
)

const (
	// snapshotDiffMaxInputLines 每侧最多比较的行数（超出截断并标 truncated）。
	snapshotDiffMaxInputLines = 5000
	// snapshotDiffMaxOutputLines 响应最多返回的 diff 行数（超出截断并标 truncated）。
	snapshotDiffMaxOutputLines = 5000
	// snapshotDiffMaxLineRunes 单行最大 rune 数：超长句在 rune 边界硬切，
	// 避免整页正文变成一行不可读的 +/−。
	snapshotDiffMaxLineRunes = 300
)

// Diff 行类型。
const (
	DiffLineEqual  = "eq"
	DiffLineAdd    = "add"
	DiffLineDelete = "del"
)

// SnapshotDiffLine 一行 diff。OldLine / NewLine 为 1-based 行号：
//   - eq：两侧行号都有效；
//   - del：只有 OldLine 有效，NewLine 为 0；
//   - add：只有 NewLine 有效，OldLine 为 0。
type SnapshotDiffLine struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	OldLine int    `json:"old_line"`
	NewLine int    `json:"new_line"`
}

// SnapshotDiffStats 返回行（截断后实际返回的 lines）的增 / 删 / 相同行数。
type SnapshotDiffStats struct {
	Add int `json:"add"`
	Del int `json:"del"`
	Eq  int `json:"eq"`
}

// DiffSnapshotText 比较两段正文，返回行级 diff、统计与是否截断。
// 纯函数：不读库、不依赖时间 / 环境变量，便于单测与复用。
func DiffSnapshotText(oldText, newText string) ([]SnapshotDiffLine, SnapshotDiffStats, bool) {
	return diffSnapshotText(oldText, newText,
		snapshotDiffMaxInputLines, snapshotDiffMaxOutputLines, snapshotDiffMaxLineRunes)
}

// diffSnapshotText 带显式限额的核心（单测用小限额覆盖截断分支）。
func diffSnapshotText(oldText, newText string, maxInputLines, maxOutputLines, maxLineRunes int) ([]SnapshotDiffLine, SnapshotDiffStats, bool) {
	oldLines := splitSnapshotDiffLines(oldText, maxLineRunes)
	newLines := splitSnapshotDiffLines(newText, maxLineRunes)
	truncated := false
	if maxInputLines > 0 {
		if len(oldLines) > maxInputLines {
			oldLines = oldLines[:maxInputLines]
			truncated = true
		}
		if len(newLines) > maxInputLines {
			newLines = newLines[:maxInputLines]
			truncated = true
		}
	}
	lines := diffSnapshotLines(oldLines, newLines)
	if maxOutputLines > 0 && len(lines) > maxOutputLines {
		lines = lines[:maxOutputLines]
		truncated = true
	}
	stats := SnapshotDiffStats{}
	for _, l := range lines {
		switch l.Type {
		case DiffLineAdd:
			stats.Add++
		case DiffLineDelete:
			stats.Del++
		default:
			stats.Eq++
		}
	}
	return lines, stats, truncated
}

// splitSnapshotDiffLines 把正文切成 diff 行：
//  1. 先按 \n 分行（\r\n / \r 归一；结尾换行不产生空行）；
//  2. 每行再按句末标点断句（。！？； 与 !?;，以及后跟空白 / 行尾的英文句点），
//     标点留在句尾；
//  3. 超过 maxRunes 的片段在 rune 边界硬切（maxRunes<=0 不切）。
//
// 空行 / 纯空白片段被丢弃（归一化正文里没有行结构，空段没有 diff 价值）。
func splitSnapshotDiffLines(text string, maxRunes int) []string {
	if text == "" {
		return nil
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	rawLines := strings.Split(text, "\n")
	if len(rawLines) > 1 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	out := make([]string, 0, len(rawLines))
	for _, raw := range rawLines {
		out = appendSnapshotLineSegments(out, raw, maxRunes)
	}
	return out
}

func appendSnapshotLineSegments(out []string, line string, maxRunes int) []string {
	runes := []rune(line)
	start := 0
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		isBreak := r == '。' || r == '！' || r == '？' || r == '；' ||
			r == '!' || r == '?' || r == ';'
		if r == '.' && (i+1 >= len(runes) || unicode.IsSpace(runes[i+1])) {
			isBreak = true
		}
		if !isBreak {
			continue
		}
		out = appendSnapshotSegment(out, runes[start:i+1], maxRunes)
		start = i + 1
	}
	if start < len(runes) {
		out = appendSnapshotSegment(out, runes[start:], maxRunes)
	}
	return out
}

func appendSnapshotSegment(out []string, seg []rune, maxRunes int) []string {
	for len(seg) > 0 && unicode.IsSpace(seg[0]) {
		seg = seg[1:]
	}
	for len(seg) > 0 && unicode.IsSpace(seg[len(seg)-1]) {
		seg = seg[:len(seg)-1]
	}
	if len(seg) == 0 {
		return out
	}
	if maxRunes <= 0 || len(seg) <= maxRunes {
		return append(out, string(seg))
	}
	for len(seg) > maxRunes {
		out = append(out, string(seg[:maxRunes]))
		seg = seg[maxRunes:]
	}
	if len(seg) > 0 {
		out = append(out, string(seg))
	}
	return out
}

// diffSnapshotLines 对两段已切好的行做 LCS diff，输出顺序：
// 相同行原样输出；一处变更先用 del 列旧行、再用 add 列新行，再接后续相同行。
func diffSnapshotLines(oldLines, newLines []string) []SnapshotDiffLine {
	n, m := len(oldLines), len(newLines)
	out := make([]SnapshotDiffLine, 0, n+m)

	// 公共前缀（最常见的「只有中间一小段变化」先剥掉，省掉大部分 LCS 计算）。
	p := 0
	for p < n && p < m && oldLines[p] == newLines[p] {
		out = append(out, SnapshotDiffLine{Type: DiffLineEqual, Text: oldLines[p], OldLine: p + 1, NewLine: p + 1})
		p++
	}
	// 公共后缀。
	s := 0
	for s < n-p && s < m-p && oldLines[n-1-s] == newLines[m-1-s] {
		s++
	}
	oldMid := oldLines[p : n-s]
	newMid := newLines[p : m-s]
	oldIDs, newIDs := internSnapshotLineIDs(oldMid, newMid)
	matches := lcsLineMatches(oldIDs, newIDs)
	oi, ni := 0, 0
	for _, mt := range matches {
		for oi < mt.i {
			out = append(out, SnapshotDiffLine{Type: DiffLineDelete, Text: oldMid[oi], OldLine: p + oi + 1})
			oi++
		}
		for ni < mt.j {
			out = append(out, SnapshotDiffLine{Type: DiffLineAdd, Text: newMid[ni], NewLine: p + ni + 1})
			ni++
		}
		out = append(out, SnapshotDiffLine{
			Type: DiffLineEqual, Text: oldMid[mt.i], OldLine: p + mt.i + 1, NewLine: p + mt.j + 1,
		})
		oi = mt.i + 1
		ni = mt.j + 1
	}
	for oi < len(oldMid) {
		out = append(out, SnapshotDiffLine{Type: DiffLineDelete, Text: oldMid[oi], OldLine: p + oi + 1})
		oi++
	}
	for ni < len(newMid) {
		out = append(out, SnapshotDiffLine{Type: DiffLineAdd, Text: newMid[ni], NewLine: p + ni + 1})
		ni++
	}
	for k := 0; k < s; k++ {
		oldIdx, newIdx := n-s+k, m-s+k
		out = append(out, SnapshotDiffLine{Type: DiffLineEqual, Text: oldLines[oldIdx], OldLine: oldIdx + 1, NewLine: newIdx + 1})
	}
	return out
}

// internSnapshotLineIDs 把旧、新两段行文本映射成整数 id，两边必须共享同一张
// 映射表（相等行得到相同 id，不同行不会因各自独立编号而误判相等）；LCS 内层
// 只比较 int，长行文本 / 中文行比较更快。
func internSnapshotLineIDs(a, b []string) ([]int, []int) {
	ids := make(map[string]int, len(a)+len(b))
	toIDs := func(lines []string) []int {
		out := make([]int, len(lines))
		for i, l := range lines {
			id, ok := ids[l]
			if !ok {
				id = len(ids)
				ids[l] = id
			}
			out[i] = id
		}
		return out
	}
	return toIDs(a), toIDs(b)
}

// lineMatch 一对相等行的下标（i 在旧序列，j 在新序列）。
type lineMatch struct{ i, j int }

// lcsLineMatches 返回 a、b 的一个最长公共子序列配对（Hirschberg 线性空间算法，
// 时间 O(len(a)*len(b))，空间 O(len(b)) 外加递归行缓冲）。
func lcsLineMatches(a, b []int) []lineMatch {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	if len(a) == 1 {
		for j, v := range b {
			if v == a[0] {
				return []lineMatch{{0, j}}
			}
		}
		return nil
	}
	mid := len(a) / 2
	left := lcsRow(a[:mid], b)           // left[j] = LCS(a[:mid], b[:j])
	right := lcsRowFromRight(a[mid:], b) // right[j] = LCS(a[mid:], b[j:])
	bestK, best := 0, -1
	for k := 0; k <= len(b); k++ {
		if v := left[k] + right[k]; v > best {
			best, bestK = v, k
		}
	}
	res := lcsLineMatches(a[:mid], b[:bestK])
	for _, mt := range lcsLineMatches(a[mid:], b[bestK:]) {
		res = append(res, lineMatch{i: mt.i + mid, j: mt.j + bestK})
	}
	return res
}

// lcsRow 返回 row[j] = LCS(x, y[:j])（j = 0..len(y)），两行滚动 DP。
func lcsRow(x, y []int) []int {
	prev := make([]int, len(y)+1)
	cur := make([]int, len(y)+1)
	for _, xv := range x {
		cur[0] = 0
		for j := 1; j <= len(y); j++ {
			switch {
			case xv == y[j-1]:
				cur[j] = prev[j-1] + 1
			case prev[j] >= cur[j-1]:
				cur[j] = prev[j]
			default:
				cur[j] = cur[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return prev
}

// lcsRowFromRight 返回 row[j] = LCS(x, y[j:])（j = 0..len(y)）：
// 反转两个序列跑一次正向 DP 再翻回来（LCS 与序列反转同长）。
func lcsRowFromRight(x, y []int) []int {
	rx := make([]int, len(x))
	for i := range x {
		rx[len(x)-1-i] = x[i]
	}
	ry := make([]int, len(y))
	for i := range y {
		ry[len(y)-1-i] = y[i]
	}
	row := lcsRow(rx, ry) // row[t] = LCS(rx, ry[:t]) = LCS(x, y[len(y)-t:])
	res := make([]int, len(y)+1)
	for j := 0; j <= len(y); j++ {
		res[j] = row[len(y)-j]
	}
	return res
}
