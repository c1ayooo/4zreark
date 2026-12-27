package service

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"github.com/c1ayooo/4zreark/repo"
)

// TestExportPageRowsCap 单表行上限与遍历终止：恰好拿满不算截断（后面没有落下的行），
// 总数超出上限才置截断位；空批次立即收尾。
func TestExportPageRowsCap(t *testing.T) {
	// 恰好 50000 行：total == cap，不算截断。
	page := 0
	rows, truncated, err := exportPageRows(multiExportPage, func(int) ([]int, int64, error) {
		page++
		remaining := multiExportRowCap - (page-1)*multiExportPage
		if remaining <= 0 {
			return nil, multiExportRowCap, nil
		}
		n := remaining
		if n > multiExportPage {
			n = multiExportPage
		}
		batch := make([]int, n)
		return batch, multiExportRowCap, nil
	})
	if err != nil {
		t.Fatalf("遍历失败: %v", err)
	}
	if truncated {
		t.Fatalf("恰好拿满 %d 行不应算截断", multiExportRowCap)
	}
	if len(rows) != multiExportRowCap {
		t.Fatalf("应取满 %d 行，实际 %d", multiExportRowCap, len(rows))
	}

	// 超出上限：total > cap → 截断。
	page = 0
	_, truncated, err = exportPageRows(multiExportPage, func(int) ([]int, int64, error) {
		page++
		batch := make([]int, multiExportPage)
		return batch, multiExportRowCap + 1, nil
	})
	if err != nil {
		t.Fatalf("遍历失败: %v", err)
	}
	if !truncated {
		t.Fatalf("total 超出上限应置截断位")
	}

	// 空批次：无数据直接收尾，不无限循环。
	rows, truncated, err = exportPageRows(multiExportPage, func(int) ([]int, int64, error) {
		return nil, 0, nil
	})
	if err != nil || truncated || len(rows) != 0 {
		t.Fatalf("空数据应返回空集且无截断，实际 rows=%d truncated=%v err=%v", len(rows), truncated, err)
	}
}

// TestExportCellSanitize 公式注入防护（UI-DESIGN §9.4：= + - @ 与制表符开头前置
// 单引号）与超长截断（500 字符 + 省略号，按 rune 不劈字）。
func TestExportCellSanitize(t *testing.T) {
	cases := map[string]string{
		"=cmd()":   "'=cmd()",
		"+86138..": "'+86138..",
		"-1":       "'-1",
		"@SUM(A1)": "'@SUM(A1)",
		"\tx":      "'\tx",
		"normal":   "normal",
		"":         "",
	}
	for in, want := range cases {
		if got := exportCell(in); got != want {
			t.Fatalf("exportCell(%q) = %q，期望 %q", in, got, want)
		}
	}

	long := strings.Repeat("汉", multiExportCellCap+10)
	got := exportCell(long)
	if len([]rune(got)) != multiExportCellCap+1 { // 500 字符 + 省略号
		t.Fatalf("超长单元格应截到 %d 字符+省略号，实际 %d", multiExportCellCap, len([]rune(got)))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("截断应带省略号结尾：%q", got[len(got)-3:])
	}
}

// TestExportScopeOfMapping 列表筛选 → 导出范围条件的档位映射：managed/all
// 逐档落标记；group 档带 GroupTier（GroupID<=0 时仓储按空集兜底）。
// scopeConds 的 SQL 形状断言在 repo 包（方法未导出，见 repo/export_scope_test.go）。
func TestExportScopeOfMapping(t *testing.T) {
	cases := []struct {
		tier      string
		groupID   int64
		managed   bool
		all       bool
		groupTier bool
	}{
		{tier: "project", groupID: 0},
		{tier: "managed", managed: true},
		{tier: "all", all: true},
		{tier: "group", groupID: 3, groupTier: true},
		{tier: "group", groupID: 0, groupTier: true}, // 缺 ID 也标记 group：仓储兜底空集
	}
	for _, tc := range cases {
		sc := exportScopeOf(repo.AssetQuery{ScopeTier: tc.tier, GroupID: tc.groupID})
		if sc.Managed != tc.managed || sc.All != tc.all || sc.GroupTier != tc.groupTier {
			t.Fatalf("tier=%s groupID=%d 映射不符：managed=%v all=%v groupTier=%v",
				tc.tier, tc.groupID, sc.Managed, sc.All, sc.GroupTier)
		}
	}
}

// TestBuildMultiSheetXlsxSkipsEmptySheets 空表跳过与截断名单：无数据行的工作表
// 不创建；截断工作表名进 Truncated（供 X-Export-Truncated-Sheets 下发）。
// 用 excelize 重新打开产物核对工作表集合。
func TestBuildMultiSheetXlsxSkipsEmptySheets(t *testing.T) {
	sheets := []exportSheet{
		{name: "概览", header: []string{"k", "v"}, rows: [][]string{{"a", "b"}}},
		{name: "站点", header: []string{"主机"}, rows: [][]string{{"=evil.example"}}, truncated: true},
		{name: "子域", header: []string{"子域"}, rows: nil}, // 空表：应被跳过
	}
	res, err := buildMultiSheetXlsx([][2]string{{"导出类型", "测试"}}, sheets)
	if err != nil {
		t.Fatalf("构建工作簿失败: %v", err)
	}
	if len(res.Truncated) != 1 || res.Truncated[0] != "站点" {
		t.Fatalf("截断名单应为 [站点]，实际 %v", res.Truncated)
	}

	f, err := excelize.OpenReader(bytes.NewReader(res.Data))
	if err != nil {
		t.Fatalf("产物不是合法 XLSX: %v", err)
	}
	defer func() { _ = f.Close() }()

	got := f.GetSheetList()
	want := []string{"概览", "站点"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("工作表应为 %v（空表已跳过），实际 %v", want, got)
	}
	// 公式注入消毒落到单元格：=evil.example 前置了单引号。
	cell, _ := excelize.CoordinatesToCellName(1, 2)
	if v, _ := f.GetCellValue("站点", cell); v != "'=evil.example" {
		t.Fatalf("危险单元格应前置单引号，实际 %q", v)
	}
}
