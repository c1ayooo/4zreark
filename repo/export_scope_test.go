package repo

import (
	"strings"
	"testing"
)

// TestExportScopeConds 四档范围在导出侧的收口（评审 2026-12-27）：
//   - managed 档在结果/漏洞维度（taskCol 路径）保留项目约束——无 project_id 按空集，
//     绝不退化成跨项目全量（资产导出入口只挂 asset:read，viewer/user 可达）；
//   - managed 档在 sites 类维度（projectCol 路径）不按项目收窄，纳管判定
//     s.state='reachable' 由调用方单独拼，这里只保证不加项目条件；
//   - group 档缺 GroupID 按空集（宁窄勿宽，与 appendScopeWhere 同一口径）；
//   - all 档不加项目条件。
func TestExportScopeConds(t *testing.T) {
	join := func(conds []string) string { return strings.Join(conds, " AND ") }

	// managed ＋ 有项目：结果维度按项目收窄。
	conds, args := (ExportScope{Managed: true, ProjectID: 7}).scopeConds("", "r.task_id")
	if got := join(conds); !strings.Contains(got, "r.task_id IN (SELECT id FROM tasks WHERE project_id = $1)") || len(args) != 1 {
		t.Fatalf("managed 档结果维度应保留资产组约束，实际 %v（args=%v）", conds, args)
	}

	// managed ＋ 无项目：结果维度空集，绝不静默放大。
	conds, args = (ExportScope{Managed: true}).scopeConds("", "v.task_id")
	if join(conds) != "1=0" || len(args) != 0 {
		t.Fatalf("managed 档无资产组时结果维度应为空集 1=0，实际 %v", conds)
	}

	// managed：sites 类维度不加项目条件（纳管判定由调用方拼 state='reachable'）。
	conds, args = (ExportScope{Managed: true}).scopeConds("s.project_id", "")
	if len(conds) != 0 || len(args) != 0 {
		t.Fatalf("managed 档站点类维度不应拼资产组条件（由调用方拼纳管判定），实际 %v", conds)
	}

	// group 档缺 ID：两条路径都空集。
	for _, cols := range [][2]string{{"s.project_id", ""}, {"", "r.task_id"}} {
		conds, _ = (ExportScope{GroupTier: true}).scopeConds(cols[0], cols[1])
		if join(conds) != "1=0" {
			t.Fatalf("group 档缺 GroupID 应为空集，实际 %v", conds)
		}
	}

	// group ＋ 有 ID：集团旗下项目集合。
	conds, args = (ExportScope{GroupTier: true, GroupID: 3}).scopeConds("", "r.task_id")
	if got := join(conds); !strings.Contains(got, "group_id = $1") || len(args) != 1 {
		t.Fatalf("group 档应按集团旗下资产组收窄，实际 %v（args=%v）", conds, args)
	}

	// all 档：不加项目条件。
	conds, args = (ExportScope{All: true}).scopeConds("", "r.task_id")
	if len(conds) != 0 || len(args) != 0 {
		t.Fatalf("all 档不应拼资产组条件，实际 %v", conds)
	}
}
