package repo

import "testing"

// 四档范围的 WHERE 组装自测：纯字符串装配，不碰数据库。
// 覆盖档位语义、非法值回落、group 档缺 ID 的空集防御、占位符序号与 has_note 谓词。

func TestAppendScopeWhereTiers(t *testing.T) {
	cases := []struct {
		name  string
		q     AssetQuery
		want  string
		wantN int
	}{
		{"默认档带资产组", AssetQuery{ProjectID: 7}, "s.project_id = $1", 1},
		{"默认档无资产组", AssetQuery{}, "1=1", 0},
		{"group档", AssetQuery{ScopeTier: "group", GroupID: 3},
			"s.project_id IN (SELECT id FROM projects WHERE group_id = $1)", 1},
		{"group档缺ID空集", AssetQuery{ScopeTier: "group"}, "1=0", 0},
		{"managed档", AssetQuery{ScopeTier: "managed"}, "s.state = 'reachable'", 0},
		{"all档", AssetQuery{ScopeTier: "all"}, "1=1", 0},
		{"非法值回落project", AssetQuery{ScopeTier: "bogus", ProjectID: 9}, "s.project_id = $1", 1},
		{"scope别名同project", AssetQuery{ScopeTier: "scope", ProjectID: 9}, "s.project_id = $1", 1},
	}
	for _, tc := range cases {
		w := newWhereBuilder(1)
		appendScopeWhere(w, "s.project_id", tc.q)
		if got := w.String(); got != tc.want {
			t.Fatalf("%s: where = %q，期望 %q", tc.name, got, tc.want)
		}
		if len(w.args) != tc.wantN {
			t.Fatalf("%s: args = %v（%d 个），期望 %d 个", tc.name, w.args, len(w.args), tc.wantN)
		}
	}
}

// 范围条件的占位符必须与后续 whereBuilder.ph() 连用不撞号（范围条件在最前拼装）。
func TestAppendScopeWherePlaceholderSequence(t *testing.T) {
	w := newWhereBuilder(1)
	appendScopeWhere(w, "s.project_id", AssetQuery{ProjectID: 7})
	w.parts = append(w.parts, "s.starred = "+w.ph())
	w.args = append(w.args, true)
	if got := w.String(); got != "s.project_id = $1 AND s.starred = $2" {
		t.Fatalf("占位符序号错位：%q", got)
	}
}

func TestNormalizeScopeTier(t *testing.T) {
	for raw, want := range map[string]string{
		"": "project", "project": "project", "scope": "project",
		"group": "group", "managed": "managed", "all": "all",
		"bogus": "project", "ALL": "project",
	} {
		if got := normalizeScopeTier(raw); got != want {
			t.Fatalf("normalizeScopeTier(%q) = %q，期望 %q", raw, got, want)
		}
	}
}

func TestApplyHasNotePredicate(t *testing.T) {
	w := newWhereBuilder(1)
	applyHasNote(w, "s.id", nil)
	if len(w.parts) != 0 {
		t.Fatalf("nil 不应拼条件: %v", w.parts)
	}
	tb := true
	applyHasNote(w, "s.id", &tb)
	if got := w.parts[0]; got != "EXISTS (SELECT 1 FROM site_notes sn WHERE sn.site_id = s.id)" {
		t.Fatalf("has_note=true 条件不符: %q", got)
	}
	fb := false
	applyHasNote(w, "r.site_id", &fb)
	if got := w.parts[1]; got != "NOT EXISTS (SELECT 1 FROM site_notes sn WHERE sn.site_id = r.site_id)" {
		t.Fatalf("has_note=false 条件不符: %q", got)
	}
}

// rootDomainOf：末两段标签的朴素切法（画像 domain/ip/cert/cip 段的公共条件）。
func TestRootDomainOf(t *testing.T) {
	cases := map[string]string{
		"www.example.com": "example.com",
		"example.com":     "example.com",
		"a.b.example.com": "example.com",
		"1.2.3.4":         "1.2.3.4",
		"localhost":       "localhost",
	}
	for in, want := range cases {
		if got := rootDomainOf(in); got != want {
			t.Fatalf("rootDomainOf(%q) = %q，期望 %q", in, got, want)
		}
	}
}
