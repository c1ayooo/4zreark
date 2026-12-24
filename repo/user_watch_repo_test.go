package repo

import "testing"

func watchEntry(slug, name string, words ...string) WatchWordEntry {
	return WatchWordEntry{Slug: slug, Name: name, Words: words}
}

// mergeWatchWordIndex 三种生效模式（契约 §B.7）：
// builtin 只取内置启用组，custom 只取自定义组。
func TestMergeWatchWordIndexBuiltinAndCustom(t *testing.T) {
	builtin := []WatchWordEntry{watchEntry("yonyou", "用友", "用友", "yonyou")}
	custom := []WatchWordEntry{watchEntry("usr-mine", "我的组", "自定义词")}

	if got := mergeWatchWordIndex("builtin", builtin, custom); len(got) != 1 || got[0].Slug != "yonyou" {
		t.Fatalf("builtin 模式不应含自定义组: %+v", got)
	}
	if got := mergeWatchWordIndex("custom", builtin, custom); len(got) != 1 || got[0].Slug != "usr-mine" {
		t.Fatalf("custom 模式不应含内置组: %+v", got)
	}
	// 未知模式按 builtin 兜底（与 EnabledWordIndex 的兜底一致）。
	if got := mergeWatchWordIndex("weird", builtin, custom); len(got) != 1 || got[0].Slug != "yonyou" {
		t.Fatalf("未知模式应兜底 builtin: %+v", got)
	}
}

// both = 内置 ∪ 自定义；同名覆盖规则：同一 slug 存在自定义行时以自定义行优先。
func TestMergeWatchWordIndexBothOverride(t *testing.T) {
	builtin := []WatchWordEntry{
		watchEntry("yonyou", "用友", "用友", "yonyou", "ufida"),
		watchEntry("fanwei", "泛微", "泛微"),
	}
	custom := []WatchWordEntry{
		// 用户复制的自定义同名组：词条是自己的子集，必须整组覆盖内置组。
		watchEntry("yonyou", "我的用友", "用友"),
		watchEntry("usr-extra", "另加", "extra"),
	}
	got := mergeWatchWordIndex("both", builtin, custom)
	if len(got) != 3 {
		t.Fatalf("both 模式应 3 组（覆盖后）: %+v", got)
	}
	bySlug := map[string]WatchWordEntry{}
	for _, e := range got {
		bySlug[e.Slug] = e
	}
	yonyou := bySlug["yonyou"]
	if yonyou.Name != "我的用友" || len(yonyou.Words) != 1 || yonyou.Words[0] != "用友" {
		t.Fatalf("同名 slug 未按自定义行覆盖: %+v", yonyou)
	}
	if bySlug["fanwei"].Words[0] != "泛微" || bySlug["usr-extra"].Words[0] != "extra" {
		t.Fatalf("其余组不应受覆盖影响: %+v", got)
	}
}

// both 模式下没有自定义行的 slug 保持内置。
func TestMergeWatchWordIndexBothKeepsBuiltin(t *testing.T) {
	builtin := []WatchWordEntry{watchEntry("fanwei", "泛微", "泛微", "weaver")}
	got := mergeWatchWordIndex("both", builtin, nil)
	if len(got) != 1 || got[0].Name != "泛微" || len(got[0].Words) != 2 {
		t.Fatalf("both 无自定义时应原样保留内置: %+v", got)
	}
}

// userWatchModes 白名单与 migration_user_watch.sql 的 CHECK 同套。
func TestUserWatchModeWhitelist(t *testing.T) {
	for m := range userWatchModes {
		if !userWatchModes[m] || (m != "builtin" && m != "custom" && m != "both") {
			t.Fatalf("白名单内容异常: %q", m)
		}
	}
	if userWatchModes["any"] || userWatchModes["BOTH"] {
		t.Fatal("白名单不应放行大小写变体或 any")
	}
}
