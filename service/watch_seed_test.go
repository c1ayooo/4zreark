package service

import "testing"

// 内置产品库种子合法性（P07 原型 22 组 / 7 分类，契约 §A.8 / §C.8）。
// 种子是「命中我方资产」的数据底座，结构错误会让全体用户的匹配失效，
// 必须离线守护：组数、分类、slug 唯一、词条准入门槛、组内词条不重复。

func TestWatchSeedShape(t *testing.T) {
	groups := watchSeedGroups()
	if len(groups) != 22 {
		t.Errorf("种子组数 = %d, want 22（P07 关注产品清单）", len(groups))
	}
	cats := map[string]int{}
	for _, g := range groups {
		cats[g.Category]++
	}
	if len(cats) != 7 {
		t.Errorf("种子分类数 = %d, want 7: %v", len(cats), cats)
	}
	for _, want := range watchSeedCategoryOrder {
		if cats[want] == 0 {
			t.Errorf("缺少分类 %q", want)
		}
	}
	// P07 分类芯片上的组数口径
	wantPerCat := map[string]int{
		"国产 OA / ERP": 7,
		"网安与边界设备":     3,
		"安防与物联网":      3,
		"中间件与云原生":     2,
		"AI 与低代码":     2,
		"建站与通用组件":     2,
		"行业与运维系统":     3,
	}
	for cat, want := range wantPerCat {
		if got := cats[cat]; got != want {
			t.Errorf("分类 %q 组数 = %d, want %d", cat, got, want)
		}
	}
}

func TestWatchSeedSlugsAndWords(t *testing.T) {
	seenSlug := map[string]bool{}
	wordTypes := map[string]bool{"zh": true, "en": true, "pinyin": true, "alias": true}
	for _, g := range watchSeedGroups() {
		if seenSlug[g.Slug] {
			t.Errorf("分组 slug 重复: %s", g.Slug)
		}
		seenSlug[g.Slug] = true
		if g.Name == "" || g.Category == "" {
			t.Errorf("分组 %s 缺 name/category", g.Slug)
		}
		if len(g.Words) == 0 {
			t.Errorf("分组 %s 没有任何词条", g.Slug)
		}
		hasPrimary := false
		seenWord := map[string]bool{}
		for _, w := range g.Words {
			if !wordTypes[w.Type] {
				t.Errorf("分组 %s 词条 %q 类型非法: %q", g.Slug, w.Word, w.Type)
			}
			if !watchWordOK(w.Word) {
				t.Errorf("分组 %s 词条 %q 不满足准入门槛（≥2 字符且非纯数字）", g.Slug, w.Word)
			}
			if seenWord[w.Word] {
				t.Errorf("分组 %s 词条重复: %q", g.Slug, w.Word)
			}
			seenWord[w.Word] = true
			// 纯技术组（k8s/fastjson/ollama 一类）没有自然中文名，
			// 主词允许 zh 或 en，alias 不能单独成组。
			if w.Type == "zh" || w.Type == "en" {
				hasPrimary = true
			}
		}
		if !hasPrimary {
			t.Errorf("分组 %s 缺主词条（每个产品组必须有 zh 或 en 主词，不能全是 alias）", g.Slug)
		}
	}
}

// TestWatchSeedCoversKnownVendors 主流国产产品必须有词条——「命中我方资产」的底线覆盖。
func TestWatchSeedCoversKnownVendors(t *testing.T) {
	type vendor struct{ word, slug string }
	vendors := []vendor{
		{"用友", "yonyou"}, {"泛微", "fanwei"}, {"致远", "zhiyuan-oa"},
		{"蓝凌", "wanhu-lanling"}, {"通达", "tongda-oa"}, {"金蝶", "kingdee"},
		{"浪潮", "guochan-erp"}, {"深信服", "sangfor"}, {"奇安信", "qixin-sec"},
		{"海康威视", "hikvision"}, {"大华", "dahua"}, {"东方通", "cn-middleware"},
		{"简道云", "lowcode"}, {"织梦", "cms"}, {"fastjson", "javacommon"},
		{"zabbix", "ops-monitor"}, {"jumpserver", "ops-monitor"},
		{"wordpress", "cms"}, {"kubernetes", "cloudnative"},
	}
	bySlug := map[string]map[string]bool{}
	for _, g := range watchSeedGroups() {
		words := map[string]bool{}
		for _, w := range g.Words {
			words[w.Word] = true
		}
		bySlug[g.Slug] = words
	}
	for _, v := range vendors {
		words, ok := bySlug[v.slug]
		if !ok {
			t.Errorf("缺少分组 %s（词条 %q 应有归属）", v.slug, v.word)
			continue
		}
		if !words[v.word] {
			t.Errorf("分组 %s 缺词条 %q", v.slug, v.word)
		}
	}
}

// TestWatchSeedCategories 分类排序函数：未知分类排最后。
func TestWatchSeedCategories(t *testing.T) {
	cats := watchSeedCategories()
	if len(cats) != 7 {
		t.Fatalf("分类数 = %d, want 7", len(cats))
	}
	if cats[0] != "国产 OA / ERP" {
		t.Errorf("第一个分类 = %q, want 国产 OA / ERP", cats[0])
	}
	if got := categoryOrder("不存在的分类"); got != len(watchSeedCategoryOrder) {
		t.Errorf("未知分类排位 = %d, want %d", got, len(watchSeedCategoryOrder))
	}
}
