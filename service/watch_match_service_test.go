package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 词库匹配引擎的离线单测：短词边界防误报（契约 §C.8）是安全性质，必须专门用例。

func TestWatchWordOK(t *testing.T) {
	cases := []struct {
		word string
		want bool
	}{
		{"用友", true},
		{"oa", true},
		{"u8", true},
		{"nccloud", true},
		{"e-cology", true},
		{"oa8000", true}, // 字母数字混合，非纯数字
		{"a", false},     // <2 字符
		{"用", false},     // 单个汉字
		{"8000", false},  // 纯数字：任何标题里的端口号都会误报
		{"８０", false},    // 全角纯数字同样拒绝
		{"  ", false},
		{"", false},
	}
	for _, c := range cases {
		if got := watchWordOK(c.word); got != c.want {
			t.Errorf("watchWordOK(%q) = %v, want %v", c.word, got, c.want)
		}
	}
}

// TestWatchMatchWordShortWordBoundary 短词误报是本引擎要防的头号问题：
// 「oa」「go」「nc」「u8」这类 ≤3 字符的 ASCII 词必须带边界匹配。
func TestWatchMatchWordShortWordBoundary(t *testing.T) {
	hay := func(s string) string { return lower4test(s) }
	cases := []struct {
		word    string
		text    string
		wantHit bool
		note    string
	}{
		{"oa", "fofa 搜索引擎", false, "oa 是 fofa 的子串，边界拦截"},
		{"oa", "oa 系统", true, "独立词命中"},
		{"oa", "oa-system", true, "连字符是边界"},
		{"oa", "oasis 平台", false, "oasis 前缀拦截"},
		{"go", "golang 服务", false, "go 是 golang 的子串"},
		{"go", "go runtime", true, "独立词命中"},
		{"nc", "nccloud 泄露", false, "nc 是 nccloud 的子串"},
		{"nc", "nc 接口", true, "独立词命中"},
		{"u8", "u8cloud", false, "u8 是 u8cloud 的子串（u8cloud 自有词条）"},
		{"u8", "grp-u8", true, "连字符边界"},
		{"hik", "hikvision 相机", false, "hik 是 hikvision 的子串"},
		{"ekp", "蓝凌ekp", true, "CJK 邻居不算词内字符"},
	}
	for _, c := range cases {
		if got := watchMatchWord(hay(c.text), c.word); got != c.wantHit {
			t.Errorf("watchMatchWord(%q, %q) = %v, want %v (%s)",
				c.text, c.word, got, c.wantHit, c.note)
		}
	}
}

func TestWatchMatchWordCJKAndCase(t *testing.T) {
	cases := []struct {
		word string
		text string
		want bool
	}{
		{"用友", "用友 NC 爆出新的 RCE", true},
		{"用友nc", "用友nc平台未授权访问", true},
		{"用友", "宏景 ehr 与致远 oa", false},
		{"NCCloud", "泄露的 NCCloud 凭据", true}, // 大小写折叠
		// "Ecology9" 里 ecology 右侧邻字符是数字：按边界规则不算独立命中，
		// 该输入靠种子里的 "e-cology" 词条兜住。
		{"ecology", "Ecology9 系统上线", false},
		{"e-cology", "E-cology系统上线", true}, // CJK 邻居是 token 边界
		{"致远oa", "致远oa-seeyon", true},
	}
	for _, c := range cases {
		if got := watchMatchWord(lower4test(c.text), c.word); got != c.want {
			t.Errorf("watchMatchWord(%q, %q) = %v, want %v", c.text, c.word, got, c.want)
		}
	}
}

// TestMatchWatchIndexSlugDedup 一个分组命中多个词时只记第一个（唯一键按 slug）。
func TestMatchWatchIndexSlugDedup(t *testing.T) {
	index := []repo.WatchWordEntry{
		{Slug: "yonyou", Name: "用友全系", Words: []string{"用友", "nccloud", "miss"}},
		{Slug: "fanwei", Name: "泛微", Words: []string{"weaver"}},
	}
	hits := matchWatchIndex(lower4test("用友 nccloud 情报与 weaver 模板"), index)
	if len(hits) != 2 {
		t.Fatalf("命中数 = %d, want 2: %+v", len(hits), hits)
	}
	if hits[0].Slug != "yonyou" || hits[0].Word != "用友" {
		t.Errorf("第一命中 = %+v, want yonyou/用友", hits[0])
	}
	if hits[1].Slug != "fanwei" {
		t.Errorf("第二命中 = %+v, want fanwei", hits[1])
	}
	// 同一分组多词命中只记一个词条
	index2 := []repo.WatchWordEntry{{Slug: "yonyou", Name: "用友全系", Words: []string{"用友", "yonyou", "nccloud"}}}
	hits2 := matchWatchIndex(lower4test("用友 yonyou nccloud 全命中"), index2)
	if len(hits2) != 1 {
		t.Fatalf("同组多词命中数 = %d, want 1", len(hits2))
	}
}

// TestWatchIntelHaystack 参与匹配的文本字段与截断。
func TestWatchIntelHaystack(t *testing.T) {
	row := &repo.IntelRow{
		Title:       "Yonyou NC Cloud RCE",
		SummaryZh:   "用友NC 存在未授权访问",
		Description: "affected: ufida products",
		Affected:    []string{"用友GRP-U8"},
		Tags:        []string{"oa"},
	}
	hay := watchIntelHaystack(row)
	for _, want := range []string{"yonyou nc cloud rce", "用友nc", "ufida", "用友grp-u8", "oa"} {
		if !containsSubstring(hay, want) {
			t.Errorf("haystack 缺少 %q", want)
		}
	}
	long := &repo.IntelRow{Description: makeString4test(watchHaystackRunes + 100)}
	if got := len([]rune(watchIntelHaystack(long))); got > watchHaystackRunes+16 {
		t.Errorf("haystack 未截断: %d runes", got)
	}
}

// TestWatchUrgencyScore 紧迫度公式（AGENTS §4.6）：30×KEV + 25×EPSS百分位 +
// 20×(CVSS/10) + 成熟度加分 + 10×命中我方资产，封顶 100，四舍五入。
func TestWatchUrgencyScore(t *testing.T) {
	base := &repo.IntelRow{}
	if got := watchUrgencyScore(base, false); got != 0 {
		t.Errorf("空行紧迫度 = %d, want 0", got)
	}
	// KEV=30 + EPSS 0.9→22.5 + CVSS 9→18 + T4=25 + 命中=10 → 105.5 → 封顶 100
	kev := &repo.IntelRow{Kev: true, EpssPercentile: 0.9, CVSSScore: 9, Maturity: "T4"}
	if got := watchUrgencyScore(kev, true); got != 100 {
		t.Errorf("KEV+EPSS+CVSS+T4+命中 = %d, want 100", got)
	}
	// T0 无命中：KEV=30 + CVSS 7.5→15 → 45
	mid := &repo.IntelRow{Kev: true, CVSSScore: 7.5}
	if got := watchUrgencyScore(mid, false); got != 45 {
		t.Errorf("KEV+CVSS7.5 = %d, want 45", got)
	}
	// T2=8：CVSS 4→8 + T2 8 → 16
	low := &repo.IntelRow{CVSSScore: 4, Maturity: "t2"} // 小写档位同样识别
	if got := watchUrgencyScore(low, false); got != 16 {
		t.Errorf("CVSS4+T2 = %d, want 16", got)
	}
	// 命中 +10
	if got := watchUrgencyScore(base, true); got != 10 {
		t.Errorf("仅命中 = %d, want 10", got)
	}
	// 四舍五入：EPSS 0.1 → 2.5 → 3（向上取整）
	half := &repo.IntelRow{EpssPercentile: 0.1}
	if got := watchUrgencyScore(half, false); got != 3 {
		t.Errorf("EPSS 0.1 = %d, want 3", got)
	}
}

// TestSanitizeWatchWords 自定义词条清洗：去重、过滤不达标词、截断上限。
func TestSanitizeWatchWords(t *testing.T) {
	in := []string{"用友", "用友", "  用友 ", "a", "1234", "泛微", "", "weaver"}
	got := sanitizeWatchWords(in)
	want := []string{"用友", "泛微", "weaver"}
	if len(got) != len(want) {
		t.Fatalf("清洗结果 = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("清洗[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	many := make([]string, 0, watchGroupWordsMax+10)
	for i := 0; i < watchGroupWordsMax+10; i++ {
		many = append(many, "word"+string(rune('a'+i%26))+string(rune('a'+i%13)))
	}
	if got := sanitizeWatchWords(many); len(got) > watchGroupWordsMax {
		t.Errorf("词条数超上限: %d", len(got))
	}
}

// TestDeleteCustomGroupRejectsBuiltinSlug 内置 slug 不允许走自定义组删除路径
// （前缀守卫在触碰数据层之前生效——离线可测）。
func TestDeleteCustomGroupRejectsBuiltinSlug(t *testing.T) {
	s := NewWatchService()
	if err := s.DeleteCustomGroup(t.Context(), "user-abc", "yonyou"); err == nil ||
		!containsSubstring(err.Error(), "自定义分组") {
		t.Errorf("DeleteCustomGroup(yonyou) err = %v, want 自定义分组前缀错误", err)
	}
	if err := s.UpdateCustomGroup(t.Context(), "user-abc", "fanwei", WatchCustomGroupInput{}); err == nil ||
		!containsSubstring(err.Error(), "自定义分组") {
		t.Errorf("UpdateCustomGroup(fanwei) err = %v, want 自定义分组前缀错误", err)
	}
}

func lower4test(s string) string {
	b := []rune(s)
	for i, r := range b {
		if r >= 'A' && r <= 'Z' {
			b[i] = r + 32
		}
	}
	return string(b)
}

func containsSubstring(s, sub string) bool {
	return strings.Contains(s, sub)
}

func makeString4test(n int) string {
	out := make([]rune, n)
	for i := range out {
		out[i] = 'x'
	}
	return string(out)
}
