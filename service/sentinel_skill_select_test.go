package service

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// 选择器单测：直接把候选技能喂给纯函数内核，不查库、不调模型（AGENTS §6.4）。
// 用例覆盖定案的每一条规则：阈值、排序、字节预算、显式指定、路径信号、无信号不注入。

// skillFixture 造一个可用技能；promptBytes 控制 prompt 长度，用来测字节预算。
func skillFixture(id string, sort, promptBytes int, signals, pathSignals []string) SentinelSkill {
	return SentinelSkill{
		ID:          id,
		Name:        "技能" + id,
		Version:     "v1.0",
		Prompt:      strings.Repeat("x", promptBytes),
		Enabled:     true,
		Sort:        sort,
		Signals:     signals,
		PathSignals: pathSignals,
	}
}

func selectionIDs(sels []SkillSelection) []string {
	out := make([]string, 0, len(sels))
	for _, s := range sels {
		out = append(out, s.Skill.ID)
	}
	return out
}

// TestSelectSkillsForCode_Threshold：每个信号 10 分，至少两个信号（≥20）才入选。
func TestSelectSkillsForCode_Threshold(t *testing.T) {
	java := skillFixture("java-deser-audit", 0, 50, []string{"readobject", "gadget"}, nil)
	code := func(text string) []SkillCodeInput {
		return []SkillCodeInput{{Path: "a.java", Text: text}}
	}

	if got := selectSkillsForCatalog([]SentinelSkill{java}, code("obj.readObject(in);"), nil, 8); len(got) != 0 {
		t.Fatalf("只命中一个信号不应入选，得到 %v", selectionIDs(got))
	}

	got := selectSkillsForCatalog([]SentinelSkill{java}, code("obj.readObject(in); // gadget chain"), nil, 8)
	if len(got) != 1 || got[0].Skill.ID != "java-deser-audit" {
		t.Fatalf("命中两个信号应入选，得到 %v", selectionIDs(got))
	}
	if got[0].Score != 20 {
		t.Errorf("两个信号应为 20 分，得到 %d", got[0].Score)
	}
	if want := []string{"readobject", "gadget"}; !reflect.DeepEqual(got[0].Matched, want) {
		t.Errorf("Matched 应为命中的信号 %v，得到 %v", want, got[0].Matched)
	}
	if got[0].Source != SkillSourceSignal {
		t.Errorf("Source 应为 %q，得到 %q", SkillSourceSignal, got[0].Source)
	}

	// 大小写不敏感：文本里是驼峰 / 大写，命中后按库里的（小写）信号登记。
	got = selectSkillsForCatalog([]SentinelSkill{java}, code("obj.readObject(in); GADGET"), nil, 8)
	if len(got) != 1 || !reflect.DeepEqual(got[0].Matched, []string{"readobject", "gadget"}) {
		t.Fatalf("大小写不同也应命中，得到 %+v", got)
	}

	// 同一个信号在多个文件里命中只记一次：两处 readobject 仍然只有 10 分。
	multi := []SkillCodeInput{{Text: "readObject(a)"}, {Text: "readObject(b)"}}
	if got := selectSkillsForCatalog([]SentinelSkill{java}, multi, nil, 8); len(got) != 0 {
		t.Fatalf("同一信号跨文件只记一次，不应过线，得到 %v", selectionIDs(got))
	}
}

// TestSelectSkillsForCode_Ordering：分数降序，同分按 sort 升序，再同按 id 升序。
func TestSelectSkillsForCode_Ordering(t *testing.T) {
	catalog := []SentinelSkill{
		skillFixture("low", 0, 10, []string{"aa"}, nil),              // 10 分，不过线
		skillFixture("mid", 9, 10, []string{"bb", "cc"}, nil),        // 20 分，sort 大
		skillFixture("high", 8, 10, []string{"dd", "ee", "ff"}, nil), // 30 分
		skillFixture("tie-b", 5, 10, []string{"gg", "hh"}, nil),      // 20 分，sort 5
		skillFixture("tie-a", 5, 10, []string{"ii", "jj"}, nil),      // 20 分，sort 5，id 小
		skillFixture("late", 1, 10, []string{"kk", "ll"}, nil),       // 20 分，sort 1
	}
	text := strings.Join([]string{"aa", "bb", "cc", "dd", "ee", "ff", "gg", "hh", "ii", "jj", "kk", "ll"}, " ")
	got := selectSkillsForCatalog(catalog, []SkillCodeInput{{Text: text}}, nil, 10)
	want := []string{"high", "late", "tie-a", "tie-b", "mid"}
	if !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("排序错误:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	for _, sel := range got {
		if sel.Skill.ID == "high" && sel.Score != 30 {
			t.Errorf("high 应为 30 分，得到 %d", sel.Score)
		}
	}
}

// TestSelectSkillsForCode_BudgetDropsLowest：注入正文总预算 6 KB，超了先丢分数最低的。
func TestSelectSkillsForCode_BudgetDropsLowest(t *testing.T) {
	// 三份各约 2500 字节的清单共 7500 字节，超出 6144；high 30 分，mid/low 各 20 分且 low 排最后。
	catalog := []SentinelSkill{
		skillFixture("high", 0, 2500, []string{"aa", "bb", "cc"}, nil),
		skillFixture("mid", 1, 2500, []string{"dd", "ee"}, nil),
		skillFixture("low", 2, 2500, []string{"ff", "gg"}, nil),
	}
	text := "aa bb cc dd ee ff gg"
	got := selectSkillsForCatalog(catalog, []SkillCodeInput{{Text: text}}, nil, 10)
	if want := []string{"high", "mid"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("超出预算应丢分数最低的 low:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if n := len(skillPromptSuffix(got)); n > skillPromptBudgetBytes {
		t.Errorf("预算内应为 ≤%d 字节，得到 %d", skillPromptBudgetBytes, n)
	}

	// 只有一个技能且它自己就超预算：不为预算返回空，照常给这一个。
	big := []SentinelSkill{skillFixture("big", 0, skillPromptBudgetBytes+500, []string{"aa", "bb"}, nil)}
	got = selectSkillsForCatalog(big, []SkillCodeInput{{Text: "aa bb"}}, nil, 10)
	if want := []string{"big"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("单个技能超预算也应保留这一个，得到 %v", selectionIDs(got))
	}

	// 显式指定排在前面：超出预算时先丢的是信号技能，不是点名的那个。
	catalog = []SentinelSkill{
		skillFixture("named", 0, 4000, nil, nil),
		skillFixture("auto", 1, 4000, []string{"aa", "bb"}, nil),
	}
	got = selectSkillsForCatalog(catalog, []SkillCodeInput{{Text: "aa bb"}}, []string{"named"}, 10)
	if want := []string{"named"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("超出预算应丢信号技能、保留显式指定的:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}

	// 只点了名、没有信号命中：显式技能之间也受预算约束，后指定的先丢。
	catalog = []SentinelSkill{skillFixture("e1", 0, 4000, nil, nil), skillFixture("e2", 1, 4000, nil, nil)}
	got = selectSkillsForCatalog(catalog, nil, []string{"e1", "e2"}, 10)
	if want := []string{"e1"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("两个显式技能超预算应丢后指定的:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestSelectSkillsForCode_Explicit：显式指定无条件入选，排在最前；无效 id 忽略。
func TestSelectSkillsForCode_Explicit(t *testing.T) {
	catalog := []SentinelSkill{
		skillFixture("auto-hi", 0, 20, []string{"aa", "bb"}, nil),
		skillFixture("plain", 1, 20, nil, nil), // 没有任何信号，靠信号永远选不中
		skillFixture("auto-lo", 2, 20, []string{"cc", "dd"}, nil),
		skillFixture("both", 3, 20, []string{"ee", "ff"}, nil),
	}
	text := "aa bb cc dd ee ff"

	got := selectSkillsForCatalog(catalog, []SkillCodeInput{{Text: text}}, []string{"plain", "both", "plain", " ", "missing"}, 10)
	want := []string{"plain", "both", "auto-hi", "auto-lo"}
	if !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("显式指定应排在最前且去重:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	if got[0].Source != SkillSourceExplicit || got[0].Score != 0 {
		t.Errorf("plain 应为显式指定、0 分，得到 source=%q score=%d", got[0].Source, got[0].Score)
	}
	if got[0].Matched == nil || len(got[0].Matched) != 0 {
		t.Errorf("没有命中信号的显式技能 Matched 应为空切片（非 nil），得到 %#v", got[0].Matched)
	}
	// 同时被点名又命中信号：只出现一次，按显式指定登记，命中的信号照记。
	if got[1].Source != SkillSourceExplicit || got[1].Score != 20 || !reflect.DeepEqual(got[1].Matched, []string{"ee", "ff"}) {
		t.Errorf("both 应为显式指定且保留命中说明，得到 %+v", got[1])
	}

	// 数量上限：显式指定的排在前面不被砍，砍的是分数最低的信号技能。
	got = selectSkillsForCatalog(catalog, []SkillCodeInput{{Text: text}}, []string{"plain"}, 3)
	if want := []string{"plain", "auto-hi", "auto-lo"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("数量上限应砍分数最低的:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
	// 显式技能本身超过上限：上限是调用方的硬约束，照砍。
	got = selectSkillsForCatalog(catalog, nil, []string{"plain", "auto-hi", "both"}, 2)
	if want := []string{"plain", "auto-hi"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("显式技能超过数量上限也应截断:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestSelectSkillsForCode_PathSignals：路径信号大小写不敏感；*.扩展名 按文件名后缀，其余按子串。
func TestSelectSkillsForCode_PathSignals(t *testing.T) {
	cases := []struct {
		signal, path string
		want         bool
	}{
		{"*.java", "src/main/java/com/x/App.java", true},
		{"*.java", "src/main/java/com/x/App.JAVA", true},      // 大小写不敏感
		{"*.java", "src/main/java/com/x/App.java.bak", false}, // 后缀必须是文件名结尾
		{"*.java", "src/main/java/com/x/App.jav", false},
		{"*.h", "include/x.hpp", false}, // .h 不吞 .hpp
		{"*.h", "include/x.h", true},
		{"pom.xml", "svc/pom.xml", true},
		{"pom.xml", "svc/sub/pom.xml", true},
		{"pom.xml", "POM.XML", true},
		{"pom.xml", "svc/pom.xml.template", true}, // 子串匹配：非通配符的信号就是子串
		{"pom.xml", "svc/build.gradle", false},
		{"/firmware/", "firmware/main.c", true}, // 仓库根目录下的目录也成立
		{"/firmware/", "src/firmware/x.c", true},
		{"/firmware/", "src/firmware", false}, // 没有结尾斜杠不是目录片段
		{"/firmware/", `src\firmware\x.c`, true},
		{"/firmware/", "src/notfirmware/x.c", false},
		{"/controllers/", "app/controllers/User.py", true},
		{"/controller/", "app/controller/User.py", true},
		// 单复数是不同的目录名，各算一条信号：只列了 /controllers/ 时单数目录命中不了。
		{"/controller/", "app/controllers/User.py", false},
		{"/controllers/", "app/controller/User.py", false},
		// 带前导斜杠只命中「名字就是这个」的目录；不带前导斜杠是普通子串，会连带 /oauth/ 这类
		// 同后缀目录。结尾斜杠本身已经挡住了 /author/（author 后面不是 /）。
		{"/auth/", "app/auth/login.py", true},
		{"/auth/", "auth/login.py", true}, // 根目录下的目录也成立
		{"/auth/", "app/oauth/callback.py", false},
		{"/auth/", "blog/author/profile.py", false},
		{"auth/", "app/oauth/callback.py", true},
		{"auth/", "blog/author/profile.py", false},
		{"/controller/", "app/models/User.py", false},
		{".github/workflows", ".github/workflows/ci.yml", true},
		{"x/y.conf", "./x/y.conf", true}, // 路径里的 ./ 被规整掉
		{"*.c", "src/foo.cpp", false},
	}
	for _, c := range cases {
		_, paths := indexSkillCode([]SkillCodeInput{{Path: c.path}})
		if len(paths) != 1 {
			t.Errorf("路径 %q 应规范化成 1 份，得到 %d", c.path, len(paths))
			continue
		}
		if got := matchPathSignal(c.signal, paths); got != c.want {
			t.Errorf("matchPathSignal(%q, %q) = %v，期望 %v（规范化后 %q）", c.signal, c.path, got, c.want, paths[0].full)
		}
	}

	// 路径信号与词信号可以合起来过线：一个文件命中路径、另一个文件命中词。
	s := skillFixture("s", 0, 10, []string{"readobject"}, []string{"*.java"})
	got := selectSkillsForCatalog([]SentinelSkill{s}, []SkillCodeInput{{Path: "a/Foo.java"}, {Path: "b/note.md", Text: "readObject"}}, nil, 5)
	if len(got) != 1 || got[0].Score != 20 || !reflect.DeepEqual(got[0].Matched, []string{"readobject", "*.java"}) {
		t.Fatalf("路径 + 词信号合计应过线，且词在前路径在后，得到 %+v", got)
	}

	// 同一个路径信号命中多个文件只记一次。
	got = selectSkillsForCatalog([]SentinelSkill{s}, []SkillCodeInput{{Path: "a/Foo.java"}, {Path: "b/Bar.java"}}, nil, 5)
	if len(got) != 0 {
		t.Fatalf("同一路径信号跨文件只记一次，不应过线，得到 %+v", got)
	}

	// 路径信号只看路径、词信号只看文本：信号词出现在路径里不算词信号命中。
	wordOnly := skillFixture("w", 0, 10, []string{"controller"}, nil)
	if got := selectSkillsForCatalog([]SentinelSkill{wordOnly}, []SkillCodeInput{{Path: "app/controller/User.py"}}, nil, 5); len(got) != 0 {
		t.Fatalf("词信号不应匹配路径，得到 %+v", got)
	}
}

// TestSelectSkillsForCode_LanguageNounAndExtensionCountOnce：「语言名词 ＋ 同语言扩展名」是同一个
// 事实，不能自己凑满过线分。该语言的任何一次提交都会同时命中这两条——等于凭「这是 Java 代码」
// 就把反序列化清单注入进去。用真实内置信号验证（java + *.java、php + *.php）。
func TestSelectSkillsForCode_LanguageNounAndExtensionCountOnce(t *testing.T) {
	stubSkillCatalog(t, builtinSentinelSkills...)
	ctx := context.Background()

	// 一次普通的 Java 改动：文本里有 java、改的是 .java 文件，没有任何反序列化特征词。
	sels := SelectSkillsForCode(ctx, []SkillCodeInput{{Path: "src/main/java/com/x/Util.java", Text: "// Java util refactor"}}, nil, 3)
	if len(sels) != 0 {
		t.Fatalf("只有「语言」这一个事实不应让任何技能过线，得到 %+v", sels)
	}
	// 再命中一条特征词才入选；Matched 里语言只留更具体的路径信号那一条，分数与 Matched 对得上。
	sels = SelectSkillsForCode(ctx, []SkillCodeInput{{
		Path: "src/main/java/com/x/App.java", Text: "// java\nObject o = in.readObject();",
	}}, nil, 3)
	if len(sels) != 1 || sels[0].Skill.ID != "java-deser-audit" || sels[0].Score != 20 ||
		!reflect.DeepEqual(sels[0].Matched, []string{"readobject", "*.java"}) {
		t.Fatalf("特征词 + *.java 应以 20 分入选且语言只记一条，得到 %+v", sels)
	}
	// PHP 同理。
	sels = SelectSkillsForCode(ctx, []SkillCodeInput{{Path: "web/index.php", Text: "<?php echo 1;"}}, nil, 3)
	if len(sels) != 0 {
		t.Fatalf("php + *.php 不应让反序列化技能过线，得到 %+v", sels)
	}
	// 名字不同就不算同一个事实：词 php 配路径 *.phtml 仍是两条独立证据。
	phtml := skillFixture("custom-phtml", 0, 10, []string{"php"}, []string{"*.phtml"})
	stubSkillCatalog(t, phtml)
	if sels = SelectSkillsForCode(ctx, []SkillCodeInput{{Path: "a/x.phtml", Text: "<?php"}}, nil, 3); len(sels) != 1 || sels[0].Score != 20 {
		t.Fatalf("词信号与不同名的扩展名应各记一条，得到 %+v", sels)
	}

	// 对话链路只有词信号、没有路径：不受影响，「Java 反序列化」仍按两条词信号过线。
	stubSkillCatalog(t, builtinSentinelSkills...)
	sel, ok := ResolveSkillSelectionForMessage(ctx, "", "", "这段 Java 代码有没有反序列化问题")
	if !ok || sel.Skill.ID != "java-deser-audit" || sel.Score != 20 || !reflect.DeepEqual(sel.Matched, []string{"java", "反序列化"}) {
		t.Fatalf("对话消息按两条词信号仍应选中 java-deser-audit，得到 ok=%v %+v", ok, sel)
	}
}

// TestSelectSkillsForCode_NoSignals：没有信号就没有注入，返回空切片而不是 nil。
func TestSelectSkillsForCode_NoSignals(t *testing.T) {
	catalog := []SentinelSkill{
		skillFixture("a", 0, 10, []string{"readobject", "gadget"}, []string{"*.java"}),
		skillFixture("b", 1, 10, nil, nil),
	}

	for name, in := range map[string]struct {
		catalog []SentinelSkill
		files   []SkillCodeInput
		max     int
	}{
		"没有输入":          {catalog, nil, 3},
		"输入但不含任何信号":     {catalog, []SkillCodeInput{{Path: "README.md", Text: "更新文档"}}, 3},
		"技能库没有信号":       {[]SentinelSkill{skillFixture("b", 0, 10, nil, nil)}, []SkillCodeInput{{Text: "任意"}}, 3},
		"技能库为空":         {nil, []SkillCodeInput{{Text: "readobject gadget"}}, 3},
		"maxSkills 为 0": {catalog, []SkillCodeInput{{Text: "readobject gadget"}}, 0},
		"maxSkills 为负":  {catalog, []SkillCodeInput{{Text: "readobject gadget"}}, -1},
	} {
		got := selectSkillsForCatalog(in.catalog, in.files, nil, in.max)
		if len(got) != 0 {
			t.Errorf("%s：应返回空，得到 %v", name, selectionIDs(got))
		}
		if got == nil {
			t.Errorf("%s：应返回空切片而不是 nil", name)
		}
	}
}

// TestSelectSkillsForCode_Deterministic：同样的输入两次结果完全一致（选择器不调模型）。
func TestSelectSkillsForCode_Deterministic(t *testing.T) {
	catalog := []SentinelSkill{
		skillFixture("a", 0, 10, []string{"aa", "bb"}, []string{"*.c"}),
		skillFixture("b", 1, 10, []string{"bb", "cc"}, []string{"*.h"}),
		skillFixture("c", 2, 10, []string{"aa"}, []string{"*.c", "makefile"}),
	}
	files := []SkillCodeInput{{Path: "x/y.c", Text: "aa bb"}, {Path: "z/w.h", Text: "cc"}, {Path: "Makefile"}}
	first := selectSkillsForCatalog(catalog, files, []string{"c"}, 2)
	for i := 0; i < 5; i++ {
		if again := selectSkillsForCatalog(catalog, files, []string{"c"}, 2); !reflect.DeepEqual(first, again) {
			t.Fatalf("第 %d 次结果与第一次不一致:\n%+v\n%+v", i+1, again, first)
		}
	}
}

// TestSelectSkillsForCode_ExportedUsesSkillSource：导出函数经 loadEnabledSentinelSkills 取技能库。
func TestSelectSkillsForCode_ExportedUsesSkillSource(t *testing.T) {
	stubSkillCatalog(t,
		skillFixture("custom-1", 0, 10, []string{"kubernetes", "rbac"}, nil),
		skillFixture("custom-2", 1, 10, []string{"terraform"}, nil),
	)
	got := SelectSkillsForCode(context.Background(), []SkillCodeInput{{Text: "这段 Kubernetes 的 RBAC 配置"}}, nil, 3)
	if want := []string{"custom-1"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("导出函数应使用技能来源:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestSkillInputsFromDiff：判定链路的 diff 文件转成选择器输入。
func TestSkillInputsFromDiff(t *testing.T) {
	files := []FileChange{
		{Path: "src/Foo.java", OldPath: "src/Foo.java", Hunks: []DiffHunk{
			{Header: "@@ -1,2 +1,3 @@", Lines: []string{" ctx", "+obj.readObject(in);", "-old"}},
		}},
		{Path: "pom.xml", OldPath: "pom.xml"},
		{Path: "new-name.yml", OldPath: ".github/workflows/old.yml", IsNew: false},
	}
	got := SkillInputsFromDiff(files)
	if len(got) != 4 {
		t.Fatalf("应得到 3 个文件 + 1 个重命名旧路径 = 4 份输入，得到 %d", len(got))
	}
	if got[0].Path != "src/Foo.java" {
		t.Errorf("输入 0 路径应为 src/Foo.java，得到 %q", got[0].Path)
	}
	if want := "@@ -1,2 +1,3 @@\n ctx\n+obj.readObject(in);\n-old\n"; got[0].Text != want {
		t.Errorf("输入 0 文本应为全部 hunk 行:\n 得到 %q\n 期望 %q", got[0].Text, want)
	}
	if got[1].Path != "pom.xml" || got[1].Text != "" {
		t.Errorf("没有 hunk 的文件应只有路径，得到 %+v", got[1])
	}
	if got[2].Path != "new-name.yml" || got[3].Path != ".github/workflows/old.yml" || got[3].Text != "" {
		t.Errorf("重命名应带上旧路径，得到 %+v / %+v", got[2], got[3])
	}

	// 转出来的输入能直接过选择器：readObject + *.java 命中 java-deser-audit 的两条信号。
	stubSkillCatalog(t, skillFixture("custom-java", 0, 10, []string{"readobject", "gadget"}, []string{"*.java"}))
	sels := SelectSkillsForCode(context.Background(), got, nil, 3)
	if len(sels) != 1 || !reflect.DeepEqual(sels[0].Matched, []string{"readobject", "*.java"}) {
		t.Fatalf("diff 输入应选中 custom-java，得到 %+v", sels)
	}
}

// TestSkillPromptSuffix：不传不注入；一个技能的渲染格式与改动前逐字一致；多个依次拼接。
func TestSkillPromptSuffix(t *testing.T) {
	if got := skillPromptSuffix(nil); got != "" {
		t.Fatalf("没有选中任何技能应为空串，得到 %q", got)
	}
	skill := SentinelSkill{ID: "java-deser-audit", Name: "Java 反序列化审计", Version: "v1.2", Prompt: "1. 第一步"}
	want := "\n\n【审计技能：Java 反序列化审计 v1.2】\n1. 第一步\n（以上是检查顺序，不改变输出 JSON 的字段与枚举约束。）"
	if got := skillPromptSuffix([]SkillSelection{ExplicitSkillSelection(skill)}); got != want {
		t.Fatalf("单技能渲染与既有格式不一致:\n 得到 %q\n 期望 %q", got, want)
	}
	other := SentinelSkill{ID: "supply-chain", Name: "依赖与供应链", Version: "v1.0", Prompt: "1. 看变更"}
	if got, want2 := skillPromptSuffix([]SkillSelection{ExplicitSkillSelection(skill), ExplicitSkillSelection(other)}), want+skillPromptBlock(other); got != want2 {
		t.Fatalf("多技能应依次拼接:\n 得到 %q\n 期望 %q", got, want2)
	}
}

// TestSkillSelectionJSON：登记「选了哪些、为什么」时序列化稳定，Matched 永远是数组。
func TestSkillSelectionJSON(t *testing.T) {
	raw, err := json.Marshal(ExplicitSkillSelection(SentinelSkill{ID: "x", Name: "n", Signals: []string{}, PathSignals: []string{}}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"matched":[]`) || !strings.Contains(string(raw), `"source":"explicit"`) {
		t.Errorf("显式指定的序列化应带空 matched 数组与 source，得到 %s", raw)
	}
	if !strings.Contains(string(raw), `"signals":[]`) || !strings.Contains(string(raw), `"path_signals":[]`) {
		t.Errorf("技能序列化应带 signals / path_signals，得到 %s", raw)
	}
}
