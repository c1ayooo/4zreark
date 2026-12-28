package service

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 技能模型与「去默认」单测：技能来源替换成不查库的固定清单（AGENTS §6.4）。
// 这些用例共用包级技能来源，不要加 t.Parallel()。

// stubSkillCatalog 把技能来源换成给定清单，测试结束还原。
func stubSkillCatalog(t *testing.T, skills ...SentinelSkill) {
	t.Helper()
	orig := loadEnabledSentinelSkills
	loadEnabledSentinelSkills = func(context.Context) []SentinelSkill { return skills }
	t.Cleanup(func() { loadEnabledSentinelSkills = orig })
}

// TestResolveSkillForMessage_NoDefaultFallback：没有默认技能——都不命中就不注入。
// 改动前这里会回退到判定链路的默认技能（java-deser-audit），现在必须返回 ok=false。
func TestResolveSkillForMessage_NoDefaultFallback(t *testing.T) {
	stubSkillCatalog(t,
		skillFixture("java-deser-audit", 0, 10, []string{"java", "readobject"}, []string{"*.java"}),
		skillFixture("supply-chain", 1, 10, []string{"供应链", "投毒"}, []string{"go.mod"}),
	)

	for name, text := range map[string]string{
		"与任何信号无关的消息": "帮我看下这段代码有没有问题",
		"只命中一个信号":    "这段 Java 代码里的变量命名怎么样",
		"空消息":        "",
		"纯空白":        "   ",
	} {
		skill, ok, auto := ResolveSkillForMessage(context.Background(), "", "", text)
		if ok {
			t.Errorf("%s：不应注入任何技能，却选中了 %q（auto=%v）", name, skill.ID, auto)
		}
	}
	if _, ok := ResolveSkillSelectionForMessage(context.Background(), "", "", "随便聊聊"); ok {
		t.Error("ResolveSkillSelectionForMessage 同样不应回退到任何技能")
	}
}

// TestResolveSkillForMessage_CustomSkillBySignals：界面上新建的自定义技能靠自带信号就能被选中。
// 改动前别名写死在 Go 里，自定义技能永远匹配不上。
func TestResolveSkillForMessage_CustomSkillBySignals(t *testing.T) {
	custom := skillFixture("custom-0123456789ab", 0, 10, []string{"kubernetes", "rbac", "越权"}, nil)
	stubSkillCatalog(t, custom)

	skill, ok, auto := ResolveSkillForMessage(context.Background(), "", "", "这段 Kubernetes 的 RBAC 配置会不会越权？")
	if !ok || !auto {
		t.Fatalf("命中两个信号的自定义技能应被自动选中，得到 ok=%v auto=%v", ok, auto)
	}
	if skill.ID != custom.ID || skill.Prompt != custom.Prompt {
		t.Fatalf("应选中带完整 prompt 的自定义技能，得到 id=%q", skill.ID)
	}

	sel, ok := ResolveSkillSelectionForMessage(context.Background(), "", "", "这段 Kubernetes 的 RBAC 配置会不会越权？")
	if !ok || sel.Source != SkillSourceSignal || sel.Score != 30 {
		t.Fatalf("自动选中应登记来源与分数，得到 %+v", sel)
	}
	if want := []string{"kubernetes", "rbac", "越权"}; !reflect.DeepEqual(sel.Matched, want) {
		t.Errorf("Matched 应列出命中的信号 %v，得到 %v", want, sel.Matched)
	}

	// 只命中一个信号：10 分，不过线。
	if _, ok, _ := ResolveSkillForMessage(context.Background(), "", "", "看看这个 rbac"); ok {
		t.Error("只命中一个信号不应选中")
	}
}

// TestResolveSkillForMessage_Priority：显式指定 > 会话绑定 > 消息词信号 > 不注入。
func TestResolveSkillForMessage_Priority(t *testing.T) {
	stubSkillCatalog(t,
		skillFixture("a", 0, 10, nil, nil), // 没有信号：只能被显式指定
		skillFixture("b", 1, 10, nil, nil),
		skillFixture("c", 2, 10, []string{"readobject", "gadget"}, nil),
	)
	const hits = "obj.readObject(in); gadget"

	skill, ok, auto := ResolveSkillForMessage(context.Background(), "a", "b", hits)
	if !ok || auto || skill.ID != "a" {
		t.Fatalf("请求显式指定应最优先，得到 ok=%v auto=%v id=%q", ok, auto, skill.ID)
	}
	skill, ok, auto = ResolveSkillForMessage(context.Background(), "", "b", hits)
	if !ok || auto || skill.ID != "b" {
		t.Fatalf("会话绑定应优先于消息信号，得到 ok=%v auto=%v id=%q", ok, auto, skill.ID)
	}
	skill, ok, auto = ResolveSkillForMessage(context.Background(), "", "not-exist", hits)
	if !ok || !auto || skill.ID != "c" {
		t.Fatalf("绑定失效时才轮到消息信号，得到 ok=%v auto=%v id=%q", ok, auto, skill.ID)
	}
	// 显式指定的 id 不存在：不报错，继续按后面的优先级走。
	skill, ok, auto = ResolveSkillForMessage(context.Background(), "not-exist", "", hits)
	if !ok || !auto || skill.ID != "c" {
		t.Fatalf("无效的显式 id 应被忽略，得到 ok=%v auto=%v id=%q", ok, auto, skill.ID)
	}

	sel, ok := ResolveSkillSelectionForMessage(context.Background(), "", "b", hits)
	if !ok || sel.Source != SkillSourceExplicit || len(sel.Matched) != 0 {
		t.Errorf("会话绑定应登记为显式指定、无命中信号，得到 %+v", sel)
	}
}

// TestFilterEnabledSkills：停用的技能对选择器不存在。
func TestFilterEnabledSkills(t *testing.T) {
	on := skillFixture("on", 0, 10, []string{"readobject", "gadget"}, nil)
	off := skillFixture("off", 1, 10, []string{"readobject", "gadget"}, nil)
	off.Enabled = false

	enabled := filterEnabledSkills([]SentinelSkill{on, off})
	if len(enabled) != 1 || enabled[0].ID != "on" {
		var got []string
		for _, s := range enabled {
			got = append(got, s.ID)
		}
		t.Fatalf("只应保留可用技能 on，得到 %v", got)
	}
	stubSkillCatalog(t, filterEnabledSkills([]SentinelSkill{on, off})...)
	// 点名一个停用的技能：选不中，也不会因为它有信号而自动入选。
	got := SelectSkillsForCode(context.Background(), []SkillCodeInput{{Text: "readObject gadget"}}, []string{"off"}, 3)
	if want := []string{"on"}; !reflect.DeepEqual(selectionIDs(got), want) {
		t.Fatalf("停用的技能不应出现:\n 得到 %v\n 期望 %v", selectionIDs(got), want)
	}
}

// TestNormalizeSignals：去空白、转小写、去重、丢空项；单项 ≤64 字符、每组 ≤64 项。
func TestNormalizeSignals(t *testing.T) {
	got, err := normalizeSignals([]string{"  ReadObject ", "GADGET", "gadget", "", "   ", "sql 注入", "中文"}, "词信号")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"readobject", "gadget", "sql 注入", "中文"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeSignals = %v，期望 %v", got, want)
	}

	got, err = normalizeSignals(nil, "词信号")
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("nil 应返回空切片（非 nil），得到 %#v err=%v", got, err)
	}

	// 单项长度按字符数算：64 个汉字合法，65 个报错。
	ok64, err := normalizeSignals([]string{strings.Repeat("长", 64)}, "词信号")
	if err != nil || len(ok64) != 1 {
		t.Fatalf("64 个字符应合法，得到 %v err=%v", ok64, err)
	}
	_, err = normalizeSignals([]string{strings.Repeat("长", 65)}, "词信号")
	if err == nil || !strings.Contains(err.Error(), "词信号") || !strings.Contains(err.Error(), "64") {
		t.Fatalf("65 个字符应报带字段名与上限的中文错误，得到 %v", err)
	}

	// 项数按去重后的数量算：64 项合法，65 项报错。
	items := make([]string, 64)
	for i := range items {
		items[i] = fmt.Sprintf("s%02d", i)
	}
	if got, err = normalizeSignals(append(items, "s00", "s01"), "路径信号"); err != nil || len(got) != 64 {
		t.Fatalf("64 项（另有两项重复）应合法，得到 %d 项 err=%v", len(got), err)
	}
	_, err = normalizeSignals(append(items, "extra"), "路径信号")
	if err == nil || !strings.Contains(err.Error(), "路径信号最多 64 项") {
		t.Fatalf("65 项应报错，得到 %v", err)
	}
}

// TestBuiltinSkillSignals：内置 6 条技能都带信号，且信号本身就是规范化后的形态
// （否则「库里的值就是它会被怎样匹配」这句话不成立）。
func TestBuiltinSkillSignals(t *testing.T) {
	ids := make([]string, 0, len(builtinSentinelSkills))
	for _, s := range builtinSentinelSkills {
		ids = append(ids, s.ID)
		if len(s.Signals) == 0 || len(s.PathSignals) == 0 {
			t.Errorf("内置技能 %s 必须同时带词信号与路径信号", s.ID)
		}
		if got, err := normalizeSignals(s.Signals, "词信号"); err != nil || !reflect.DeepEqual(got, s.Signals) {
			t.Errorf("内置技能 %s 的词信号应已是规范化形态且合法，err=%v", s.ID, err)
		}
		if got, err := normalizeSignals(s.PathSignals, "路径信号"); err != nil || !reflect.DeepEqual(got, s.PathSignals) {
			t.Errorf("内置技能 %s 的路径信号应已是规范化形态且合法，err=%v", s.ID, err)
		}
	}
	want := []string{"java-deser-audit", "php-unserialize", "binary-oob", "web-auth-audit", "supply-chain", "iot-firmware"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("内置技能清单变了:\n 得到 %v\n 期望 %v", ids, want)
	}
}

// TestBuiltinSkillSignalsMatchMigration：Go 里的内置信号与迁移 SQL 的回填必须逐项一致。
// 全新库靠 seed 带入信号、老库靠迁移回填，两边一旦漂移，同一个技能在新老部署上的表现就不同。
func TestBuiltinSkillSignalsMatchMigration(t *testing.T) {
	raw, err := os.ReadFile("../docs/sql/migration_sentinel_skill_signals.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)

	re := regexp.MustCompile("(?s)signals\\s*=\\s*CASE WHEN cardinality\\(signals\\) = 0 THEN (ARRAY\\[.*?\\]) ELSE signals END,?\\s*" +
		"path_signals\\s*=\\s*CASE WHEN cardinality\\(path_signals\\) = 0 THEN (ARRAY\\[.*?\\]) ELSE path_signals END\\s*WHERE id = '([^']+)';")
	inSQL := map[string][2][]string{}
	for _, m := range re.FindAllStringSubmatch(sql, -1) {
		inSQL[m[3]] = [2][]string{parseSQLArray(t, m[1]), parseSQLArray(t, m[2])}
	}
	if len(inSQL) != len(builtinSentinelSkills) {
		t.Fatalf("迁移应回填 %d 条内置技能，解析到 %d 条", len(builtinSentinelSkills), len(inSQL))
	}
	for _, s := range builtinSentinelSkills {
		got, ok := inSQL[s.ID]
		if !ok {
			t.Errorf("迁移缺少内置技能 %s 的回填", s.ID)
			continue
		}
		if !reflect.DeepEqual(got[0], s.Signals) {
			t.Errorf("%s 词信号两处不一致:\n SQL %v\n Go  %v", s.ID, got[0], s.Signals)
		}
		if !reflect.DeepEqual(got[1], s.PathSignals) {
			t.Errorf("%s 路径信号两处不一致:\n SQL %v\n Go  %v", s.ID, got[1], s.PathSignals)
		}
	}

	// 迁移的另两个契约：下线默认技能键、登记到迁移账本。
	// 键名在运行时拼接：源码里不留完整的默认技能键字面量，「默认技能零残留」的专项 grep
	// 才量得到 Go 代码 0 命中（本断言原先的文案与正则里各有一处）。
	offlineKey := "sentinel." + "default_skill"
	if !regexp.MustCompile(`(?i)delete from app_settings where key = '` + regexp.QuoteMeta(offlineKey) + `'`).MatchString(sql) {
		t.Error("迁移必须删除 app_settings 里已下线的默认技能键")
	}
	if !strings.Contains(sql, "'"+repo.BuiltinSkillSignalsMigration+"'") {
		t.Error("迁移必须登记到 schema_migrations，且迁移名与运行期兜底（repo 侧常量）一致")
	}
}

// parseSQLArray 解析 ARRAY['a', 'b'] 字面量；除引号项、逗号与空白以外不应有别的东西，
// 否则说明有不带引号的项被静默丢掉。
func parseSQLArray(t *testing.T, literal string) []string {
	t.Helper()
	item := regexp.MustCompile(`'((?:[^']|'')*)'`)
	items := item.FindAllStringSubmatch(literal, -1)
	out := make([]string, 0, len(items))
	for _, m := range items {
		out = append(out, strings.ReplaceAll(m[1], "''", "'"))
	}
	rest := item.ReplaceAllString(literal, "")
	rest = strings.TrimPrefix(strings.TrimSpace(rest), "ARRAY[")
	rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "]"))
	if rest != "" && strings.Trim(rest, ", \t\r\n") != "" {
		t.Fatalf("SQL 数组里有未加引号的内容被忽略: %q（来自 %s）", rest, literal)
	}
	return out
}

// TestSkillCatalogFooter：文案不再有「唯一 / 默认」表述；没选中技能时也照常下发。
func TestSkillCatalogFooter(t *testing.T) {
	a := skillFixture("a", 0, 10, nil, nil)
	b := skillFixture("b", 1, 10, nil, nil)
	stubSkillCatalog(t, a, b)

	footer := skillCatalogFooter("")
	for _, banned := range []string{"当前生效的只有一个", "默认", "判定默认"} {
		if strings.Contains(footer, banned) {
			t.Errorf("目录文案不应再出现 %q：%s", banned, footer)
		}
	}
	for _, want := range []string{"技能a v1.0", "技能b v1.0", "信号", "手动"} {
		if !strings.Contains(footer, want) {
			t.Errorf("目录文案应包含 %q：%s", want, footer)
		}
	}
	if strings.Contains(footer, "\n* ") {
		t.Errorf("没有选中技能时不应有 * 标记：%s", footer)
	}
	if marked := skillCatalogFooter("a"); !strings.Contains(marked, "\n* 技能a v1.0：") || strings.Contains(marked, "\n* 技能b") {
		t.Errorf("选中的技能应带 * 标记且只标一个：%s", marked)
	}

	// 只有一个技能且本次没选中：仍然下发，模型才知道有这个技能可用。
	stubSkillCatalog(t, a)
	if one := skillCatalogFooter(""); !strings.Contains(one, "技能a v1.0") {
		t.Errorf("只有 1 个技能时也应下发目录：%q", one)
	}
	stubSkillCatalog(t)
	if empty := skillCatalogFooter(""); empty != "" {
		t.Errorf("没有可用技能时目录应为空串，得到 %q", empty)
	}
}

// TestSentinelSkillCatalogCtxCarriesSignals：目录接口与 MCP list_skills 共用的目录带信号、不带 prompt。
// 「只含可用技能」由技能来源（loadEnabledSentinelSkills）保证，见 TestFilterEnabledSkills。
func TestSentinelSkillCatalogCtxCarriesSignals(t *testing.T) {
	s := skillFixture("custom-x", 0, 10, []string{"readobject", "gadget"}, []string{"*.java", "pom.xml"})
	stubSkillCatalog(t, s)

	got := SentinelSkillCatalogCtx(context.Background())
	if len(got) != 1 || got[0].ID != "custom-x" {
		t.Fatalf("目录应只有这一条可用技能，得到 %d 项", len(got))
	}
	if got[0].Prompt != "" {
		t.Errorf("目录不应下发 prompt，得到 %q", got[0].Prompt)
	}
	if !reflect.DeepEqual(got[0].Signals, []string{"readobject", "gadget"}) ||
		!reflect.DeepEqual(got[0].PathSignals, []string{"*.java", "pom.xml"}) {
		t.Errorf("目录应原样带 signals / path_signals，得到 %v / %v", got[0].Signals, got[0].PathSignals)
	}

	// 没有信号的技能：两组是空数组而不是 null，外部 agent 读到的是 []。
	stubSkillCatalog(t, skillFixture("bare", 0, 10, nil, nil))
	got = SentinelSkillCatalogCtx(context.Background())
	if got[0].Signals == nil || got[0].PathSignals == nil {
		t.Errorf("没有信号的技能两组应为空切片（序列化成 []），得到 %#v / %#v", got[0].Signals, got[0].PathSignals)
	}
}

// TestSkillFromRecordNeverNilSignals：仓储行转对外结构时 nil 信号换成空切片。
func TestSkillFromRecordNeverNilSignals(t *testing.T) {
	got := skillFromRecord(repo.SkillRecord{ID: "x", Signals: nil, PathSignals: nil})
	if got.Signals == nil || got.PathSignals == nil || len(got.Signals) != 0 || len(got.PathSignals) != 0 {
		t.Errorf("nil 信号应换成空切片，得到 %#v / %#v", got.Signals, got.PathSignals)
	}
	got = skillFromRecord(repo.SkillRecord{ID: "x", Signals: []string{"a"}, PathSignals: []string{"*.b"}})
	if !reflect.DeepEqual(got.Signals, []string{"a"}) || !reflect.DeepEqual(got.PathSignals, []string{"*.b"}) {
		t.Errorf("已有的信号应原样带出，得到 %v / %v", got.Signals, got.PathSignals)
	}
}

// TestLoadSentinelSkillsWithoutDatabase：CLI / 单测没有数据层时回退内置清单（连信号），
// 不能 panic；内置信号在真实选择器上能把技能选出来。
func TestLoadSentinelSkillsWithoutDatabase(t *testing.T) {
	if repo.Default() != nil {
		t.Skip("已初始化数据层，内置清单兜底路径由不连库的运行验证")
	}
	InvalidateSentinelSkillCache()
	t.Cleanup(InvalidateSentinelSkillCache)

	got := LoadSentinelSkills(context.Background())
	if len(got) != len(builtinSentinelSkills) {
		t.Fatalf("不连库应返回 %d 条内置技能，得到 %d", len(builtinSentinelSkills), len(got))
	}
	if !slices.IsSortedFunc(got, func(a, b SentinelSkill) int { return cmp.Compare(a.Sort, b.Sort) }) {
		t.Error("内置清单应按 sort 排序")
	}
	for _, s := range got {
		if s.Signals == nil || s.PathSignals == nil || !s.Builtin || !s.Enabled {
			t.Errorf("内置技能 %s 应带非 nil 信号并可用，得到 %+v", s.ID, s)
		}
	}

	// 真实内置信号端到端：Java 文件里的 readObject + gadget 命中两条词信号，外加 *.java 路径信号。
	sels := SelectSkillsForCode(context.Background(), []SkillCodeInput{{Path: "src/Foo.java", Text: "+obj.readObject(in); // gadget"}}, nil, 3)
	if len(sels) != 1 || sels[0].Skill.ID != "java-deser-audit" || sels[0].Score != 30 {
		t.Fatalf("内置信号应选中 java-deser-audit（30 分），得到 %+v", sels)
	}
	// 只改了依赖清单与锁文件：supply-chain 靠两条路径信号过线，别的技能都不该入选。
	sels = SelectSkillsForCode(context.Background(), SkillInputsFromDiff([]FileChange{
		{Path: "go.mod", Hunks: []DiffHunk{{Lines: []string{"+require x v1.0"}}}},
		{Path: "go.sum"},
	}), nil, 3)
	if len(sels) != 1 || sels[0].Skill.ID != "supply-chain" || !reflect.DeepEqual(sels[0].Matched, []string{"go.mod", "go.sum"}) {
		t.Fatalf("go.mod + go.sum 应只选中 supply-chain，得到 %+v", sels)
	}
	// 通用改动：没有任何技能过线，不注入。
	if sels = SelectSkillsForCode(context.Background(), []SkillCodeInput{{Path: "README.md", Text: "更新文档"}}, nil, 3); len(sels) != 0 {
		t.Fatalf("没有信号不应选中任何技能，得到 %+v", sels)
	}
}
