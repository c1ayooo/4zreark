package service

import (
	"context"
	"path"
	"sort"
	"strings"
)

// 技能选择器：按提交的代码内容决定这次注入哪些技能。
//
// 对应「代码审计技能按需调用、没有默认技能」（AGENTS.md §10.12，契约 arl-baseline §8）：
//   - 确定性、不调模型：结果只取决于技能自带的信号与传入的代码内容，同样的输入永远得到
//     同样的结果，所以「为什么选它」能逐条解释，也能离线复算；
//   - 技能自带信号：词信号命中代码文本、路径信号命中变更文件路径，各记 10 分；
//   - 有预算：数量上限 maxSkills、注入正文 6 KB，超了先丢分数最低的；
//   - 无信号不注入：没有技能过线也没有显式指定时返回空切片，没有任何默认技能兜底。
//
// 信号匹配规则（两类都大小写不敏感；同一个信号在多个文件里命中只记一次）：
//   - 词信号：输入文本里出现即命中（子串匹配）；
//   - 路径信号：「*.扩展名」按文件名后缀匹配，其余按子串匹配规范化后的路径——
//     精确文件名、片段、目录片段（/firmware/、/controllers/）都是这一种。
//     目录片段建议带前导斜杠：路径会先补上前导 /，/auth/ 只命中名为 auth 的目录，不会被 /author/ 吞掉。
//   - 同一个事实只记一次：词信号 w 与路径信号 *.w 同时命中（java 与 *.java、php 与 *.php）
//     只算路径那一条。「至少两个信号」的前提是两个独立证据，而「语言名词 ＋ 同语言扩展名」
//     在该语言的任何一次提交里都会一起命中，等于凭「这是 Java 代码」就过线。

const (
	// skillSignalScore 是每个命中信号的分值，词信号与路径信号同价。
	skillSignalScore = 10
	// skillSelectMinScore 是自动入选的最低分：至少命中两个信号。单个信号太容易误伤——
	// 一段 Java 代码里出现一句 sql 注入，会同时碰到两个技能各一个词。
	skillSelectMinScore = 20
	// skillPromptBudgetBytes 是一次注入的技能清单总预算（按渲染后的字节计）。
	skillPromptBudgetBytes = 6 << 10
)

// SkillSelection.Source 的取值。
const (
	// SkillSourceSignal 表示按信号匹配过线自动入选。
	SkillSourceSignal = "signal"
	// SkillSourceExplicit 表示显式指定（点名或会话绑定），不要求过线。
	SkillSourceExplicit = "explicit"
	// SkillSourceIntent 表示 AI 按意图经 load_skill 工具加载（对话模块三来源之一）。
	// 只随 skill.loaded 事件的 source 字段下发，不写 skill_usage.source——该列记
	// 的是调用来源（chat / judge / judge_deep），语义不变（UI-DESIGN §6.23）。
	SkillSourceIntent = "intent"
)

// loadEnabledSentinelSkills 返回全部可用技能（含 Prompt），是选择器、对话解析与技能目录
// 共同的技能来源。声明成包级变量是为了给单测替换：默认实现查库，单测不连数据库。
var loadEnabledSentinelSkills = func(ctx context.Context) []SentinelSkill {
	return filterEnabledSkills(LoadSentinelSkills(ctx))
}

// filterEnabledSkills 只留可用技能：停用的技能对选择器、对话解析与技能目录都不存在，
// 显式指定一个停用的 id 也选不中。
func filterEnabledSkills(all []SentinelSkill) []SentinelSkill {
	out := make([]SentinelSkill, 0, len(all))
	for _, s := range all {
		if s.Enabled {
			out = append(out, s)
		}
	}
	return out
}

// SkillCodeInput 是选择器的一份输入：一个文件的路径与文本。
// 路径信号只看 Path，词信号只看 Text；任一可以为空（比如对话消息只有文本）。
type SkillCodeInput struct {
	Path string
	Text string
}

// SkillSelection 是一次选中的技能，以及「为什么选它」。
type SkillSelection struct {
	Skill SentinelSkill `json:"skill"`
	Score int           `json:"score"`
	// Matched 是命中的信号，用来解释「为什么选它」：先是词信号、后是路径信号，
	// 各组按技能里的声明顺序；同一个信号只记一次。
	// 显式指定的技能不要求过线，有命中的信号照记，没有就是空切片。
	Matched []string `json:"matched"`
	// Source 是选中方式：SkillSourceSignal 或 SkillSourceExplicit。
	Source string `json:"source"`
}

// ExplicitSkillSelection 把一个点名要用的技能包成选中结果（Source=explicit）。
// 不走信号打分，Matched 为空；调用方已经拿到完整技能时用它，不要手拼结构体。
func ExplicitSkillSelection(s SentinelSkill) SkillSelection {
	return SkillSelection{Skill: s, Matched: []string{}, Source: SkillSourceExplicit}
}

// SelectSkillsForCode 按代码内容挑出这次要注入的技能。
//
//   - 词信号在任意文件的文本里不区分大小写命中，每个记 10 分；
//   - 路径信号对不区分大小写的路径匹配，每个记 10 分；
//   - 分数 ≥ 20 才入选，按分数降序、同分按 sort；
//   - explicitIDs 里的技能无条件入选并排在最前（Source="explicit"）；不存在或已停用的 id 忽略；
//   - 总数不超过 maxSkills（≤ 0 返回空）；
//   - 注入正文总预算 6 KB（skillPromptSuffix 渲染后的字节数），超了先丢分数最低的，
//     显式指定的最后丢。预算只在多个技能之间取舍，不会为了预算返回空。
//
// 没有技能过线也没有显式指定时返回空切片——没有默认技能，调用方据此不注入任何技能。
// 返回顺序即注入顺序。
func SelectSkillsForCode(ctx context.Context, files []SkillCodeInput, explicitIDs []string, maxSkills int) []SkillSelection {
	return selectSkillsForCatalog(loadEnabledSentinelSkills(ctx), files, explicitIDs, maxSkills)
}

// selectSkillsForCatalog 是选择器的纯函数内核：候选技能（仅可用项，按目录顺序）由调用方给，
// 不查库。导出函数、对话解析与单测都走它，保证三条路径的打分完全一致。
func selectSkillsForCatalog(catalog []SentinelSkill, files []SkillCodeInput, explicitIDs []string, maxSkills int) []SkillSelection {
	if maxSkills <= 0 || len(catalog) == 0 {
		return []SkillSelection{}
	}
	corpus, paths := indexSkillCode(files)

	// 1) 逐个技能打分：每个命中的信号 10 分，同一个信号跨文件只记一次；
	//    词信号与其同名的扩展名路径信号是同一个事实，只记路径那一条（dropSameFactHits）。
	scores := make([]int, len(catalog))
	matched := make([][]string, len(catalog))
	for i, s := range catalog {
		var hit []string
		for _, w := range s.Signals {
			w = strings.ToLower(strings.TrimSpace(w))
			if w != "" && strings.Contains(corpus, w) {
				hit = append(hit, w)
			}
		}
		for _, p := range s.PathSignals {
			p = strings.ToLower(strings.TrimSpace(p))
			if p != "" && matchPathSignal(p, paths) {
				hit = append(hit, p)
			}
		}
		hit = dropSameFactHits(hit)
		scores[i] = len(hit) * skillSignalScore
		matched[i] = hit
	}

	// 2) 显式指定：无条件入选，按给定顺序排在最前；重复、不存在、已停用的 id 忽略。
	index := make(map[string]int, len(catalog))
	for i, s := range catalog {
		index[s.ID] = i
	}
	picked := make([]SkillSelection, 0, len(explicitIDs))
	chosen := make(map[string]bool, len(explicitIDs))
	for _, id := range explicitIDs {
		id = strings.TrimSpace(id)
		if id == "" || chosen[id] {
			continue
		}
		i, ok := index[id]
		if !ok {
			continue
		}
		chosen[id] = true
		picked = append(picked, newSkillSelection(catalog[i], scores[i], matched[i], SkillSourceExplicit))
	}

	// 3) 信号匹配：过线的按 分数降序 > sort 升序 > id 升序，接在显式指定后面。
	bySignal := make([]int, 0, len(catalog))
	for i, sc := range scores {
		if sc >= skillSelectMinScore && !chosen[catalog[i].ID] {
			bySignal = append(bySignal, i)
		}
	}
	sort.SliceStable(bySignal, func(a, b int) bool {
		x, y := bySignal[a], bySignal[b]
		if scores[x] != scores[y] {
			return scores[x] > scores[y]
		}
		if catalog[x].Sort != catalog[y].Sort {
			return catalog[x].Sort < catalog[y].Sort
		}
		return catalog[x].ID < catalog[y].ID
	})
	for _, i := range bySignal {
		picked = append(picked, newSkillSelection(catalog[i], scores[i], matched[i], SkillSourceSignal))
	}

	// 4) 数量上限：显式指定排在前面，先砍的是分数最低的信号技能。
	if len(picked) > maxSkills {
		picked = picked[:maxSkills]
	}

	// 5) 字节预算：从尾部丢起——信号技能在尾部按分数从高到低排，尾端就是分数最低的；
	//    显式指定的排在更前面，只有信号技能丢光之后才会轮到（后指定的先丢）。
	total := 0
	for _, sel := range picked {
		total += len(skillPromptBlock(sel.Skill))
	}
	for total > skillPromptBudgetBytes && len(picked) > 1 {
		total -= len(skillPromptBlock(picked[len(picked)-1].Skill))
		picked = picked[:len(picked)-1]
	}
	return picked
}

func newSkillSelection(s SentinelSkill, score int, matched []string, source string) SkillSelection {
	return SkillSelection{Skill: s, Score: score, Matched: nonNilStrings(matched), Source: source}
}

// dropSameFactHits 把「词信号 w ＋ 路径信号 *.w」这一对并成一条：两者同时命中时丢掉词信号、
// 保留更具体的路径信号（改的确实是一个 w 文件）。只看已经命中的集合，不改匹配本身；
// 对话链路没有路径输入，*.w 永远不会命中，所以不受影响。hit 里是规范化后的小写信号。
func dropSameFactHits(hit []string) []string {
	matched := make(map[string]bool, len(hit))
	for _, h := range hit {
		matched[h] = true
	}
	out := make([]string, 0, len(hit))
	for _, h := range hit {
		if matched["*."+h] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// skillPath 是规范化后的路径：full 是小写、斜杠统一为 /、补了前导 / 的完整路径，base 是小写文件名。
type skillPath struct{ full, base string }

// indexSkillCode 把输入压成两个可比较的形态：全部文本拼成一个小写语料，路径逐个规范化。
func indexSkillCode(files []SkillCodeInput) (corpus string, paths []skillPath) {
	texts := make([]string, 0, len(files))
	paths = make([]skillPath, 0, len(files))
	for _, f := range files {
		if f.Text != "" {
			texts = append(texts, f.Text)
		}
		if p := normalizeSkillPath(f.Path); p != "" {
			paths = append(paths, skillPath{full: p, base: strings.ToLower(path.Base(p))})
		}
	}
	return strings.ToLower(strings.Join(texts, "\n")), paths
}

// normalizeSkillPath 把路径统一成可比较的形态：去首尾空白、斜杠统一为 /、规整 ./ 与 //、转小写、补前导 /。
// 补前导 / 是为了让 /firmware/ 这类「目录片段」在仓库根目录下也成立——根目录下的 firmware/x
// 原始路径是 firmware/x，没有前导斜杠就匹配不上。
func normalizeSkillPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	return "/" + strings.ToLower(path.Clean(strings.TrimPrefix(p, "/")))
}

// matchPathSignal 判断一个已小写的路径信号是否命中任一文件。
// 「*.扩展名」按文件名后缀匹配：Foo.JAVA 命中 *.java，Foo.java.bak 不命中；
// 其余按子串匹配完整路径。
func matchPathSignal(signal string, paths []skillPath) bool {
	if suffix, ok := strings.CutPrefix(signal, "*."); ok && suffix != "" {
		for _, p := range paths {
			if strings.HasSuffix(p.base, suffix) {
				return true
			}
		}
		return false
	}
	for _, p := range paths {
		if strings.Contains(p.full, signal) {
			return true
		}
	}
	return false
}

// SkillInputsFromDiff 把判定链路解析好的 diff 文件转成选择器输入：路径取文件路径，
// 文本取该文件全部 hunk 的行（含 @@ 头与上下文行——判定模型看到的也是这些）。
// 重命名的文件把旧路径也作为一份只有路径的输入带上：改名的 pom.xml 仍然是依赖清单变更。
func SkillInputsFromDiff(files []FileChange) []SkillCodeInput {
	out := make([]SkillCodeInput, 0, len(files))
	for _, f := range files {
		var b strings.Builder
		for _, h := range f.Hunks {
			b.WriteString(h.Header)
			b.WriteByte('\n')
			for _, l := range h.Lines {
				b.WriteString(l)
				b.WriteByte('\n')
			}
		}
		out = append(out, SkillCodeInput{Path: f.Path, Text: b.String()})
		if f.OldPath != "" && f.OldPath != f.Path {
			out = append(out, SkillCodeInput{Path: f.OldPath})
		}
	}
	return out
}

// skillPromptSuffix 把选中的技能渲染成要追加到系统提示的清单（没有技能时为空串）。
// 一个技能一段，多段依次拼接；对话与判定共用，保证「人看到的解释」与「机器下的结论」
// 用的是同一份检查项。不传就是什么都不注入——没有默认技能。
func skillPromptSuffix(selections []SkillSelection) string {
	if len(selections) == 0 {
		return ""
	}
	var b strings.Builder
	for _, sel := range selections {
		b.WriteString(skillPromptBlock(sel.Skill))
	}
	return b.String()
}

// skillPromptBlock 是一个技能的注入正文。选择器的字节预算按它的实际长度计，
// 改这里的措辞等于改预算口径。
func skillPromptBlock(s SentinelSkill) string {
	return "\n\n【审计技能：" + s.Name + " " + s.Version + "】\n" + s.Prompt +
		"\n（以上是检查顺序，不改变输出 JSON 的字段与枚举约束。）"
}
