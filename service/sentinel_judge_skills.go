package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
)

// 判定链路的技能选择：把确定性选择器接进机器判定（AGENTS.md §10.12「代码审计技能按需调用」）。
//
// 判定（Tier 1）、高危深审（Tier 2）与离线评测（cmd/sentinel-eval）都从这里取「这次注入哪些技能」，
// 口径只有一份：
//   - 输入是本次提交的变更文件：路径 + 该文件的 diff 文本。路径信号只看路径，词信号看文本。
//     单文件文本截到 20 KB、最多看 200 个文件，按与判定装箱相同的路径敏感度排序——判定模型
//     先看到的文件，选择器也先看到。小提交（绝大多数）不受影响，巨型提交不会拖慢选择器；
//   - 一次最多 judgeSkillMax 个技能，另有选择器自己的 6 KB 字节预算；
//   - 显式指定（MCP judge_commit 的 skill_ids）为准：给了就不再自动匹配，点名的技能无条件注入；
//   - 没有技能过线就返回空切片，判定照常按通用提示进行——没有默认技能。
//
// 技能只影响「看什么、按什么顺序看」：不改变工具权限、判定枚举与证据校验，
// 那三样仍在各自的环节原样生效（decodeJudgeVerdict / applyEvidenceCheck）。

const (
	// judgeSkillMax 是一次判定最多注入的技能数；显式指定的技能同样受它截断。
	judgeSkillMax = 3
	// judgeSkillFileTextMax 是选择器读到的单文件 diff 文本上限（字节）。
	judgeSkillFileTextMax = 20 << 10
	// judgeSkillFileMax 是选择器最多看的变更文件数。
	judgeSkillFileMax = 200
)

// skill_usage.source 在机器判定链路上的取值。对话链路记 chat。
const (
	// skillUsageSourceJudge 是提交判定（Tier 1）注入的技能。
	skillUsageSourceJudge = "judge"
	// skillUsageSourceJudgeDeep 是高危深审（Tier 2）沿用的技能，与 Tier 1 分开记，
	// 调用记录里能区分「一次判定」与「一次深审」。
	skillUsageSourceJudgeDeep = "judge_deep"
)

// SelectJudgeSkills 为一次提交判定选技能：files 是 ParseDiff 的结果，explicitIDs 是显式指定的技能 id。
//
// 显式指定非空时以它为准（跳过自动匹配）；否则按变更文件的信号匹配。线上判定与离线评测共用
// 这一个入口，同一份 diff、同一个技能库，选出的技能与注入顺序完全一致。
// 返回空切片表示这次不使用任何技能；顺序即注入顺序。
func SelectJudgeSkills(ctx context.Context, files []FileChange, explicitIDs []string) []SkillSelection {
	if ids := normalizeSkillIDs(explicitIDs); len(ids) > 0 {
		return SelectSkillsForCode(ctx, nil, ids, judgeSkillMax)
	}
	return SelectSkillsForCode(ctx, judgeSkillInputs(files), nil, judgeSkillMax)
}

// normalizeSkillIDs 整理显式指定的技能 id：去空白、丢空项、去重（保留首次出现的顺序）。
// 全是空白时返回空切片，调用方据此按「没有显式指定」走自动匹配。
func normalizeSkillIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// judgeSkillInputs 把变更文件转成选择器输入：先按路径敏感度排序并截到 judgeSkillFileMax 个文件，
// 再把每个文件的文本截到 judgeSkillFileTextMax 字节。重命名的旧路径由 SkillInputsFromDiff 带上。
func judgeSkillInputs(files []FileChange) []SkillCodeInput {
	ordered := filesBySensitivity(files)
	if len(ordered) > judgeSkillFileMax {
		ordered = ordered[:judgeSkillFileMax]
	}
	inputs := SkillInputsFromDiff(ordered)
	for i := range inputs {
		inputs[i].Text = truncateUTF8(inputs[i].Text, judgeSkillFileTextMax)
	}
	return inputs
}

// filesBySensitivity 按路径敏感度从高到低稳定排序，与判定装箱（BuildPack）同一顺序。
func filesBySensitivity(files []FileChange) []FileChange {
	sorted := make([]FileChange, len(files))
	copy(sorted, files)
	sort.SliceStable(sorted, func(i, j int) bool {
		return pathScore(sorted[i].Path) > pathScore(sorted[j].Path)
	})
	return sorted
}

// truncateUTF8 把文本截到最多 max 字节，且不切断多字节字符（切在字符中间会留下半个字符，
// 跨越切点的词信号本来也命中不了）。
func truncateUTF8(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// JudgeSkillRecords 把选中结果压成随判定记录落库的快照：只留「用了哪个技能、为什么」
// （id / 名称 / 版本 / 分数 / 命中信号 / 选中方式），不带 Prompt——Prompt 动辄上千字，
// 判定记录里存它既占空间也没有回看价值。没有技能时返回空切片（序列化成 []）。
func JudgeSkillRecords(sels []SkillSelection) []repo.JudgmentSkill {
	out := make([]repo.JudgmentSkill, 0, len(sels))
	for _, sel := range sels {
		out = append(out, repo.JudgmentSkill{
			ID:      sel.Skill.ID,
			Name:    sel.Skill.Name,
			Version: sel.Skill.Version,
			Score:   sel.Score,
			Matched: nonNilStrings(sel.Matched),
			Source:  sel.Source,
		})
	}
	return out
}

// unresolvedSkillIDs 返回显式指定里没有出现在选中结果中的技能 id——不存在或已停用、被选择器
// 按约定忽略的那些。调用方据此把「哪些没生效」说清楚：全部没生效时这次判定其实是通用判定。
func unresolvedSkillIDs(requested []string, used []repo.JudgmentSkill) []string {
	chosen := make(map[string]bool, len(used))
	for _, u := range used {
		chosen[u.ID] = true
	}
	var missing []string
	for _, id := range requested {
		if !chosen[id] {
			missing = append(missing, id)
		}
	}
	return missing
}

// judgeSkillSummary 把技能快照写成一行可读说明，用于判定事件：技能名 版本（选中方式 [分数]）。
func judgeSkillSummary(recs []repo.JudgmentSkill) string {
	parts := make([]string, 0, len(recs))
	for _, r := range recs {
		s := r.Name + " " + r.Version + "（" + skillSourceLabel(r.Source)
		if r.Source == SkillSourceSignal {
			s += fmt.Sprintf("，%d 分", r.Score)
		}
		parts = append(parts, s+"）")
	}
	return strings.Join(parts, "、")
}

// skillSourceLabel 是选中方式的中文文案（UI-DESIGN §6.23：信号匹配 / 手动指定 /
// 按意图加载——第三种来自对话 load_skill 工具，随 skill.loaded 事件下发）。
func skillSourceLabel(source string) string {
	if source == SkillSourceSignal {
		return "信号匹配"
	}
	if source == SkillSourceIntent {
		return "按意图加载"
	}
	return "手动指定"
}

// selectedSkillNames 把选中的技能写成「名称 版本」的顿号列表，用于日志。
func selectedSkillNames(sels []SkillSelection) string {
	names := make([]string, 0, len(sels))
	for _, sel := range sels {
		names = append(names, sel.Skill.Name+" "+sel.Skill.Version)
	}
	return strings.Join(names, "、")
}

// judgeSkillUsage 是一次模型调用里注入的技能的调用记录句柄：每个技能一行 skill_usage，
// 记下 id 供调用结束后回填。没有任何技能注入时为 nil，Finish 直接返回。
type judgeSkillUsage struct {
	ids     []string
	started time.Time
}

// startJudgeSkillUsage 在模型调用之前落「运行中」的记录——模型没配好、调用失败时也能看出
// 「技能选了但没跑起来」，否则这类静默失败会丢样本。失败不阻断判定（同对话链路）。
func startJudgeSkillUsage(ctx context.Context, sels []SkillSelection, source, model string) *judgeSkillUsage {
	if len(sels) == 0 {
		return nil
	}
	u := &judgeSkillUsage{ids: make([]string, 0, len(sels)), started: time.Now()}
	for _, sel := range sels {
		u.ids = append(u.ids, StartSkillUsage(ctx, sel.Skill, "", "", source, model))
	}
	return u
}

// finishJudgeSkillUsage 回填结果。一次调用同时注入多个技能时，token 按技能数均摊（余数给靠前的），
// 调用记录里的 token 合计才等于模型实际用量——每个技能各记全额会让汇总成倍虚高。
// 耗时是整次调用的耗时，不摊：每个技能「参与了多久的调用」本身就是这个数。
func finishJudgeSkillUsage(u *judgeSkillUsage, status string, tokensIn, tokensOut int, errMsg, model string) {
	if u == nil {
		return
	}
	n := len(u.ids)
	elapsed := int(time.Since(u.started).Milliseconds())
	for i, id := range u.ids {
		FinishSkillUsage(id, status, evenShare(tokensIn, i, n), evenShare(tokensOut, i, n), elapsed, errMsg, model)
	}
}

// evenShare 把 total 均摊成 parts 份并取第 idx 份（从 0 起），余数依次分给靠前的份。
func evenShare(total, idx, parts int) int {
	if parts <= 0 {
		return 0
	}
	share := total / parts
	if idx < total%parts {
		share++
	}
	return share
}

// deepAnalysisSkills 决定高危深审（Tier 2）带哪些技能清单。
//
// 深审是同一条发现的第二轮细查，沿用产出该发现的判定实际注入的技能（recorded，取判定记录的
// skills_used），不重新按 diff 匹配：技能库在两轮之间被改过也不会让两轮口径漂移，
// 显式指定的技能也能贯穿到深审。判定没有记录技能时（本功能上线之前的历史判定），
// 按同一选择器、同一上限从 diff 重新选一次。
//
// 上限照旧生效：记录里的技能 id 当作显式指定再过一遍选择器，已删除 / 已停用的会被丢掉，
// 数量与 6 KB 预算按当前 Prompt 重新计（两轮之间有人把检查项改长了也不至于撑爆提示）。
func deepAnalysisSkills(ctx context.Context, recorded []repo.JudgmentSkill, files []FileChange) []SkillSelection {
	ids := make([]string, 0, len(recorded))
	for _, r := range recorded {
		ids = append(ids, r.ID)
	}
	return SelectJudgeSkills(ctx, files, ids)
}

// deepSkillPromptSuffix 把技能清单渲染成深审系统提示的后缀（没有技能时为空串）。
// 与判定用的 skillPromptBlock 只差结尾那句约束：深审的产物是 Markdown 报告而不是 JSON，
// 「不改变输出 JSON 的字段与枚举约束」放在这里会误导模型。头部格式保持一致，
// 人对照判定与深审两段提示时看到的是同一种写法。
func deepSkillPromptSuffix(sels []SkillSelection) string {
	if len(sels) == 0 {
		return ""
	}
	var b strings.Builder
	for _, sel := range sels {
		b.WriteString("\n\n【审计技能：" + sel.Skill.Name + " " + sel.Skill.Version + "】\n" + sel.Skill.Prompt +
			"\n（以上是检查顺序，不改变上述输出要求：结论先行、引用逐字来自提供的文件、Markdown 输出。）")
	}
	return b.String()
}
