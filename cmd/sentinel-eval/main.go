// sentinel-eval 是 M1 的根假设验证入口：AI 能不能读懂 diff。
//
// 用法：
//
//	go run ./cmd/sentinel-eval -samples ./samples/sentinel -limit 100 -out report.json
//	go run ./cmd/sentinel-eval -samples ./samples/sentinel -skill java-deser-audit -skill supply-chain
//	go run ./cmd/sentinel-eval -samples ./samples/sentinel -auto-skills
//
// 样本目录约定（每个样本 = 一个 patch + 可选标签）：
//
//	0001-cve-2024-xxxx.patch      unified diff（git show --patch=1 -U3 的输出即可）
//	0001-cve-2024-xxxx.json       可选标签：{"is_security_fix":true,"vuln_class":"OOB_WRITE"}
//
// 技能按需注入、没有默认技能，三种用法：
//   - 不带技能参数：每个样本都按通用判定跑；
//   - -skill 点名（可重复）：每个样本都注入点名的技能，以点名为准；
//   - -auto-skills：按每个样本的 diff 自动匹配技能，走线上判定同一个选择器、同一套上限
//     （service.SelectJudgeSkills），用来离线复现「线上会给这个提交注入什么」。
//
// 报告的 skills 字段记录点名的技能 id，auto_skills 标记是否自动匹配，每个样本的 skills 是
// 该样本实际注入的技能快照（id / 分数 / 命中信号 / 选中方式；空 = 通用判定）。
// 未配置 ZRE_LLM_API_KEY 时自动使用桩模型：链路照跑，报告里明确标注「未接模型」。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// sampleLabel 是样本的人工标注。
type sampleLabel struct {
	IsSecurityFix bool   `json:"is_security_fix"`
	VulnClass     string `json:"vuln_class"`
	Note          string `json:"note"`
}

// stringList 是可重复的字符串 flag：-skill a -skill b。
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type sample struct {
	Name     string
	Patch    string
	Label    *sampleLabel
	ClassHit bool
}

// sampleResult 是单样本的评测结果。
type sampleResult struct {
	Name         string  `json:"name"`
	Predicted    bool    `json:"predicted"`
	Labeled      bool    `json:"labeled"`
	LabeledFix   bool    `json:"labeled_fix"`
	VulnClass    string  `json:"vuln_class"`
	ClassMatch   bool    `json:"class_match"`
	Confidence   float64 `json:"confidence"`
	PromptTokens int     `json:"prompt_tokens"`
	Attempts     int     `json:"attempts"`
	Partial      bool    `json:"partial"`
	Skipped      bool    `json:"skipped"`
	SkipReason   string  `json:"skip_reason,omitempty"`
	// Skills 是该样本实际注入的技能快照（与线上判定记录的 skills_used 同一结构）；空 = 通用判定。
	Skills []repo.JudgmentSkill `json:"skills"`
}

// evalReport 是整份评测报告。
type evalReport struct {
	Model string `json:"model"`
	Stub  bool   `json:"stub"`
	Note  string `json:"note,omitempty"`
	// Skills 是本次点名注入的技能 id（-skill，对每个样本生效）；没有默认技能，空即未点名。
	Skills []string `json:"skills"`
	// AutoSkills 为 true 表示未点名的样本按 diff 自动匹配技能（-auto-skills，与线上判定同一选择器）。
	AutoSkills        bool           `json:"auto_skills"`
	SkillSampled      int            `json:"skill_sampled"` // 自动匹配或点名后，实际注入了技能的样本数
	Samples           int            `json:"samples"`
	Skipped           int            `json:"skipped"`
	Judged            int            `json:"judged"`
	Labeled           int            `json:"labeled"`
	LabeledFixes      int            `json:"labeled_fixes"`
	PredictedFixes    int            `json:"predicted_fixes"`
	TruePositive      int            `json:"true_positive"`
	FalsePositive     int            `json:"false_positive"`
	FalseNegative     int            `json:"false_negative"`
	Recall            float64        `json:"recall"`
	Precision         float64        `json:"precision"`
	FalsePositiveRate float64        `json:"false_positive_rate"`
	ClassAccuracy     float64        `json:"class_accuracy"`
	AvgPromptTokens   float64        `json:"avg_prompt_tokens"`
	PartialCount      int            `json:"partial_count"`
	Results           []sampleResult `json:"results"`
}

func main() {
	var (
		dir        = flag.String("samples", "", "样本目录（*.patch + 可选同名 *.json 标签）")
		outPath    = flag.String("out", "", "报告输出路径（默认只打印摘要）")
		limit      = flag.Int("limit", 0, "最多评测多少个样本（0 表示全部）")
		configPath = flag.String("config", "config/config.yaml", "配置文件路径，缺失时用内置默认值")
		autoSkills = flag.Bool("auto-skills", false, "按每个样本的 diff 自动匹配审计技能（与线上判定同一选择器、同一上限）；与 -skill 同时给出时以 -skill 为准")
		skills     stringList
	)
	flag.Var(&skills, "skill", "点名注入的审计技能 id，可重复（如 -skill java-deser-audit -skill supply-chain）；不指定则不注入任何技能")
	flag.Parse()

	if strings.TrimSpace(*dir) == "" {
		fmt.Fprintln(os.Stderr, "必须指定 -samples 目录")
		os.Exit(2)
	}

	selections, err := resolveSkills(skills)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	cfg := loadConfig(*configPath)
	// 评测器构造内部按 pipeline 用途解析活配置（全局 → pipeline 覆盖层），是唯一的
	// 解析点；这里传原始配置，不在外层预解析全局（那会让读者误以为 CLI 只认全局）。
	evaluator, err := service.NewSentinelEvaluator(cfg.Sentinel, cfg.LLM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "初始化判定器失败: %v\n", err)
		os.Exit(2)
	}
	// 离线评测按 sentinel_eval 记账（线上判定是 sentinel_judge，评测器默认不记）。
	// 评测 CLI 通常不连库：repo 未初始化时静默跳过，只影响台账不影响评测。
	evaluator.SetUsageRecorder(func(ctx context.Context, model string, promptTokens, completionTokens int) {
		service.RecordSentinelEvalUsage(ctx, model, cfg.LLM, promptTokens, completionTokens)
	})

	samples, err := loadSamples(*dir, *limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载样本失败: %v\n", err)
		os.Exit(2)
	}
	if len(samples) == 0 {
		fmt.Fprintln(os.Stderr, "样本目录里没有 *.patch / *.diff 文件")
		os.Exit(2)
	}

	report := runEval(context.Background(), evaluator, samples, selections, *autoSkills)
	if *outPath != "" {
		if err := writeReport(*outPath, report); err != nil {
			fmt.Fprintf(os.Stderr, "写报告失败: %v\n", err)
			os.Exit(1)
		}
	}
	printSummary(report, *outPath)
}

// resolveSkills 把点名的技能 id 解析成选中结果。没有默认技能：不点名就是什么都不注入；
// 点了不存在或已停用的 id 直接报错而不是静默跳过——评测报告必须说清楚用的是哪个技能。
// 未连数据库时技能库只有内置清单（LoadSentinelSkills 的兜底），自定义技能需要连库才能点名。
func resolveSkills(ids []string) ([]service.SkillSelection, error) {
	out := make([]service.SkillSelection, 0, len(ids))
	for _, id := range ids {
		s, ok := service.FindSentinelSkill(id)
		if !ok {
			return nil, fmt.Errorf("审计技能不存在或已停用: %s", id)
		}
		out = append(out, service.ExplicitSkillSelection(s))
	}
	return out, nil
}

func loadConfig(path string) *config.Config {
	raw, err := os.ReadFile(path)
	if err != nil {
		// 评测入口不强依赖配置文件：用最小 YAML 走环境变量覆盖。
		raw = []byte("sentinel:\n  enabled: true\n")
	}
	return config.LoadConfigRaw(raw)
}

func loadSamples(dir string, limit int) ([]sample, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".patch" || ext == ".diff" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}

	samples := make([]sample, 0, len(names))
	for _, name := range names {
		patch, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		s := sample{Name: name, Patch: string(patch)}
		labelPath := filepath.Join(dir, strings.TrimSuffix(name, filepath.Ext(name))+".json")
		if raw, err := os.ReadFile(labelPath); err == nil {
			var lb sampleLabel
			if json.Unmarshal(raw, &lb) == nil {
				s.Label = &lb
			}
		}
		samples = append(samples, s)
	}
	return samples, nil
}

// runEval 逐样本评测。技能三种口径（见文件头注释）：点名（对每个样本生效，以点名为准）>
// 自动匹配（autoSkills 且未点名）> 不注入。每个样本的结果里记下它实际注入的技能快照。
func runEval(ctx context.Context, evaluator *service.SentinelEvaluator, samples []sample, skills []service.SkillSelection, autoSkills bool) *evalReport {
	skillIDs := make([]string, 0, len(skills))
	for _, sel := range skills {
		skillIDs = append(skillIDs, sel.Skill.ID)
	}
	report := &evalReport{
		Model:      evaluator.ModelName(),
		Stub:       evaluator.IsStub(),
		Skills:     skillIDs,
		AutoSkills: autoSkills && len(skills) == 0,
		Samples:    len(samples),
	}
	if report.Stub {
		report.Note = "未配置 ZRE_LLM_API_KEY，使用桩模型：以下指标只证明链路可跑通，不代表模型能力"
	}

	tokenSum := 0
	for _, s := range samples {
		commit, files := buildCommit(s)
		// 技能按次显式传入：评测点名了就注入（以点名为准）；没点名且开了自动匹配时按样本 diff
		// 选中技能，走线上判定同一个选择器；都不是就是通用判定（没有默认技能）。
		picks := skills
		if len(picks) == 0 && autoSkills {
			picks = service.SelectJudgeSkills(ctx, files, nil)
		}
		outcome, err := evaluator.Evaluate(ctx, commit, picks...)
		res := sampleResult{Name: s.Name, Skills: service.JudgeSkillRecords(picks)}
		if s.Label != nil {
			res.Labeled = true
			res.LabeledFix = s.Label.IsSecurityFix
			report.Labeled++
			if s.Label.IsSecurityFix {
				report.LabeledFixes++
			}
		}
		if err == nil && outcome.Skipped {
			// 跳过的样本不进模型，技能选了也没注入：结果里不带技能，也不计入注入样本数。
			res.Skills = []repo.JudgmentSkill{}
			res.Skipped = true
			res.SkipReason = outcome.SkipReason
			report.Skipped++
			report.Results = append(report.Results, res)
			continue
		}
		// 到这里提示已经发给模型（成功或调用失败），技能确实注入了。
		if len(res.Skills) > 0 {
			report.SkillSampled++
		}
		if err != nil {
			res.Partial = true
			report.PartialCount++
			report.Results = append(report.Results, res)
			continue
		}

		report.Judged++
		res.Predicted = outcome.Verdict.IsSecurityFix
		res.VulnClass = outcome.Verdict.VulnClass
		res.Confidence = outcome.Verdict.Confidence
		if outcome.Run != nil {
			res.PromptTokens = outcome.Run.PromptTokens
			res.Attempts = outcome.Run.Attempts
			tokenSum += outcome.Run.PromptTokens
		}
		res.Partial = outcome.Partial
		if outcome.Partial {
			report.PartialCount++
		}
		if res.Predicted {
			report.PredictedFixes++
		}
		if res.Labeled {
			switch {
			case res.Predicted && res.LabeledFix:
				report.TruePositive++
			case res.Predicted && !res.LabeledFix:
				report.FalsePositive++
			case !res.Predicted && res.LabeledFix:
				report.FalseNegative++
			}
			if res.Predicted && s.Label != nil && s.Label.VulnClass != "" {
				res.ClassMatch = strings.EqualFold(s.Label.VulnClass, res.VulnClass)
			}
		}
		report.Results = append(report.Results, res)
	}

	report.Recall = ratio(report.TruePositive, report.LabeledFixes)
	report.Precision = ratio(report.TruePositive, report.PredictedFixes)
	report.FalsePositiveRate = ratio(report.FalsePositive, report.Labeled-report.LabeledFixes)
	report.ClassAccuracy = ratio(classMatches(report.Results), report.TruePositive)
	if report.Judged > 0 {
		report.AvgPromptTokens = float64(tokenSum) / float64(report.Judged)
	}
	return report
}

// buildCommit 把样本 patch 装成判定用的提交对象，顺带返回解析好的变更文件（选技能要用）。
func buildCommit(s sample) (*repo.GitCommit, []service.FileChange) {
	files := service.ParseDiff(s.Patch)
	commit := &repo.GitCommit{
		SHA:          strings.TrimSuffix(s.Name, filepath.Ext(s.Name)),
		Subject:      s.Name,
		Diff:         s.Patch,
		FilesChanged: len(files),
	}
	for _, f := range files {
		commit.Additions += f.Additions
		commit.Deletions += f.Deletions
	}
	return commit, files
}

func classMatches(results []sampleResult) int {
	matched := 0
	for _, r := range results {
		if r.ClassMatch {
			matched++
		}
	}
	return matched
}

func ratio(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

func writeReport(path string, report *evalReport) error {
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

func printSummary(report *evalReport, outPath string) {
	fmt.Printf("模型: %s（stub=%v）\n", report.Model, report.Stub)
	if report.Note != "" {
		fmt.Println("注意:", report.Note)
	}
	if len(report.Skills) > 0 {
		fmt.Printf("技能: %s（点名，%d/%d 个样本注入）\n", strings.Join(report.Skills, ", "), report.SkillSampled, report.Samples)
	} else if report.AutoSkills {
		fmt.Printf("技能: 按样本 diff 自动匹配（与线上判定同一选择器），%d/%d 个样本注入了技能\n", report.SkillSampled, report.Samples)
	} else {
		fmt.Println("技能: 无（通用判定）")
	}
	fmt.Printf("样本: %d  跳过: %d  已判定: %d  partial: %d\n",
		report.Samples, report.Skipped, report.Judged, report.PartialCount)
	fmt.Printf("标注为修复: %d  判定为修复: %d  TP=%d FP=%d FN=%d\n",
		report.LabeledFixes, report.PredictedFixes, report.TruePositive, report.FalsePositive, report.FalseNegative)
	fmt.Printf("召回=%.3f  精确=%.3f  误报率=%.3f  类型命中=%.3f  平均 prompt token=%.0f\n",
		report.Recall, report.Precision, report.FalsePositiveRate, report.ClassAccuracy, report.AvgPromptTokens)
	if outPath != "" {
		fmt.Printf("报告已写入 %s\n", outPath)
	}
}
