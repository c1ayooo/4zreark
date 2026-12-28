package service

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/compose"
)

// SentinelEvaluator 是「过滤 → 装箱 → eino 判定图」的纯函数式封装：
// 不碰数据库、不碰 River，既服务线上 Judge，也服务 cmd/sentinel-eval 离线评测，
// 保证评测看到的 prompt 与线上完全一致。
type SentinelEvaluator struct {
	graph compose.Runnable[JudgePrompt, *JudgeRunOutput]
	model string
	stub  bool
	cfg   config.SentinelConfig
	// usageRecorder 是离线评测的用量记账缝（见 EvalUsageRecorder）；线上判定保持 nil。
	usageRecorder EvalUsageRecorder
}

// EvalUsageRecorder 是离线评测的用量记账缝。评测器被线上判定与离线评测共享：
// 线上判定已在 SentinelJudge.recordUsage 按 sentinel_judge 记账，评测器默认不记
// （避免一次判定双记）；离线评测（cmd/sentinel-eval）注入后按 sentinel_eval 记账。
type EvalUsageRecorder func(ctx context.Context, modelName string, promptTokens, completionTokens int)

// SetUsageRecorder 注入用量记账函数（离线评测用）；nil 撤销。
func (e *SentinelEvaluator) SetUsageRecorder(r EvalUsageRecorder) {
	e.usageRecorder = r
}

// EvalOutcome 是一次评测/判定的完整中间结果。
type EvalOutcome struct {
	Skipped    bool
	SkipReason string
	Pack       *PrepPack
	Run        *JudgeRunOutput
	Verdict    *JudgeVerdict
	Partial    bool
}

// NewSentinelEvaluator 构建评测器；未配置密钥时自动降级为桩模型（stub=true）。
func NewSentinelEvaluator(cfg config.SentinelConfig, llmCfg config.LLMConfig) (*SentinelEvaluator, error) {
	cfg.Normalize()
	llmCfg.Normalize()
	// 与生产判定一致：DB 里的系统设置优先，CLI 也跟随；无 DB 配置时回退启动配置。
	// 评测器服务流水线链，同样压 pipeline 覆盖层（EffectiveLLMConfigFor）。
	live := effectivePipelineLLMConfig(context.Background(), llmCfg)
	live.Normalize()

	e := &SentinelEvaluator{model: live.Model, cfg: cfg}
	ctx := context.Background()

	cm, err := llm.NewJSONChatModel(ctx, live)
	if err != nil && !isNoKey(err) {
		return nil, fmt.Errorf("构建判定模型失败: %w", err)
	}
	if isNoKey(err) {
		log.Printf("[Sentinel] 未配置 LLM 密钥（%s），判定降级为桩模型，结论标记 partial",
			firstNonEmptyString(live.APIKeyEnv, "ZRE_LLM_API_KEY"))
		cm = llm.NewStubModel("未配置 LLM 密钥")
		e.stub = true
		e.model = "stub"
	}

	graph, gErr := BuildJudgeGraph(ctx, cm, decodeJudgeVerdict)
	if gErr != nil {
		return nil, fmt.Errorf("编译判定图失败: %w", gErr)
	}
	e.graph = graph
	return e, nil
}

// IsStub 报告当前是否使用桩模型。
func (e *SentinelEvaluator) IsStub() bool { return e.stub }

// ModelName 返回实际使用的模型名（桩模型为 stub）。
func (e *SentinelEvaluator) ModelName() string { return e.model }

// Evaluate 对一条提交跑完整判定流程。
//
// 技能必须由调用方显式传入：skills 为空就是不注入任何技能——没有默认技能，这里也不读任何
// 「当前默认」。线上判定按提交内容做信号匹配后传入（SelectJudgeSkills），离线评测点名要评的
// 技能（或用 -auto-skills 走同一个选择器）；两条路都经 skillPromptSuffix 渲染同一份后缀，
// 保证评测看到的 prompt 与线上完全一致。
// 技能按次传入而不是挂在评测器上：判定服务的评测器在多次判定之间共享，按次传才不会串。
func (e *SentinelEvaluator) Evaluate(ctx context.Context, commit *repo.GitCommit, skills ...SkillSelection) (*EvalOutcome, error) {
	files := ParseDiff(commit.Diff)
	if skip, reason := ShouldSkip(commit, files); skip {
		return &EvalOutcome{Skipped: true, SkipReason: reason}, nil
	}

	pack := BuildPack(commit, files, e.cfg)
	system := sentinelJudgeSystemPrompt + skillPromptSuffix(skills)
	run, err := e.graph.Invoke(ctx, JudgePrompt{
		System: system,
		User:   pack.Prompt,
	})
	if err != nil {
		return nil, llm.Classify(err)
	}
	// 离线评测的用量记账：跳过的样本没进模型（上面已提前返回）；partial 也记——token 已消耗。
	if e.usageRecorder != nil && run != nil {
		e.usageRecorder(ctx, e.ModelName(), run.PromptTokens, run.CompletionTokens)
	}

	verdict := run.Verdict
	partial := run.Partial || e.stub
	if verdict == nil {
		verdict = &JudgeVerdict{
			VulnClass: "OTHER",
			Severity:  "info",
			Title:     "模型输出不合法",
			Reasoning: fmt.Sprintf("连续 %d 次输出未通过校验：%s", run.Attempts, run.LastError),
			Evidence:  []string{},
		}
	}
	verdict = applyEvidenceCheck(verdict, HunkHeaders(files), DiffLines(files))

	return &EvalOutcome{Pack: pack, Run: run, Verdict: verdict, Partial: partial}, nil
}

func isNoKey(err error) bool {
	return errors.Is(err, llm.ErrNoKey)
}
