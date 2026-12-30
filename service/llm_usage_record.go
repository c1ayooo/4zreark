package service

// 统一用量记账：所有模型调用点都写 llm_usage（repo/llm_usage_repo.go）。
//
// purpose 枚举（存量值以既有写入方代码为准，用量卡与 /api/llm/usage 的聚合
// 必须逐字对齐，写错就漏行——历史上不存在 poc_audit 这个值，L2 审计是 poc_audit_l2）：
//
//	sentinel_judge     一级判定（service/sentinel_judge.go recordUsage，存量）
//	intel_report       情报研判（service/intel_report_service.go，存量）
//	poc_audit_l2       PoC L2 审计（service/poc_audit_service.go l2UsagePurpose，存量）
//	sentinel_deep      高危发现二轮深审（service/sentinel_deep.go）
//	sentinel_finding   nuclei 模板草拟（service/sentinel_finding.go）
//	sentinel_poc       python-poc / exploit-guide 产物生成（service/sentinel_poc.go）
//	sentinel_pocverify 靶场环境方案（service/sentinel_pocverify.go）
//	sentinel_eval      离线评测（cmd/sentinel-eval，经 SentinelEvaluator 用量缝）
//	collection_gate    采集 Gate 判定（service/collection_gate_worker.go）
//	chat               对话（chat_session_service.go / sentinel_chat_service.go，对话模块）
//
// 非对话写点 user_id / conversation_id 写空串；对话写点按用户与会话归账，
// 统计口径 `= ''` 即非对话（repo/llm_usage_repo.go 头注释同笔）。

import (
	"context"
	"errors"
	"log"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// purpose 常量集中定义在写入方各自的文件里会分散枚举口径，这里只登记新写点；
// 存量三值（sentinel_judge / intel_report / poc_audit_l2）的常量已各自住在写入方
// 文件里（sentinel_judge.go 写字面量、intelReportUsagePurpose、l2UsagePurpose），
// 不挪动它们的文件，仅在此注释对齐。对话写点的 LLMUsagePurposeChat 供对话模块
// 与每日额度（UserTokensSince purpose='chat'）共用。
const (
	LLMUsagePurposeSentinelDeep      = "sentinel_deep"
	LLMUsagePurposeSentinelFinding   = "sentinel_finding"
	LLMUsagePurposeSentinelPoc       = "sentinel_poc"
	LLMUsagePurposeSentinelPocVerify = "sentinel_pocverify"
	LLMUsagePurposeSentinelEval      = "sentinel_eval"
	LLMUsagePurposeSentinelAudit     = "sentinel_audit" // 仓级 AI 审计（计划/Sink/链路/质疑者共用，按会话归集到 session.stats）
	LLMUsagePurposeCollectionGate    = "collection_gate"
	LLMUsagePurposeIntelConvert      = "intel_convert" // 情报载体 AI 转模板（intel_template_convert.go）
	LLMUsagePurposeChat              = "chat"
)

// errLLMUsageNoRepo 表示数据层未初始化（离线评测 CLI 无库直跑）：记账是尽力而为，
// 调用方对它静默跳过，不刷错误日志。
var errLLMUsageNoRepo = errors.New("数据层未初始化，跳过 LLM 用量记账")

// LLMUsageInsert 是 llm_usage 的写入缝：生产实现走 repo.Default().LLMUsage().Insert。
// 导出（与 SourceTestHTTPClient 同一口径）仅供外部测试包（test/）换成假仓储，
// 断言落行的 purpose / 费用算式 / 失败仅日志；生产代码不要改它。
var LLMUsageInsert = func(ctx context.Context, u *repo.LLMUsage) error {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return errLLMUsageNoRepo
	}
	return r.LLMUsage().Insert(ctx, u)
}

// recordLLMUsage 记一次非对话模型调用的用量。成本算式与判定链同款：
// tokens/1000 × 单价（config/config.go 的 prompt_cost_per_1k / completion_cost_per_1k）。
// 双 token 都为 0 不落行；失败只打日志，绝不影响调用主链路（sentinel_judge.recordUsage
// 同口径）。非对话写点 userID / conversationID 传空串。
func recordLLMUsage(ctx context.Context, purpose string, cfg config.LLMConfig, promptTokens, completionTokens int, userID, conversationID string) {
	recordLLMUsageModel(ctx, purpose, cfg.Model, cfg, promptTokens, completionTokens, userID, conversationID)
}

// recordLLMUsageModel 同 recordLLMUsage，但模型名显式传入：离线评测的桩模型
// 名是 stub，与配置里的模型名不一致，用量按实际调用的模型归名。
func recordLLMUsageModel(ctx context.Context, purpose, modelName string, cfg config.LLMConfig, promptTokens, completionTokens int, userID, conversationID string) {
	if promptTokens <= 0 && completionTokens <= 0 {
		return
	}
	cost := float64(promptTokens)/1000*cfg.PromptCostPer1K +
		float64(completionTokens)/1000*cfg.CompletionCostPer1K
	err := LLMUsageInsert(ctx, &repo.LLMUsage{
		Model:            modelName,
		Purpose:          purpose,
		UserID:           userID,
		ConversationID:   conversationID,
		PromptTokens:     promptTokens,
		CompletionTokens: completionTokens,
		CostUSD:          cost,
	})
	if err == nil || errors.Is(err, errLLMUsageNoRepo) {
		return
	}
	log.Printf("[LLMUsage] 记录模型用量失败 purpose=%s model=%s: %v", purpose, modelName, err)
}

// RecordSentinelEvalUsage 供离线评测 CLI（cmd/sentinel-eval）记账：模型名用评测器
// 实际模型（未配密钥时是 stub），价格取启动配置；非对话，无用户与会话归属。
func RecordSentinelEvalUsage(ctx context.Context, modelName string, cfg config.LLMConfig, promptTokens, completionTokens int) {
	recordLLMUsageModel(ctx, LLMUsagePurposeSentinelEval, modelName, cfg, promptTokens, completionTokens, "", "")
}
