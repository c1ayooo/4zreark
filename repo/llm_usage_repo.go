package repo

import (
	"context"
	"time"
)

// LLM 调用记账。表 llm_usage 由 schema_init.sql 建好，user_id / conversation_id
// 两列由 migration_chat_module.sql 加（EnsureChatSchema 列级兜底双通道同笔）：
//   model / purpose / intel_id / user_id / conversation_id /
//   prompt_tokens / completion_tokens / cost_usd / created_at
// 新业务用 purpose 承载场景名（如 sentinel_judge、poc_audit_l2），不额外加列。
// user_id / conversation_id 是用量归属：对话路径按用户与会话归账，
// 非对话调用（流水线判定、情报研判等）写空串，统计口径 `= ''` 即非对话。

// LLMUsage 是一次模型调用的计量记录。
type LLMUsage struct {
	Model   string `json:"model"`
	Purpose string `json:"purpose"`
	IntelID *int64 `json:"intel_id,omitempty"`
	// UserID / ConversationID 是归属列：对话调用按用户与会话归账；非对话调用
	// 留空串（零值），不填即可。配额判定（UserTokensSince）按 user_id 聚合。
	UserID           string    `json:"user_id"`
	ConversationID   string    `json:"conversation_id"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	CostUSD          float64   `json:"cost_usd"`
	CreatedAt        time.Time `json:"created_at"`
}

// LLMUsageRepo 是 llm_usage 的唯一数据入口。
type LLMUsageRepo struct{ r *Repo }

// LLMUsage 返回 LLM 记账仓储。
func (r *Repo) LLMUsage() *LLMUsageRepo { return &LLMUsageRepo{r: r} }

// Insert 写一条调用记录。
func (u *LLMUsageRepo) Insert(ctx context.Context, usage *LLMUsage) error {
	_, err := u.r.Pool().Exec(ctx, `
		insert into llm_usage (model, purpose, intel_id, user_id, conversation_id,
		                       prompt_tokens, completion_tokens, cost_usd)
		values ($1,$2,$3,$4,$5,$6,$7,$8)`,
		usage.Model, usage.Purpose, usage.IntelID, usage.UserID, usage.ConversationID,
		usage.PromptTokens, usage.CompletionTokens, usage.CostUSD)
	return err
}

// LLMUsageSummary 是某个场景在时间窗内的用量汇总。
type LLMUsageSummary struct {
	Calls            int64   `json:"calls"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

// PurposeSummary 是按用途分组的一行用量汇总（/api/llm/usage 的数据源）。
// purpose 取值以写入方为准，存量键含 poc_audit_l2（不存在 poc_audit 这个值）。
type PurposeSummary struct {
	Purpose          string  `json:"purpose"`
	Calls            int64   `json:"calls"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

// Summary 汇总 since 之后某场景的调用量；purpose 为空表示全部场景。
func (u *LLMUsageRepo) Summary(ctx context.Context, purpose string, since time.Time) (*LLMUsageSummary, error) {
	var s LLMUsageSummary
	err := u.r.Pool().QueryRow(ctx, `
		select count(*), coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0),
		       coalesce(sum(cost_usd),0)::float8
		  from llm_usage
		 where created_at >= $1 and ($2 = '' or purpose = $2)`, since, purpose).
		Scan(&s.Calls, &s.PromptTokens, &s.CompletionTokens, &s.CostUSD)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// SummaryByPurpose 汇总 since 之后每个用途的调用量，按调用数降序。
func (u *LLMUsageRepo) SummaryByPurpose(ctx context.Context, since time.Time) ([]PurposeSummary, error) {
	rows, err := u.r.Pool().Query(ctx, `
		select purpose, count(*),
		       coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0),
		       coalesce(sum(cost_usd),0)::float8
		  from llm_usage
		 where created_at >= $1
		 group by purpose
		 order by count(*) desc, purpose asc`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]PurposeSummary, 0, 8)
	for rows.Next() {
		var p PurposeSummary
		if err := rows.Scan(&p.Purpose, &p.Calls, &p.PromptTokens, &p.CompletionTokens, &p.CostUSD); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UserTokensSince 汇总某用户自 since 起某用途的总 token 数（输入＋输出，
// 对话每日额度就是这两个数之和）；purpose 为空表示全部用途。
func (u *LLMUsageRepo) UserTokensSince(ctx context.Context, userID, purpose string, since time.Time) (int64, error) {
	var n int64
	err := u.r.Pool().QueryRow(ctx, `
		select coalesce(sum(prompt_tokens + completion_tokens), 0)
		  from llm_usage
		 where user_id = $1
		   and created_at >= $2
		   and ($3 = '' or purpose = $3)`, userID, since, purpose).
		Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}
