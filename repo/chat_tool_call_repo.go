package repo

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// AI 工具调用台账（对话独立模块，migration_chat_module.sql 建）。
//
// 表不带外键：conversation 与哨兵 commit 的 ON DELETE CASCADE 纠缠已经证明
// 外键在这里是负资产（对话数据不该随提交删除一起蒸发）。
//
// 写入纪律（plan §2.7）：工具适配器先 InsertRunning 拿 bigserial id（它就是
// 对外 SSE 事件与 confirm 端点的 call_id），执行完再 Finish 回填结果。
// 因此先 INSERT 'running' 再执行的流程在客户端断开或循环异常终止时，该行会
// 停留 running——running 行即异常终止痕迹，纯审计数据，无清理语义。
//
// result_text / args 由调用方按 12KB 截断后传入（与模型上下文一致），
// 本层不做二次截断；工具参数设计上不含凭据（硬规则 6），若未来引入含
// 敏感参数的工具，应在该工具适配器处掩码后再落台账。

// ChatToolCall 状态取值。denied ＝ scope/开关拦截，pending_confirm ＝ 等用户确认，
// executing ＝ 确认已原子认领、Dispatch 执行中的瞬态（认领与回填之间）。
const (
	ChatToolCallRunning         = "running"
	ChatToolCallOK              = "ok"
	ChatToolCallError           = "error"
	ChatToolCallPendingConfirm  = "pending_confirm"
	ChatToolCallExecuting       = "executing"
	ChatToolCallDenied          = "denied"
	chatToolCallDefaultListSize = 100
)

// ChatToolCall 是一次工具调用的台账行。
type ChatToolCall struct {
	ID             int64           `json:"id"`
	ConversationID string          `json:"conversation_id"`
	MessageID      int64           `json:"message_id"`
	UserID         string          `json:"user_id"`
	ToolName       string          `json:"tool_name"`
	Module         string          `json:"module"`
	Args           json.RawMessage `json:"args"`
	Status         string          `json:"status"`
	ResultText     string          `json:"result_text"`
	Error          string          `json:"error"`
	DurationMS     int64           `json:"duration_ms"`
	ConfirmedAt    *time.Time      `json:"confirmed_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// ChatToolCallRepo 是工具调用台账的唯一数据入口。
type ChatToolCallRepo interface {
	// InsertRunning 落一行 running（id 即对外 call_id），回填 id 与 created_at。
	InsertRunning(ctx context.Context, c *ChatToolCall) error
	// Finish 回填执行结果；status 为空时按 finished 语义落 ok。
	Finish(ctx context.Context, c *ChatToolCall) error
	// Confirm 定位并回填确认执行的结果（只对 executing 行生效——认领后的回填收尾；
	// 行 id + 会话 + 用户三键定位，任何一键不符都是 ErrNotFound——跨用户读写一律
	// 404 的口径在台账上同样成立）。
	Confirm(ctx context.Context, id int64, conversationID, userID, status, resultText string) error
	// ClaimForConfirm 原子认领一个待确认行：pending_confirm → executing。单条
	// UPDATE 带 status 条件，并发 confirm 只有先到者改得到行（输家 ErrNotFound，
	// 调用方用 Get 区分「行不存在」与「不在待确认状态」）——这是确认流 TOCTOU
	// 双执行的根治点：执行（Dispatch）发生在认领之后。
	ClaimForConfirm(ctx context.Context, id int64, conversationID, userID string) (*ChatToolCall, error)
	// Deny 原子拒绝：pending_confirm → denied，同一 status 条件与 ClaimForConfirm
	// 互斥（谁先改到行谁赢）。reason 随工具回执消息落库。
	Deny(ctx context.Context, id int64, conversationID, userID, reason string) error
	// Get 按 (id, conversationID, userID) 定位，confirm 前读取台账行参数用。
	Get(ctx context.Context, id int64, conversationID, userID string) (*ChatToolCall, error)
	// AttachMessages 在 persist 拿到 assistant 消息行 id 后，把本轮台账行回填到该消息。
	AttachMessages(ctx context.Context, messageID int64, ids []int64) error
	ListByConversation(ctx context.Context, conversationID string) ([]ChatToolCall, error)
	ListByUser(ctx context.Context, userID string, limit int) ([]ChatToolCall, error)
}

type chatToolCallRepo struct{ r *Repo }

// ChatToolCalls 返回工具调用台账仓储。
func (r *Repo) ChatToolCalls() ChatToolCallRepo { return &chatToolCallRepo{r: r} }

func (r *chatToolCallRepo) InsertRunning(ctx context.Context, c *ChatToolCall) error {
	if c.Status == "" {
		c.Status = ChatToolCallRunning
	}
	if c.Args == nil {
		c.Args = json.RawMessage("{}")
	}
	return r.r.pool.QueryRow(ctx, `
insert into chat_tool_calls (conversation_id, user_id, tool_name, module, args, status)
values ($1,$2,$3,$4,$5::jsonb,$6)
returning id, created_at`,
		c.ConversationID, c.UserID, c.ToolName, c.Module, string(c.Args), c.Status,
	).Scan(&c.ID, &c.CreatedAt)
}

func (r *chatToolCallRepo) Finish(ctx context.Context, c *ChatToolCall) error {
	status := c.Status
	if status == "" || status == ChatToolCallRunning {
		status = ChatToolCallOK
	}
	ct, err := r.r.pool.Exec(ctx, `
update chat_tool_calls
   set status = $2,
       result_text = $3,
       error = $4,
       duration_ms = $5
 where id = $1`,
		c.ID, status, c.ResultText, c.Error, c.DurationMS)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	c.Status = status
	return nil
}

func (r *chatToolCallRepo) Confirm(ctx context.Context, id int64, conversationID, userID, status, resultText string) error {
	// 只从 executing 收尾：防止任何遗漏认领的路径把终态行（ok/error/denied）改写。
	ct, err := r.r.pool.Exec(ctx, `
update chat_tool_calls
   set status = $4,
       result_text = $5,
       confirmed_at = now()
 where id = $1 and conversation_id = $2 and user_id = $3 and status = $6`,
		id, conversationID, userID, status, resultText, ChatToolCallExecuting)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ClaimForConfirm 原子认领：pending_confirm → executing（单条 UPDATE 带 status
// 条件）。抢到行的返回整行（status 已是 executing）；没抢到（含行不存在、跨用户、
// 状态已变）一律 ErrNotFound，调用方用 Get 细分 404 与「不在待确认状态」。
// 认领与回填之间进程崩溃时该行停留 executing——按非终态渲染、不可再确认，
// 不会回到 pending_confirm 重新打开确认窗口。
func (r *chatToolCallRepo) ClaimForConfirm(ctx context.Context, id int64, conversationID, userID string) (*ChatToolCall, error) {
	var c ChatToolCall
	err := r.r.pool.QueryRow(ctx, `
update chat_tool_calls
   set status = $4, confirmed_at = now()
 where id = $1 and conversation_id = $2 and user_id = $3 and status = $5
returning id, conversation_id, message_id, user_id, tool_name, module, args, status,
          result_text, error, duration_ms, confirmed_at, created_at`,
		id, conversationID, userID, ChatToolCallExecuting, ChatToolCallPendingConfirm,
	).Scan(&c.ID, &c.ConversationID, &c.MessageID, &c.UserID, &c.ToolName, &c.Module,
		&c.Args, &c.Status, &c.ResultText, &c.Error, &c.DurationMS, &c.ConfirmedAt, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// Deny 原子拒绝：pending_confirm → denied，与 ClaimForConfirm 同一 status 条件
// （互斥：并发确认与拒绝只有先到者生效）。reason 落 result_text，随工具回执消息
// 一起回放。
func (r *chatToolCallRepo) Deny(ctx context.Context, id int64, conversationID, userID, reason string) error {
	ct, err := r.r.pool.Exec(ctx, `
update chat_tool_calls
   set status = $4,
       result_text = $5,
       confirmed_at = now()
 where id = $1 and conversation_id = $2 and user_id = $3 and status = $6`,
		id, conversationID, userID, ChatToolCallDenied, reason, ChatToolCallPendingConfirm)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *chatToolCallRepo) Get(ctx context.Context, id int64, conversationID, userID string) (*ChatToolCall, error) {
	var c ChatToolCall
	err := r.r.pool.QueryRow(ctx, `
select id, conversation_id, message_id, user_id, tool_name, module, args, status,
       result_text, error, duration_ms, confirmed_at, created_at
  from chat_tool_calls
 where id = $1 and conversation_id = $2 and user_id = $3`, id, conversationID, userID,
	).Scan(&c.ID, &c.ConversationID, &c.MessageID, &c.UserID, &c.ToolName, &c.Module,
		&c.Args, &c.Status, &c.ResultText, &c.Error, &c.DurationMS, &c.ConfirmedAt, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// AttachMessages 一条语句回填本轮全部台账行（plan §2.8：循环内记录本轮行 id 列表）。
// 只回填仍为 0 的行，重复 persist 不会改写已归属的行。
func (r *chatToolCallRepo) AttachMessages(ctx context.Context, messageID int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := r.r.pool.Exec(ctx,
		`update chat_tool_calls set message_id = $1 where id = any($2) and message_id = 0`,
		messageID, ids)
	return err
}

func (r *chatToolCallRepo) ListByConversation(ctx context.Context, conversationID string) ([]ChatToolCall, error) {
	rows, err := r.r.pool.Query(ctx, `
select id, conversation_id, message_id, user_id, tool_name, module, args, status,
       result_text, error, duration_ms, confirmed_at, created_at
  from chat_tool_calls
 where conversation_id = $1
 order by id asc
 limit 500`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ChatToolCall, 0, 16)
	for rows.Next() {
		var c ChatToolCall
		if err := scanChatToolCall(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *chatToolCallRepo) ListByUser(ctx context.Context, userID string, limit int) ([]ChatToolCall, error) {
	if limit <= 0 || limit > 500 {
		limit = chatToolCallDefaultListSize
	}
	rows, err := r.r.pool.Query(ctx, `
select id, conversation_id, message_id, user_id, tool_name, module, args, status,
       result_text, error, duration_ms, confirmed_at, created_at
  from chat_tool_calls
 where user_id = $1
 order by created_at desc, id desc
 limit $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ChatToolCall, 0, limit)
	for rows.Next() {
		var c ChatToolCall
		if err := scanChatToolCall(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanChatToolCall(row pgx.Row, c *ChatToolCall) error {
	return row.Scan(&c.ID, &c.ConversationID, &c.MessageID, &c.UserID, &c.ToolName, &c.Module,
		&c.Args, &c.Status, &c.ResultText, &c.Error, &c.DurationMS, &c.ConfirmedAt, &c.CreatedAt)
}
