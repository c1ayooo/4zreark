-- 对话独立模块（b2-chat-data）：会话置顶、工具调用台账、模型用量归属。
--
-- 三件事：
--   1. conversation.pinned_at：会话置顶（既有表只加列）；
--   2. chat_tool_calls：AI 工具调用台账（新表），id 即对外 call_id（SSE 事件与
--      confirm 端点按行号定位），不带外键——conversation 与哨兵 commit 的
--      CASCADE 纠缠（schema_sentinel.sql:125）已经证明外键在这里是负资产；
--   3. llm_usage.user_id / conversation_id：用量归属列（非对话调用写空串）。
--
-- 与运行期兜底的双通道分工（repo/chat_repo.go EnsureChatSchema / repo/llm_usage_repo.go）：
-- chat_tool_calls 缺表时启动自检（repo/repo.go requiredTables 与本仓
-- apply_all.sh REQUIRED_TABLES 两处同笔）直接拒绝启动，EnsureChatSchema
-- 不为它建表（避免假兜底）；pinned_at 与 llm_usage 两列由 EnsureChatSchema
-- 的列级 ALTER 兜底——列缺失不拦启动，补齐后功能可用。
BEGIN;
ALTER TABLE conversation ADD COLUMN IF NOT EXISTS pinned_at timestamptz;
CREATE INDEX IF NOT EXISTS conversation_user_pin_idx
    ON conversation (user_id, pinned_at DESC NULLS LAST, updated_at DESC);

CREATE TABLE IF NOT EXISTS chat_tool_calls (
    id              bigserial   PRIMARY KEY,
    conversation_id char(24)    NOT NULL DEFAULT '',
    message_id      bigint      NOT NULL DEFAULT 0,   -- 落库时 assistant 消息行尚未插入，persist 后回填
    user_id         char(24)    NOT NULL DEFAULT '',
    tool_name       text        NOT NULL DEFAULT '',
    module          text        NOT NULL DEFAULT '',  -- 信息收集/代码审计/威胁情报/助手
    args            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    status          text        NOT NULL DEFAULT 'running', -- running|ok|error|pending_confirm|executing（确认认领瞬态）|denied
    result_text     text        NOT NULL DEFAULT '',        -- 12KB 截断，与模型上下文一致
    error           text        NOT NULL DEFAULT '',
    duration_ms     bigint      NOT NULL DEFAULT 0,
    confirmed_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS chat_tool_calls_conv_idx ON chat_tool_calls (conversation_id, id);
CREATE INDEX IF NOT EXISTS chat_tool_calls_user_idx ON chat_tool_calls (user_id, created_at DESC);

ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS user_id         char(24) NOT NULL DEFAULT '';
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS conversation_id text     NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS llm_usage_user_day_idx ON llm_usage (user_id, created_at DESC);

INSERT INTO schema_migrations (name) VALUES ('migration_chat_module')
ON CONFLICT (name) DO NOTHING;
COMMIT;
