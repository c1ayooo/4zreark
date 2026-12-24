-- 订阅规则（intel-module 契约 §A.11）：sub_rules。
--
-- 按用户的漏洞订阅规则；删除是软删（deleted_at，AGENTS §6.3 🔶），
-- 一切查询都要过滤 deleted_at IS NULL。
BEGIN;
CREATE TABLE IF NOT EXISTS sub_rules (
    id                bigserial   PRIMARY KEY,
    user_id           char(24)    NOT NULL,
    name              text        NOT NULL,
    match_source      text        NOT NULL DEFAULT 'watch', -- watch=关联生效关注产品（P08 默认）
    min_maturity      text        NOT NULL DEFAULT 'T2' CHECK (min_maturity IN ('any','T0','T1','T2','T3','T4')),
    min_severity      text        NOT NULL DEFAULT 'high' CHECK (min_severity IN ('any','low','medium','high','critical')),
    keywords          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 额外补充关键词（与关注产品取并集）
    channels          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 渠道 id 数组；[] 或 ["all"]=全部启用渠道
    enabled           boolean     NOT NULL DEFAULT true,
    last_delivered_at timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    deleted_at        timestamptz                            -- 软删（AGENTS §6.3 🔶）
);
CREATE INDEX IF NOT EXISTS sub_rules_user_idx ON sub_rules (user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS sub_rules_enabled_idx ON sub_rules (enabled)
    WHERE deleted_at IS NULL AND enabled;
INSERT INTO schema_migrations (name) VALUES ('migration_sub_rules')
ON CONFLICT (name) DO NOTHING;
COMMIT;
