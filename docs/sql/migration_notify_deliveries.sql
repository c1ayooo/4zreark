-- 投递记录（intel-module 契约 §A.13）：notify_deliveries。
--
-- 订阅规则 × 情报 × 渠道一次投递一行；dedup_key 全局唯一实现去重
-- （冲突即 skipped_dedup）。用户侧列表经 sub_rules JOIN user_id 过滤；
-- 当日额度按 created_at >= date_trunc('day', now()) 计数（额度 20，契约 §C.10）。
BEGIN;
CREATE TABLE IF NOT EXISTS notify_deliveries (
    id           bigserial   PRIMARY KEY,
    rule_id      bigint      NOT NULL REFERENCES sub_rules(id) ON DELETE CASCADE,
    intel_id     bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    config_id    bigint      REFERENCES notify_configs(id) ON DELETE SET NULL,
    dedup_key    text        NOT NULL,   -- `rule:<id>:intel:<id>:config:<id>`
    status       text        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','sent','failed','skipped_dedup','skipped_quota','skipped_off')),
    error        text        NOT NULL DEFAULT '',
    delivered_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dedup_key)
);
CREATE INDEX IF NOT EXISTS notify_deliveries_rule_idx ON notify_deliveries (rule_id, created_at DESC);
INSERT INTO schema_migrations (name) VALUES ('migration_notify_deliveries')
ON CONFLICT (name) DO NOTHING;
COMMIT;
