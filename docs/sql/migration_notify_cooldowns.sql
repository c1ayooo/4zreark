-- 通知冷却（巡航误报修复 P1）：资产变更类通知的 PG 兜底去重表。
-- runtime 由 repo.NotifyCooldowns().Ensure 幂等建表，本文件供全新部署走
-- apply_all.sh 一次到位，两边 SQL 保持一致。
BEGIN;

CREATE TABLE IF NOT EXISTS notify_cooldowns (
    key        text        PRIMARY KEY,
    fire_until timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO schema_migrations (name) VALUES ('migration_notify_cooldowns')
ON CONFLICT (name) DO NOTHING;

COMMIT;
