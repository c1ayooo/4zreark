-- 指纹命中按 lower(name) 映射 rule_id（repo/assets_repo.go ImportRecords，2026-12-28）。
--
-- 为什么需要：流水线报的规则名大小写不固定（扫描器硬编码 header 表写 OpenResty / Nginx，
-- 模板仓规则名本身混合大小写），而 fingerprint_name_uq 是大小写敏感的唯一约束，匹配只能走
-- lower(name)。每条资产记录都要查一次这一步，函数索引把它从规则库全表扫（4k+ 行）变成
-- 索引点查；没有索引时结果相同，只是慢。
--
-- 幂等：IF NOT EXISTS，可重复执行。
-- 前置：schema_init.sql（fingerprint_rules）。

BEGIN;

CREATE INDEX IF NOT EXISTS fingerprint_rules_lower_name_idx
    ON fingerprint_rules (lower(name));

INSERT INTO schema_migrations (name) VALUES ('migration_fingerprint_rules_lower_name_idx')
ON CONFLICT (name) DO NOTHING;

COMMIT;
