-- 指纹发布日志（2026-12-25）：learned 规则回灌模板仓的动作流水，与
-- migration_fingerprint_candidates.sql（候选来源）配套。
-- 前置：schema_fingerprint.sql（fingerprint_rules）。

BEGIN;

CREATE TABLE IF NOT EXISTS fingerprint_publish_log (
    id         BIGSERIAL PRIMARY KEY,
    rule_name  TEXT        NOT NULL,
    status     TEXT        NOT NULL, -- queued | published | skipped | failed
    commit     TEXT        NOT NULL DEFAULT '',
    path       TEXT        NOT NULL DEFAULT '',
    error      TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS fingerprint_publish_log_rule_idx
    ON fingerprint_publish_log (rule_name, id DESC);

INSERT INTO schema_migrations (name) VALUES ('migration_fingerprint_publish_log')
ON CONFLICT (name) DO NOTHING;

COMMIT;
