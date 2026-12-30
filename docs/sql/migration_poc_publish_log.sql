-- PoC 发布日志（2026-12-30）：载体发布到模板仓的动作流水（IntelPublishService.recordResult 写入）。
-- 与 PoC 发布 API（GET /api/queue/publish/log，归队列域）配套；指纹 / 词表发布日志各有自己的表。
-- 前置：无（独立流水表，不带外键——载体与实体可能已删除，日志保留）。

BEGIN;

CREATE TABLE IF NOT EXISTS poc_publish_log (
    id          BIGSERIAL PRIMARY KEY,
    poc_id      BIGINT      NOT NULL DEFAULT 0,
    template_id TEXT        NOT NULL DEFAULT '',
    title       TEXT        NOT NULL DEFAULT '',
    status      TEXT        NOT NULL, -- queued | published | skipped | failed
    commit      TEXT        NOT NULL DEFAULT '',
    path        TEXT        NOT NULL DEFAULT '',
    error       TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS poc_publish_log_created_idx
    ON poc_publish_log (created_at DESC, id DESC);

INSERT INTO schema_migrations (name) VALUES ('migration_poc_publish_log')
ON CONFLICT (name) DO NOTHING;

COMMIT;
