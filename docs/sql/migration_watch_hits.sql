-- 命中记录（intel-module 契约 §A.10）：watch_hits。
--
-- 词库级命中（match_type='word'，用户私有）与资产级命中（'asset'，
-- user_id 为空＝系统级、全体可见）统一记录。
BEGIN;
CREATE TABLE IF NOT EXISTS watch_hits (
    id         bigserial   PRIMARY KEY,
    user_id    char(24),                                -- NULL=系统级资产命中（全体可见）
    intel_id   bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    match_type text        NOT NULL CHECK (match_type IN ('word','asset')),
    slug       text        NOT NULL DEFAULT '',         -- 命中分组
    word       text        NOT NULL DEFAULT '',         -- 词库级：命中的词条
    site_id    bigint,                                  -- 资产级：命中的站点
    project_id bigint,
    evidence   text        NOT NULL DEFAULT '',         -- 依据摘要（词条/指纹规则名）
    matched_at timestamptz NOT NULL DEFAULT now()
);
-- PG16 NULLS NOT DISTINCT：同一 (用户, 情报, 类型, 分组, 站点) 只记一次；重复写入是 DO NOTHING。
CREATE UNIQUE INDEX IF NOT EXISTS watch_hits_uniq ON watch_hits
    (user_id, intel_id, match_type, slug, site_id) NULLS NOT DISTINCT;
CREATE INDEX IF NOT EXISTS watch_hits_user_idx  ON watch_hits (user_id, matched_at DESC);
CREATE INDEX IF NOT EXISTS watch_hits_intel_idx ON watch_hits (intel_id);
INSERT INTO schema_migrations (name) VALUES ('migration_watch_hits')
ON CONFLICT (name) DO NOTHING;
COMMIT;
