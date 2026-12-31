-- 站点页面监控快照历史（2026-12-31）：
--   * site_snapshots：页面巡检每次抓取后落一条快照，保存原始 HTML（写入前按
--     2MB 截断，见 service/site_snapshot_service.go）与归一化正文样本（前 4KB），
--     供「页面监控 → 历史快照 / 正文回看 / Diff」使用。
--   * 去重：dedupe_key = 归一化正文 hash（text_hash），为空时退回原始 HTML hash
--     （content_hash，带 c: 前缀；text_hash 带 t: 前缀）。同一站点同一内容版本
--     只保留一行，唯一索引 ux_site_snapshots_site_key 保证并发下也不重复。
--   * 保留：由巡检写入方每次落库后按每站上限裁剪最旧（默认 50 条，
--     ZRE_SITEWATCH_SNAPSHOT_LIMIT 可调，上限 1000）；站点删除级联清理。
--   * 运行期兜底：repo/site_snapshot_repo.go 的 ensureSiteSnapshotsSchema 与这里
--     的 DDL 保持一致；未执行本迁移的老库首次调用时自动建表（CREATE ... IF NOT
--     EXISTS 幂等）。
-- 依赖：migration_assets_p0.sql（sites）。

BEGIN;

CREATE TABLE IF NOT EXISTS site_snapshots (
    id            BIGSERIAL PRIMARY KEY,
    site_id       BIGINT      NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    project_id    BIGINT      NOT NULL DEFAULT 0,
    url           TEXT        NOT NULL DEFAULT '',
    content_hash  TEXT        NOT NULL DEFAULT '',
    text_hash     TEXT        NOT NULL DEFAULT '',
    dedupe_key    TEXT        NOT NULL,
    http_status   INT         NOT NULL DEFAULT 0,
    title         TEXT        NOT NULL DEFAULT '',
    raw_html      TEXT        NOT NULL DEFAULT '',
    text_sample   TEXT        NOT NULL DEFAULT '',
    changed       BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 列表按抓取时间倒序（同一时刻用 id 兜底稳定排序），顺带覆盖按站点计数。
CREATE INDEX IF NOT EXISTS idx_site_snapshots_site_time
    ON site_snapshots (site_id, created_at DESC, id DESC);

-- (site_id, dedupe_key) 唯一：同一站点的同一内容版本只留一行。
CREATE UNIQUE INDEX IF NOT EXISTS ux_site_snapshots_site_key
    ON site_snapshots (site_id, dedupe_key);

INSERT INTO schema_migrations (name) VALUES ('migration_site_snapshots')
ON CONFLICT (name) DO NOTHING;

COMMIT;
