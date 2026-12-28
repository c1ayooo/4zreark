-- 站点笔记与站点截图（2026-12-27）：
--   * site_notes：站点级协作者笔记。项目共享数据（不是用户私有），author 带
--     署名（user_id + 当时用户名快照），改/删限本人或管理员；站点删除级联清理。
--   * sites.screenshot_sha256：站点最新截图的内容寻址引用（PNG 落 data/screenshots/
--     下，按 sha256 命名；此列只存引用，删文件不破坏行）。
-- 依赖：migration_assets_p0.sql（sites）；本文件按字母序排在它之后执行。
-- 旧字段回填：sites.note（治理单备注）搬成一条作者为「迁移」的笔记；
-- 迁移时间取站点最近活跃时间（last_seen 优先，缺了用 first_seen，再缺用 now()）；
-- NOT EXISTS 防重跑重复插入，整体幂等。

BEGIN;

CREATE TABLE IF NOT EXISTS site_notes (
    id          BIGSERIAL PRIMARY KEY,
    site_id     BIGINT      NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    user_id     CHAR(24)    NOT NULL DEFAULT '',
    author_name TEXT        NOT NULL DEFAULT '',
    content     TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 站点详情页按时间正序展示笔记；index 顺带覆盖按站点计数。
CREATE INDEX IF NOT EXISTS idx_site_notes_site_time
    ON site_notes (site_id, created_at);

ALTER TABLE sites ADD COLUMN IF NOT EXISTS screenshot_sha256 TEXT NOT NULL DEFAULT '';

INSERT INTO site_notes (site_id, user_id, author_name, content, created_at)
SELECT id, '', '迁移', note, COALESCE(last_seen, first_seen, now())
  FROM sites
 WHERE note <> ''
   AND NOT EXISTS (SELECT 1 FROM site_notes sn WHERE sn.site_id = sites.id);

INSERT INTO schema_migrations (name) VALUES ('migration_site_notes')
ON CONFLICT (name) DO NOTHING;

COMMIT;
