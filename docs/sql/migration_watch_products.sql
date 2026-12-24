-- 内置产品库（intel-module 契约 §A.8）：watch_product_groups ＋ watch_product_words。
--
-- 系统内置的关注产品分类 / 分组 / 词条（中英文与拼音扩展），所有用户只读；
-- 个人启停与自定义组在 user_watch_groups（migration_user_watch.sql）。
BEGIN;
CREATE TABLE IF NOT EXISTS watch_product_groups (
    id         bigserial   PRIMARY KEY,
    slug       text        NOT NULL UNIQUE,       -- yonyou / fanwei / …
    name       text        NOT NULL,
    category   text        NOT NULL DEFAULT '',   -- 国产 OA / ERP 等 7 大分类（P07）
    path_label text        NOT NULL DEFAULT '',   -- URL 特征提示
    core       boolean     NOT NULL DEFAULT false,
    sort       integer     NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS watch_product_words (
    id        bigserial   PRIMARY KEY,
    group_id  bigint      NOT NULL REFERENCES watch_product_groups(id) ON DELETE CASCADE,
    word      text        NOT NULL,
    word_type text        NOT NULL DEFAULT 'zh', -- zh/en/pinyin/alias
    UNIQUE (group_id, word)
);
CREATE INDEX IF NOT EXISTS watch_words_group_idx ON watch_product_words (group_id);

-- 内置种子：按 P07 原型整理 7 大分类 22 组、约千词条，INSERT … ON CONFLICT DO NOTHING。
-- 词条清单由 DB 代理从 docs/prototypes/P07.png 逐卡整理；此处只落两个示例组保证结构可用：
INSERT INTO watch_product_groups (slug, name, category, path_label, core, sort) VALUES
    ('yonyou', '用友全系 ERP / OA', '国产 OA / ERP', '/oa /erp /nccloud', true, 10),
    ('fanwei', '泛微 OA 全系',       '国产 OA / ERP', '/weaver /ecology',  true, 20)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO watch_product_words (group_id, word, word_type)
SELECT g.id, w.word, w.word_type FROM (VALUES
    ('yonyou','用友','zh'),   ('yonyou','yonyou','en'),  ('yonyou','yongyou','pinyin'),
    ('yonyou','ufida','alias'),('yonyou','用友nc','alias'),('yonyou','nccloud','alias'),
    ('fanwei','泛微','zh'),   ('fanwei','weaver','en'),  ('fanwei','ecology','alias')
) AS w(slug, word, word_type)
JOIN watch_product_groups g ON g.slug = w.slug
ON CONFLICT (group_id, word) DO NOTHING;

INSERT INTO schema_migrations (name) VALUES ('migration_watch_products')
ON CONFLICT (name) DO NOTHING;
COMMIT;
