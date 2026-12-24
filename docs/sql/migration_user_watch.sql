-- 用户关注清单（intel-module 契约 §A.9）：user_watch_settings ＋ user_watch_groups。
--
-- 设计说明（契约 🔶）：AGENTS §4.5 只列了两张表；「自定义词 / 复制为自定义」
-- 落进 user_watch_groups（每用户每分组一行；自定义组整行自带词条），
-- 不另建第三张表。内置组的启停也是一行（builtin=true，words 留空）；
-- 没有行的内置组视为默认启用。
--
-- 同名覆盖规则（契约 §C.8 合并语义）：mode='both' 时同一 slug 若存在
-- builtin=false 行，则以自定义行优先。
BEGIN;
CREATE TABLE IF NOT EXISTS user_watch_settings (
    user_id    char(24)    PRIMARY KEY,
    mode       text        NOT NULL DEFAULT 'builtin' CHECK (mode IN ('builtin','custom','both')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS user_watch_groups (
    id         bigserial   PRIMARY KEY,
    user_id    char(24)    NOT NULL,
    slug       text        NOT NULL,                     -- 内置组=watch_product_groups.slug；自定义组=`usr-`前缀
    builtin    boolean     NOT NULL DEFAULT false,
    name       text        NOT NULL DEFAULT '',          -- 自定义组显示名（内置启停行留空）
    category   text        NOT NULL DEFAULT '',
    path_label text        NOT NULL DEFAULT '',
    core       boolean     NOT NULL DEFAULT false,
    words      jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 自定义组词条；内置启停行留空
    enabled    boolean     NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, slug)
);
CREATE INDEX IF NOT EXISTS user_watch_groups_user_idx ON user_watch_groups (user_id);
INSERT INTO schema_migrations (name) VALUES ('migration_user_watch')
ON CONFLICT (name) DO NOTHING;
COMMIT;
