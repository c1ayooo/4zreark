-- 代理节点池（P4）：平台出网的分域出口能力（scan / osint / intel 三域，
-- 每域策略 直连｜指定节点｜轮转）依赖一张可管理的节点表。
--
-- 凭据红线（AGENTS.md 硬规则 6）：username/password 不存明文，
-- username_cipher / password_cipher 只存 secretbox 信封串
-- （"enc:v1:<nonce>:<ciphertext>"，AES-256-GCM，密钥来自 ZRE_SECRET_KEY）的
-- 字节形式；读取侧经 internal/secretbox.DecryptText 解密，接口只回掩码。
--
-- 三域策略与旁路不走表：存 app_settings KV（key = network.proxy.policies，
-- 结构 {scan:{mode,node_ids[]}, osint:{...}, intel:{...}, bypass_no_proxy[]}），
-- 与既有 network.proxy 键同一读写模式（repo.SettingsRepo，无需 DDL）。
--
-- 风格对照 migration_project_groups.sql：workspace_id char(24)（同
-- projects.workspace_id，默认零 oid，租户边界）；新表一律 bigserial；
-- 时间一律 timestamptz；幂等 DDL，可重复执行。
-- apply_all.sh 按文件名自动拾取本文件（migration_*.sql），无需登记。

DO $$
BEGIN
    IF to_regclass('app_settings') IS NULL THEN
        RAISE EXCEPTION 'migration_proxy_nodes.sql 依赖 app_settings 表：请先执行 schema_init.sql，或直接运行 docs/sql/apply_all.sh';
    END IF;
END
$$;

BEGIN;

-- ---------------------------------------------------------------- 节点表

CREATE TABLE IF NOT EXISTS proxy_nodes (
    id                bigserial   PRIMARY KEY,
    workspace_id      char(24)    NOT NULL DEFAULT '000000000000000000000000',
    name              text        NOT NULL,
    type              text        NOT NULL CHECK (type IN ('http', 'https', 'socks5')),
    host              text        NOT NULL,
    port              integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username_cipher   bytea,
    password_cipher   bytea,
    region            text        NOT NULL DEFAULT '',
    remark            text        NOT NULL DEFAULT '',
    enabled           boolean     NOT NULL DEFAULT true,
    last_probe_at     timestamptz,
    last_probe_result jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- 同一工作区内节点名唯一。用显式唯一索引而不是表内 UNIQUE 约束：
-- 幂等脚本里 CREATE INDEX IF NOT EXISTS 可重复执行，内联约束做不到。
CREATE UNIQUE INDEX IF NOT EXISTS proxy_nodes_ws_name_idx
    ON proxy_nodes (workspace_id, name);

-- 出口解析按「启用节点」取池；未启用的绝大多数行不进索引。
CREATE INDEX IF NOT EXISTS proxy_nodes_ws_enabled_idx
    ON proxy_nodes (workspace_id, enabled) WHERE enabled;

-- ---------------------------------------------------------------- 迁移账本

INSERT INTO schema_migrations (name) VALUES ('migration_proxy_nodes')
ON CONFLICT (name) DO NOTHING;

COMMIT;
