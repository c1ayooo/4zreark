-- 代理型出口节点（c 代理型节点）：目标机只跑 rem 服务端，平台侧起带凭据的 SOCKS5 出口。
--
-- 本文件做三件事，全部幂等：
--   1. 新表 node_tunnels：平台侧隧道引擎的规格与运行状态。隧道密钥、带 wrapper 的
--      LINK、SOCKS 凭据三个敏感列只存 secretbox 信封串（"enc:v1:<nonce>:<ciphertext>"，
--      AES-256-GCM，密钥来自 ZRE_SECRET_KEY）的字节形式；仓储写入前校验前缀，接口与
--      界面只出掩码（AGENTS.md 硬规则 6）。
--   2. proxy_nodes 加 source（manual 手工录入｜tunnel 隧道出口）与可空 tunnel_id：隧道
--      出口在代理池里是一行 type=socks5、host=127.0.0.1、端口为本机监听端口，三域策略
--      与任务出口按现有方式引用它。
--   3. tasks 加可空 egress_id：任务指定的出口（proxy_nodes.id）。只是个引用，出口 URL
--      绝不进本列或 config。
--
-- 风格对照 migration_proxy_nodes.sql：新表一律 bigserial；时间一律 timestamptz；
-- 运行状态与探测结果用 jsonb。
-- apply_all.sh 按文件名自动拾取本文件（migration_*.sql），无需登记；本文件按字母序
-- 排在 migration_proxy_nodes.sql 之前，空库首轮会因 proxy_nodes 尚不存在被脚本延后一轮。

DO $$
BEGIN
    IF to_regclass('tasks') IS NULL OR to_regclass('scanner_nodes') IS NULL THEN
        RAISE EXCEPTION 'migration_node_tunnels.sql 依赖 tasks / scanner_nodes 表：请先执行 schema_init.sql，或直接运行 docs/sql/apply_all.sh';
    END IF;
END
$$;

BEGIN;

-- ---------------------------------------------------------------- 隧道表

CREATE TABLE IF NOT EXISTS node_tunnels (
    id                bigserial   PRIMARY KEY,
    -- 所属扫描节点（scanner_nodes.node_id）：节点删除或密钥吊销即停隧道、删记录。
    node_id           text        NOT NULL UNIQUE,
    workspace_id      char(24)    NOT NULL DEFAULT '000000000000000000000000',
    -- 本机侧形态：egress = 本机开带凭据的 SOCKS5（代理型节点）；callback 预留给回连型。
    mode              text        NOT NULL DEFAULT 'egress' CHECK (mode IN ('egress', 'callback')),
    -- 目标机 rem 服务端：-i 公告地址与监听端口（从平台看目标机）。
    target_host       text        NOT NULL,
    relay_port        integer     NOT NULL CHECK (relay_port BETWEEN 1 AND 65535),
    -- 本机监听端口：egress 是 SOCKS5 端口（只绑 127.0.0.1）。
    local_port        integer     NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
    -- 目标机上 rem 的路径；空为 /usr/local/bin/rem。
    remote_rem        text        NOT NULL DEFAULT '',
    -- 敏感列：只存 secretbox 信封串的字节形式，仓储层校验前缀。
    key_cipher        bytea       NOT NULL,
    link_cipher       bytea,
    socks_user_cipher bytea,
    socks_pass_cipher bytea,
    -- egress 形态对应的代理池行（proxy_nodes.id）。
    proxy_node_id     bigint,
    -- 最近一次已知的本机客户端进程号（引擎监督中；0 = 没有进程）。
    pid               integer     NOT NULL DEFAULT 0,
    -- 运行状态：{running, pid, probe:{ok, at, detail}, recovered:bool}。
    status            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    last_probe_at     timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE node_tunnels IS '平台侧隧道引擎（rem 出口型）：规格、加密的密钥/LINK/SOCKS 凭据与运行状态';
COMMENT ON COLUMN node_tunnels.key_cipher IS 'rem 通道密钥，secretbox 信封（enc:v1:…），永不回显';
COMMENT ON COLUMN node_tunnels.link_cipher IS '目标机服务端的带 wrapper 链接，secretbox 信封；服务端重启后失效，只用于尽力恢复';
COMMENT ON COLUMN node_tunnels.socks_pass_cipher IS '本机 SOCKS5 口令，secretbox 信封，永不回显';

CREATE INDEX IF NOT EXISTS node_tunnels_proxy_node_idx
    ON node_tunnels (proxy_node_id) WHERE proxy_node_id IS NOT NULL;

-- ---------------------------------------------------------------- 代理池扩列

ALTER TABLE proxy_nodes ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'manual';
ALTER TABLE proxy_nodes ADD COLUMN IF NOT EXISTS tunnel_id bigint;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'proxy_nodes_source_chk') THEN
        ALTER TABLE proxy_nodes
            ADD CONSTRAINT proxy_nodes_source_chk CHECK (source IN ('manual', 'tunnel'));
    END IF;
END $$;

-- 一条隧道只对应一个代理池行。
CREATE UNIQUE INDEX IF NOT EXISTS proxy_nodes_tunnel_idx
    ON proxy_nodes (tunnel_id) WHERE tunnel_id IS NOT NULL;

COMMENT ON COLUMN proxy_nodes.source IS 'manual = 手工录入；tunnel = 代理型节点的隧道出口（地址与凭据由隧道维护，只绑 127.0.0.1）';
COMMENT ON COLUMN proxy_nodes.tunnel_id IS 'source=tunnel 时指向 node_tunnels.id';

-- ---------------------------------------------------------------- 任务出口

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS egress_id bigint;

COMMENT ON COLUMN tasks.egress_id IS '任务指定的出口（proxy_nodes.id）；空 = 跟随三域策略。只是引用，出口 URL 不落库';

-- ---------------------------------------------------------------- 迁移账本

INSERT INTO schema_migrations (name) VALUES ('migration_node_tunnels')
ON CONFLICT (name) DO NOTHING;

COMMIT;
