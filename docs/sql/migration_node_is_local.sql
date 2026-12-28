-- 本机自动节点：scanner_nodes.is_local 标记「平台控制面进程自己注册的本机节点」。
-- 控制面启动即注册本机节点（节点页标「本机」）；远程 worker 与手动创建的记录为 false。
-- 存量行的 is_local 取默认 false，控制面下次启动重新注册时由运行时补置位。
BEGIN;

ALTER TABLE scanner_nodes
    ADD COLUMN IF NOT EXISTS is_local boolean NOT NULL DEFAULT false;

INSERT INTO schema_migrations (name) VALUES ('migration_node_is_local')
ON CONFLICT (name) DO NOTHING;

COMMIT;
