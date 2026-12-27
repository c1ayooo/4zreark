-- 集团层（docs/contracts/arl-baseline.md §2「asset_group 集团」行 ＋ §8 不变量）· P2 资产域
-- 概念对齐：ARL-Next 的 asset_group → 本仓 project_groups ＋ projects.group_id。
--
-- 红线（契约 §8，逐条对照）：
--   * 集团只做归集与汇总，不参与授权——权限仍挂项目（project:read / project:write），
--     跨项目聚合走显式 group_id 参数且受权限码约束；
--   * 新表一律 bigserial；本文件是幂等 DDL，可重复执行；
--   * 既有表只加列：projects 只新增 group_id，不动任何既有列。
--
-- 风格对照 schema_governance.sql：workspace_id char(24)（同 projects.workspace_id，
-- 默认零 oid，租户边界）；时间一律 timestamptz；业务键建唯一索引。
-- apply_all.sh 按文件名自动拾取本文件（migration_*.sql），无需登记。

DO $$
BEGIN
    IF to_regclass('projects') IS NULL THEN
        RAISE EXCEPTION 'migration_project_groups.sql 依赖 projects 表：请先执行 schema_init.sql 与 migration_assets_p0.sql，或直接运行 docs/sql/apply_all.sh';
    END IF;
END
$$;

BEGIN;

-- ---------------------------------------------------------------- 集团表

CREATE TABLE IF NOT EXISTS project_groups (
    id           bigserial   PRIMARY KEY,
    workspace_id char(24)    NOT NULL DEFAULT '000000000000000000000000',
    name         text        NOT NULL,
    description  text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- 同一工作区内集团名唯一。用显式唯一索引而不是表内 UNIQUE 约束：
-- 幂等脚本里 CREATE INDEX IF NOT EXISTS 可重复执行，内联约束做不到。
CREATE UNIQUE INDEX IF NOT EXISTS project_groups_ws_name_idx
    ON project_groups (workspace_id, name);

-- ---------------------------------------------------------------- projects 只加一列

-- 集团 ↔ 项目的归属。不写 ON DELETE：默认 NO ACTION，
-- 删除仍被项目引用的集团会在数据库层被拒绝（service 层先做同名拒绝并给出中文提示，
-- FK 是最后一道兜底，防并发窗口）。
ALTER TABLE projects ADD COLUMN IF NOT EXISTS group_id bigint REFERENCES project_groups(id);

-- 反向查询「集团旗下项目」走这个索引；未归集的项目（绝大多数）不进索引。
CREATE INDEX IF NOT EXISTS projects_group_idx ON projects (group_id) WHERE group_id IS NOT NULL;

-- ---------------------------------------------------------------- 迁移账本

INSERT INTO schema_migrations (name) VALUES ('migration_project_groups')
ON CONFLICT (name) DO NOTHING;

COMMIT;
