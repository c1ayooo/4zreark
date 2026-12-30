-- 子域词表发布（2026-12-30）：子域爆破热词与目录路径同走「学习 → 候选 → 审批 →
-- 推送模板仓 dicts/subdomain/<分类>.txt → 同步回灌」闭环。
-- ① dict_path_candidates 加 kind 列复用一张候选表（唯一键 value → (kind, value)）；
-- ② 新增 dict_learning_roots 记录标签×根域观测——子域词表的价值信号是
--    「独立根域数」（api 出现在 20 个根域下比 1 个根域下更值得进词表），
--    学习侧在计频时顺带落 (标签, 根域)，候选生成时数 DISTINCT root。
-- 前置：migration_dict_path_candidates.sql（候选表＋发布日志）。

BEGIN;

ALTER TABLE dict_path_candidates ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'path';

-- 唯一键 value → (kind, value)：旧约束是建表内联 UNIQUE (value)，名字按 PG 默认
-- 规则 dict_path_candidates_value_key；已迁移过的库直接跳过。
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'dict_path_candidates'::regclass
           AND conname = 'dict_path_candidates_value_key'
    ) THEN
        ALTER TABLE dict_path_candidates DROP CONSTRAINT dict_path_candidates_value_key;
    END IF;
END $$;

ALTER TABLE dict_path_candidates DROP CONSTRAINT IF EXISTS dict_path_candidates_kind_value_key;
ALTER TABLE dict_path_candidates
    ADD CONSTRAINT dict_path_candidates_kind_value_key UNIQUE (kind, value);

-- 标签×根域观测（幂等 upsert，学习侧写、候选生成侧读）。
CREATE TABLE IF NOT EXISTS dict_learning_roots (
    id              BIGSERIAL PRIMARY KEY,
    kind            TEXT        NOT NULL DEFAULT 'subdomain',
    value           TEXT        NOT NULL,                 -- 热词（子域首标签）
    root_domain     TEXT        NOT NULL,                 -- 观测到该词的根域（授权边界内）
    last_project_id BIGINT      NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (kind, value, root_domain)
);

CREATE INDEX IF NOT EXISTS dict_learning_roots_value_idx
    ON dict_learning_roots (kind, value);

INSERT INTO schema_migrations (name) VALUES ('migration_dict_subdomain_publish')
ON CONFLICT (name) DO NOTHING;

COMMIT;
