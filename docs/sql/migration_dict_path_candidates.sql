-- 路径发布候选（目录扫描路径 → 置信度 → 人工审批 → 推送模板仓，2026-12-28）
-- 前置：migration_site_routes.sql（site_routes）、dict_learning 表（repo/dict_learning_repo.go 运行期幂等建）
--
-- 事实源：dict_learning（kind='path'）晋升热词 × site_routes 独立站点数。
-- 候选进本表待审，管理员审批通过后才进入发布范围；未审批的候选不参与发布，
-- 已晋升热词仍按 dict_learning 原语义喂扫描（本表不是扫描词表的门）。
-- 发布走 poc_publish 队列写 4zrecon-template 的 dicts/dirscan/<分类>.txt，
-- 与 learned 指纹回灌同一套开关、凭据与工作克隆；发布动作只能手动触发。
-- 为什么自研（硬规则 13）：词表反馈类工具（Assetnote wordlist 链、wordlistctl、
-- onefastdash 等）都只做「下载现成词表」或本地聚合，没有「平台内聚合 → 审批 →
-- 回灌私有词表仓」的成熟实现；self-hosted 词表协作多为 git 手工维护。

BEGIN;

CREATE TABLE IF NOT EXISTS dict_path_candidates (
    id            BIGSERIAL PRIMARY KEY,
    value         TEXT        NOT NULL,                     -- 归一化路径（无 query/锚，dict_learning 同源）
    category      TEXT        NOT NULL DEFAULT 'misc',      -- admin/api/actuator/config/backup/upload/dev/misc
    hits          INT         NOT NULL DEFAULT 0,           -- dict_learning 任务命中数
    host_count    INT         NOT NULL DEFAULT 0,           -- site_routes 独立站点数
    score         INT         NOT NULL DEFAULT 0,           -- 置信度 0-100
    status        TEXT        NOT NULL DEFAULT 'pending',   -- pending | approved | rejected | published
    sample_hosts  JSONB       NOT NULL DEFAULT '[]'::jsonb, -- [{host,project_id}] 至多 10 条
    decided_at    TIMESTAMPTZ,
    publish_log_id BIGINT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (value)
);

CREATE INDEX IF NOT EXISTS dict_path_candidates_status_idx
    ON dict_path_candidates (status, score DESC, updated_at DESC);

CREATE TABLE IF NOT EXISTS dict_publish_log (
    id          BIGSERIAL PRIMARY KEY,
    category    TEXT        NOT NULL DEFAULT '',              -- 空表示一次多分类发布
    path        TEXT        NOT NULL DEFAULT '',              -- 模板仓内路径 dicts/dirscan/<分类>.txt
    entry_count INT         NOT NULL DEFAULT 0,
    status      TEXT        NOT NULL,                         -- published | skipped | failed
    commit      TEXT        NOT NULL DEFAULT '',
    error       TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS dict_publish_log_created_idx
    ON dict_publish_log (created_at DESC);

INSERT INTO schema_migrations (name) VALUES ('migration_dict_path_candidates')
ON CONFLICT (name) DO NOTHING;

COMMIT;
