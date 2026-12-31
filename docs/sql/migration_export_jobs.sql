-- 导出中心（异步导出任务）：任务全维度 / 资产筛选导出入队、进度、失败重试与过期清理。
--
-- 设计要点：
--   * 仅保存构建参数与结果文件元信息，不保存 xlsx 二进制；文件落在数据目录 exports/ 下，
--     路径只由服务端生成，下载按 file_path 且校验必须位于导出目录内。
--   * project_id 可空（任务导出不绑项目）；不设外键，项目删除后历史导出仍可追溯/清理。
--   * running 作业由服务启动时统一标 failed（单控制面、全局单并发），queued 重新入队。
--   * 成功作业 expires_at = finished_at + 7 天；过期后按行清理文件与记录。

BEGIN;

CREATE TABLE IF NOT EXISTS export_jobs (
    id          char(24)    PRIMARY KEY,
    project_id  bigint,
    kind        text        NOT NULL CHECK (kind IN ('task', 'assets')),
    params      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    status      text        NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    progress    integer     NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
    file_name   text        NOT NULL DEFAULT '',
    file_path   text        NOT NULL DEFAULT '',
    file_size   bigint      NOT NULL DEFAULT 0,
    error       text        NOT NULL DEFAULT '',
    created_by  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    started_at  timestamptz,
    finished_at timestamptz,
    expires_at  timestamptz
);

COMMENT ON TABLE export_jobs IS '导出中心异步导出任务';
COMMENT ON COLUMN export_jobs.params IS '创建参数：task={task_id}；assets=AssetQuery 语义的 snake_case 参数';
COMMENT ON COLUMN export_jobs.file_path IS '服务端生成的导出文件绝对路径（位于导出目录内），不通过 API 暴露';

CREATE INDEX IF NOT EXISTS export_jobs_created_at_idx
    ON export_jobs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS export_jobs_project_id_idx
    ON export_jobs (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS export_jobs_created_by_idx
    ON export_jobs (created_by, created_at DESC);
CREATE INDEX IF NOT EXISTS export_jobs_status_idx
    ON export_jobs (status, created_at);
CREATE INDEX IF NOT EXISTS export_jobs_expires_at_idx
    ON export_jobs (expires_at) WHERE expires_at IS NOT NULL;

INSERT INTO schema_migrations (name) VALUES ('migration_export_jobs')
ON CONFLICT (name) DO NOTHING;

COMMIT;
