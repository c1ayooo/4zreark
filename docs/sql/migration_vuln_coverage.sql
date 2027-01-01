-- 漏洞复测覆盖账本：每个任务里的每个目标记录本轮漏洞扫描的模板集与执行结果。
-- 只有 complete=true（所有「目标×模板」对都明确执行，无失败/超时/panic/截断）
-- 才允许把该目标对应模板下、本轮未再命中的旧 new/confirmed 漏洞自动转 fixed。
-- 空模板集、扫描器不可用、执行错误、任务中断都保留 complete=false。
BEGIN;

CREATE TABLE IF NOT EXISTS vuln_scan_coverage (
    id             bigserial   PRIMARY KEY,
    workspace_id   char(24)    NOT NULL DEFAULT '',
    project_id     bigint      NOT NULL DEFAULT 0,
    task_id        char(24)    NOT NULL,
    target         text        NOT NULL,
    template_ids   text[]      NOT NULL DEFAULT '{}',
    pairs_total    int         NOT NULL DEFAULT 0,
    pairs_matched  int         NOT NULL DEFAULT 0,
    pairs_clean    int         NOT NULL DEFAULT 0,
    pairs_executed int         NOT NULL DEFAULT 0,
    pairs_failed   int         NOT NULL DEFAULT 0,
    complete       boolean     NOT NULL DEFAULT false,
    reason         text        NOT NULL DEFAULT '',
    scanned_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (task_id, target)
);

CREATE INDEX IF NOT EXISTS vuln_scan_coverage_project_idx
    ON vuln_scan_coverage (project_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS vuln_scan_coverage_task_idx
    ON vuln_scan_coverage (task_id);

INSERT INTO schema_migrations (name) VALUES ('migration_vuln_coverage')
ON CONFLICT DO NOTHING;

COMMIT;
