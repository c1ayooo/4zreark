-- GitHub 泄露命中按项目隔离。
-- 存量行按 rule_name 的「项目名: 规则名」前缀回填 project_id；
-- 回填不到的历史行保留 0，仅全局管理视图可见。
--
-- 注意：github_leak_findings 由运行时建表（internal/githubleak/store.go 的
-- NewStore Ensure，DDL 已含 project_id、回填与 identity 索引的完整结构），
-- 而本迁移跑在首次启动之前——全新库里还没有这张表，此前会在这里整脚本
-- 失败、apply_all 退出码 1。表不存在时整体跳过（RETURN 只能退出 DO 块，
-- 所以全部语句都必须放在 IF 之内），等运行时建好完整结构；
-- 只有存量库（旧版运行时建过缺列表）才真正执行下面的迁移。
DO $$
BEGIN
  IF to_regclass('github_leak_findings') IS NULL THEN
    RAISE NOTICE 'github_leak_findings 不存在（全新库由运行时建表），跳过项目隔离迁移';
    RETURN;
  END IF;

  ALTER TABLE github_leak_findings
    ADD COLUMN IF NOT EXISTS project_id BIGINT NOT NULL DEFAULT 0;

  UPDATE github_leak_findings f
     SET project_id = p.id
    FROM projects p
   WHERE f.project_id = 0
     AND f.rule_name LIKE p.name || ':%';

  CREATE INDEX IF NOT EXISTS github_leak_findings_project_idx
    ON github_leak_findings(project_id, last_seen_at DESC);

  -- 同一仓库/路径/密钥若被多个项目规则命中，应各自保留一条，
  -- 因此唯一键必须包含 project_id。
  DROP INDEX IF EXISTS github_leak_findings_identity_idx;
  CREATE UNIQUE INDEX IF NOT EXISTS github_leak_findings_identity_idx
    ON github_leak_findings(project_id, repository, path, blob_sha, keyword,
                            secret_type, line_number, fingerprint);
END $$;
