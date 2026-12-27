-- GitHub 泄露命中处置状态（研判工作台）：幂等迁移，双序兼容。
--
-- 为什么整脚本自建表：github_leak_findings 平时由运行时建表
-- （internal/githubleak/store.go NewStore），但 apply_all 在首次启动之前执行，
-- 全新库里还没有这张表。本迁移照抄 store.go 的完整 DDL 先建表，使
--   A. 空库（apply_all 先行）：迁移自建完整结构 → 启动时运行时 DDL 全部 IF NOT EXISTS 空转；
--   B. 存量库（运行时建过表）：CREATE TABLE IF NOT EXISTS 空转，ALTER/索引补齐增量；
-- 两种顺序收敛到同一结构。
--
-- 与 internal/githubleak/store.go NewStore 的 DDL 同笔维护：改一处必须改另一处。
--
-- 状态机（status.go 是唯一事实源）：new（待研判）→ triaged（已确认）/
-- false_positive（误报）/ resolved（已处置，含忽略办结）；任意处置态可回退 new。
-- 处置审计为轻量列：status_changed_by / status_reason / status_changed_at。
--
-- 请求稿曾写「ADD COLUMN status DEFAULT 'pending'」：不采用——该列在建表 DDL 里
-- 早已存在且 CHECK 只认 new/triaged/false_positive/resolved，写入 'pending' 会
-- 直接违反约束；工作台语义映射为 pending=new、confirmed=triaged、ignored=resolved，
-- 词汇以代码现状为准。索引同理：表无 created_at 列，列表/导出统一按 last_seen_at
-- 排序，status 索引建在 (status, last_seen_at DESC)。

CREATE TABLE IF NOT EXISTS github_leak_findings (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'new' CHECK(status IN('new','triaged','false_positive','resolved')),
    rule_name TEXT NOT NULL DEFAULT 'legacy',
    keyword TEXT NOT NULL,
    repository TEXT NOT NULL,
    path TEXT NOT NULL,
    blob_sha TEXT NOT NULL,
    line_number INTEGER NOT NULL DEFAULT 0,
    secret_type TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN('likely','suspected')),
    severity TEXT NOT NULL CHECK(severity IN('critical','high','medium','low')),
    fingerprint TEXT NOT NULL,
    masked_excerpt TEXT NOT NULL,
    html_url TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);

-- 历史遗留：指纹进 identity 键之前按 (repository, path, blob_sha, keyword,
-- secret_type…) 建的唯一约束全部退役（照抄 store.go 的清理块）。
DO $github_leak_migration$
DECLARE old_constraint TEXT;
BEGIN
    FOR old_constraint IN
        SELECT conname FROM pg_constraint
        WHERE conrelid='github_leak_findings'::regclass AND contype='u'
          AND pg_get_constraintdef(oid) LIKE 'UNIQUE (repository, path, blob_sha, keyword, secret_type%'
          AND pg_get_constraintdef(oid) NOT LIKE '%fingerprint%'
    LOOP
        EXECUTE format('ALTER TABLE github_leak_findings DROP CONSTRAINT %I', old_constraint);
    END LOOP;
END $github_leak_migration$;

ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS rule_name TEXT NOT NULL DEFAULT 'legacy';

-- 历史遗留：不含 fingerprint 的旧 identity 索引由下方唯一索引替换（照抄 store.go）。
DO $github_leak_identity_migration$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname=current_schema() AND indexname='github_leak_findings_identity_idx'
          AND POSITION('fingerprint' IN LOWER(indexdef))=0
    ) THEN
        EXECUTE 'DROP INDEX IF EXISTS github_leak_findings_identity_idx';
    END IF;
END $github_leak_identity_migration$;

ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS secret_value TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS secret_key TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS verify_status TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS verify_evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS source_updated_at TIMESTAMPTZ;
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS score_reasons JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS project_id BIGINT NOT NULL DEFAULT 0;

-- 处置审计（本次迁移增量；store.go 运行时 DDL 同步维护）。
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS status_changed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS status_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS status_changed_at TIMESTAMPTZ;

-- 防御性兜底：极端存量库缺 status 列时按现有状态机词汇补齐
-- （默认 'new'=待研判；不能写请求稿里的 'pending'，见文件头说明）。
ALTER TABLE github_leak_findings ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'new';
DO $github_leak_status_check$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='github_leak_findings'::regclass AND contype='c'
          AND pg_get_constraintdef(oid) LIKE '%status%' AND pg_get_constraintdef(oid) LIKE '%triaged%'
    ) THEN
        EXECUTE 'ALTER TABLE github_leak_findings ADD CHECK (status IN(''new'',''triaged'',''false_positive'',''resolved''))';
    END IF;
END $github_leak_status_check$;

-- 存量行按「项目名: 规则名」前缀回填 project_id（照抄 store.go；projects 由
-- core 迁移在更早步骤建成，两序均可用）。
UPDATE github_leak_findings f
   SET project_id = p.id
  FROM projects p
 WHERE f.project_id = 0
   AND f.rule_name LIKE p.name || ':%';

CREATE INDEX IF NOT EXISTS github_leak_findings_project_idx
    ON github_leak_findings(project_id, last_seen_at DESC);

-- 去重键（项目隔离后含 project_id；同仓库/路径/密钥被多个项目规则命中各自保留）。
DROP INDEX IF EXISTS github_leak_findings_identity_idx;
CREATE UNIQUE INDEX IF NOT EXISTS github_leak_findings_identity_idx
    ON github_leak_findings(project_id, repository, path, blob_sha, keyword,
                            secret_type, line_number, fingerprint);

-- 处置看板按状态筛最新：注意表没有 created_at 列，用 last_seen_at（与列表排序一致）。
CREATE INDEX IF NOT EXISTS github_leak_findings_status_idx ON github_leak_findings(status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS github_leak_findings_keyword_idx ON github_leak_findings(keyword, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS github_leak_findings_confidence_idx ON github_leak_findings(confidence, last_seen_at DESC);
