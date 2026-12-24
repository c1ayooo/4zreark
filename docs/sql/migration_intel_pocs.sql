-- 载体索引（intel-module 契约 §A.4）：vuln_intel_pocs ＋ vuln_intel_poc_snapshots。
--
-- 情报实体下的 PoC / 模板 / 脚本 / HTTP 报文索引；与 pocs（扫描模板库）、
-- 哨兵 artifact 靠 origin/external_key 关联，不复制内容（AGENTS §4.5）。
-- verified 只能由验证流水线写（契约 §0.2-5）；audit_state 由防投毒审计回写；
-- best 是 P05 左栏的"最优"主入口精选。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_pocs (
    id             bigserial   PRIMARY KEY,
    intel_id       bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    kind           text        NOT NULL DEFAULT 'nuclei_yaml',
    purpose        text        NOT NULL DEFAULT 'attack',
    origin         text        NOT NULL DEFAULT 'github',   -- github/sentinel/poclib/manual/template_repo
    external_key   text        NOT NULL DEFAULT '',         -- github=`owner/repo<path>`；sentinel=`artifact:<id>`；poclib=`pocs:<id>`
    title          text        NOT NULL DEFAULT '',
    repo_full_name text        NOT NULL DEFAULT '',
    repo_path      text        NOT NULL DEFAULT '',
    url            text        NOT NULL DEFAULT '',
    stars          integer     NOT NULL DEFAULT 0,
    verdict        text        NOT NULL DEFAULT '',
    triage_score   integer     NOT NULL DEFAULT 0,
    quar_sha256    text        NOT NULL DEFAULT '',         -- ghintel/quarantine 内容寻址
    audit_state    text        NOT NULL DEFAULT 'pending',  -- pending/pass/suspicious/dangerous
    verified       boolean     NOT NULL DEFAULT false,      -- 只能由验证流水线写（契约 §0.2-5）
    verified_at    timestamptz,
    lang           text        NOT NULL DEFAULT '',         -- python/ruby/powershell/go/shell/yaml
    best           boolean     NOT NULL DEFAULT false,      -- 主入口精选（P05 最优）
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, origin, external_key)
);
CREATE INDEX IF NOT EXISTS intel_pocs_intel_idx ON vuln_intel_pocs (intel_id, kind);
CREATE INDEX IF NOT EXISTS intel_pocs_audit_idx ON vuln_intel_pocs (audit_state);

CREATE TABLE IF NOT EXISTS vuln_intel_poc_snapshots (
    id           bigserial   PRIMARY KEY,
    poc_id       bigint      NOT NULL REFERENCES vuln_intel_pocs(id) ON DELETE CASCADE,
    repo         text        NOT NULL DEFAULT '',
    commit_sha   text        NOT NULL DEFAULT '',
    version      text        NOT NULL DEFAULT '',   -- V1/V2…（按 poc 内序号）
    size_bytes   bigint      NOT NULL DEFAULT 0,
    sha256       text        NOT NULL DEFAULT '',
    storage_path text        NOT NULL DEFAULT '',   -- data/intel/archives/ 下的相对路径
    file_count   integer     NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intel_poc_snapshots_poc_idx ON vuln_intel_poc_snapshots (poc_id, created_at DESC);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_pocs')
ON CONFLICT (name) DO NOTHING;
COMMIT;
