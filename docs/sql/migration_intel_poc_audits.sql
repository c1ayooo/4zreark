-- 防投毒审计结果（intel-module 契约 §A.6）：vuln_intel_poc_audits。
--
-- L1 静态规则审计与 L2 AI 代码审计的裁决都追加在这里，只写不更新；
-- 实体投毒风险 = 该漏洞全部载体审计结果的最大值（AGENTS §4.6），
-- 由 repo 层 RefreshPoisonRisk 回写 vuln_intel.poison_risk。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_poc_audits (
    id            bigserial   PRIMARY KEY,
    poc_id        bigint      NOT NULL REFERENCES vuln_intel_pocs(id) ON DELETE CASCADE,
    level         text        NOT NULL,                -- L1 / L2
    risk_level    text        NOT NULL DEFAULT 'safe', -- safe/suspicious/dangerous（ghintel.Inspect 同档）
    poison_risk   integer     NOT NULL DEFAULT 0,      -- 0–100
    quality_score integer     NOT NULL DEFAULT 0,      -- 0–100
    quality_grade text        NOT NULL DEFAULT '',     -- S/A/B/C（service 按 §4.6 分档后落）
    hits          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- [{file,line,rule,snippet}]
    model         text        NOT NULL DEFAULT '',     -- L2 记模型名；L1 留空
    reason        text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intel_poc_audits_poc_idx ON vuln_intel_poc_audits (poc_id, level, created_at DESC);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_poc_audits')
ON CONFLICT (name) DO NOTHING;
COMMIT;
