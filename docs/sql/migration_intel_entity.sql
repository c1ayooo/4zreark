-- 统一情报实体（intel-module 契约 §A.1）：vuln_intel 扩展列。
--
-- 既有列一律不动（schema_init.sql），新列承载多源归并后的统一实体口径：
--   vp_id            VP-YYYY-NNNNNN 公共编号（唯一，可为空——未归并的旧行）
--   maturity         T0–T4 成熟度（晋级只由证据驱动，见 AGENTS §4.6）
--   urgency          紧迫度指数 0–100，列表默认按它降序
--   kev/epss         CISA KEV 标记与 EPSS 评分（只升不降）
--   summary_zh       AI 研判中文摘要（原 title 保持英文不翻译）
--   verify_form      验证形态 remote_http/remote_net/local/logic/unknown
--   first_seen_at    首次收录时间（归并取更早）
--   ai_quality_score / poison_risk  研判质量分与投毒风险（全载体审计最大值）
--
-- maturity / verify_form 不加 CHECK——与 vuln_intel.severity 现状一致，
-- 白名单在 service 层校验（契约 §0.2-11），避免未来扩档要改约束。
BEGIN;

ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS vp_id           text;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS maturity        text        NOT NULL DEFAULT 'T0';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS urgency         integer     NOT NULL DEFAULT 0;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS kev             boolean     NOT NULL DEFAULT false;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS kev_date_added  timestamptz;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS epss            real;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS epss_percentile real;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS summary_zh      text        NOT NULL DEFAULT '';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS verify_form     text        NOT NULL DEFAULT 'unknown';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS first_seen_at   timestamptz;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS ai_quality_score integer;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS poison_risk     integer     NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS intel_vp_id_uniq ON vuln_intel (vp_id) WHERE vp_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS intel_maturity_idx ON vuln_intel (maturity, urgency DESC);
-- 高危待捕：critical/high 且 T0/T1（AGENTS §4.6 口径），partial index 供追踪队列扫描。
CREATE INDEX IF NOT EXISTS intel_hunting_idx ON vuln_intel (urgency DESC)
    WHERE maturity IN ('T0','T1') AND severity IN ('critical','high');
CREATE INDEX IF NOT EXISTS intel_first_seen_idx ON vuln_intel (first_seen_at DESC);

-- 历史档位 'info'（旧 mapSeverity 兜底值）回填为界面口径的待评。
UPDATE vuln_intel SET severity = 'unknown' WHERE severity = 'info';

-- VP-YYYY-NNNNNN 的流水号来源（service 层格式化；序列跨年不清零，见契约 §C.1）。
CREATE SEQUENCE IF NOT EXISTS intel_vp_seq;

INSERT INTO schema_migrations (name) VALUES ('migration_intel_entity')
ON CONFLICT (name) DO NOTHING;

COMMIT;
