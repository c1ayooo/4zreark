-- AI 研判扩展列（intel-module 契约 §A.3）。
--
-- vuln_intel_analysis 既有表只有结构没有写入方（AGENTS §7.3-6），既有列不动，
-- 这里补齐五段固定结构报告、报告质量分、投毒风险、逐字校验过的证据与用量。
BEGIN;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS report_md     text        NOT NULL DEFAULT '';
-- report_md 为整篇 Markdown，含固定五段标题：
--   ## 1. 漏洞原理 / ## 2. 影响范围 / ## 3. 触发条件与危害
--   / ## 4. 风险与处置优先级 / ## 5. 修复与缓解
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS quality_score integer;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS poison_risk   integer     NOT NULL DEFAULT 0;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS evidence      jsonb       NOT NULL DEFAULT '[]'::jsonb;
-- evidence：[{quote, source_url, found}]——quote 必须能在原文逐字找到（applyEvidenceCheck 同口径）。
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS usage_json    jsonb       NOT NULL DEFAULT '{}'::jsonb;
-- usage_json：{input_tokens, output_tokens, cost_usd}；明细仍写 llm_usage。
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS ai_generated  boolean     NOT NULL DEFAULT true;
INSERT INTO schema_migrations (name) VALUES ('migration_intel_analysis')
ON CONFLICT (name) DO NOTHING;
COMMIT;
