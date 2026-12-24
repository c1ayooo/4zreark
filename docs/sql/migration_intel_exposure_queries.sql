-- 资产暴露面排查指纹（intel-module 契约 §A.7）：vuln_intel_exposure_queries。
--
-- AI 生成的 FOFA / 鹰图（hunter）排查语句。syntax_valid=false 的语句
-- 不对前端展示（UI-DESIGN §6.3.1），repo 层 ListQueries(onlyValid) 同口径过滤。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_exposure_queries (
    id           bigserial   PRIMARY KEY,
    intel_id     bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    engine       text        NOT NULL,                -- fofa / hunter（鹰图）
    query        text        NOT NULL,
    syntax_valid boolean     NOT NULL DEFAULT false,  -- 校验不通过的语句不对前端展示（UI-DESIGN §6.3.1）
    invalid_note text        NOT NULL DEFAULT '',
    model        text        NOT NULL DEFAULT '',
    validated_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, engine, query)
);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_exposure_queries')
ON CONFLICT (name) DO NOTHING;
COMMIT;
