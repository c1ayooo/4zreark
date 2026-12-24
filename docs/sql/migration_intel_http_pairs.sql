-- HTTP 报文工作台（intel-module 契约 §A.5）：vuln_intel_http_pairs。
--
-- 从已归档 nuclei 模板静态推演出的请求/预期响应（规则推演，非真实流量，
-- 平台不发复现请求——契约 §0.2-4）。dedup_key（模板 id+path）保证同一模板
-- 重复推演幂等。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_http_pairs (
    id                bigserial   PRIMARY KEY,
    intel_id          bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    poc_id            bigint      REFERENCES vuln_intel_pocs(id) ON DELETE SET NULL,
    title             text        NOT NULL DEFAULT '',
    variables         jsonb       NOT NULL DEFAULT '{}'::jsonb, -- {"marker":"…","vars":{…}}
    raw_request       text        NOT NULL DEFAULT '',
    expected_response text        NOT NULL DEFAULT '',          -- 规则推演，非真实流量
    match_rules       jsonb       NOT NULL DEFAULT '[]'::jsonb, -- ["status_code == 200", …]
    curl              text        NOT NULL DEFAULT '',
    dedup_key         text        NOT NULL DEFAULT '',          -- 同一模板重复推演幂等
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, dedup_key)
);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_http_pairs')
ON CONFLICT (name) DO NOTHING;
COMMIT;
