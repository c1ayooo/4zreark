-- 外部编号表（intel-module 契约 §A.2）：统一实体的多编号关联。
--
-- 同一漏洞在 CVE / GHSA / CNVD / CNNVD / QVD / EUVD 各源编号不同，
-- 跨源归并去重的依据就是 (id_type, id_value) 全局唯一；id_type='source_key'
-- 保留基座 vulnmonitor 的原 unique_key，让老数据在归并后仍能按源键找回。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_aliases (
    id         bigserial   PRIMARY KEY,
    intel_id   bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    id_type    text        NOT NULL,            -- 白名单见契约 §0.2-11；source_key=原 unique_key
    id_value   text        NOT NULL,
    source     text        NOT NULL DEFAULT '', -- 首次收录来源（threatbook/nvd/ghsa/…）
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id_type, id_value)
);
CREATE INDEX IF NOT EXISTS intel_aliases_intel_idx ON vuln_intel_aliases (intel_id);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_aliases')
ON CONFLICT (name) DO NOTHING;
COMMIT;
