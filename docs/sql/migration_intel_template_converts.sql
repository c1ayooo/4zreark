-- 情报 PoC → 模板转换处置表（intel-module 契约 §C.14）：vuln_intel_template_converts。
--
-- 情报载体（vuln_intel_pocs，T2+）的分级处置台账：高危好利用的载体转成
-- neutron 模板（T3+/T4 自动入 pocs 库 origin='intel'，T2 待审），其余原文
-- 归档到模板仓 archive/<CVE|VP>/（不进扫描链）。状态机：
--   candidate → converted → imported → published（转模板分支）
--   candidate → pending_review → imported（T2 待人工确认）
--   candidate → archived → published（归档分支）
--   任意 → skipped / failed
-- UNIQUE(poc_id, origin_hash)：同一载体同一内容指纹只有一行处置台账，
-- 内容变化（origin_hash 变）产生新行——旧的已处置结论不受影响。
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_template_converts (
    id                  bigserial   PRIMARY KEY,
    intel_id            bigint      NOT NULL,              -- vuln_intel.id（实体可能被删，不设外键）
    poc_id              bigint      NOT NULL,              -- vuln_intel_pocs.id
    vpid                text        NOT NULL DEFAULT '',   -- VP-YYYY-NNNNNN
    cve                 text        NOT NULL DEFAULT '',
    source_kind         text        NOT NULL DEFAULT '',   -- nuclei_yaml/http_pair/script
    severity            text        NOT NULL DEFAULT '',
    maturity_at_convert text        NOT NULL DEFAULT '',   -- 处置时的成熟度（T2..T4）
    disposition         text        NOT NULL DEFAULT '',   -- convert（转模板）/ archive（归档）
    status              text        NOT NULL DEFAULT 'candidate',
    template_id         text        NOT NULL DEFAULT '',   -- 入库后回填 pocs.template_id
    origin_hash         text        NOT NULL DEFAULT '',   -- 载体内容指纹（sha256），变化即新一轮处置
    archive_path        text        NOT NULL DEFAULT '',   -- 归档分支：模板仓 archive/ 相对路径
    skip_reason         text        NOT NULL DEFAULT '',
    draft_content       text        NOT NULL DEFAULT '',  -- AI 草稿（T2 待审行存生成物，确认入库不重烧 token）
    error               text        NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (poc_id, origin_hash)
);
CREATE INDEX IF NOT EXISTS intel_converts_status_idx ON vuln_intel_template_converts (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS intel_converts_intel_idx ON vuln_intel_template_converts (intel_id);
COMMIT;
