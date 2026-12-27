-- 资产 12 维视图（ARL-Next 基线，docs/contracts/arl-baseline.md §2）：服务维度。
--
-- site_endpoints 补 service / product / version 三列：服务识别的结论
-- （service_identify 任务的 fingerprintx 真实协议握手，service/executor_exposure.go；
-- 流水线端口指纹，service/pipeline/fingerprint_module.go scanPortFingerprint）
-- 落在这三列上，服务页签按 service/product/version 筛选端点行。
-- scheme 仍是既有 CHECK（http/https/tcp）：非 HTTP 协议统一落 tcp。
--
-- 幂等：可重复执行。
-- 迁移账本：与同批 migration_project_groups / migration_site_notes 同一口径记账，
-- 文件尾写 schema_migrations（schema_init 建表在前，apply_all.sh 顺序执行无依赖问题）。

ALTER TABLE site_endpoints ADD COLUMN IF NOT EXISTS service text NOT NULL DEFAULT '';
ALTER TABLE site_endpoints ADD COLUMN IF NOT EXISTS product text NOT NULL DEFAULT '';
ALTER TABLE site_endpoints ADD COLUMN IF NOT EXISTS version text NOT NULL DEFAULT '';

-- 服务维度的入口查询总是先按项目筛站点再连端点（site_endpoints_site_idx 驱动），
-- 这个部分索引只服务「已识别服务」的窄集，写入开销可忽略（空串不进索引）。
CREATE INDEX IF NOT EXISTS site_endpoints_service_idx
    ON site_endpoints (service) WHERE service <> '';

-- ---------------------------------------------------------------- 迁移账本

INSERT INTO schema_migrations (name) VALUES ('migration_site_endpoints_service')
ON CONFLICT (name) DO NOTHING;
