-- tasks.type 约束补录 T5/T7 任务类型：service_identify（含历史值 service_detect）、
-- exposure_scan、clue_hunt。这些类型上线时只改了 Go 侧枚举，
-- pgsql 的 CHECK 约束没同步，导致独立任务落库报 tasks_type_chk 违约。
--
-- 注意：本文件与 migration_collection_tasks.sql 都会重建 tasks_type_chk，
-- 两份 IN 列表必须保持一致。本文件按字母序在 collection_tasks 之后执行，
-- 此前漏掉 collection 曾把该约束打回旧版，信息收集任务建不出来
--（violates check constraint "tasks_type_chk"）。
BEGIN;

ALTER TABLE tasks DROP CONSTRAINT tasks_type_chk;

ALTER TABLE tasks ADD CONSTRAINT tasks_type_chk
    CHECK (type IN ('asset_discovery','port_scan','fingerprint','vuln_scan','subdomain',
                    'takeover','dir_scan','crawler','bruteforce','monitor','full','custom',
                    'collection','service_identify','service_detect','exposure_scan','clue_hunt'));

INSERT INTO schema_migrations (name) VALUES ('migration_tasks_type_t5')
ON CONFLICT (name) DO NOTHING;

COMMIT;
