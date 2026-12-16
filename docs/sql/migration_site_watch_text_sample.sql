-- 站点内容巡检文本样本（巡航误报修复 P3.3）：sites 增补归一化文本样本列，
-- 存上次巡检剥标签、打平长数字后的正文前 4KB，供跨轮 token 集合 Jaccard
-- 相似度对比。runtime 由 service.EnsureSiteWatchSchema 幂等补列，本文件供
-- 全新部署走 apply_all.sh 一次到位，两边 SQL 保持一致。
BEGIN;

ALTER TABLE sites ADD COLUMN IF NOT EXISTS content_text_sample text NOT NULL DEFAULT '';

INSERT INTO schema_migrations (name) VALUES ('migration_site_watch_text_sample')
ON CONFLICT (name) DO NOTHING;

COMMIT;
