-- KEV 源实体的「首次收录」改用 KEV 收录日期（幂等回填）。
--
-- 归并器早期把没有 published_at 的内核行一律按同步时间落 first_seen_at，结果是
-- 整个 KEV 目录（约 1900 条）全部「首次收录」在同一天：态势趋势堆成一根柱子、
-- 年份下拉没有意义。现在归并器按「published_at → KEV 收录日期 → 同步时间」取值，
-- 本迁移把存量行按同一口径回填（只提前不推迟：kev_date_added 一定早于同步时间）。
BEGIN;
UPDATE vuln_intel v
   SET first_seen_at = c.kev_date_added
  FROM vuln_cves c
 WHERE v.cve = c.cve_id
   AND c.published_at IS NULL
   AND c.kev_date_added IS NOT NULL
   AND (v.first_seen_at IS NULL OR v.first_seen_at > c.kev_date_added);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_first_seen_kev')
ON CONFLICT (name) DO NOTHING;
COMMIT;
