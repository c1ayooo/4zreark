-- 资产 12 维视图（ARL-Next 基线，docs/contracts/arl-baseline.md §2）：C 段聚合与指纹统计。
-- 两个 PG 视图，数据全部来自既有表（sites / fingerprint_hits / fingerprint_rules），不建新表。
--
-- 视图名不带 schema 前缀，跟随连接的 search_path（与 migration_enterprise_capital.sql
-- 同一约定；zre schema 由 DSN 的 search_path 带入）。
-- 幂等：CREATE OR REPLACE VIEW 可重复执行（首次创建即定型列清单，后改列名需先 DROP）。
-- 迁移账本：与同批 migration_project_groups / migration_site_notes 同一口径记账，
-- 文件尾写 schema_migrations（schema_init 建表在前，apply_all.sh 顺序执行无依赖问题）。

-- C 段聚合：sites.ip 按 /24 聚合，供「C 段」页签。
--   cidr       C 段地址（如 1.2.3.0/24）
--   ip_count   段内不同 IP 数
--   host_count 段内站点（域名）数
--   last_seen  段内站点最近活跃时间
-- 只聚合 IPv4：C 段是 IPv4 概念，IPv6 的前缀聚合口径另议（family(ip)=4 排除 v6 行）。
CREATE OR REPLACE VIEW asset_cip_stats AS
SELECT s.project_id,
       set_masklen(network(s.ip), 24)::text AS cidr,
       count(DISTINCT s.ip)                 AS ip_count,
       count(*)                             AS host_count,
       max(s.last_seen)                     AS last_seen
  FROM sites s
 WHERE s.ip IS NOT NULL
   AND family(s.ip) = 4
 GROUP BY s.project_id, set_masklen(network(s.ip), 24);

-- 指纹统计：fingerprint_hits 按（项目 × 规则）聚合，供「指纹统计」页签。
--   site_count       命中站点数（fingerprint_hits 主键是 (site_id, rule_id)，count(*) 即站点数）
--   last_observed_at 最近一次命中时间
-- 按 (project_id, rule_id) 分组：命中行挂在站点上，项目过滤在视图内完成，
-- 没有命中的规则不出现（统计口径 = 实际命中，不是规则库清单）。
CREATE OR REPLACE VIEW asset_fingerprint_stats AS
SELECT s.project_id,
       fr.id               AS rule_id,
       fr.name             AS rule_name,
       fr.category         AS category,
       fr.source           AS rule_source,
       fr.enabled          AS enabled,
       count(*)            AS site_count,
       max(fh.observed_at) AS last_observed_at
  FROM fingerprint_hits fh
  JOIN sites s              ON s.id = fh.site_id
  JOIN fingerprint_rules fr ON fr.id = fh.rule_id
 GROUP BY s.project_id, fr.id, fr.name, fr.category, fr.source, fr.enabled;

-- ---------------------------------------------------------------- 迁移账本

INSERT INTO schema_migrations (name) VALUES ('migration_asset_dimension_views')
ON CONFLICT (name) DO NOTHING;
