-- 站点风险评分落库（写时计算）：任务完成后按站点批量重算写入，
-- sort=risk 与域名/IP 聚合排序读存储列（排序下推 PG），读路径对
-- risk_computed_at 为空的行惰性补算一次。幂等，可重复执行。
-- 运行期兜底加列见 repo/site_governance_repo.go ensureSiteExtendedSchema。

ALTER TABLE sites ADD COLUMN IF NOT EXISTS risk_score int NOT NULL DEFAULT 0;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS risk_level text NOT NULL DEFAULT 'p4';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS risk_factors jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS risk_computed_at timestamptz;

-- sort=risk 主排序路径：分数倒序、同分 id 倒序（与旧内存排序同口径）
CREATE INDEX IF NOT EXISTS sites_risk_score_idx ON sites (risk_score DESC, id DESC);
