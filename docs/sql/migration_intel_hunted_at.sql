-- 高危待捕的检索轮转（AGENTS §4.6、契约 §C.1-7）：vuln_intel.hunted_at 记录实体
-- 最近一次 GitHub PoC 检索的时间。
--
-- 没有这一列，后台检索只能每轮都打队列最前面的同一批实体，后面的永远轮不到。
-- 到期口径（7 天）在 service.RunHunting，取队列在 repo.ListHuntingDue；这里
-- 部分索引的表达式必须与那边的 ORDER BY 完全一致，否则规划器用不上。
-- repo.Intels().EnsureHuntingSchema 在启动时执行同样的两条语句兜底（老库没跑
-- apply_all 也能用），改这里要同步改那边。
BEGIN;

ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS hunted_at timestamptz;

CREATE INDEX IF NOT EXISTS intel_hunting_due_idx
    ON vuln_intel (coalesce(hunted_at, '-infinity'::timestamptz), urgency DESC, id)
    WHERE maturity IN ('T0','T1') AND severity IN ('critical','high') AND coalesce(vp_id, '') <> '';

INSERT INTO schema_migrations (name) VALUES ('migration_intel_hunted_at')
ON CONFLICT (name) DO NOTHING;

COMMIT;
