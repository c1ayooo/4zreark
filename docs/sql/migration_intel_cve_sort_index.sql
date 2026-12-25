-- 情报实体「以 CVE 编号为准」默认排序（AGENTS §4.6，2026-12-25 修订）的
-- 表达式索引：与 repo/intel_repo.go intelOrderClause("cve") 的前两个排序键
-- 逐字一致（coalesce 包住，无 CVE 的实体按 0 处理，排序键永不为 NULL）。
-- CVE 编号不定长，不能按字符串降序（"9" > "12345" 会错序），拆年份＋序号
-- 两段数值排。幂等：IF NOT EXISTS，可重复执行。
CREATE INDEX IF NOT EXISTS idx_vuln_intel_cve_sort
  ON zre.vuln_intel (
    (coalesce((regexp_match(cve, '^CVE-([0-9]{4})-'))[1], '0')::int) DESC,
    (coalesce((regexp_match(cve, '-([0-9]+)$'))[1], '0')::bigint) DESC
  );
