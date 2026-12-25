-- 实体 affected 组件回填：内核 vuln_cpe_products 倒排表 → vuln_intel.affected
-- （jsonb 字符串数组，vendor+product 对，每实体字典序前 12 个；对齐 4zreco
-- 的组件倒排做法）。只填恒空的 '[]'，幂等可重复执行；新实体由归并器增量
-- 维护（service/intel_merge.go mergeKernelCVE）。
UPDATE zre.vuln_intel e
SET affected = sub.items, updated_at = now()
FROM (
    SELECT d.cve_id,
           coalesce(jsonb_agg(x.pair ORDER BY x.pair), '[]'::jsonb) AS items
    FROM (SELECT DISTINCT cve_id FROM zre.vuln_cpe_products) d
    CROSS JOIN LATERAL (
        SELECT vendor || ' ' || product AS pair
        FROM zre.vuln_cpe_products p
        WHERE p.cve_id = d.cve_id
        GROUP BY vendor, product
        ORDER BY 1
        LIMIT 12
    ) x
    GROUP BY d.cve_id
) sub
WHERE e.cve = sub.cve_id
  AND coalesce(e.vp_id, '') <> ''
  AND e.affected = '[]'::jsonb;
