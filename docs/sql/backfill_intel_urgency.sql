-- vuln_intel.urgency 一次性回填：按 AGENTS §4.6 公式重算全部统一实体。
--
-- 为什么需要（2026-12-25）：紧迫度只在个别写入点顺手重算，公式里任何一项在别处
-- 变了都可能留下旧值——
--   · 内核信号同步的 KEV / EPSS 段在同一条 UPDATE 里读的是更新前的旧列值，刚到位
--     的 KEV 标记与 EPSS 百分位进不了紧迫度（语句已改为代入新值，见
--     repo.urgencyExpr）；
--   · 生效词库清空时命中被删，但这些实体的紧迫度没有重算，「命中我方」+10 残留
--     （已修，见 WatchMatchService.runForUser）；
--   · 资产级命中增删后没有回写紧迫度（已修，见 IntelAssetMatchService.MatchAssets）。
-- 写入点修正后新数据不会再走偏，本脚本只负责纠正存量。
--
-- 幂等：只动「当前值 ≠ 公式值」的行，回填完再跑一遍是 0 行。
-- 分批：每批 5000 行（dev 库实测约 3 秒）、逐批提交，随时可中断重跑——整表一条
-- UPDATE（45 万行、urgency 参与 3 个索引）会撞 statement_timeout（30s），放进一个
-- 事务又会长时间压住后台作业的写入。每批跳过被别的事务锁住的行（SKIP LOCKED），
-- 不与应用抢锁。只写 urgency，不动 updated_at（否则词库级增量匹配会把全表当成
-- 「内容变了」再扫一遍）。
--
-- 事务边界：本文件自带 BEGIN/COMMIT，apply_all.sh 不会把它包成单事务——过程里要
-- 逐批 COMMIT，必须跑在自动提交的会话里。
--
-- 公式在下面出现三次（选批条件、算新值、结尾核对），必须与
-- repo/intel_poc_repo.go 的 urgencyExpr 逐项一致：
--   30×KEV + 25×EPSS百分位 + 20×(CVSS/10) + 成熟度加分(T4 25/T3 15/T2 8/T1 3) + 10×命中我方

BEGIN;

CREATE PROCEDURE pg_temp.zre_recompute_intel_urgency(max_batches integer)
LANGUAGE plpgsql AS $$
DECLARE
    batch_size integer := 5000;
    n          integer;
    total      bigint := 0;
BEGIN
    LOOP
        EXIT WHEN max_batches > 0 AND total >= batch_size * max_batches::bigint;
        WITH stale AS (
            SELECT v.id,
                   (LEAST(100::numeric, ROUND(
                       30::numeric * (CASE WHEN v.kev THEN 1 ELSE 0 END)
                     + 25::numeric * (COALESCE(v.epss_percentile, 0))
                     + 20::numeric * (COALESCE(v.cvss_score, 0) / 10.0)
                     + (CASE v.maturity WHEN 'T4' THEN 25 WHEN 'T3' THEN 15 WHEN 'T2' THEN 8 WHEN 'T1' THEN 3 ELSE 0 END)
                     + 10::numeric * (CASE WHEN EXISTS (SELECT 1 FROM zre.watch_hits h
                                                         WHERE h.intel_id = v.id AND h.match_type IN ('word', 'asset'))
                                            THEN 1 ELSE 0 END)
                   ))::int) AS urgency
              FROM zre.vuln_intel v
             WHERE coalesce(v.vp_id, '') <> ''
               AND v.urgency <> (LEAST(100::numeric, ROUND(
                       30::numeric * (CASE WHEN v.kev THEN 1 ELSE 0 END)
                     + 25::numeric * (COALESCE(v.epss_percentile, 0))
                     + 20::numeric * (COALESCE(v.cvss_score, 0) / 10.0)
                     + (CASE v.maturity WHEN 'T4' THEN 25 WHEN 'T3' THEN 15 WHEN 'T2' THEN 8 WHEN 'T1' THEN 3 ELSE 0 END)
                     + 10::numeric * (CASE WHEN EXISTS (SELECT 1 FROM zre.watch_hits h
                                                         WHERE h.intel_id = v.id AND h.match_type IN ('word', 'asset'))
                                            THEN 1 ELSE 0 END)
                   ))::int)
             ORDER BY v.id
             LIMIT batch_size
                 FOR UPDATE SKIP LOCKED
        ), upd AS (
            UPDATE zre.vuln_intel v
               SET urgency = s.urgency
              FROM stale s
             WHERE v.id = s.id
            RETURNING 1
        )
        SELECT count(*) INTO n FROM upd;
        EXIT WHEN n = 0;
        total := total + n;
        COMMIT;
    END LOOP;
    RAISE NOTICE '紧迫度回填 % 行', total;
END $$;

COMMIT;

-- 0 表示不设批数上限（每批 5000 行，追平即停）。
CALL pg_temp.zre_recompute_intel_urgency(0);

-- 结尾核对：应为 0（非 0 说明有行被别的事务锁住而跳过，再跑一遍本文件即可）。
SELECT count(*) AS urgency_mismatch
  FROM zre.vuln_intel v
 WHERE coalesce(v.vp_id, '') <> ''
   AND v.urgency <> (LEAST(100::numeric, ROUND(
           30::numeric * (CASE WHEN v.kev THEN 1 ELSE 0 END)
         + 25::numeric * (COALESCE(v.epss_percentile, 0))
         + 20::numeric * (COALESCE(v.cvss_score, 0) / 10.0)
         + (CASE v.maturity WHEN 'T4' THEN 25 WHEN 'T3' THEN 15 WHEN 'T2' THEN 8 WHEN 'T1' THEN 3 ELSE 0 END)
         + 10::numeric * (CASE WHEN EXISTS (SELECT 1 FROM zre.watch_hits h
                                             WHERE h.intel_id = v.id AND h.match_type IN ('word', 'asset'))
                                THEN 1 ELSE 0 END)
       ))::int);
