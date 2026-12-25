-- 「命中我方」词库级引擎的增量水线索引（service/watch_match_service.go）。
--
-- 引擎每轮只扫 (updated_at, id) 水线之后「新增或内容变过」的统一实体——命中必须
-- 随实体文本变化重算。行值比较 (updated_at, id) > ($1, $2) 配合同序 ORDER BY
-- 要能走 btree，否则每轮都是整表扫 + 排序（45 万行约 1 秒起步，而队列每轮都跑）。
-- 归并器的 ListUnmerged（ORDER BY updated_at, id）同样受益。幂等，可重复执行。
CREATE INDEX IF NOT EXISTS intel_updated_idx ON zre.vuln_intel (updated_at, id);
