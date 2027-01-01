-- 任务执行代际：每次派单/暂停/取消/重试/重跑递增。
-- 远程 worker 的写接口必须携带 X-ZRE-Task-Epoch 且与当前值一致，旧 worker
-- 超时后返回的结果不能污染新一轮执行。历史任务默认 0（旧 worker 未升级前
-- 仍可写代际为 0 的任务）；新一次派单后即受保护。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS run_epoch bigint NOT NULL DEFAULT 0;
-- 自动恢复计数：watchdog/孤儿回收每重投一次 +1，达到上限直接失败；
-- 人工启动/恢复/重试/重跑会清零，避免历史恢复次数影响后续新执行。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS auto_recoveries integer NOT NULL DEFAULT 0;

INSERT INTO schema_migrations (name) VALUES ('migration_task_run_epoch')
ON CONFLICT (name) DO NOTHING;
