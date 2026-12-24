-- 通知渠道用户域（intel-module 契约 §A.12）：notify_configs 加 user_id。
--
-- 空值＝系统级渠道（管理员维护，现状不变）；非空＝个人渠道（按用户隔离）。
-- 唯一约束从 (name, type) 换成 (name, type, user_id) NULLS NOT DISTINCT，
-- 让「同名同类型的系统级 + 个人」可以共存；ADD CONSTRAINT 没有幂等形式，
-- 用 DO 块守卫。
--
-- 注意：旧约束 notify_configs_name_type_key（schema_notify.sql 的
-- UNIQUE (name, type) 自动名）会被删除，读写两端的 ON CONFLICT 目标必须
-- 同步换成 (name, type, user_id)（repo/notify_repo.go 同笔）。
BEGIN;
ALTER TABLE notify_configs ADD COLUMN IF NOT EXISTS user_id char(24);
ALTER TABLE notify_configs DROP CONSTRAINT IF EXISTS notify_configs_name_type_key;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'notify_configs_name_type_user_key') THEN
        ALTER TABLE notify_configs
            ADD CONSTRAINT notify_configs_name_type_user_key
            UNIQUE NULLS NOT DISTINCT (name, type, user_id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS notify_configs_user_idx
    ON notify_configs (user_id) WHERE user_id IS NOT NULL;
INSERT INTO schema_migrations (name) VALUES ('migration_notify_user_scope')
ON CONFLICT (name) DO NOTHING;
COMMIT;
