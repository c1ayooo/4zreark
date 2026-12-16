-- 判死分级阈值（巡航误报修复 P4.2）：弱失败（conn_fail/timeout 类，含
-- tcp_timeout/http_timeout/http_error）更像网络抖动或出口被封锁，判死阈值
-- 提高到 5；dns_fail/tls_fail 是域名/证书层面的硬信号，维持 failure_threshold=3。
-- 代码内兜底值见 repo.weakFailureThresholdDefault，两边保持一致。
BEGIN;

ALTER TABLE connectivity_policies
    ADD COLUMN IF NOT EXISTS weak_failure_threshold INT NOT NULL DEFAULT 5;

-- 存量行按新口径回填
UPDATE connectivity_policies SET weak_failure_threshold = 5 WHERE weak_failure_threshold <> 5;

INSERT INTO schema_migrations (name) VALUES ('migration_connectivity_weak_threshold')
ON CONFLICT (name) DO NOTHING;

COMMIT;
