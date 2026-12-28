-- 域名历史解析记录：某主机曾经解析到哪个 IP，以及该解析被观测到的首见/末见。
-- 数据来自免 key 被动 DNS 源（AlienVault OTX passive_dns），由每日被动发现
-- （service/discovery_service.go）与子域采集任务写入。挂 CDN 之前的 A 记录是
-- CDN 源站发现（internal/recon/cdnorigin）的首选证据。幂等，可重复执行。
-- 运行期兜底建表见 repo/dns_history_repo.go ensureDNSHistorySchema。

CREATE TABLE IF NOT EXISTS dns_history (
    id          bigserial   PRIMARY KEY,
    project_id  bigint      NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    host        text        NOT NULL,              -- 小写、无尾点
    ip          text        NOT NULL,
    first_seen  timestamptz,                        -- 源未提供时为空
    last_seen   timestamptz,
    source      text        NOT NULL DEFAULT '',   -- alienvault_otx / securitytrails ...
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    -- 同项目、同主机、同 IP、同源只留一行：重复观测合并首见/末见窗口
    UNIQUE (project_id, host, ip, source)
);

-- 按主机查历史（源站发现：某个域名的全部历史 IP）
CREATE INDEX IF NOT EXISTS dns_history_project_host_idx ON dns_history (project_id, host);
-- 按 IP 反查（这个 IP 还服务过哪些主机）
CREATE INDEX IF NOT EXISTS dns_history_project_ip_idx ON dns_history (project_id, ip);
