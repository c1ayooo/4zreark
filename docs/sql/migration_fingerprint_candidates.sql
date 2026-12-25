-- 指纹候选（被动学习最小闭环，2026-12-25）
-- 前置：migration_assets_p0.sql（sites）、schema_fingerprint.sql（fingerprint_rules）
--
-- 事实源：sites.icon_mmh3（采集入库时已落，schema_icon.sql），聚类即「同 favicon
-- 的站点群」。候选进本表待审，管理员确认后才生成 source='learned' 的规则；
-- 未确认的候选只是这一表里的一行，不参与任何匹配。
-- 为什么自研（硬规则 13）：调研了 NebulaFinger / EHole / FingerprintHub / Pyxis /
-- FingerScan 等，均只做「现成规则匹配」或人工规则仓维护，无从流量自动产出
-- 可复用规则的成熟实现；NebulaFinger 的动态指纹捕获仍在 TODO 且无 LICENSE。

BEGIN;

CREATE TABLE IF NOT EXISTS fingerprint_candidates (
    id             BIGSERIAL PRIMARY KEY,
    kind           TEXT        NOT NULL DEFAULT 'icon_mmh3', -- 候选类型（最小闭环只有图标）
    feature_key    TEXT        NOT NULL,                     -- 如 icon_mmh3:1234567890
    suggested_name TEXT        NOT NULL DEFAULT '',          -- 从样例站点标题提取，可为空
    dsl_expr       TEXT        NOT NULL,                     -- 确认时直接入库的表达式
    site_count     INT         NOT NULL DEFAULT 0,           -- 簇内站点数
    hit_site_count INT         NOT NULL DEFAULT 0,           -- 簇内已有指纹命中的站点数
    sample_sites   JSONB       NOT NULL DEFAULT '[]'::jsonb, -- [{id,host,title}] 至多 5 条
    status         TEXT        NOT NULL DEFAULT 'pending',   -- pending | confirmed | rejected
    rule_id        CHAR(24),                                 -- 确认后生成的规则 id
    reviewed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (kind, feature_key)
);

CREATE INDEX IF NOT EXISTS fingerprint_candidates_status_idx
    ON fingerprint_candidates (status, updated_at DESC);

INSERT INTO schema_migrations (name) VALUES ('migration_fingerprint_candidates')
ON CONFLICT (name) DO NOTHING;

COMMIT;
