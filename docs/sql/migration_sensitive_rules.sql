-- 敏感规则运营层（2026-12-31）：
--   * sensitive_rules：运营台可管理的敏感信息检测规则。pattern 为 Go RE2 语法
--     （regexp.Compile 校验，线性时间，无回溯爆炸风险）；内置规则 builtin=true，
--     由服务层种子写入（SeedBuiltinSensitiveRules），迁移不灌规则数据。
--   * 命中原文/上下文回查：不另建表，复用 scan_results（type='sensitive'）的
--     data JSONB，新增受限字段 context（命中周边片段）与 body_excerpt
--     （响应体原文，服务端截断上限 256KB，body_truncated 标记是否截断）。
--     历史结果没有这两个字段时，接口只返回原有 matches。
-- 幂等，可重复执行。运行期兜底建表见 repo/sensitive_rule_repo.go。
-- 依赖：仅 schema_init.sql 的 schema_migrations；本文件可独立执行。

BEGIN;

CREATE TABLE IF NOT EXISTS sensitive_rules (
    id          BIGSERIAL   PRIMARY KEY,
    name        TEXT        NOT NULL UNIQUE,
    pattern     TEXT        NOT NULL,
    severity    TEXT        NOT NULL DEFAULT 'medium',
    color       TEXT        NOT NULL DEFAULT '#2f54eb',
    category    TEXT        NOT NULL DEFAULT 'custom',
    description TEXT        NOT NULL DEFAULT '',
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,
    builtin     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 扫描侧只取启用规则（RefreshSensitiveRules → ListEnabled）
CREATE INDEX IF NOT EXISTS sensitive_rules_enabled_idx ON sensitive_rules (enabled);
-- 运营台列表按分类筛选
CREATE INDEX IF NOT EXISTS sensitive_rules_category_idx ON sensitive_rules (category);

INSERT INTO schema_migrations (name) VALUES ('migration_sensitive_rules')
ON CONFLICT (name) DO NOTHING;

COMMIT;
