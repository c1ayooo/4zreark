-- 仓级 AI 审计（ArgusMind 融合）：会话 → 审计单元 → 链路。
--
-- 三层模型：
--   * session = 对仓库@SHA 的一次审计运行（full / incremental）；
--   * unit    = 计划展开后的最小审计单元（语言 × 风险类别）；
--   * chain   = 一条 Source→Sink 证据链（有序节点 + 质疑者复核结论）。
--
-- 约定：
--   * 存量 repo/commit/judgment/finding/artifact/run 表一律不动；
--     链路确认为漏洞后经 finding_id 挂进现有发现闭环（验证/产物/通知/导出复用）；
--   * 链路 verdict 三态：vulnerable / not_vulnerable / inconclusive——
--     证据不足、分析失败、预算耗尽一律不是 not_vulnerable（硬规则 5：证据先于结论）；
--   * confirmation_status 与 verdict 正交，只有质疑者 ai_confirmed 才落 finding；
--     机器验证仍由 pocsmith 写 finding.verified_at，两者互不替代。

-- ---------------------------------------------------------------- 审计会话

CREATE TABLE IF NOT EXISTS sentinel_audit_session (
    id          bigserial   PRIMARY KEY,
    repo_id     char(24)    NOT NULL REFERENCES repo(id) ON DELETE CASCADE,
    sha         text        NOT NULL,                   -- 审计目标提交（mirror 内必须存在）
    branch      text        NOT NULL DEFAULT '',
    mode        text        NOT NULL DEFAULT 'full',    -- full / incremental
    base_sha    text        NOT NULL DEFAULT '',        -- incremental 的基线提交
    scope       jsonb       NOT NULL DEFAULT '{}'::jsonb, -- {include: [], exclude: []} 路径过滤
    status      text        NOT NULL DEFAULT 'draft',   -- draft/planning/awaiting_approval/running/paused/completed/failed/cancelled/budget_exhausted
    plan        jsonb       NOT NULL DEFAULT '{}'::jsonb, -- 计划 JSON（生成/编辑后回填，批准即冻结口径）
    plan_status text        NOT NULL DEFAULT 'pending', -- pending/approved/rejected
    auto_approve boolean    NOT NULL DEFAULT false,     -- 计划生成后跳过人工批准（默认 false）
    model       text        NOT NULL DEFAULT '',        -- 会话级模型覆盖；空 = 跟随 sentinel_audit 用途覆盖层
    budgets     jsonb       NOT NULL DEFAULT '{}'::jsonb, -- 预算（缺项回落 yaml 默认，见 SentinelAuditConfig）
    stats       jsonb       NOT NULL DEFAULT '{}'::jsonb, -- tokens_used/units_total/units_done/chains_total/chains_done/findings
    run_id      bigint      REFERENCES run(id) ON DELETE SET NULL, -- 事件批（run_type='audit'）
    error       text        NOT NULL DEFAULT '',
    created_by  text        NOT NULL DEFAULT '',        -- 创建人 username（域内审计快照）
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS sentinel_audit_session_repo_idx
    ON sentinel_audit_session (repo_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS sentinel_audit_session_status_idx
    ON sentinel_audit_session (status, created_at DESC);

-- ---------------------------------------------------------------- 审计单元

CREATE TABLE IF NOT EXISTS sentinel_audit_unit (
    id               bigserial   PRIMARY KEY,
    session_id       bigint      NOT NULL REFERENCES sentinel_audit_session(id) ON DELETE CASCADE,
    language         text        NOT NULL DEFAULT '',
    category         text        NOT NULL DEFAULT '',       -- sql_injection / path_traversal / ...
    risk_description text        NOT NULL DEFAULT '',
    reasoning_basis  text        NOT NULL DEFAULT '',
    priority         integer     NOT NULL DEFAULT 50,       -- 1 最高，100 最低
    path_scope       text[]      NOT NULL DEFAULT '{}',     -- 空 = 全仓
    status           text        NOT NULL DEFAULT 'pending', -- pending/running/completed/failed/skipped/carried_over
    sink_count       integer     NOT NULL DEFAULT 0,
    chain_count      integer     NOT NULL DEFAULT 0,
    carried_from     bigint      REFERENCES sentinel_audit_unit(id) ON DELETE SET NULL, -- 增量时指向上一会话的同义单元
    error            text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS sentinel_audit_unit_session_idx
    ON sentinel_audit_unit (session_id, status, priority, id);

-- ---------------------------------------------------------------- 链路

CREATE TABLE IF NOT EXISTS sentinel_audit_chain (
    id                  bigserial    PRIMARY KEY,
    session_id          bigint       NOT NULL REFERENCES sentinel_audit_session(id) ON DELETE CASCADE,
    unit_id             bigint       NOT NULL REFERENCES sentinel_audit_unit(id) ON DELETE CASCADE,
    finding_id          bigint       REFERENCES finding(id) ON DELETE SET NULL,
    status              text         NOT NULL DEFAULT 'pending', -- pending/running/completed/failed/skipped
    verdict             text         NOT NULL DEFAULT '',        -- vulnerable/not_vulnerable/inconclusive（分析器）
    confirmation_status text         NOT NULL DEFAULT '',        -- ai_confirmed/ai_refuted/inconclusive/needs_review（质疑者）
    confidence          numeric(4,3) NOT NULL DEFAULT 0,
    severity            text         NOT NULL DEFAULT '',        -- ai_confirmed 时的严重度建议
    vuln_title          text         NOT NULL DEFAULT '',
    vuln_detail         text         NOT NULL DEFAULT '',        -- 从入口到 Sink 的路径与利用要点（Markdown）
    nodes               jsonb        NOT NULL DEFAULT '[]'::jsonb, -- 有序节点：[{kind, path, sha, line_start, line_end, symbol, snippet, reason, related_exec}]
    review              jsonb        NOT NULL DEFAULT '{}'::jsonb, -- 质疑者输出：{assumptions, global_defenses, reason, evidence_refs}
    tokens              integer      NOT NULL DEFAULT 0,
    error               text         NOT NULL DEFAULT '',
    created_at          timestamptz  NOT NULL DEFAULT now(),
    updated_at          timestamptz  NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS sentinel_audit_chain_session_idx
    ON sentinel_audit_chain (session_id, status, id);
CREATE INDEX IF NOT EXISTS sentinel_audit_chain_unit_idx
    ON sentinel_audit_chain (unit_id, id);
CREATE INDEX IF NOT EXISTS sentinel_audit_chain_finding_idx
    ON sentinel_audit_chain (finding_id) WHERE finding_id IS NOT NULL;

INSERT INTO schema_migrations (name) VALUES ('migration_sentinel_audit')
ON CONFLICT (name) DO NOTHING;
