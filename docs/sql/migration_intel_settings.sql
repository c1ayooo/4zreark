-- 情报模块设置键默认值（intel-module 契约 §C.12）＋ 内核表归并水线索引。
--
-- 服务层对这些键一律按「缺键即默认」处理，所以本迁移不改变任何现网行为；它的
-- 作用是让设置表里能看到全部开关（运维不必去翻代码），并给默认值一个单一的
-- 落点。幂等：键已存在则不动（管理员改过的值优先）。
BEGIN;

INSERT INTO vuln_intel_settings (key, value) VALUES
    -- 内核 NVD / KEV / GHSA 定时同步总闸。契约起草时写 false；实施回写为
    -- true：入站同步是平台的核心功能（不出网抓取目标、不计 AI 用量），默认关会让
    -- 新装实例的情报列表永远为空。重源仍由管理员显式开启（硬规则 4）。
    ('intel.kernel.sync_enabled', 'true'),
    -- 近期高危快通道（NVD 小窗口），默认关。
    ('intel.kernel.fastlane_enabled', 'false'),
    -- GitHub PoC 仓库检索与 FIRST EPSS 评分：要出网、占 GitHub 搜索额度，默认关。
    -- PoC 检索关着时高危待捕不检索、vuln_pocs 不增长，成熟度只会出现 T0（公告）
    -- 与 T3（模板仓载体）——T1 / T2 要等管理员在情报设置里打开它。
    ('intel.kernel.poc_enabled', 'false'),
    ('intel.kernel.epss_enabled', 'false'),
    -- 同步间隔。契约起草时写 360；实施回写为 30：内核单轮上限 30 分钟，全量回填
    -- 阶段要连着补，回填完之后 KEV / 近期公告也是半小时级新鲜度。改它要重启进程。
    ('intel.kernel.interval_minutes', '30'),
    -- 归并器：纯本地计算，默认开。
    ('intel.merge.enabled', 'true'),
    -- AI 研判与 L2 审计计模型用量，默认关，管理员显式开启（硬规则 4）。
    ('intel.analysis.enabled', 'false'),
    ('intel.analysis.scope', 'manual'),
    ('intel.audit.l2_enabled', 'false'),
    -- 出网归档与模板仓对外推送，默认关。
    ('intel.archive.auto', 'false'),
    ('intel.exposure.enabled', 'false'),
    ('poc_publish.enabled', 'false'),
    ('poc_publish.repo', 'c1ayooo/4zrecon-template'),
    ('poc_publish.ref', 'main'),
    ('intel.match.throttle_seconds', '60')
ON CONFLICT (key) DO NOTHING;

-- 归并器按 (synced_at, id) 双键读内核增量：同一事务写入的行 synced_at 相同，
-- 只按时间比较会漏行。内核的表没有这组索引，这里补一个（只读查询用）。
CREATE INDEX IF NOT EXISTS idx_vuln_cves_synced_id ON vuln_cves (synced_at, id);

INSERT INTO schema_migrations (name) VALUES ('migration_intel_settings')
ON CONFLICT (name) DO NOTHING;

COMMIT;
