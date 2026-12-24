-- 复制自 github.com/c1ayooo/4zrecon@v0.1.0 的 intel/schema.sql（AGPL-3.0，见 NOTICE）。
-- 为什么复制：内核没有 go:embed 这份 DDL，依赖以 go.mod 引入后宿主无法在运行期
-- 读取模块目录里的文件，只能随本仓携带一份；kernel_test.go 的
-- TestKernelSchemaMatchesModule 会与模块缓存里的原文件逐字节比对（后缀匹配），
-- 升级依赖后不一致会失败提醒同步本文件。
-- 以下内容与内核 intel/schema.sql 逐字节一致，勿手改。
-- 4zrecon/intel 情报库表结构。
-- 自 4zreco 仓 db/schema.sql 的漏洞情报段抽出（幂等 DDL，可重复执行）。
-- 宿主启动迁移负责执行本文件；表与 4zreco 主库共用同一形态，便于后续
-- 把 4zreco 的 vulnintel 切到本包时零迁移。

-- ============================================================================
-- 漏洞情报库（vulnintel）：定期同步的公开 CVE/PoC 情报，供 agent 在识别目标
-- 组件后直接检索已知漏洞与现成利用，而不是每次靠模型现想。
-- 数据全部来自公开源（NVD / CISA KEV），同步走全局出口代理。
-- ============================================================================

-- CVE 主表：按 NVD 记录 upsert（cve_id 唯一）。kev 列由 CISA KEV feed 单独回填，
-- 两路同步互不覆盖对方写的列。
CREATE TABLE IF NOT EXISTS vuln_cves (
    id             BIGSERIAL PRIMARY KEY,
    cve_id         TEXT NOT NULL UNIQUE,
    -- nvd = NVD 全量/增量记录；来源标记保留给后续 OSV 等第二来源合并。
    source         TEXT NOT NULL DEFAULT 'nvd',
    title          TEXT NOT NULL DEFAULT '',
    description    TEXT NOT NULL DEFAULT '',
    -- 由 CVSS 分数映射：CRITICAL/HIGH/MEDIUM/LOW/NONE/UNKNOWN（无评分时）。
    severity       TEXT NOT NULL DEFAULT 'UNKNOWN',
    cvss_score     DOUBLE PRECISION,
    cvss_vector    TEXT NOT NULL DEFAULT '',
    published_at   TIMESTAMPTZ,
    modified_at    TIMESTAMPTZ,
    -- NVD configurations 的 criteria 原文数组（cpe:2.3:... 字符串，含版本区间
    -- 语法 versionEndExcluding 等）。由 LLM 在 search_vulns 结果上做版本语义
    -- 判断——结构化区间匹配是后续批次的活。
    cpe_criteria   JSONB,
    refs           JSONB,
    -- CISA KEV 在野利用标记与收录日期，kev.go 同步回填。
    kev            BOOLEAN NOT NULL DEFAULT false,
    kev_date_added TIMESTAMPTZ,
    synced_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vuln_cves_severity ON vuln_cves(severity);
CREATE INDEX IF NOT EXISTS idx_vuln_cves_published ON vuln_cves(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_cves_kev ON vuln_cves(kev, published_at DESC) WHERE kev;
-- 弱点分类（CWE-79 这类编号数组）：NVD weaknesses / GHSA cwes 两源写入。
-- 用途：get_vuln/search_vulns 把 CWE 交给模型，并联动按 CWE 打标的
-- 方法论 skill（server 侧 LoadSkillTags 的 cwe 标签）。
ALTER TABLE vuln_cves ADD COLUMN IF NOT EXISTS cwes TEXT[] NOT NULL DEFAULT '{}';
-- FIRST EPSS 每日利用概率评分（0–1）与百分位；epss_date 是该分对应的打分日。
-- 只更新已存在的 CVE（epss.go），因此不建索引也不做 NOT NULL：NULL 表示「尚未
-- 被 EPSS 覆盖」，与「评分 0」是两件事，排序列用 COALESCE 单独处理。
ALTER TABLE vuln_cves ADD COLUMN IF NOT EXISTS epss DOUBLE PRECISION;
ALTER TABLE vuln_cves ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION;
ALTER TABLE vuln_cves ADD COLUMN IF NOT EXISTS epss_date DATE;

-- 从 CPE criteria 提取的 (vendor, product) 倒排表：search_vulns 按 product 名
-- 命中的索引。与 vuln_cves.cve_id 同生共死（upsert CVE 时先删后插）。
CREATE TABLE IF NOT EXISTS vuln_cpe_products (
    cve_id  TEXT NOT NULL,
    vendor  TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL,
    PRIMARY KEY (cve_id, vendor, product)
);
CREATE INDEX IF NOT EXISTS idx_vuln_cpe_product ON vuln_cpe_products(product);
-- 结构化版本区间(NVD cpeMatch 的 versionStart/End 字段,NULL=无该边界):
-- 同一 (cve, vendor, product) 可能有多条不同区间的 cpeMatch,任一命中即算
-- 该 CVE 影响该版本。criteria 字符串仍存 vuln_cves.cpe_criteria 供展示,
-- 这里的四列供 search_vulns 做结构化版本判断。
ALTER TABLE vuln_cpe_products ADD COLUMN IF NOT EXISTS version_start_incl TEXT;
ALTER TABLE vuln_cpe_products ADD COLUMN IF NOT EXISTS version_start_excl TEXT;
ALTER TABLE vuln_cpe_products ADD COLUMN IF NOT EXISTS version_end_incl   TEXT;
ALTER TABLE vuln_cpe_products ADD COLUMN IF NOT EXISTS version_end_excl   TEXT;

-- PoC/利用聚合（第二批填充；表先落，get_poc 工具后续接入）。
CREATE TABLE IF NOT EXISTS vuln_pocs (
    id        BIGSERIAL PRIMARY KEY,
    cve_id    TEXT NOT NULL,
    -- github / exploit-db / nuclei …
    source    TEXT NOT NULL,
    url       TEXT NOT NULL,
    title     TEXT NOT NULL DEFAULT '',
    -- poc / exploit / template / advisory
    kind      TEXT NOT NULL DEFAULT 'poc',
    stars     INTEGER NOT NULL DEFAULT 0,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, url)
);
CREATE INDEX IF NOT EXISTS idx_vuln_pocs_cve ON vuln_pocs(cve_id);

-- 同步水位：每个数据源一行。cursor 存 NVD lastModStartDate（ISO8601），
-- KEV 无游标语义（全量覆盖），cursor 留空。
--
-- page_cursor 存**窗口内的分页进度**（格式 "<窗口起>|<startIndex>"）。NVD 的
-- 一个 120 天窗口能到十几万条（71 页 × 约 17 秒 + 限速延时），单轮 30 分钟
-- 的 MaxRuntime 跑不完；而游标只按「窗口」推进，窗口内失败就整窗重跑——游标
-- 永远卡在同一个窗口，每轮都白跑。实测：游标停在 2026-06-10，最后那个窗口
-- 反复超时，NVD 的 40 万条目录补了 14 万条就再也补不上。
CREATE TABLE IF NOT EXISTS vuln_sync_state (
    source        TEXT PRIMARY KEY,
    last_sync_at  TIMESTAMPTZ,
    cursor        TEXT NOT NULL DEFAULT '',
    total_synced  BIGINT NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT true
);
ALTER TABLE vuln_sync_state ADD COLUMN IF NOT EXISTS page_cursor TEXT NOT NULL DEFAULT '';

