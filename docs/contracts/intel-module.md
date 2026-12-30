# 漏洞情报模块并行实施契约（intel-module）

> 本文档是 01–08 漏洞情报能力并行实施的**唯一接口契约**。各代理只实现本文写明的接口；
> 接口形态要改，先改本文再改代码。范围、口径与安全规则以
> [AGENTS.md](../../AGENTS.md) §2/§4.5/§4.6 为准；视觉以
> [UI-DESIGN.md](../UI-DESIGN.md) 为准。标注 🔶 的条目是本文的落地方案（AGENTS.md
> 里为 v0 草案），实现时如需偏离，须回写本文并在交付说明里写明理由。

## 0. 阅读指引与全局不变量

### 0.1 各代理必读章节

| 代理 | 必读 | 选读 |
| --- | --- | --- |
| DB 代理 | §A 全部、§0.2 | §B.0、§F |
| Repo 代理 | §B 全部、§A（列名必须一致）、§0.2 | §C.1、§F |
| Kernel 代理 | §C.0、§C.1、§B.1、§0.2 | §F |
| 情报主线代理（S1） | §C.1–C.7、§B.1–B.5、§0.2 | §D 路由名、§F |
| 关注订阅代理（S2） | §C.8–C.10、§B.6–B.10、§0.2 | §D、§F |
| API 代理 | §D 全部、§C 各服务导出函数、§0.2 | §E、§F |
| 前端代理 | §E 全部、§D 响应包 | UI-DESIGN §2/§5/§6、AGENTS §6.2 |
| 集成修复工 | §F、§0.2、§C.11（队列装配） | 全文 |

### 0.2 全局不变量（任何代理不得违反）

1. **依赖方向**：4zrecon 以 go.mod 依赖引入（`github.com/c1ayooo/4zrecon`），不复制源码；
   本仓通过 `internal/kernel/`（§C.0）访问内核，其余包不得直接 import 4zrecon。
   4zrecon 不得 import 本仓。
2. **响应包**：所有新端点沿用 `{code, message, data}`；分页另带
   `total / page / size`，请求参数 `page`、`page_size`。业务错误走 HTTP 200 ＋ 非零
   `code`；认证、参数、权限、未找到用真实状态码（404 跨用户一律 404）。
3. **用户隔离**：关注清单、订阅规则、个人渠道、命中、投递都是私有数据；仓储方法带
   `user_id`（`char(24)`，与 JWT `claims.UserID` 同源，见 `middleware/auth.go:57`）；
   跨用户读写一律 `repo.ErrNotFound` → 404；**每个带 user_id 的仓储方法配一条跨用户隔离测试**。
4. **PoC 是不可信数据**：只做静态解析；前端按文本渲染，禁 `dangerouslySetInnerHTML`；
   平台不执行 PoC、不发复现请求（UI-DESIGN §9）。
5. **证据先于结论**：`maturity='T4'`、`verified=true` 只能由验证流水线写入；
   AI 产出必带 AI 标识；引用证据必须能在原文逐字找到，否则降置信度并记录。
6. **危险能力默认关闭**：新 settings 键默认 off（§C.12 表）；管理员显式开启；
   每次开启留 operation_logs（既有中间件自动记）。
7. **凭据**：GitHub token、渠道密钥只走环境变量或信封加密（`internal/secretbox`）；
   日志只打"已配置 / 未配置"；界面只显示掩码。
8. **出网**：内核同步、PoC 抓取、发布推送一律 `outbound.ProxyURLFor("intel")` ＋
   `safehttp` 守卫；tarball 解包拒绝非常规条目与 `..`。
9. **后台协程**一律 `service.GoSafe(name, fn)`；新增 River 队列（§C.11）纳入
   `ComputeConcurrencyBudget` 与优雅停机链。
10. **错误与文案**：仓储返回 `repo.ErrNotFound` / `repo.ErrDuplicate`；服务层
    `fmt.Errorf("…: %w", err)` 包装并翻成中文；用户可见字符串中文；日志用标准库 `log`。
11. **枚举白名单**（repo 层 CHECK ＋ service 层校验双保险）：
    - 严重度 `severity`：`critical / high / medium / low / unknown`（`info` 不再写入；
      存量回填为 `unknown`，§A.1）。
    - 成熟度 `maturity`：`T0 / T1 / T2 / T3 / T4`。
    - 载体类型 `kind`：`nuclei_yaml / script / http_pair / advisory`；用途 `purpose`：
      `attack / verify`。
    - 验证形态 `verify_form`：`remote_http / remote_net / local / logic / unknown`。
    - 编号类型 `id_type`：`cve / ghsa / cnvd / cnnvd / qvd / euvd / source_key`。
    - 生效模式：`builtin / custom / both`；匹配类型：`word / asset`。
12. **新表一律 `bigserial`**；既有表不动结构，只允许 §A 列出的 ADD COLUMN。
13. **自测四件事**（AGENTS §9）：`gofmt -l .` 为空；`go build ./... && go vet ./...`；
    `go test ./... -count=1`；动了路由跑路由快照。前端另加
    `npx tsc --noEmit`、`npm run lint`、`npm run build`。

---

## A. 数据库契约

13 个幂等迁移文件，**文件名固定**，放 `docs/sql/`。风格照抄既有迁移
（参照 `docs/sql/migration_notify_cooldowns.sql`）：`BEGIN;` 开头、`CREATE TABLE IF
NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`、结尾 `INSERT INTO schema_migrations (name)
VALUES ('<文件名去 .sql>') ON CONFLICT (name) DO NOTHING;` ＋ `COMMIT;`。
`apply_all.sh` 按 `migration_*.sql` 自动收集并做依赖重试，**不需要改 apply_all.sh 的
文件清单**；但 `REQUIRED_TABLES` 校验清单要补本模块核心表（§A.14，归 DB 代理）。

时间一律 `timestamptz`；复杂结构 `jsonb`；业务键唯一索引；检索字段配 `pg_trgm` ＋
`ILIKE`（照抄 `migration_raw_records_evidence_trgm.sql` 的写法）。

### A.1 `migration_intel_entity.sql` — vuln_intel 扩展列（统一实体）

既有列一律不动（现状见 `docs/sql/schema_init.sql:465`）。新增：

```sql
BEGIN;

ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS vp_id           text;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS maturity        text        NOT NULL DEFAULT 'T0';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS urgency         integer     NOT NULL DEFAULT 0;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS kev             boolean     NOT NULL DEFAULT false;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS kev_date_added  timestamptz;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS epss            real;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS epss_percentile real;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS summary_zh      text        NOT NULL DEFAULT '';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS verify_form     text        NOT NULL DEFAULT 'unknown';
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS first_seen_at   timestamptz;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS ai_quality_score integer;
ALTER TABLE vuln_intel ADD COLUMN IF NOT EXISTS poison_risk     integer     NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS intel_vp_id_uniq ON vuln_intel (vp_id) WHERE vp_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS intel_maturity_idx ON vuln_intel (maturity, urgency DESC);
-- 高危待捕：critical/high 且 T0/T1（AGENTS §4.6 口径），partial index 供追踪队列扫描。
CREATE INDEX IF NOT EXISTS intel_hunting_idx ON vuln_intel (urgency DESC)
    WHERE maturity IN ('T0','T1') AND severity IN ('critical','high');
CREATE INDEX IF NOT EXISTS intel_first_seen_idx ON vuln_intel (first_seen_at DESC);

-- 历史档位 'info'（旧 mapSeverity 兜底值）回填为界面口径的待评。
UPDATE vuln_intel SET severity = 'unknown' WHERE severity = 'info';

-- VP-YYYY-NNNNNN 的流水号来源（service 层格式化；序列跨年不清零，见 §C.1）。
CREATE SEQUENCE IF NOT EXISTS intel_vp_seq;

INSERT INTO schema_migrations (name) VALUES ('migration_intel_entity')
ON CONFLICT (name) DO NOTHING;

COMMIT;
```

说明：`maturity` / `verify_form` 不加 CHECK——与 `vuln_intel.severity` 现状一致，
白名单在 service 层校验（§0.2-11），避免未来扩档要改约束。

### A.2 `migration_intel_aliases.sql` — vuln_intel_aliases（外部编号）

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_aliases (
    id         bigserial   PRIMARY KEY,
    intel_id   bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    id_type    text        NOT NULL,            -- 白名单见 §0.2-11；source_key=原 unique_key
    id_value   text        NOT NULL,
    source     text        NOT NULL DEFAULT '', -- 首次收录来源（threatbook/nvd/ghsa/…）
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id_type, id_value)
);
CREATE INDEX IF NOT EXISTS intel_aliases_intel_idx ON vuln_intel_aliases (intel_id);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_aliases')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.3 `migration_intel_analysis.sql` — vuln_intel_analysis 扩展列

既有表只有结构没有写入方（AGENTS §7.3-6），既有列不动，补齐五段报告与用量：

```sql
BEGIN;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS report_md     text        NOT NULL DEFAULT '';
-- report_md 为整篇 Markdown，含固定五段标题：
--   ## 1. 漏洞原理 / ## 2. 影响范围 / ## 3. 触发条件与危害
--   / ## 4. 风险与处置优先级 / ## 5. 修复与缓解
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS quality_score integer;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS poison_risk   integer     NOT NULL DEFAULT 0;
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS evidence      jsonb       NOT NULL DEFAULT '[]'::jsonb;
-- evidence：[{quote, source_url, found}]——quote 必须能在原文逐字找到（applyEvidenceCheck 同口径）。
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS usage_json    jsonb       NOT NULL DEFAULT '{}'::jsonb;
-- usage_json：{input_tokens, output_tokens, cost_usd}；明细仍写 llm_usage。
ALTER TABLE vuln_intel_analysis ADD COLUMN IF NOT EXISTS ai_generated  boolean     NOT NULL DEFAULT true;
INSERT INTO schema_migrations (name) VALUES ('migration_intel_analysis')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.4 `migration_intel_pocs.sql` — vuln_intel_pocs ＋ vuln_intel_poc_snapshots

载体索引；与 `pocs`（扫描模板库）、哨兵 `artifact` 靠 `origin`/`external_key` 关联，
**不复制内容**（AGENTS §4.5）。

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_pocs (
    id             bigserial   PRIMARY KEY,
    intel_id       bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    kind           text        NOT NULL DEFAULT 'nuclei_yaml',
    purpose        text        NOT NULL DEFAULT 'attack',
    origin         text        NOT NULL DEFAULT 'github',   -- github/sentinel/poclib/manual/template_repo
    external_key   text        NOT NULL DEFAULT '',         -- github=`owner/repo<path>`；sentinel=`artifact:<id>`；poclib=`pocs:<id>`
    title          text        NOT NULL DEFAULT '',
    repo_full_name text        NOT NULL DEFAULT '',
    repo_path      text        NOT NULL DEFAULT '',
    url            text        NOT NULL DEFAULT '',
    stars          integer     NOT NULL DEFAULT 0,
    verdict        text        NOT NULL DEFAULT '',
    triage_score   integer     NOT NULL DEFAULT 0,
    quar_sha256    text        NOT NULL DEFAULT '',         -- ghintel/quarantine 内容寻址
    audit_state    text        NOT NULL DEFAULT 'pending',  -- pending/pass/suspicious/dangerous
    verified       boolean     NOT NULL DEFAULT false,      -- 只能由验证流水线写（§0.2-5）
    verified_at    timestamptz,
    lang           text        NOT NULL DEFAULT '',         -- python/ruby/powershell/go/shell/yaml
    best           boolean     NOT NULL DEFAULT false,      -- 主入口精选（P05 🏆 最优）
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, origin, external_key)
);
CREATE INDEX IF NOT EXISTS intel_pocs_intel_idx ON vuln_intel_pocs (intel_id, kind);
CREATE INDEX IF NOT EXISTS intel_pocs_audit_idx ON vuln_intel_pocs (audit_state);

CREATE TABLE IF NOT EXISTS vuln_intel_poc_snapshots (
    id           bigserial   PRIMARY KEY,
    poc_id       bigint      NOT NULL REFERENCES vuln_intel_pocs(id) ON DELETE CASCADE,
    repo         text        NOT NULL DEFAULT '',
    commit_sha   text        NOT NULL DEFAULT '',
    version      text        NOT NULL DEFAULT '',   -- V1/V2…（按 poc 内序号）
    size_bytes   bigint      NOT NULL DEFAULT 0,
    sha256       text        NOT NULL DEFAULT '',
    storage_path text        NOT NULL DEFAULT '',   -- data/intel/archives/ 下的相对路径
    file_count   integer     NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intel_poc_snapshots_poc_idx ON vuln_intel_poc_snapshots (poc_id, created_at DESC);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_pocs')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.5 `migration_intel_http_pairs.sql` — vuln_intel_http_pairs

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_http_pairs (
    id                bigserial   PRIMARY KEY,
    intel_id          bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    poc_id            bigint      REFERENCES vuln_intel_pocs(id) ON DELETE SET NULL,
    title             text        NOT NULL DEFAULT '',
    variables         jsonb       NOT NULL DEFAULT '{}'::jsonb, -- {"marker":"…","vars":{…}}
    raw_request       text        NOT NULL DEFAULT '',
    expected_response text        NOT NULL DEFAULT '',          -- 规则推演，非真实流量
    match_rules       jsonb       NOT NULL DEFAULT '[]'::jsonb, -- ["status_code == 200", …]
    curl              text        NOT NULL DEFAULT '',
    dedup_key         text        NOT NULL DEFAULT '',          -- 同一模板重复推演幂等
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, dedup_key)
);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_http_pairs')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.6 `migration_intel_poc_audits.sql` — vuln_intel_poc_audits

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_poc_audits (
    id            bigserial   PRIMARY KEY,
    poc_id        bigint      NOT NULL REFERENCES vuln_intel_pocs(id) ON DELETE CASCADE,
    level         text        NOT NULL,                -- L1 / L2
    risk_level    text        NOT NULL DEFAULT 'safe', -- safe/suspicious/dangerous（ghintel.Inspect 同档）
    poison_risk   integer     NOT NULL DEFAULT 0,      -- 0–100
    quality_score integer     NOT NULL DEFAULT 0,      -- 0–100
    quality_grade text        NOT NULL DEFAULT '',     -- S/A/B/C（service 按 §4.6 分档后落）
    hits          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- [{file,line,rule,snippet}]
    model         text        NOT NULL DEFAULT '',     -- L2 记模型名；L1 留空
    reason        text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intel_poc_audits_poc_idx ON vuln_intel_poc_audits (poc_id, level, created_at DESC);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_poc_audits')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.7 `migration_intel_exposure_queries.sql` — vuln_intel_exposure_queries

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS vuln_intel_exposure_queries (
    id           bigserial   PRIMARY KEY,
    intel_id     bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    engine       text        NOT NULL,                -- fofa / hunter（鹰图）
    query        text        NOT NULL,
    syntax_valid boolean     NOT NULL DEFAULT false,  -- 校验不通过的语句不对前端展示（UI-DESIGN §6.3.1）
    invalid_note text        NOT NULL DEFAULT '',
    model        text        NOT NULL DEFAULT '',
    validated_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intel_id, engine, query)
);
INSERT INTO schema_migrations (name) VALUES ('migration_intel_exposure_queries')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.8 `migration_watch_products.sql` — watch_product_groups ＋ watch_product_words

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS watch_product_groups (
    id         bigserial   PRIMARY KEY,
    slug       text        NOT NULL UNIQUE,       -- yonyou / fanwei / …
    name       text        NOT NULL,
    category   text        NOT NULL DEFAULT '',   -- 国产 OA / ERP 等 7 大分类（P07）
    path_label text        NOT NULL DEFAULT '',   -- URL 特征提示
    core       boolean     NOT NULL DEFAULT false,
    sort       integer     NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS watch_product_words (
    id        bigserial   PRIMARY KEY,
    group_id  bigint      NOT NULL REFERENCES watch_product_groups(id) ON DELETE CASCADE,
    word      text        NOT NULL,
    word_type text        NOT NULL DEFAULT 'zh', -- zh/en/pinyin/alias
    UNIQUE (group_id, word)
);
CREATE INDEX IF NOT EXISTS watch_words_group_idx ON watch_product_words (group_id);

-- 内置种子：按 P07 原型整理 7 大分类 22 组、约千词条，INSERT … ON CONFLICT DO NOTHING。
-- 词条清单由 DB 代理从 docs/prototypes/P07.png 逐卡整理；此处只落两个示例组保证结构可用：
INSERT INTO watch_product_groups (slug, name, category, path_label, core, sort) VALUES
    ('yonyou', '用友全系 ERP / OA', '国产 OA / ERP', '/oa /erp /nccloud', true, 10),
    ('fanwei', '泛微 OA 全系',       '国产 OA / ERP', '/weaver /ecology',  true, 20)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO watch_product_words (group_id, word, word_type)
SELECT g.id, w.word, w.word_type FROM (VALUES
    ('yonyou','用友','zh'),   ('yonyou','yonyou','en'),  ('yonyou','yongyou','pinyin'),
    ('yonyou','ufida','alias'),('yonyou','用友nc','alias'),('yonyou','nccloud','alias'),
    ('fanwei','泛微','zh'),   ('fanwei','weaver','en'),  ('fanwei','ecology','alias')
) AS w(slug, word, word_type)
JOIN watch_product_groups g ON g.slug = w.slug
ON CONFLICT (group_id, word) DO NOTHING;

INSERT INTO schema_migrations (name) VALUES ('migration_watch_products')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.9 `migration_user_watch.sql` — user_watch_settings ＋ user_watch_groups

🔶 设计说明：AGENTS §4.5 只列了两张表；「自定义词 / 复制为自定义」落进
`user_watch_groups`（每用户每分组一行；自定义组整行自带词条），不另建第三张表。

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS user_watch_settings (
    user_id    char(24)    PRIMARY KEY,
    mode       text        NOT NULL DEFAULT 'builtin' CHECK (mode IN ('builtin','custom','both')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS user_watch_groups (
    id         bigserial   PRIMARY KEY,
    user_id    char(24)    NOT NULL,
    slug       text        NOT NULL,                     -- 内置组=watch_product_groups.slug；自定义组=`usr-`前缀
    builtin    boolean     NOT NULL DEFAULT false,
    name       text        NOT NULL DEFAULT '',          -- 自定义组显示名（内置启停行留空）
    category   text        NOT NULL DEFAULT '',
    path_label text        NOT NULL DEFAULT '',
    core       boolean     NOT NULL DEFAULT false,
    words      jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 自定义组词条；内置启停行留空
    enabled    boolean     NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, slug)
);
CREATE INDEX IF NOT EXISTS user_watch_groups_user_idx ON user_watch_groups (user_id);
INSERT INTO schema_migrations (name) VALUES ('migration_user_watch')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

同名覆盖规则（§C.8 合并语义）：`mode='both'` 时同一 `slug` 若存在 `builtin=false`
行，则以自定义行优先。

### A.10 `migration_watch_hits.sql` — watch_hits

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS watch_hits (
    id         bigserial   PRIMARY KEY,
    user_id    char(24),                                -- NULL=系统级资产命中（全体可见）
    intel_id   bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    match_type text        NOT NULL CHECK (match_type IN ('word','asset')),
    slug       text        NOT NULL DEFAULT '',         -- 命中分组
    word       text        NOT NULL DEFAULT '',         -- 词库级：命中的词条
    site_id    bigint,                                  -- 资产级：命中的站点
    project_id bigint,
    evidence   text        NOT NULL DEFAULT '',         -- 依据摘要（词条/指纹规则名）
    matched_at timestamptz NOT NULL DEFAULT now()
);
-- PG16 NULLS NOT DISTINCT：同一 (用户, 情报, 类型, 分组, 站点) 只记一次；重复写入是 DO NOTHING。
CREATE UNIQUE INDEX IF NOT EXISTS watch_hits_uniq ON watch_hits
    (user_id, intel_id, match_type, slug, site_id) NULLS NOT DISTINCT;
CREATE INDEX IF NOT EXISTS watch_hits_user_idx  ON watch_hits (user_id, matched_at DESC);
CREATE INDEX IF NOT EXISTS watch_hits_intel_idx ON watch_hits (intel_id);
INSERT INTO schema_migrations (name) VALUES ('migration_watch_hits')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.11 `migration_sub_rules.sql` — sub_rules

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS sub_rules (
    id                bigserial   PRIMARY KEY,
    user_id           char(24)    NOT NULL,
    name              text        NOT NULL,
    match_source      text        NOT NULL DEFAULT 'watch', -- watch=关联生效关注产品（P08 默认）
    min_maturity      text        NOT NULL DEFAULT 'T2' CHECK (min_maturity IN ('any','T0','T1','T2','T3','T4')),
    min_severity      text        NOT NULL DEFAULT 'high' CHECK (min_severity IN ('any','low','medium','high','critical')),
    keywords          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 额外补充关键词（与关注产品取并集）
    channels          jsonb       NOT NULL DEFAULT '[]'::jsonb, -- 渠道 id 数组；[] 或 ["all"]=全部启用渠道
    enabled           boolean     NOT NULL DEFAULT true,
    last_delivered_at timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    deleted_at        timestamptz                            -- 软删（AGENTS §6.3 🔶）
);
CREATE INDEX IF NOT EXISTS sub_rules_user_idx ON sub_rules (user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS sub_rules_enabled_idx ON sub_rules (enabled)
    WHERE deleted_at IS NULL AND enabled;
INSERT INTO schema_migrations (name) VALUES ('migration_sub_rules')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.12 `migration_notify_user_scope.sql` — notify_configs 加 user_id

`notify_configs` 现状见 `docs/sql/schema_notify.sql`（`UNIQUE (name, type)` 为约束
自动名 `notify_configs_name_type_key`）。加 `user_id`（空＝系统级）并重建唯一约束；
`ADD CONSTRAINT` 没有幂等形式，用 `DO` 块守卫：

```sql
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
```

### A.13 `migration_notify_deliveries.sql` — notify_deliveries

```sql
BEGIN;
CREATE TABLE IF NOT EXISTS notify_deliveries (
    id           bigserial   PRIMARY KEY,
    rule_id      bigint      NOT NULL REFERENCES sub_rules(id) ON DELETE CASCADE,
    intel_id     bigint      NOT NULL REFERENCES vuln_intel(id) ON DELETE CASCADE,
    config_id    bigint      REFERENCES notify_configs(id) ON DELETE SET NULL,
    dedup_key    text        NOT NULL,   -- `rule:<id>:intel:<id>:config:<id>`
    status       text        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','sent','failed','skipped_dedup','skipped_quota','skipped_off')),
    error        text        NOT NULL DEFAULT '',
    delivered_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dedup_key)
);
CREATE INDEX IF NOT EXISTS notify_deliveries_rule_idx ON notify_deliveries (rule_id, created_at DESC);
-- 用户侧列表经 sub_rules JOIN user_id 过滤；当日额度按 created_at >= date_trunc('day', now()) 计数。
INSERT INTO schema_migrations (name) VALUES ('migration_notify_deliveries')
ON CONFLICT (name) DO NOTHING;
COMMIT;
```

### A.14 启动自检与校验清单

- `repo/repo.go` 的 `requiredTables`（`repo/repo.go:35`）追加：
  `vuln_intel_aliases`、`vuln_intel_pocs`、`vuln_intel_poc_snapshots`、
  `vuln_intel_http_pairs`、`vuln_intel_poc_audits`、`vuln_intel_exposure_queries`、
  `watch_product_groups`、`watch_product_words`、`user_watch_settings`、
  `user_watch_groups`、`watch_hits`、`sub_rules`、`notify_deliveries`。
  （归 Repo 代理。）
- `docs/sql/apply_all.sh` 的 `REQUIRED_TABLES` 同步追加同一批表（归 DB 代理）。

---

## B. repo 层契约

风格照抄 `repo/intel_repo.go`：对外是**接口**、内部结构体不导出、构造挂 `*Repo`、
仓储首参 `ctx`、返回 `repo.ErrNotFound` / `repo.ErrDuplicate`、SQL 全部参数化 `$n`。
**接口名与文件名固定如下**；方法签名不得擅自增删，需要新方法先改本文。
`repo.ErrNotFound` 判定与翻译遵循 `intel_repo.go:173-183` 的既有写法。

### B.0 分页与筛选

沿用 `repo/intel_repo.go:356` 的 `clampPage`（repo 层上限 500）；API 层 `page_size`
默认 10、上限 100（`utils.SuccessWithPagination`）。

### B.1 `repo/intel_repo.go`（既有文件扩展，归 Repo 代理）

`IntelRow` 追加字段（与 §A.1 列一一对应，scan 顺序跟随 `intelColumns` 常量）：

```go
// IntelRow 新增字段（既有字段不动）：
VPID           string     // vp_id，可为空（未归并的旧行）
Maturity       string     // T0..T4
Urgency        int
Kev            bool
KevDateAdded   time.Time  // 零值=无
Epss           float64    // 0=无评分（列可空，扫描 coalesce 0）；另有 EpssSet bool 区分「评分 0」与「未覆盖」
EpssPercentile float64
EpssSet        bool
SummaryZh      string
VerifyForm     string
FirstSeenAt    time.Time
AiQualityScore int        // -1=无（列可空）
PoisonRisk     int        // 0–100
```

`IntelFilter` 追加字段（全部空值/零值表示不筛，沿用 `intelFilter` 的拼装方式）：

```go
// IntelFilter 新增字段：
Maturity    string // 精确匹配
MinMaturity string // >=（T 序比较，repo 内用 CASE 映射成数值）
Tier        string // P02 分层芯片：all/t4/t2t4/hunting/t0；service 层翻译成上面的条件，repo 只收 maturity/min_maturity
WithoutCVE  bool   // cve = ''
MineOfUser  string // 非空时：EXISTS (SELECT 1 FROM watch_hits h WHERE h.intel_id = vuln_intel.id
                   //   AND h.match_type IN ('word','asset') AND (h.user_id = $n OR h.user_id IS NULL))
Sort        string // urgency（默认）/ first_seen / created；白名单内插，绝不让用户输入进 SQL
Year        string // 下拉"全部年份"：first_seen_at 的年份，格式 YYYY，正则校验后使用
```

`IntelRepo` 接口追加方法：

```go
// 按 VP 编号取实体；无 VP 的旧行走 GetByUniqueKey。
GetByVPID(ctx context.Context, vpID string) (*IntelRow, error)
// 统一实体的核心列写入（归并器专用，幂等）。
SetEntityCore(ctx context.Context, id int64, in IntelEntityCore) error
// 取下一个 VP 流水号并格式化为 VP-YYYY-NNNNNN（内部 nextval('intel_vp_seq')；年份由调用方传入）。
NextVPID(ctx context.Context, year int) (string, error)
// 高危待捕队列：critical/high 且 maturity<T2，按 urgency 降序。
ListHunting(ctx context.Context, limit, offset int) ([]*IntelRow, int64, error)
```

```go
// IntelEntityCore 是归并器写统一实体的载荷。零值字段跳过不写（不回退已有值）。
type IntelEntityCore struct {
    ID           int64
    VPID         string     // 非空时写
    Maturity     string     // 只允许 T0/T1（T2+ 由载体/验证流水线晋级，见 §B.2/§C.3）
    Urgency      int
    Kev          *bool      // nil=不动
    KevDateAdded *time.Time
    Epss         *float64
    EpssPercentile *float64
    SummaryZh    string     // 非空且比现值长才覆盖
    VerifyForm   string
    FirstSeenAt  *time.Time // 只提前不推迟
}
```

### B.2 `repo/intel_poc_repo.go` — `IntelPocRepo`

```go
type IntelPocRepo interface {
    // 幂等：UNIQUE(intel_id, origin, external_key) 冲突时更新 stars/verdict/url 等可变列。
    UpsertPoc(ctx context.Context, in IntelPocUpsert) (id int64, created bool, err error)
    ListPocs(ctx context.Context, intelID int64, f IntelPocFilter) ([]*IntelPocRow, int64, error)
    GetPoc(ctx context.Context, id int64) (*IntelPocRow, error)
    SetAuditState(ctx context.Context, id int64, state string) error        // pending/pass/suspicious/dangerous
    SetBest(ctx context.Context, id int64, best bool) error
    // T4 专用：只有验证流水线（internal/vulnverify / sentinelsandbox 的回写路径）允许调用。
    MarkVerified(ctx context.Context, id int64, at time.Time) error
    DeletePoc(ctx context.Context, id int64) error
    AddSnapshot(ctx context.Context, in IntelPocSnapshot) (int64, error)
    ListSnapshots(ctx context.Context, pocID int64) ([]*IntelPocSnapshotRow, error)
    // 晋级数据源：按 audit_state='pass' + 有快照统计各情报的已归档载体数（归并器算 T2 用）。
    CountArchivedByIntel(ctx context.Context, intelIDs []int64) (map[int64]int, error)
    // 载体管道的证据化晋级（越界登记见文末变更记录）：target 只收 t1/t2；
    // 只升不降；t2 由数据库自验「pass 载体 + 快照」证据并同 UPDATE 重算 urgency。
    SetEvidenceMaturity(ctx context.Context, intelID int64, target string, evidencePocID int64) (bool, error)
}
```

配套类型字段与 §A.4 列一一对应：`IntelPocUpsert{IntelID, Kind, Purpose, Origin,
ExternalKey, Title, RepoFullName, RepoPath, URL, Stars, Verdict, TriageScore,
QuarSHA256, Lang}`；`IntelPocFilter{Kind, Purpose, AuditState, Page, PageSize}`；
`IntelPocRow` 全列；`IntelPocSnapshot{PocID, Repo, CommitSHA, Version, SizeBytes,
SHA256, StoragePath, FileCount}`；`IntelPocSnapshotRow` 全列。

### B.3 `repo/intel_alias_repo.go` — `IntelAliasRepo`

```go
type IntelAliasRepo interface {
    // 全量换入（归并幂等）：intel_id 下现有别名与传入求差量，新增缺的、删除多余的非 source_key 行。
    ReplaceAliases(ctx context.Context, intelID int64, aliases []IntelAlias) error
    ListByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64][]IntelAlias, error)
    ListByIntelID(ctx context.Context, intelID int64) ([]IntelAlias, error)
    // 归并主键查找：按 (id_type, id_value) 找既有实体；找不到返回 repo.ErrNotFound。
    FindIntelID(ctx context.Context, idType, idValue string) (int64, error)
}
type IntelAlias struct {
    IDType string // cve/ghsa/cnvd/cnnvd/qvd/euvd/source_key
    IDValue string
    Source string
}
```

### B.4 `repo/intel_http_pair_repo.go` — `IntelHTTPPairRepo`

```go
type IntelHTTPPairRepo interface {
    UpsertPair(ctx context.Context, in IntelHTTPPairUpsert) (id int64, created bool, err error) // UNIQUE(intel_id, dedup_key)
    ListPairs(ctx context.Context, intelID int64) ([]*IntelHTTPPairRow, error)
    GetPair(ctx context.Context, id int64) (*IntelHTTPPairRow, error)
    DeletePair(ctx context.Context, id int64) error
}
// IntelHTTPPairUpsert{IntelID, PocID, Title, Variables map[string]any, RawRequest,
// ExpectedResponse, MatchRules []string, Curl, DedupKey}
```

### B.5 `repo/intel_audit_repo.go` ＋ `repo/intel_exposure_repo.go`

```go
type IntelAuditRepo interface {
    InsertAudit(ctx context.Context, in IntelAuditInsert) (int64, error) // 只追加，不更新
    LatestByPoc(ctx context.Context, pocIDs []int64) (map[int64]*IntelAuditRow, error) // 每 poc 每 level 各取最新
    ListByPoc(ctx context.Context, pocID int64) ([]*IntelAuditRow, error)
    // 实体投毒风险 = 全载体审计最大值（AGENTS §4.6），回写 vuln_intel.poison_risk。
    RefreshPoisonRisk(ctx context.Context, intelID int64) (int, error)
}
// IntelAuditInsert{PocID, Level, RiskLevel, PoisonRisk, QualityScore, QualityGrade, Hits, Model, Reason}

type IntelExposureRepo interface {
    ReplaceQueries(ctx context.Context, intelID int64, qs []IntelExposureUpsert) error // 全量换入，幂等
    ListQueries(ctx context.Context, intelID int64, onlyValid bool) ([]*IntelExposureRow, error)
}
// IntelExposureUpsert{Engine, Query, SyntaxValid, InvalidNote, Model}
```

### B.6 `repo/watch_repo.go` — `WatchRepo`（内置产品库，只读）

```go
type WatchRepo interface {
    ListGroups(ctx context.Context, f WatchGroupFilter) ([]*WatchGroupRow, int64, error)
    GetGroup(ctx context.Context, slug string) (*WatchGroupRow, error)   // 含词条
    ListWords(ctx context.Context, groupID int64) ([]WatchWord, error)   // 复制为自定义用
    GroupCategories(ctx context.Context) ([]WatchCategoryCount, error)   // 分类芯片计数
    // 分组命中计数：该分组词条在 watch_hits（系统级+传参用户级）命中的情报数。
    GroupHitCounts(ctx context.Context, userID string) (map[string]int, error)
}
type WatchGroupFilter struct{ Category, Keyword string; Page, PageSize int }
// WatchGroupRow{ID, Slug, Name, Category, PathLabel, Core, Sort, Words []WatchWord, HitCount int}
// WatchWord{Word, WordType}
```

### B.7 `repo/user_watch_repo.go` — `UserWatchRepo`

```go
type UserWatchRepo interface {
    GetSettings(ctx context.Context, userID string) (*UserWatchSettings, error) // 缺行=builtin
    SaveSettings(ctx context.Context, userID, mode string) error
    ListGroups(ctx context.Context, userID string) ([]*UserWatchGroupRow, error)
    UpsertGroup(ctx context.Context, in UserWatchGroupUpsert) (int64, error)
    DeleteGroup(ctx context.Context, userID, slug string) error
    SetGroupEnabled(ctx context.Context, userID, slug string, enabled bool) error
    // 匹配引擎入口：按生效模式合并出 (slug, words[], core) 列表——
    // builtin=内置启用组；custom=仅自定义；both=内置∪自定义（同 slug 自定义优先）。
    EnabledWordIndex(ctx context.Context, userID string) ([]WatchWordEntry, error)
}
// UserWatchSettings{UserID, Mode}
// UserWatchGroupRow{ID, Slug, Builtin, Name, Category, PathLabel, Core, Words []string, Enabled}
// UserWatchGroupUpsert{UserID, Slug, Name, Category, PathLabel, Core, Words []string, Enabled}
// WatchWordEntry{Slug, Name, Words []string, Core}
```

### B.8 `repo/watch_hit_repo.go` — `WatchHitRepo`

```go
type WatchHitRepo interface {
    // ON CONFLICT DO NOTHING（UNIQUE 见 §A.10）；返回 created=false 表示重复命中被吸收。
    RecordHit(ctx context.Context, in WatchHitInsert) (bool, error)
    ListByUser(ctx context.Context, userID string, f WatchHitFilter) ([]*WatchHitRow, int64, error)
    // 重算前的清理：删该用户某 match_type 的全部命中（匹配是全量重算语义）。
    DeleteByUserAndType(ctx context.Context, userID, matchType string) error
    // intel 列表"命中我方资产"过滤的数据源（repo 不直接用，service 层统计用）。
    CountByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64]int, error)
}
// WatchHitInsert{UserID(可空→系统级), IntelID, MatchType, Slug, Word, SiteID, ProjectID, Evidence}
// WatchHitFilter{MatchType, Slug, Page, PageSize}
```

### B.9 `repo/sub_repo.go` — `SubRuleRepo`

```go
type SubRuleRepo interface {
    ListByUser(ctx context.Context, userID string) ([]*SubRuleRow, error) // 过滤 deleted_at
    CreateRule(ctx context.Context, userID string, in SubRuleUpsert) (int64, error) // 回写：user_id NOT NULL，建规则必须带归属（与 UpdateRule 同参风格）
    UpdateRule(ctx context.Context, id int64, userID string, in SubRuleUpsert) error // 跨用户→ErrNotFound
    DeleteRule(ctx context.Context, id int64, userID string) error                   // 软删 deleted_at=now()
    SetRuleEnabled(ctx context.Context, id int64, userID string, enabled bool) error
    // 投递器扫描：全部启用规则（不带 user 条件；跨用户保护靠调用方在投递时重新按规则 user_id 落库）。
    EnabledRules(ctx context.Context) ([]*SubRuleRow, error)
    MarkDelivered(ctx context.Context, id int64, at time.Time) error
}
// SubRuleUpsert{Name, MatchSource, MinMaturity, MinSeverity, Keywords []string, Channels []string, Enabled}
// SubRuleRow = Upsert 字段 + ID, UserID, LastDeliveredAt, CreatedAt, UpdatedAt
```

### B.10 `repo/notify_delivery_repo.go` ＋ notify_configs 扩展

```go
type NotifyDeliveryRepo interface {
    // 幂等落库：dedup_key 冲突 → created=false（调用方按 skipped_dedup 处理）。
    RecordDelivery(ctx context.Context, in NotifyDeliveryInsert) (id int64, created bool, err error)
    SetStatus(ctx context.Context, dedupKey, status, errMsg string) error
    ListByUser(ctx context.Context, userID string, f DeliveryFilter) ([]*NotifyDeliveryRow, int64, error) // JOIN sub_rules
    CountUserDeliveredToday(ctx context.Context, userID string) (int, error) // 额度 20（§C.10）
}
// NotifyDeliveryInsert{RuleID, IntelID, ConfigID, DedupKey, Status}
// DeliveryFilter{Status, Page, PageSize}
```

`NotifyRepo`（既有 `repo/notify_repo.go:32`）扩展（归 Repo 代理）：

```go
// NotifyConfigRecord 追加字段：UserID string（空=系统级）。
// 接口追加/改造（旧语义保持，全量渠道读取仍给投递器与系统通知用）：
ListConfigs(ctx context.Context) ([]*NotifyConfigRecord, error)                 // 不变：全量（系统+个人）
ListConfigsForUser(ctx context.Context, userID string) ([]*NotifyConfigRecord, error) // 系统级 + 该用户个人
UpsertConfig(ctx context.Context, rec *NotifyConfigRecord) error               // rec.UserID 参与唯一键
DeleteConfig(ctx context.Context, name, typ, userID string) error              // userID 空=删系统级
SetConfigEnabled(ctx context.Context, name, typ, userID string, enabled bool) error
```

---

## C. service 层契约

所有服务走 `repo.Default()` 取仓储（`store()` 模式照抄 `intel_service.go:208`），
长任务后台协程 `service.GoSafe`，上下文 `context.Background()` ＋ 超时（轮询类
`dbCtxPoll()` 5 分钟，普通写 `dbCtx()` 10 秒）。构造函数一律 `NewXxxService()`。

### C.0 `internal/kernel/` — 4zrecon 适配包（Kernel 代理）

唯一允许 import `github.com/c1ayooo/4zrecon` 的包。薄封装，不做业务编排：

```go
package kernel

// IntelStore 用 pgxpool 直接满足 intel.DB（结构化接口，见 intel/db.go）——
// 编译期断言 var _ intel.DB = (*pgxpool.Pool)(nil)，不写适配器。
func IntelStore(pool *pgxpool.Pool) *intel.Store

// KernelSyncConfig 汇总内核同步所需的外部参数（全部由调用方从 settings/env 解析）。
type KernelSyncConfig struct {
    ProxyURL    string        // outbound.ProxyURLFor("intel")
    NvdAPIKey   string        // env ZRE_NVD_API_KEY
    GitHubToken string        // env 解析顺序见 §C.7
    PocEnabled  bool
    EPSSEnabled bool
    BackfillDays int
}

// RunSync 跑一轮 intel.Run（NVD/KEV/GHSA/EPSS/PoC 全量同步，内部带限速与 30m 上限）。
func RunSync(ctx context.Context, st *intel.Store, cfg KernelSyncConfig) error
// RunFastLane 跑一轮近期高危快通道（intel.RunFastLane），游标存 vuln_sync_state。
func RunFastLane(ctx context.Context, st *intel.Store, cfg KernelSyncConfig) (intel.FastLaneResult, error)
// MarkKEV 转发 intel.Store.MarkKEV（KEV 单独回填用）。
func MarkKEV(ctx context.Context, st *intel.Store, cveID string, added time.Time) error

// TemplateSync 包 4zrecon/source.Manager：4zrecon-template 按 commit 同步到本地 tree/。
// validate 注入 template.Validate 包装（error 阻断，硬规则 9）；audit 写 operation_logs。
func NewTemplateSync(ctx context.Context, root string) (*source.Manager, error)
func TemplateSyncConfig(repo, ref, token, proxy string, interval time.Duration, force bool) source.Config
```

go.mod：`require github.com/c1ayooo/4zrecon v0.0.0`（版本由 Kernel 代理按参考克隆
`/tmp/4zrecon-src.HCpa2Y/repo` 的当前 HEAD 打伪版本或走 replace 调试后定稿；
只许 Kernel 代理改 go.mod/go.sum 的这一条依赖）。

### C.1 `service/intel_merge.go` — 归并归一（S1）

vulnmonitor（已有 9 源轮询 → `vuln_intel` 行）与 4zrecon 内核（`vuln_cves` ＋
`vuln_pocs`，经 kernel 同步）归并成统一实体。**既有 `intelStore.UpsertIntel` /
`mapSeverity`（`service/intel_service.go:39`）不改**；归并器在两者之后异步跑。

```go
package service

// IntelMergeResult 一轮归并的统计。
type IntelMergeResult struct {
    Scanned   int // 扫过的候选（vuln_cves 行 + 新落库 vuln_intel 行）
    Merged    int // 并进既有实体的条数
    Created   int // 新建 VP 实体的条数
    Relinked  int // source_key ↔ CVE 互认回链的条数
    Errors    int
}

type IntelMergeService struct{ /* mu + repos */ }
func NewIntelMergeService() *IntelMergeService

// MergeAll 扫增量（vuln_cves.synced_at / vuln_intel.updated_at 水线，存 vuln_intel_settings
// 键 intel.merge.cursor）做归并。由 intel_ingest 队列 worker 调用；重复调用幂等。
func (s *IntelMergeService) MergeAll(ctx context.Context, limit int) (*IntelMergeResult, error)

// MergeOne 归并/修复单个源记录：cveID 非空按内核行归并；uniqueKey 非空按 vuln_intel 行归并。
func (s *IntelMergeService) MergeOne(ctx context.Context, cveID, uniqueKey string) (*IntelMergeResult, error)
```

归并规则（实现必须逐条满足）：

1. **实体判定**：候选记录按优先级找既有实体——
   ① `vuln_intel_aliases` 按 `('cve', cve_id)` 命中；② `vuln_intel.cve` 列直接命中；
   ③ `('source_key', unique_key)` 命中；④ 都没有 → `NextVPID` 新建实体。
   命中后把新别名写入 `vuln_intel_aliases`（`ReplaceAliases` 全量换入）。
2. **VP 编号**：`VP-<now().Year()>-%06d`（`intel_vp_seq`）。序列跨年不清零：
   编号只保证唯一，不承诺每年重排（🔶）。
3. **字段合并**：`severity` 取更严档位；`description` 取更长；`first_seen_at` 取更早；
   `cvss`/`epss`/`kev` 只升不降；`title` 保留原英文标题不翻译（`summary_zh` 由 AI 研判写）。
4. **中文严重度映射**：`MapSeverityZh(grab.SeverityLevel) string` —— 严重→critical、
   高危→high、中危→medium、低危→low、认不出→**unknown**（与既有 `mapSeverity` 的
   `info` 兜底不同；本函数只服务新链路）。内核 `vuln_cves.severity` 是
   `CRITICAL/HIGH/.../UNKNOWN` 大写，同样映射（`unknown` 兜底）。
5. **成熟度 T0/T1**（T2+ 由 §C.3/§C.4 晋级，归并器只降不升人工态）：
   - `T0`：无任何 `vuln_intel_pocs` 行；
   - `T1`：有载体行但全部 `audit_state='pending'` 且无快照（有线索未归档）。
   人工降级记录理由进 `vuln_intel_settings`（键 `intel.maturity.override.<vp>`）。
6. **紧迫度**（AGENTS §4.6 公式，每次归并/命中回写后重算）：

```go
// UrgencyInput 归一化输入；百分位与比例用 0–1。
type UrgencyInput struct {
    Kev      bool
    EpssPercentile float64 // 0–1
    Cvss     float64 // 0–10
    Maturity string  // T0..T4
    MineHit  bool
}
// round(min(100, 30×KEV + 25×EPSS百分位 + 20×(CVSS/10)
//          + [T4=25/T3=15/T2=8/T1=3/T0=0] + 10×命中我方资产))
func ComputeUrgency(in UrgencyInput) int
```

7. **高危待捕**：归并后 `severity∈{critical,high}` 且 `maturity<T2` 的实体自动入
   追踪队列（`ListHunting` 的索引口径）；后台每轮为其触发一次内核 PoC 检索
   （`vuln_pocs` 聚合 → `vuln_intel_pocs` 线索行）。
8. 内核 `vuln_pocs`（GitHub PoC 聚合结果）→ `vuln_intel_pocs` 行：`origin='github'`、
   `external_key=owner/repo<path>`，经 `triage` 分诊后恶意/噪音行不入库（与
   `EnrichIntel` 现行为一致，见 `service/intel_service.go:586`）。

### C.2 `service/intel_analysis.go` — AI 研判（S1）

写 `vuln_intel_analysis`（扩展后 §A.3）；模型走 `internal/llm.NewJSONChatModel`
（`internal/llm/model.go:27`，eino OpenAI 兼容层，带重试与错误分类）。

```go
package service

type IntelAnalysisService struct{ /* cfg: config.LLMConfig */ }
func NewIntelAnalysisService() *IntelAnalysisService

// Analyze 对一条实体做中文研判：五段固定结构 Markdown + 质量分 + 证据校验。
// 未配置 LLM 或 intel.analysis.enabled=false 时返回明确中文错误（不静默）。
// 每次调用记 llm_usage；usage_json 落 vuln_intel_analysis。
func (s *IntelAnalysisService) Analyze(ctx context.Context, vpID string) (*IntelAnalysisResult, error)

// AnalyzePending 按触发范围批量研判（intel.analysis.scope：manual/new_high/critical_only），
// 由 intel_report 队列 worker 调用；单条失败只记日志不中断。
func (s *IntelAnalysisService) AnalyzePending(ctx context.Context, limit int) ([]IntelAnalysisResult, error)

// GenerateExposureQueries 生成 FOFA / 鹰图排查语句并做本地语法校验（非法语句置
// syntax_valid=false，前端不展示）。写 vuln_intel_exposure_queries。
func (s *IntelAnalysisService) GenerateExposureQueries(ctx context.Context, vpID string) ([]IntelExposureRow, error)

type IntelAnalysisResult struct {
    VPID         string
    ReportMd     string // 固定五段：## 1. 漏洞原理 … ## 5. 修复与缓解
    QualityScore int    // 0–100；落列同时按 §4.6 映射 S/A/B/C 存 grade
    PoisonRisk   int
    Evidence     []EvidenceRef // {Quote, SourceURL, Found}；Found=false 的引用已剔除并降置信度
    Usage        LLMUsageSummary
}
```

实现约束：输入材料仅限库内公告原文/描述/已归档载体源码（截断预算用
`llm.TruncateToBudget`）；输出必须是严格 JSON（`NewJSONChatModel`）；证据逐字校验
对齐哨兵 `applyEvidenceCheck` 的口径（找不到的引用剔除并在 `reason` 说明）；
报告是 AI 产出，前端渲染时必须带 AI 标识（UI-DESIGN §6.3.1）。

> 实施回写（2026-12-24）：研判按任务拆分落地——报告在
> `service/intel_report_service.go`（`IntelReportService`，保留
> `IntelAnalysisService` 别名与 `NewIntelAnalysisService()` 构造函数，调用面不变），
> 排查语句在 `service/intel_exposure_service.go`（规则拼装＋本地语法白名单校验，
> 不走模型；`GenerateExposureQueries` 同时挂在该服务与 `IntelReportService`
> 转发方法上）。排查语句定时开关见 §C.12 `intel.exposure.enabled`。
> `vuln_intel_analysis` 的写入经 `service.IntelAnalysisStore` 窄接口，数据层
> `repo.IntelAnalysisRepo.UpsertAnalysis`（期望签名见该接口注释）落地后由
> 集成修复工在 `defaultIntelAnalysisStore` 一行接线。

### C.3 `internal/pocaudit/` ＋ `service/poc_audit_service.go` — 防投毒审计 L1/L2（S1）

```go
package pocaudit // 纯能力包：不 import gin/repo

// L1Result 是静态审计结论。规则 = ghintel.Inspect（/tmp/4zrecon-src.HCpa2Y/repo/ghintel/guard.go:67）
// 的 safe/suspicious/dangerous 档 + 本包补充的 nuclei/脚本特有规则（凭据回传、破坏性命令、混淆）。
type L1Result struct {
    RiskLevel   string   // safe/suspicious/dangerous
    PoisonRisk  int      // 0–100：dangerous≥70、suspicious 按命中规则加权、safe 0
    QualityScore int     // 结构完整性/可读性启发式 0–100
    Hits        []HitLocation
    Reasons     []string // 稳定中文标签，非模型输出
}
type HitLocation struct{ File, Rule string; Line int; Snippet string }
func L1Inspect(filename string, content string) L1Result

// L2 是 AI 代码审计：输入 L1 摘要 + 截断后的源码，输出结构化裁决（严格 JSON）。
// 生产每载体在 docker --internal 网络与 debian:bookworm-slim 容器内执行 poc-audit-runner
// （512MB/1CPU、只读请求、一次性代理令牌）；模型密钥与真实出网只留宿主代理。
type L2Input struct { Filename, Content, L1Summary string }
type L2Result struct { RiskLevel string; PoisonRisk int; QualityScore int; Hits []HitLocation; Reason string }
func L2Audit(ctx context.Context, m model.BaseChatModel, in L2Input) (L2Result, error)
```

`service/poc_audit_container.go` 负责网络、镜像、runner 与响应解码；`service/poc_audit_llm_proxy.go`
负责把固定模型端点、密钥与 ExtraHeaders 注入上游请求。直连 `generateL2Direct` 只作测试接缝，
Docker 不可用时返回明确错误，不退回进程内执行。

```go
package service

type PocAuditService struct{}
func NewPocAuditService() *PocAuditService

// AuditArtifact 对单载体跑 L1（恒跑）+ L2（intel.audit.l2_enabled=true 且传 withL2）。
// 结果追加 vuln_intel_poc_audits；回写载体 audit_state 与实体 poison_risk（最大值口径）。
func (s *PocAuditService) AuditArtifact(ctx context.Context, pocID int64, withL2 bool) (*IntelAuditResult, error)

// AuditEntity 对实体全部载体审计并刷新 maturity（T2 晋级判定见 §C.4）。
func (s *PocAuditService) AuditEntity(ctx context.Context, vpID string, withL2 bool) ([]IntelAuditResult, error)

// InterceptCount 是总览"投毒预警 & 噪音拦截"的口径：L1 dangerous 数 / 审计总数。
func (s *PocAuditService) InterceptCount(ctx context.Context) (intercepted, total int, err error)
```

### C.4 `service/intel_archive.go` — 载体归档与 HTTP 报文推演（S1）

```go
package service

type IntelArchiveService struct{}
func NewIntelArchiveService() *IntelArchiveService

// ArchiveArtifact 抓取载体内容（github tarball / raw 文件）：
// ① safehttp 守卫 + outbound 代理；② ghintel.Sanitize 去控制字符；
// ③ ghintel/quarantine 内容寻址入库（SHA-256）；④ 落 vuln_intel_poc_snapshots（V 序号递增）。
// 拒绝非常规条目与 ..（硬规则 2）。intel.archive.auto=false 时只允许显式调用。
func (s *IntelArchiveService) ArchiveArtifact(ctx context.Context, pocID int64) (*IntelPocSnapshotRow, error)

// ArchiveEntity 批量归档（上限 max 份，防整仓库抓取）。
func (s *IntelArchiveService) ArchiveEntity(ctx context.Context, vpID string, max int) (IntelArchiveResult, error)

// DeriveHTTPPairs 从已归档 nuclei 模板静态推演 HTTP 请求/预期响应（不发包）：
// 变量抽取（{{Hostname}}、marker）、原始请求拼装、按模板 matchers 推演预期响应与
// Matches 表达式、等效 cURL。写 vuln_intel_http_pairs（dedup_key=模板 id+path）。
func (s *IntelArchiveService) DeriveHTTPPairs(ctx context.Context, vpID string) (int, error)

// MaturityAfterArchive 归并/审计后的晋级判定：≥1 份载体 pass 且有快照 → T2；
// 载体来自权威源（官方 verified 模板 / Exploit-DB）或严格校验+防误报校验通过 → T3；
// T4 只由 MarkVerified 链路写（§B.2）。人工只能降级（§C.1-5）。
func (s *IntelArchiveService) RecomputeMaturity(ctx context.Context, intelID int64) (string, error)
```

### C.5 `service/intel_case.go` — 离线案件 zip（S1）

```go
package service

type IntelCaseService struct{}
func NewIntelCaseService() *IntelCaseService

// ExportCase 打包单个实体的全部研判材料：
// report.md（AI 报告+AI 标识）、aliases.json、载体源码（已归档快照）、http_pairs/、
// audits.json、exposure_queries.json、DISCLAIMER.txt（免责说明）。
// 不含任何凭据；zip 由服务端生成（UI-DESIGN §9-4）。
func (s *IntelCaseService) ExportCase(ctx context.Context, vpID string) (filename string, body []byte, err error)
```

### C.6 `service/intel_publish.go` — 模板仓自动发布（S1）

```go
package service

type IntelPublishService struct{}
func NewIntelPublishService() *IntelPublishService

type IntelPublishResult struct {
    Commit   string // 远端新 commit（空=没推成）
    Path     string // 模板仓内路径 pocs/<VP-编号>/<文件名>
    Validated bool  // template.Validate 通过
    Skipped  string // 非空=跳过原因（未过校验/审计不通过/功能关闭）
}

// PublishArtifact 把一个已归档、L1 审计通过（audit_state='pass'）、maturity≥T2 的
// nuclei 载体发布到 c1ayooo/4zrecon-template 的 pocs/ 下：
// ① worktree 克隆到临时目录（GitSafeEnv + GitSafeConfigFlags，intel 包提供，见
//    /tmp/4zrecon-src.HCpa2Y/repo/intel/gitsafe.go:14）；
// ② template.Validate 整仓校验，error 阻断（硬规则 9）；
// ③ git add pocs/<VP>/… → commit → push（token 只进 HTTP header，不进 URL/日志）；
// ④ 失败清理 worktree，远端不留半成品。intel.publish.enabled 默认 false（硬规则 4）。
func (s *IntelPublishService) PublishArtifact(ctx context.Context, pocID int64) (*IntelPublishResult, error)

// PublishToken 解析发布凭据：ZRE_GITHUB_TOKEN 环境变量 →
// $HOME/.config/4zrecon/github.env 的 GH_TOKEN 键（KEY=VALUE 逐行解析，不经过 shell）。
// 日志只打"已配置 / 未配置"（AGENTS §7.3-12）。
func (s *IntelPublishService) PublishToken() (string, error)

// PublishStatus 回显上次发布结果（vuln_intel_settings 键 intel.publish.last_result）。
func (s *IntelPublishService) PublishStatus(ctx context.Context) (map[string]any, error)
```

### C.7 GitHub token 统一解析（✅ 2026-12-28 定稿；原 IntelGithubTokenUnified 单链顺序从未实现，撤销）

按用途解析，落 `service/github_token.go`（新文件）：

```go
func ResolveGitHubToken(ctx context.Context, purpose GitHubTokenPurpose) string
func GitHubTokenSource(ctx context.Context, purpose GitHubTokenPurpose) string
```

`purpose` ∈ `repo_access` / `search` / `git_auth`，取号顺序与测试缝见 AGENTS §7.3-12 与仓库内该文件注释；发布令牌 `PublishToken` 三级回退不受影响。

### C.8 `service/watch_service.go` ＋ `service/watch_match_service.go` — 关注清单与命中（S2）

```go
package service

// WatchService 清单管理（内置库只读 + 个人数据读写）。
type WatchService struct{}
func NewWatchService() *WatchService

// Overview 一次取全 P07 清单状态卡数据：生效模式胶囊、内置/自定义分组网格（含词条、
// 命中计数、启用态）、分类芯片计数。
func (s *WatchService) Overview(ctx context.Context, userID string) (*WatchOverview, error)
func (s *WatchService) SetGroupEnabled(ctx context.Context, userID, slug string, enabled bool) error
func (s *WatchService) UpdateMode(ctx context.Context, userID, mode string) error          // builtin/custom/both
func (s *WatchService) CreateCustomGroup(ctx context.Context, userID string, in WatchCustomGroupInput) (string, error)
func (s *WatchService) UpdateCustomGroup(ctx context.Context, userID, slug string, in WatchCustomGroupInput) error
func (s *WatchService) DeleteCustomGroup(ctx context.Context, userID, slug string) error
// CopyBuiltinAsCustom："复制为自定义"——取内置组词条生成 usr-<slug> 自定义组。
func (s *WatchService) CopyBuiltinAsCustom(ctx context.Context, userID, slug string) (string, error)

// WatchMatchService 命中引擎（两级，AGENTS §3.3）。
type WatchMatchService struct{}
func NewWatchMatchService() *WatchMatchService

// RunForUser 全量重算单用户命中：
// ① 词库级：EnabledWordIndex 词条（中英文/拼音，短词边界防误报——≥2 字符且非纯数字）
//    对新近情报（title/summary/affected）做匹配 → watch_hits(word)；
// ② 资产级：复用 intel_asset_match 引擎（service/intel_asset_match.go:63 MatchRecent）
//    的 CVE×指纹命中，命中站点写 watch_hits(asset)（match_type='asset'，带 site_id）；
// ③ 命中回写 urgency（MineHit=true → ComputeUrgency 重算）并触发投递评估（§C.10）。
func (s *WatchMatchService) RunForUser(ctx context.Context, userID string) (*WatchMatchResult, error)

// RunAll 全量用户重算（新情报落库后由 watch_match 队列触发；GoSafe）。
func (s *WatchMatchService) RunAll(ctx context.Context, limit int) (int, error)

// ListHits 我的命中列表（match_type 可筛；词库级与站点级统一返回）。
func (s *WatchMatchService) ListHits(ctx context.Context, userID string, f repo.WatchHitFilter) ([]*repo.WatchHitRow, int64, error)
```

`service/intel_asset_match.go`（既有文件）由 S2 做最小扩展：`recordMatches` 增加
`watch_hits(asset)` 写入；对外函数签名不变。

### C.9 `service/sub_service.go` — 订阅规则（S2）

```go
package service

type SubRuleService struct{}
func NewSubRuleService() *SubRuleService

func (s *SubRuleService) ListRules(ctx context.Context, userID string) ([]*repo.SubRuleRow, error)
func (s *SubRuleService) CreateRule(ctx context.Context, userID string, in SubRuleInput) (int64, error)
func (s *SubRuleService) UpdateRule(ctx context.Context, userID string, id int64, in SubRuleInput) error
func (s *SubRuleService) DeleteRule(ctx context.Context, userID string, id int64) error
func (s *SubRuleService) SetRuleEnabled(ctx context.Context, userID string, id int64, enabled bool) error
// Quota 回显 P08 右上"额度 N / 20"。
func (s *SubRuleService) Quota(ctx context.Context, userID string) (delivered, quota int, err error)
// SubRuleInput{Name, MatchSource, MinMaturity, MinSeverity, Keywords, Channels, Enabled}
```

校验：`min_maturity/min_severity` 白名单（§A.11 CHECK 同套）；`keywords` ≤ 50 个、
单词条 ≤ 64 字符；`channels` 只能包含本用户可见渠道 id 或 `all`。

### C.10 `service/notify/delivery.go` — 投递器（S2，并入 service/notify）

```go
package notify

// PerUserDailyQuota 每用户每日投递上限（原型口径 20 条）。
const PerUserDailyQuota = 20

// IntelHit 是投递评估的输入（watch_match 命中后构造）。
type IntelHit struct {
    IntelID  int64
    VPID     string
    Title    string
    Severity string
    Maturity string
    Urgency  int
    Hits     []string // 命中摘要（分组/词条/站点）
    URL      string   // 站内详情路径 /intel/<vpId>
}

// DeliverIntel 对一次命中评估全部启用订阅规则（投递器在 notify_deliver 队列 worker 里跑）：
// ① 规则匹配：maturity≥门槛 && severity≥门槛 && （关注命中 ∪ keywords）；
// ② 渠道解析：channels=[]/"all" → 该用户全部启用渠道（个人+系统级，按 min_level 过滤）；
// ③ 去重：notify_deliveries.dedup_key 冲突 → skipped_dedup；
// ④ 额度：CountUserDeliveredToday ≥ PerUserDailyQuota → skipped_quota；
// ⑤ SendTargetedAsync（targeted.go:24）发送，结果回写 notify_deliveries.status；
// ⑥ 内容脱敏复用 mask.go；每条消息带 AI/情报来源标识与详情链接。
func (m *NotifyManager) DeliverIntel(ctx context.Context, hit IntelHit) (*DeliveryReport, error)

// UserConfigs 按 (系统级 + 指定用户) 视角返回渠道（掩码后），个人 Tab 使用。
func (m *NotifyManager) UserConfigs(ctx context.Context, userID string) []NotifyConfig
```

`manager.go` 的最小改动（归 S2）：`NotifyConfig` 增加 `UserID string` 字段；
`loadConfigs`/`persistConfig` 带上 user_id；`AddConfig`/`RemoveConfig`/`EnableConfig`/
`GetConfigs` 增加 user 过滤变体；系统级路径行为不变（兼容现有 `/notify` 页面）。

### C.11 River 队列（S1/S2 各自实现 worker，集成修复工装配）

照抄 `service/sentinel_worker.go` 模式（`river.NewWorkers` + `Queues` 配置 + 与
ScanQueue 共用 pgxpool）。新队列名与 job kind 固定：

| 队列名 | job kind | worker 文件 | 并发 | 触发 |
| --- | --- | --- | --- | --- |
| `intel_ingest` | `intel_ingest_merge` | `service/intel_queue.go`（S1） | 2 | 内核同步完成后 / vulnmonitor 轮询后（`WithNotifyHook` 追加，`intel_service.go:286` 同位置） |
| `intel_report` | `intel_report_analyze` | 同上（S1） | 2 | 归并产出新实体后按 scope；手动 Analyze 同步走 HTTP 不入队 |
| `poc_audit` | `poc_audit_artifact` | 同上（S1） | 2 | 归档完成后 |
| `watch_match` | `watch_match_run` | `service/watch_queue.go`（S2） | 2 | 新情报落库后；手动 run 走 HTTP 同步 |
| `notify_deliver` | `notify_deliver_hit` | 同上（S2） | 4 | watch_match 命中后 |

并发预算：`service/concurrency_budget.go` 的 `ComputeConcurrencyBudget` 增加上述
5 个队列的预算项（压减顺序排在 Gate 之后、通用队列之前——不动 `scan`）；
优雅停机链按 AGENTS §4.1 顺序把 5 个队列的 Stop 挂进去。这两处改动归集成修复工。

### C.12 新增 settings 键（`vuln_intel_settings`，默认值即 DDL 的 INSERT）

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `intel.kernel.sync_enabled` | `false` | 内核 NVD/KEV/GHSA/EPSS 定时同步总闸 |
| `intel.kernel.fastlane_enabled` | `false` | 近期高危快通道 |
| `intel.kernel.interval_minutes` | `360` | 同步间隔 |
| `intel.merge.enabled` | `true` | 归并器（本地计算，不关不出新实体） |
| `intel.analysis.enabled` | `false` | AI 研判总闸（硬规则 4） |
| `intel.analysis.scope` | `manual` | manual / new_high / critical_only |
| `intel.exposure.enabled` | `false` | 排查语句定时生成（默认关；手动触发不受此键限制。实施回写：intel_exposure_service） |
| `intel.audit.l2_enabled` | `false` | L2 AI 审计 |
| `intel.archive.auto` | `false` | 新载体自动归档（出网抓取） |
| `intel.publish.enabled` | `false` | 模板仓自动发布（对外推送，硬规则 4） |
| `intel.publish.repo` | `c1ayooo/4zrecon-template` | 目标仓 |
| `intel.publish.ref` | `main` | 目标分支 |
| `intel.match.throttle_seconds` | `60` | 手动 watch match 节流（距最近一次匹配跑完不足该秒数时返回 `throttled`） |

### C.14 情报载体 → 模板工坊分级处置（✅ 2026-12-30 实现，用户拍板）

威胁情报载体（T2+）自动分流：**高危好利用**（severity 达标 ∧ 载体可直接驱动利用
∧ verify_form 非 local/logic）转成 neutron 模板——T3+/T4 自动入 `pocs` 库
（origin='intel'）进扫描链、T2 进工坊待审人工确认；**其余**（含全部 script 载体）
原文归档模板仓 `archive/<CVE|VP>/`（不进扫描链）。脚本类由 **AI（LLM，流水线判定
用途）读语义生成模板草稿**（机械翻译脚本只会产出不能用的垃圾，用户拍板走 AI），
产物带 `ai-generated` 标识且不自称 verified——能否打由验证链说了算。T4 实体产物
自动入 `poc_publish` 队列（受 `poc_publish.enabled` 总闸）。

- 表 `vuln_intel_template_converts`（migration_intel_template_converts.sql），
  UNIQUE(poc_id, origin_hash) 幂等；状态机
  `candidate → converted → imported → published` /
  `candidate → pending_review → imported`（T2 待审）/
  `candidate → archived → published`（归档）/ 任意 → skipped|failed。
- 服务 `service/intel_template_convert.go`（`RunIntelConvertRound` 水线增量幂等；
  分流纯函数 `isConvertEligible`；报文对文本规则 → matcher 的确定性翻译
  `matchRulesToMatchers`——kernel describeMatcher 的 status 符号连接 / word·regex
  大写 AND·OR 连接两种形态都要吃）；仓储 `repo/intel_convert_repo.go`。
- 队列 `intel_convert`（intel_queue 第 7 worker，预算并入 Intel 项；归并/信号收尾
  联动入队＋手动）；归档发布作业 `intel_archive_publish` 挂 `poc_publish` 队列
  （第四种作业，与载体/指纹/词表发布串行共用工作克隆）。
- API `/api/workshop/intel-convert/*`：candidates/round/import/skip/publish/config——
  读 `fingerprint:read`、动作 `fingerprint:write`、配置 `settings:write`，动作写
  operation_logs。前端 `pages/workshop/IntelConvertPage.tsx`（工坊第五页签
  「情报转换」，配置卡在页面顶部而非发布配置页）。
- 配置键（vuln_intel_settings）：`intel.convert.enabled`（默认 false，Audit 级）、
  `intel.convert.severities`（默认 critical,high）、`intel.convert.exploitable_only`
  （默认 true）、`intel.convert.ai_enabled`（默认 true，LLM 走流水线判定用途，
  用量记 `llm_usage` purpose=intel_convert）、`intel.convert.auto_publish_t4`
  （默认 true）。

### C.13 MCP scope 与情报工具组（✅ 2026-12-28 对话模块接入，本文登记）

对话模块（AGENTS §3.3「对话与 AI 工具循环」）把内置助手接到平台 MCP 工具注册表上：外部 Agent
（MCP JSON-RPC）与内置助手共用同一注册表与同一治理入口 `Dispatch`
（`service/mcp_dispatch.go`：逐工具总闸 → scope 校验 → 执行 → 审计，顺序与既有 `callTool` 一致）。
工具数以注册表实况为准，本文不写死。

**新增 scope**（`service/mcp_scopes.go`，`ScopeCatalog` 加两条，Group=「威胁情报」）：

| scope | 名称 | 危险 | 语义 |
| --- | --- | --- | --- |
| `intel:read` | 读威胁情报 | 否 | 查看统一情报实体（`vp_id` 非空）、PoC 载体索引、命中我方记录与威胁态势；PoC 正文一律按文本返回，不执行 |
| `intel:write` | 情报研判 | 是 | 触发统一情报实体的 AI 研判；还需 `llm:invoke`，且受 `intel.analysis.enabled`（§C.12，默认关）第二道闸约束 |

**新增工具组**（`service/mcp_tools_intel.go`，6 个挂进 `toolRegistry()`——不挂注册表则总闸、治理页、
SKILL.md 三处同时失效）。统一实体口径：**只看 `vp_id` 非空的实体**（被吸收的源记录行不出现）；
PoC 正文按文本返回、不执行；**不提供任何修改成熟度或验真状态的工具**（注册表断言：Scopes 含
`intel:write` 的工具只有 `request_intel_analysis`）：

| 工具 | Scopes | 参数 | 返回 |
| --- | --- | --- | --- |
| `search_intel` | `[intel:read]` | `q?, severity?, maturity?, tier?, kev?, mine?, year?, sort?`（全部白名单）、`page, page_size`（≤50） | 实体投影列表（vp_id / title / severity / maturity / urgency / kev / epss / summary_zh / published_at / hit_mine）＋ `total/page/page_size` |
| `get_intel` | `[intel:read]` | `vp_id`（也收源 unique_key） | 实体全投影 ＋ 别名表 |
| `list_intel_pocs` | `[intel:read]` | `vp_id, kind?, purpose?, audit_state?, include_content?, page, page_size`（≤50） | 载体列表；`include_content=true` 时快照文本 12KB 截断返回 |
| `list_intel_asset_matches` | `[intel:read]` | `vp_id?` | 传 `vp_id`＝该实体的命中；不传＝当前用户词库命中；附匹配状态计数 |
| `get_intel_stats` | `[intel:read]` | 无 | 态势总览：KPI ＋ 严重度 / 成熟度分布 ＋ 高危待捕总数 |
| `request_intel_analysis` | `[intel:write, llm:invoke]` | `vp_id` | `report_md`（12KB 截断）/ `quality_score` / `poison_risk` / `usage` / `ai_generated:true`；开关未开启时透传「未开启」中文业务错误。**受控工具**：不进对话静态目录，随写工具动态附加并走确认卡；其内部研判用量由 `intel_report_service.go` 记 `purpose='intel_report'`（与页面手动研判同账本，不计入对话每日额度——有意口径） |

**chat 来源的 Dispatch 治理语义**（对话内置助手的调用主体，`Caller{Origin:"chat"}`，虚拟 key 不落库、
`ProjectID=nil`）：

- **审计**：apikey 来源维持基座行为（只记写工具）；chat 来源**读写都记** `operation_logs`——
  `Module="对话"`、`Action="chat:<工具名>"`、`Detail` 带 `session=<会话ID> scopes=...` 与用户名。
- **配额**：chat 来源不走 HTTP 每分钟限流（`ConsumeCallQuota` 留在 MCP handler）；改按用户每日 token
  额度（`chat.assistant.daily_token_quota`，默认 200000，purpose='chat' 口径，东八区日界），超限拒绝并
  在 `run.finished` 事件附 `{quota:{used,limit}}`。外部 API Key 的每分钟限流不变。
- **确认**：写工具与受控工具在对话内被调用时不执行，落台账行 `status='pending_confirm'`，前端出确认卡；
  用户确认后服务端**重新校验** scope、开关（`chat.assistant.write_tools_enabled` /
  `scans_run_enabled` / `llm_invoke_enabled`，全部默认关）与资产组边界（虚拟 key 未绑定资产组时项目维度
  工具须显式传合法 `project_id`；confirm 端点不接受任何新参数、按台账行 args 原样执行），经 `Dispatch`
  执行并回填会话；拒绝记 `denied`。发包类工具的范围守卫（AGENTS 硬规则 1）在 chat 来源下行为不变。
- **角色 → scope**：viewer / user 只读（含 `intel:read`）；operator 附加 `projects/tasks/vulns/pocs/
  sentinel` 的 write；admin 全量（写仍受上述独立开关闸）。

---

## D. API 契约

路由统一挂 `/api` 下（无版本前缀，AGENTS §4.3），全部在 `protected` 组内
（`AuthMiddleware` ＋ `MustChangePasswordGuard` ＋ `IdempotencyMiddleware` 已生效）。
权限口径（AGENTS §10.4）：**个人页面登录即可用**；管理动作沿用现状
`middleware.AdminMiddleware()`（与 `/vuln-intel` poll/enrich 现行一致，
`router/router.go:466-481`），**不新增权限码**。
响应包 `{code,message,data}` ＋ 分页 `total/page/size`；列表参数 `page`、`page_size`。
表中「登录」＝仅受 protected 组中间件保护，无额外权限中间件；「管理员」＝
`middleware.AdminMiddleware()`。_handler 文件与构造函数名固定：

- `api/intel_entity_handler.go` → `NewIntelEntityHandler()`
- `api/watch_handler.go` → `NewWatchHandler()`
- `api/sub_handler.go` → `NewSubHandler()`
- 既有 `api/intel_handler.go` 扩展（列表/统计响应补新字段），新能力不塞进它。

### D.1 情报实体与详情（`/api/intel`）

| 方法 | 路径 | Handler | 权限 | 说明 |
| --- | --- | --- | --- | --- |
| GET | `/api/intel/hunting` | `IntelEntityHandler.Hunting` | 登录 | 高危待捕追踪队列（分页） |
| GET | `/api/intel/entities/:vpId` | `.GetEntity` | 登录 | 详情头 ＋ 摘要 ＋ 多编号 ＋ KvPanel 数据 |
| GET | `/api/intel/entities/:vpId/artifacts` | `.ListArtifacts` | 登录 | `?kind=&purpose=&page=` 载体列表（P05 左栏） |
| GET | `/api/intel/artifacts/:id` | `.GetArtifact` | 登录 | 载体详情（审计徽标、质量分、命令条数据） |
| GET | `/api/intel/artifacts/:id/content` | `.ArtifactContent` | 登录 | `?path=` 快照文件文本内容（只读渲染） |
| GET | `/api/intel/artifacts/:id/snapshots` | `.ListSnapshots` | 登录 | 版本历史（P06 版本下拉） |
| POST | `/api/intel/artifacts/:id/archive` | `.ArchiveArtifact` | 管理员 | 真实出网抓取，120s 超时 |
| POST | `/api/intel/entities/:vpId/archive` | `.ArchiveEntity` | 管理员 | 批量归档（body `{max}`，≤50） |
| GET | `/api/intel/entities/:vpId/http-pairs` | `.ListHTTPPairs` | 登录 | HTTP 报文列表（P04） |
| POST | `/api/intel/entities/:vpId/http-pairs/derive` | `.DeriveHTTPPairs` | 登录 | 静态推演，不发包 |
| GET | `/api/intel/entities/:vpId/audits` | `.ListAudits` | 登录 | 审计结果（P03 报告卡 + P06 行号标记） |
| POST | `/api/intel/entities/:vpId/audit` | `.RunAudit` | 管理员 | body `{with_l2}`；L2 计 AI 用量 |
| GET | `/api/intel/entities/:vpId/analysis` | `.GetAnalysis` | 登录 | AI 研判报告（`vuln_intel_analysis`） |
| POST | `/api/intel/entities/:vpId/analyze` | `.Analyze` | 管理员 | 同步跑（timeout 120s）并计用量 |
| GET | `/api/intel/entities/:vpId/exposure-queries` | `.ListExposureQueries` | 登录 | 仅返回 `syntax_valid=true` 的语句 |
| POST | `/api/intel/entities/:vpId/exposure-queries` | `.GenerateExposureQueries` | 管理员 | AI 生成＋校验 |
| GET | `/api/intel/entities/:vpId/case` | `.ExportCase` | 登录 | 离线案件 zip（Content-Disposition 附件） |
| POST | `/api/intel/entities/:vpId/publish` | `.PublishCarrier` | 管理员 | 实体级发布：自动选已验真载体推模板仓（无 body） |
| POST | `/api/intel/artifacts/:id/publish` | `.PublishArtifact` | 管理员 | 载体级发布（与 `/artifacts/:id/archive` 同构）；先前与实体级同路径重复注册、启动 panic（de3a60c 引入，2026-12-30 修复） |

### D.2 态势（`/api/intel/stats`，P01 各卡片独立加载重试）

| 方法 | 路径 | Handler | 权限 | 说明 |
| --- | --- | --- | --- | --- |
| GET | `/api/intel/stats/overview` | `IntelEntityHandler.OverviewKpis` | 登录 | 4 张 KPI ＋ CoverageStrip 数据 |
| GET | `/api/intel/stats/trends` | `.Trends` | 登录 | `?days=14&metric=severity|poison`（7/14/30 白名单） |
| GET | `/api/intel/stats/distribution` | `.Distribution` | 登录 | `?metric=severity|poison`；含 T 级五格 / SABC 分布 |
| GET | `/api/intel/stats/feeds` | `.Feeds` | 登录 | `?kind=latest|high_value&limit=5`（FeedList） |
| GET | `/api/intel/stats/poison` | `.PoisonIntercept` | 登录 | 投毒预警 & 噪音拦截计数 |

### D.3 既有 `/api/vuln-intel` 组（保留，响应扩展）

`router/router.go:466-481` 的 7 条路由全部保留、路径不变；`ListIntel` 响应行补
§B.1 新字段（前端 IntelItem 扩展直接消费）。权限不变（列表/统计/设置读/富化状态=
登录；poll/match-assets/settings 写/enrich=管理员）。

### D.4 关注清单（`/api/watch`，全部登录）

| 方法 | 路径 | Handler | 说明 |
| --- | --- | --- | --- |
| GET | `/api/watch/overview` | `WatchHandler.Overview` | P07 清单状态卡＋分组网格一次取全 |
| GET | `/api/watch/products` | `.ListProducts` | 内置产品库（分类/分组/词条，`?category=&q=&page=`） |
| PUT | `/api/watch/groups/:slug/enabled` | `.SetGroupEnabled` | body `{enabled}`；内置分组启停 |
| POST | `/api/watch/custom` | `.CreateCustomGroup` | 新增/复制为自定义（body 带 words） |
| PUT | `/api/watch/custom/:slug` | `.UpdateCustomGroup` | |
| DELETE | `/api/watch/custom/:slug` | `.DeleteCustomGroup` | 危险操作，前端 `useConfirm` |
| POST | `/api/watch/custom/:slug/copy` | `.CopyBuiltinGroup` | 复制为自定义 |
| GET | `/api/watch/settings` | `.GetSettings` | 生效模式 |
| PUT | `/api/watch/settings` | `.UpdateSettings` | body `{mode}` |
| POST | `/api/watch/match/run` | `.RunMatch` | 手动全量重算，排队即返回 `{queued, throttled, retry_after}`（服务端 60s 节流，以最近一次跑完的时刻为准） |
| GET | `/api/watch/match/status` | `.MatchStatus` | 「命中我方」状态卡：`{mode, effective_groups, effective_words, word_hits, asset_hits, sites_with_fingerprint, fingerprint_products, notable_intels, last_run_at, throttle_seconds}` |
| GET | `/api/watch/hits` | `.ListHits` | `?match_type=word|asset&page=`；行内带反查字段 `vp_id / title / cve / severity / maturity / urgency`，资产级另有 `site_id / project_id / host / project_name` |

### D.5 订阅与投递（`/api/sub`，全部登录）

| 方法 | 路径 | Handler | 说明 |
| --- | --- | --- | --- |
| GET | `/api/sub/rules` | `SubHandler.ListRules` | |
| POST | `/api/sub/rules` | `.CreateRule` | 字段见 §C.9 |
| PUT | `/api/sub/rules/:id` | `.UpdateRule` | 跨用户 404 |
| DELETE | `/api/sub/rules/:id` | `.DeleteRule` | 软删；前端 `useConfirm` |
| PUT | `/api/sub/rules/:id/enabled` | `.SetRuleEnabled` | body `{enabled}` |
| GET | `/api/sub/deliveries` | `.ListDeliveries` | `?status=&page=` |
| GET | `/api/sub/quota` | `.Quota` | `{delivered, quota}`（quota=20） |

### D.6 推送渠道（既有 `/api/notify/configs` 扩展）

5 条既有路由路径不变；请求/响应增加 `scope` 与 `user_id` 语义：

- `GET /notify/configs?scope=system|personal|both`（缺省 both）：`personal` 返回当前
  用户个人渠道；`system` 仅管理员/操作员可见（沿用现状）；渠道行带 `scope` 字段
  回显。密钥掩码规则不变（`merge_masked` 逻辑照旧）。
- `POST/PUT /notify/configs`：body 增加 `scope`；`scope=personal` 时登录即可
  （user_id 取 JWT，忽略 body 里的 user_id）；缺省 `system` 需要 `notify:write`
  （权限不变）。
- `DELETE /notify/configs`、`POST /notify/configs/enable`、`POST /notify/test`：
  同上按 scope 判权限；个人渠道测试发送登录即可。
- 铃铛/站内通知/历史路由不动。

### D.7 路由快照

API 代理改完 `router/router.go` 必须跑并按测试指示刷新基线：

```sh
CONFIG_PATH=config/config.yaml ZRE_ROUTE_SNAPSHOT=/tmp/routes.tsv \
  go test ./router -run TestRouteSnapshot -v
```

---

## E. 前端契约

工程约定沿用 AGENTS §6.2（TanStack Query、zustand、Tailwind 令牌类、lucide-react、
简体中文）。视觉一律按 UI-DESIGN §2–§6；**v1 不新增运行时依赖**（AGENTS §10.5）。

### E.1 `frontend/src/api/intel.ts`（扩展，前端代理）

`IntelItem` 扩展（全部可选，兼容旧响应）：

```ts
export type IntelSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type IntelMaturity = 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
export type VerifyForm = 'remote_http' | 'remote_net' | 'local' | 'logic' | 'unknown'

export interface IntelItem {
  // …既有字段不动（intel.ts:15-38）…
  severity: IntelSeverity            // 'info' 从联合类型移除
  vp_id?: string
  maturity?: IntelMaturity
  urgency?: number                   // 0–100
  kev?: boolean
  kev_date_added?: string | null
  epss?: number                      // 0–1；显示为百分数一位小数
  epss_percentile?: number | null
  summary_zh?: string
  verify_form?: VerifyForm
  first_seen_at?: string | null
  ai_quality_score?: number | null   // 0–100；null=未研判
  poison_risk?: number               // 0–100；≥40 显示"疑似投毒"
  mine_hit?: boolean                 // 词库或资产命中任一
  alias_ids?: IntelAliasRef[]        // [{id_type, id_value}]
  artifact_counts?: { nuclei_yaml: number; script: number; http_pair: number; advisory: number; archived: number }
}
```

新增类型与接口方法（2026-12-25 按后端实际响应校正：载体行不带质量分 / 快照数；
`variables` 是扁平变量表；详情真实载体计数在顶层；信封 `{pairs}` / `{audits}` /
`{snapshots}` / `{queries}` / `{kind, items}` 由前端 api 层摊平）：

```ts
export interface IntelAliasRef { id_type: string; id_value: string; source?: string }
export interface IntelArtifact {
  id: number; intel_id: number; kind: 'nuclei_yaml' | 'script' | 'http_pair' | 'advisory'
  purpose: 'attack' | 'verify'; origin: string; external_key: string; title: string
  repo_full_name: string; repo_path: string; url: string; stars: number
  verdict: string; triage_score: number; audit_state: 'pending' | 'pass' | 'suspicious' | 'dangerous'
  verified: boolean; verified_at?: string; lang: string; best: boolean
  created_at: string; updated_at: string
}
export interface IntelArtifactDetail extends IntelArtifact {
  audits: IntelAudit[]; snapshots: IntelArtifactSnapshot[]; snapshot_count: number
}
export interface IntelArtifactSnapshot {
  id: number; poc_id: number; repo: string; commit_sha: string; version: string
  size_bytes: number; sha256: string; storage_path?: string; file_count: number; created_at: string
}
export interface SnapshotFile { path: string; size_bytes: number }
export interface IntelHttpPair {
  id: number; poc_id?: number; title: string
  variables: Record<string, string>   // 扁平「变量名 → 值」（模板 variables ＋ {{标记}}）
  raw_request: string; expected_response: string; match_rules: string[]; curl: string
  created_at?: string; updated_at?: string
}
export interface IntelAudit {
  id: number; poc_id: number; level: 'L1' | 'L2'; risk_level: 'safe' | 'suspicious' | 'dangerous'
  poison_risk: number; quality_score: number; quality_grade: string
  hits: { file: string; line: number; rule: string; snippet: string }[]
  model: string; reason: string; created_at: string
  poc_title?: string; poc_kind?: string   // 仅实体审计列表附带
}
export interface IntelAnalysis {
  vp_id: string; report_md: string; quality_score: number | null; poison_risk: number
  evidence: { quote: string; source_url: string; found: boolean }[]
  model: string; updated_at: string   // 渲染必须带 AI 标识（MarkdownLite，禁原始 HTML）
}
export interface ExposureQuery { engine: 'fofa' | 'hunter'; query: string; syntax_valid: boolean }
export interface IntelDetail {
  entity: IntelItem
  kv: IntelKvPanel                    // intelKvJSON 同套字段，全部可选；展示数据可从 entity 派生
  artifact_counts: { nuclei_yaml: number; script: number; http_pair: number; advisory: number; archived: number }
  archived: number                    // 真实载体计数在顶层；entity.artifact_counts 是零值占位
}
export interface IntelHuntingItem extends IntelItem {}
export interface IntelOverviewKpis {
  total: number; by_severity: { severity: IntelSeverity; count: number }[]
  archived_valid: number; archived_t4: number; archived_t3: number; archive_mb: number
  hunting: number; kev: number; poison_warning: number; noise_intercepted: number
  cvss_covered?: number; epss_covered?: number; no_cve_sources?: number
}
export interface IntelTrendPoint { date: string; critical: number; high: number; medium: number; low: number; passed?: number; l1_blocked?: number; l2_blocked?: number }
export interface IntelDistribution { metric: 'severity' | 'poison'; severity?: { key: IntelSeverity; count: number; pct: number }[]; tiers?: { tier: IntelMaturity; count: number }[]; grades?: { grade: 'S' | 'A' | 'B' | 'C'; count: number }[]; poison?: { clean: number; suspicious: number; blocked: number } }
export interface IntelFeedItem { vp_id?: string; title: string; severity: IntelSeverity; maturity: IntelMaturity; kev: boolean; product?: string; published_at: string; source_url?: string }
export interface IntelCoverage { cvss_covered: number; cve_total: number; epss_covered: number; no_cve_sources: number; t4_count: number }
```

`intelApi` 追加方法（对应 §D.1/§D.2 路由）：`hunting`、`entity(vpId)`、
`artifacts(vpId, params)`、`artifact(id)`、`artifactContent(id, path)`、
`snapshots(id)`、`archiveArtifact(id)`、`archiveEntity(vpId, max)`、
`httpPairs(vpId)`、`deriveHttpPairs(vpId)`、`audits(vpId)`、`runAudit(vpId, withL2)`、
`analysis(vpId)`、`analyze(vpId)`、`exposureQueries(vpId)`、`generateExposure(vpId)`、
`exportCase(vpId)`（blob 下载）、`publishArtifact(pocId)`、`publishCarrier(vpId)`（实体级）、
`overviewKpis()`、`trends(params)`、`distribution(metric)`、`feeds(kind, limit)`、
`poisonIntercept()`。分析/归档类调用 `timeout: 120000`（照抄 `intel.ts:119` 的写法）。

### E.2 `frontend/src/api/watch.ts`（新建）

```ts
export interface WatchWord { word: string; word_type: 'zh' | 'en' | 'pinyin' | 'alias' }
export interface WatchProductGroup {
  slug: string; name: string; category: string; path_label: string
  core: boolean; words: WatchWord[]; hit_count: number
}
export interface UserWatchGroup {
  slug: string; builtin: boolean; name: string; category: string
  words: string[]; enabled: boolean
}
export interface WatchOverview {
  mode: 'builtin' | 'custom' | 'both'
  builtin_groups: WatchProductGroup[]      // 含每用户启用态（enabled 合并进对象）
  custom_groups: UserWatchGroup[]
  categories: { category: string; count: number }[]
  stats: { group_total: number; word_total: number; enabled_groups: number }
}
export interface WatchHit {
  id: number; intel_id: number; vp_id?: string; title: string; severity: IntelSeverity
  match_type: 'word' | 'asset'; slug: string; word: string
  site_id?: number; host?: string; evidence: string; matched_at: string
}
export const watchApi = { overview, listProducts, setGroupEnabled, createCustom,
  updateCustom, deleteCustom, copyBuiltin, getSettings, updateSettings, runMatch, listHits }
```

### E.3 `frontend/src/api/sub.ts`（新建）

```ts
export interface SubRule {
  id: number; name: string; match_source: string
  min_maturity: 'any' | 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
  min_severity: 'any' | 'low' | 'medium' | 'high' | 'critical'
  keywords: string[]; channels: string[]; enabled: boolean
  last_delivered_at?: string; created_at: string; updated_at: string
}
export interface DeliveryRecord {
  id: number; rule_id: number; rule_name: string; vp_id: string; intel_title: string
  channel_name: string; status: 'pending' | 'sent' | 'failed' | 'skipped_dedup' | 'skipped_quota' | 'skipped_off'
  error?: string; created_at: string; delivered_at?: string
}
export interface SubQuota { delivered: number; quota: number }  // quota=20
export const subApi = { listRules, createRule, updateRule, deleteRule, setEnabled, listDeliveries, quota }
```

`frontend/src/api/notify.ts`（扩展）：`NotifyConfig` 增加 `scope?: 'system' | 'personal'`
与 `user_id?: string`；`notifyApi.getConfigs/addConfig/updateConfig/deleteConfig/
enableConfig/testConfig` 增加 scope 透传（§D.6）。

### E.4 页面与路由

| 路由 | 页面文件 | 说明 |
| --- | --- | --- |
| `/` | `pages/intel/OverviewPage.tsx`（新建） | P01 总览（情报态势）；卡片独立加载重试（UI-DESIGN §6.1） |
| `/dashboard` | `pages/dashboard/DashboardPage.tsx`（保留） | 资产态势（现有仪表盘）；总览页提供口径切换入口 |
| `/intel` | `pages/intel/IntelListPage.tsx`（新建，替代现 `pages/intel/IntelPage.tsx`） | P02；筛选全部写 URL query；`?q=` 承接全局搜索 |
| `/intel/:vpId` | `pages/intel/IntelDetailPage.tsx`（新建） | P03–P06；`?tab=overview|http|detect|source` 写 URL |
| `/watch` | `pages/watch/WatchPage.tsx`（新建） | P07/P08；`?tab=list|rules|channels` |
| `/notify` | `<Navigate to="/watch" replace />` | 旧路由重定向（旧 NotifyPage 的渠道管理并入 channels Tab） |
| `/vuln-intel` | `<Navigate to="/intel" replace />` | 旧路由重定向 |

详情页私有组件放 `pages/intel/components/`：`KvPanel`、`SeverityPill`、
`MaturityPill`、`IdChip`、`MetricChip`、`GradeBadge`、`CodeViewer`（自绘轻量高亮，
UI-DESIGN §2.5 主题）、`FileTree`、`FileChipBar`、`CommandBar`、`HttpPairView`、
`FeedList`、`StatCard`、`CoverageStrip`、`SegmentedControl`、`FilterChip`。
`/watch` 私有组件放 `pages/watch/components/`：`ProductGroupCard`、`RuleForm`、
`ChannelCard`。通用化（跨页面复用）的组件提升到 `components/`。

`App.tsx`：懒加载新页面（`lazy(() => import(...))`）；`/` 从
`<Navigate to="/dashboard">` 改为渲染 OverviewPage。`layouts/`：侧栏「洞脉情报」组
（总览 `/`、漏洞情报 `/intel`、通知与订阅 `/watch`）置顶；页头 Tab 按钮组
（UI-DESIGN §3）；全局搜索框回车跳 `/intel?q=`。

`index.css` ＋ `tailwind.config`：按 UI-DESIGN §2.6 令牌重写暗色变量（现 HSL 亮色
变量 `frontend/src/index.css:5-52` 全部替换；`bg.page=#0A0A0A` 等）；antd 走
`theme.darkAlgorithm` ＋ §11 令牌（`App.tsx` 的 ConfigProvider）；主按钮反色类
`btn-inverse` 自定义。页面代码只用令牌类（`bg-s1`、`text-ink-4`、`border-line`），
不写任意色值。

---

## F. 文件所有权矩阵

**规则**：每个文件只有一个所有者；未列出的新文件先在本文登记再创建。
越界改动一律 revert。「集成修复工例外」：为让 `go build` / 测试通过所做的**最小
修复**允许跨界，但只限装配、依赖、类型冲突，不得重构逻辑，且必须在交付说明里
逐条列出改动文件与原因。

| 代理 | 独占创建/修改 | 明确禁止 |
| --- | --- | --- |
| DB 代理 | `docs/sql/migration_intel_entity.sql`、`migration_intel_aliases.sql`、`migration_intel_analysis.sql`、`migration_intel_pocs.sql`、`migration_intel_http_pairs.sql`、`migration_intel_poc_audits.sql`、`migration_intel_exposure_queries.sql`、`migration_watch_products.sql`、`migration_user_watch.sql`、`migration_watch_hits.sql`、`migration_sub_rules.sql`、`migration_notify_user_scope.sql`、`migration_notify_deliveries.sql`；`docs/sql/apply_all.sh`（仅 REQUIRED_TABLES 追加） | 任何 Go/TS 文件；改既有 schema_*.sql |
| PoC 管道代理（2026-12-24 越界登记） | `repo/intel_poc_repo.go` 中仅 `SetEvidenceMaturity` 一个方法（接口 ＋ 实现，护栏见 §B.2 与实现注释）；`service/intel_poc_service.go`、`service/poc_audit_service.go`、`service/template_publisher.go` 及各自 `_test.go` | `repo/` 其余一切；`internal/pocaudit/` 的 L1 规则改放 `service/intel_poc_service.go`（该代理未建 pocaudit 包） |
| Repo 代理 | `repo/intel_repo.go`（扩展）、`repo/intel_poc_repo.go`、`repo/intel_alias_repo.go`、`repo/intel_http_pair_repo.go`、`repo/intel_audit_repo.go`、`repo/intel_exposure_repo.go`、`repo/watch_repo.go`、`repo/user_watch_repo.go`、`repo/watch_hit_repo.go`、`repo/sub_repo.go`、`repo/notify_delivery_repo.go`、`repo/notify_repo.go`（仅 §B.10 扩展）、`repo/repo.go`（仅 requiredTables 追加）；上述接口的 `_test.go` | service/api/frontend；建新表 DDL（归 DB 代理） |
| Kernel 代理 | `internal/kernel/`（kernel.go、sync.go、templatesync.go 及测试）；`go.mod`/`go.sum`（仅新增 `github.com/c1ayooo/4zrecon` 依赖） | main.go（装配归集成修复工）；业务编排 |
| 情报主线代理 S1 | `service/intel_merge.go`、`service/intel_analysis.go`、`service/poc_audit_service.go`、`service/intel_archive.go`、`service/intel_case.go`、`service/intel_publish.go`、`service/github_token.go`（统一解析，§C.7）、`service/intel_queue.go`、`internal/pocaudit/`（含 `rules.go`、测试）；各自 `_test.go` | `service/intel_service.go`（既有文件，只允许在 §C.1-7 所述 `WithNotifyHook` 处追加一行入队调用；除此之外不动）、`internal/llm/`、`service/watch_*` |
| 关注订阅代理 S2 | `service/watch_service.go`、`service/watch_match_service.go`、`service/sub_service.go`、`service/watch_queue.go`、`service/intel_asset_match.go`（仅 §C.8 所述最小扩展）、`service/notify/delivery.go`、`service/notify/manager.go`（仅 §C.10 所述 user 隔离改动）、`service/notify/notifier.go`（仅 `NotifyConfig.UserID` 字段）；各自 `_test.go` | `service/notify` 其余文件（email/mask/security/targeted/sources）；`api/` |
| API 代理 | `api/intel_entity_handler.go`、`api/watch_handler.go`、`api/sub_handler.go`、`api/intel_handler.go`（响应扩展）、`api/notify_handler.go`（scope 语义）；**`router/router.go`（唯一所有者；集成修复工除外）**；handler 测试 | service/repo 实现；权限中间件 |
| 前端代理 | `frontend/src/api/intel.ts`（扩展）、`api/watch.ts`、`api/sub.ts`、`api/notify.ts`（scope 扩展）、`pages/intel/`（OverviewPage、IntelListPage、IntelDetailPage、components/）、`pages/watch/`、`App.tsx`（路由）、`layouts/`（侧栏/页头/铃铛）、`index.css`、`tailwind.config.*`、`components/`（新增通用组件） | 后端一切；引入新运行时依赖（AGENTS §10.5） |
| 集成修复工 | `main.go`（队列/服务装配与优雅停机）、`config/`（新增配置项如需）、`service/concurrency_budget.go`（5 队列预算）、`service/gosafe.go` 之外的共享装配文件；跨文件编译/测试最小修复 | 任何业务逻辑重写；`router/router.go`（除非修复编译且逐条说明） |

### F.1 交接顺序与集成点

1. DB 代理的 13 个迁移先行合入（其余代理依赖列名/表名）。
2. Repo 代理与 Kernel 代理并行（Kernel 只依赖 §B.1 的存在性，不依赖实现）。
3. S1/S2 在 Repo 接口合入后开工；S1 与 S2 互不依赖（S2 的 urgency 回写调用
   `ComputeUrgency`，该函数在 §C.1，若 S1 未就绪 S2 可先以接口 stub 并在集成期对齐）。
4. API 代理依赖 S1/S2 的导出函数签名（本文即签名来源，可先行写 handler 骨架）。
5. 前端代理可与后端并行（本文 §E 即响应形状）。
6. 集成修复工收尾：装配 `main.go`（队列启动、IntelMergeService/watch 定时器挂接
   vulnmonitor `WithNotifyHook`）、跑 §0.2-13 全部自检并修复。

### F.2 交付自检清单（每个代理在交付说明里逐条打勾）

- [ ] `gofmt -l .` 为空
- [ ] `go build ./... && go vet ./...` 全绿
- [ ] `go test ./... -count=1` 全绿（需 DB 的用例：`ZRE_PG_PASSWORD` 未设时确认跳过）
- [ ] 动了路由：路由快照零差异（或按测试指示刷新基线并说明）
- [ ] 前端：`npx tsc --noEmit`、`npm run lint`、`npm run build` 零错误
- [ ] 每个带 `user_id` 的仓储方法有跨用户隔离测试
- [ ] 新增出站行为走 `outbound` + `safehttp` 并有 SSRF 用例
- [ ] 对本文的任何偏离已回写本文并说明理由

## 变更记录

- 2026-12-28 对话模块（b5-docs 回写）：新增 §C.13——`intel:read` / `intel:write` 两个 scope
  （`service/mcp_scopes.go` ScopeCatalog「威胁情报」组）、6 个情报 MCP 工具（`service/mcp_tools_intel.go`，
  挂 `toolRegistry()`）、chat 来源 `Dispatch` 的治理语义（审计读写都记 Module=「对话」／用户每日 token
  额度取代分钟限流／写工具与受控工具确认卡复核 scope·开关·边界）。工具数一律以注册表为准不写死。
  同时登记接口契约：对话独立模块走 `/api/chat/*`（protected 组、按 `user_id` 隔离），与旧
  `/api/sentinel/conversations*`、`/api/sentinel/uploads` 挂同一批 handler 方法与服务实现
  （旧组权限码 `sentinel:read/write` 与路径冻结不变，行为随服务演进——会话消息路径同样进入工具循环并受
  每日额度；`POST /api/sentinel/chat` 单轮纯文本端点不进工具循环、无额度闸，继续服务降级路径）。

- 2026-12-24 PoC 管道代理：`repo/intel_poc_repo.go` 越界登记 `IntelPocRepo.SetEvidenceMaturity(ctx, intelID, target, evidencePocID) (bool, error)`。为什么：§C.4 要求载体管道把「≥1 份载体 pass 且有快照」的实体晋级 T2，而 §B.1 的 `SetEntityCore` 只允许归并器写 T0/T1（该闸门保留不动），接口里没有任何 T2 写入口。护栏：target 只收 t1/t2；只升不降（成熟度秩写进 WHERE）；t2 由数据库自验「audit_state='pass' 载体 + 快照」证据；同一条 UPDATE 按 §4.6 公式重算 urgency；返回 false 表示守卫未放行。同时该代理的三份独占文件按交接指示命名为 `service/intel_poc_service.go`（归档＋推演＋L1）、`service/poc_audit_service.go`（L2）、`service/template_publisher.go`（发布，含 `poc_publish` 队列），代替 §C.4/§C.6 起草时的 `intel_archive.go`/`intel_publish.go` 文件名；L1 规则放 `service/intel_poc_service.go` 而非 `internal/pocaudit/`（该代理未建独立包）。设置键以交接指示为准：`poc_publish.enabled`（默认 false，兼容 `intel.publish.enabled`）、`poc_publish.repo`、`poc_publish.ref`、`poc_publish.last_result`。
- 2026-12-24 二次核验（接线审计后的三处收口）：
  1. **高危待捕真正发检索**（§C.1-7 此前只落了"读队列"一半）：新增 `internal/kernel/hunt.go` `HuntPoCs`
     （按 CVE 名单查 GitHub search/repositories → 写 `vuln_pocs`，2s 节流，限速 / 失败超限 / 预算用完提前
     收工并在结果里说明）与 `service/intel_hunt.go`（`IntelPocService.Hunt`）。轮转靠新列
     `vuln_intel.hunted_at`（`docs/sql/migration_intel_hunted_at.sql` ＋ 启动兜底 `IntelRepo.EnsureHuntingSchema`）：
     到期队列 `ListHuntingDue`（没查过的在前 → 紧迫度降序），查完 `MarkHunted`，同一实体 7 天不重查；
     每 5 分钟一拍（main.go intel-timers 协程），归并作业收尾补充触发（互斥 ＋ 4 分钟限频）。
     `ListWithUnindexedPocLeads` 把内核每轮聚合写、未经归并器的线索补进载体索引；内核 GitHub 线索入库前过
     轻量分诊（名字 / 描述命中恶意特征即拦截）。
  2. **§C.12 两键改为可见设置键**：`intel.kernel.poc_enabled`（高危待捕与内核同步 PoC 段共用）、
     `intel.kernel.epss_enabled`。此前只认 `ZRE_INTEL_POC` / `ZRE_INTEL_EPSS` 环境变量，设置表与界面都
     看不见——「管理员显式开启」没有产品入口。`PUT /api/vuln-intel/settings` 增加 `module` 对象
     （短名 → 新值，11 键全可管理，`service/intel_module_settings.go` 定义表）；硬规则 4 点名的危险能力
     变更逐条写 `operation_logs`（action=`intel.setting.dangerous`）。前端 `/intel` 标题行齿轮按钮 →
     设置弹窗（`pages/intel/components/IntelSettingsModal.tsx`，仅管理员，危险开关打开前二次确认）；
     `GET` 响应新增 `module` / `module_switches`。`intel.kernel.interval_minutes` 语义落地：
     真被读取（5–1440，默认 30，改后需重启）。
  3. **HTTP 报文推演重写**（§C.5 `DeriveHTTPPairs`）：模板仓 202 份载体此前 108 份解析失败——`path` 在
     nuclei schema 里是数组，旧代码按字符串解析，带数组的模板整份失败。新实现：多 YAML 文档逐个推演；
     `requests` 旧键名等价 `http`；path 数组每条一发请求（上限 8 条并注明截断）；raw 数组按请求行拆成
     逐请求、只推演首个（多 step 的 dedup_key 带 `#段序号`）；单文档上限 16 条；cURL 方法号取 raw 请求行；
     快照目录解析统一走 `ResolveSnapshotPath`（越界拒绝）。实测 202/202 份可推演、260 条报文。
     新增单测：`internal/kernel/hunt_test.go`、`service/intel_hunt_pg_test.go`（真 PG 端到端）、
     `service/intel_module_settings_test.go`、`service/intel_poc_service_test.go` 补 5 例；
     `test/intel_test.go` 的 severity 断言改按 §4.6 口径（`unknown` 取代基座的 `info`）。
- 2026-12-24 接线收口（集成修复工补完）：前一轮各代理交付后，自动化层没有装进 `main.go`（归并器不存在、研判落库返回 `nil, nil`、五个队列没有 worker、`poc_publish` 未装配、三处 handler 是「尚未装配」桩）。本次按本契约补齐，偏离与新增如下。
  - **§C.1 归并器落地** `service/intel_merge.go`（`IntelMergeService.MergeAll / MergeOne`，另加 `EnsureCVEEntity`：内核还没有这个 CVE 时按 seed 新建实体，内核行到了再补字段）。新增仓储面 `repo/intel_merge_repo.go`（`IntelMergeRepo`）：`ListCVEsSince`（`(synced_at, id)` 双键水线，存 `intel.merge.cursor`）、`GetCVE`、`FindIntelIDByCVE`（规则②）、`ListUnmerged`、`ApplyMergedFields`（§C.1-3 字段合并的 SQL 侧）、`GetIntelByID`、`PromoteMaturity`。为什么放 repo 而不走 kernel：内核 `intel` 包只有按 CVE 单条读取，没有「按同步时间增量」的入口。
  - **仅实体口径** `IntelFilter` 加 `EntitiesOnly`；`/api/intel` 列表、高危待捕、态势聚合、关注匹配、研判范围、资产匹配都只看 `vp_id` 非空的统一实体。为什么：归并器把同一 CVE 的多条源记录并成一个实体后，被吸收的源记录行 `vp_id` 仍为空，不过滤的话同一 CVE 会在列表里出现多次、态势占比虚高。
  - **T3 / T4 可达** 之前全仓没有任何代码能写入 T3、T4（`MarkVerified` 无调用方，`SetEntityCore` 只允许 T0/T1，`SetEvidenceMaturity` 只收 t1/t2）。新增 `IntelMergeRepo.PromoteMaturity(target=t3|t4)`，证据由数据库自验：T3 = 至少一份「pass＋快照＋权威来源（`template_repo` / `exploit-db` / `vendor`）」载体；T4 = 至少一份 `verified` 载体。`IntelPocService.RecomputeMaturity` 改为 T4→T3→T2→T1 从高到低试。
  - **本地模板接入** `service/intel_adopt.go`：内容已在本地、不出网的 nuclei 模板挂到情报实体——`AdoptSentinelArtifact`（哨兵 verified 产物，入口 `service.PublishArtifact`，带 `verified` 证据 → T4）、`IndexPocLibrary`（PoC 库里带 CVE 的模板，模板仓来源 → T3 权威来源）、`MarkCarrierVerified`（验证流水线在授权资产上命中 → 回写 verified → T4，入口 `service/vuln_verify_service.go` 的 `recordAutoVerifyHit`）。载体行 → 隔离区＋归档快照 → L1 → 晋级 → `poc_publish` 入队。隔离区元数据只由内容派生（同一份内容会从多个来源接入）。
  - **§C.2 研判落库与读取** `repo/intel_analysis_repo.go`（`IntelAnalysisRepo.UpsertAnalysis / GetAnalysis`），`defaultIntelAnalysisStore` 接到它；`IntelReportService.GetReport` 供 `GET /entities/:vpId/analysis`，没研判过时 `data` 为 `null`（不是错误）。
  - **§C.4 / §C.5** `IntelPocService.ArchiveEntity`（批量归档，≤50）、`IntelPocService.RunHunting`（高危待捕一轮，`intel_ingest` 每轮后调用）、`service/intel_case.go`（离线案件 zip）。
  - **§C.11 队列** 队列名与 job kind 不变；实现上五个队列共用**一个** River 客户端（`service/intel_queue.go`，`NewIntelQueue` / `SetDefaultIntelQueue` / `EnqueueXxx`），而不是每个队列一个客户端——少四个轮询连接。生产者：内核同步每轮结束（`kernel.SyncScheduler.SetAfterRound`）、vulnmonitor 每轮落库（新增 `vulnmonitor.WithAfterPoll`；原 `WithNotifyHook` 只在有新增高危时触发）、模板仓同步回调、启动首轮。`watch_match` 的投递评估改走 `notify_deliver` 并按情报去重（`DeliverIntel` 本身就是全规则评估，按用户各调一遍只是重复劳动）；新增 `WatchHitRepo.ListByIntel` 供消息正文汇总命中。作业参数去重的状态集合含 `running`（`intelActiveStates`，2026-12-25 修订：自续排已改 `river.JobSnooze(0)`，同参数作业会被吸收，含 running 防止运行中的作业被重复入队）。并发预算加 `Intel`（五队列合计）与 `Publish`，压减顺序 Gate → 情报队列 → 通用队列 → 探测，下限五队列各 1（River 不接受 `MaxWorkers=0`）。
  - **§C.12 默认值** 新增 `docs/sql/migration_intel_settings.sql` 落全部键。**偏离**：`intel.kernel.sync_enabled` 默认 `true`（本文原写 `false`）。为什么：入站同步是平台核心功能，不出网抓目标、不计 AI 用量，默认关会让新装实例的情报列表永远为空；重源（EPSS、GitHub PoC 检索、全量回填）仍由环境变量显式开启。`main.go` 尊重该键（值为 `false` 时不启动调度器，缺键视为开）。
  - **§D.2 态势** `repo/intel_stats_repo.go`（`IntelStatsRepo`：`Overview` / `DailyNew` / `DailyAudits` / `MaturityDist` / `SeverityDist` / `LatestAudits`）；`Trends`、`Distribution(metric=poison)`、`OverviewKpis` 的 KEV / 投毒 / 归档 / 覆盖字段全部回填；`PoisonIntercept` 改单条聚合（原实现逐实体翻页、只看前 4 页）。
  - **快照路径口径** `storage_path` 是相对进程工作目录的路径（写入方一直如此），但 `ArtifactContent` 把它又拼了一次归档根目录，归档后的载体源码在线查看恒 404。新增 `service.ResolveSnapshotPath`（解析＋落在归档根内的校验），源码查看与案件导出共用。
  - **回归线** `test/intel_merge_pipeline_test.go`（夹具 CVE 自建自清）：归并 → 幂等 → 哨兵产物接入 T4 → 重复接入不追加快照与审计 → 研判落库读取 → 案件导出；`service/intel_merge_test.go`、`service/intel_queue_test.go`、`service/intel_case_test.go`、`repo/intel_merge_repo_test.go`。
- 2026-12-28 采用 4zrecon v0.2.0（节点泳道）：内核把宿主侧可离线测试的逻辑下沉为导出 API，宿主删除与之重复的实现，行为不变（路由无变化；现有测试全部保留，入口换成内核等价实现）：
  1. **§C.1-7 检索动作** `internal/kernel/hunt.go` 收缩为 `PgxPool→intel.Store` 接线壳（`intel.HuntPoCs`，`HuntResult` 为内核类型别名）；检索本体（归一 / 节流 / 限速与失败熔断收工）随实现移入内核 `intel/hunt_test.go` 覆盖，宿主 `internal/kernel/hunt_test.go` 删除。宿主业务口径（hunted_at 轮转、4 分钟限频、总闸、补索引）仍在 `service/intel_hunt.go` 不动。
  2. **同步接线** `internal/kernel/sync.go` 的 `bootstrapNVDCursor` 与 `nvdEpochCursor` 删除，`RunSync` 改调 `intel.BootstrapNVDCursor`（全新库游标引导语义不变）。
  3. **DDL 随库发行** `EnsureSchema` 改执行 `intel.SchemaSQL()`；`internal/kernel/intel_schema.sql` 副本与漂移比对测试 `TestKernelSchemaMatchesModule` 删除（携带副本的漂移风险不复存在）。
  4. **regexps→DSL** `internal/kernel/fingerimport.go` 的 `fingerRuleToDSL`/`fingerFieldCond`/`dslLiteral` 删除，改调 `finger.RuleToDSL`；一处分流差异（含反斜杠的转义类值按正则处理）随内核 matcher 语义，宿主夹具测试不感知。
  5. **推演 / 条目名 / URL 解析** `service/intel_poc_service.go` 删除 `deriveHTTPPairsFromTemplate` 段、`cleanArchiveName`、`parseGitHubRepoURL`，改经新壳 `internal/kernel/adopt.go` 调 `intel.DeriveHTTPPairs` / `source.CleanArchiveName` / `ghintel.ParseRepoURL`（service 不新增对 4zrecon 的直接 import）。
  6. **§C.3 L1 补充规则** `service/intel_poc_service.go` 的规则表 / 零宽逐行定位 / 投毒打分删除，改调 `ghintel.ScanLines` 与 `ghintel.PoisonRiskScore`；`l1QualityScore`/`qualityGrade`（§4.6 口径）与 `kernelLeadMalicious`（宿主 triage 表）留在宿主。
  7. **§C.6 git 发布机制** `service/template_publisher.go` 的 `publishToRepo` 改调 `intel.Publisher`（提交身份仍为 4zreark，错误文案与内核逐条对齐）；指纹发布的「读克隆现状→追加规则」编辑流内核 Publisher 不覆盖（只收整文件内容），`ensureClone`/`syncBranch`/`gitOut` 等 git 外壳留宿主供 `service/fingerprint_publish.go` 使用——后续内核提供编辑型发布 API 时收编。
