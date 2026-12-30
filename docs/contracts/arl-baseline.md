# ARL-Next 产品基准契约

> 状态：**P0–P5 重构的唯一事实源**。AGENTS.md 与 docs/UI-DESIGN.md 随后将指向本文；与两者冲突处，先改本文再改引用方。
> 基准：ARL-Next **v1.6.2**（上游 `owl234/ARL-Next` main，SHA `fe84a9fc8b0327bf7ada1c492e49609a2786bccd`，2026-12-30 重基线；原 v1.6.1 SHA `ec75ac0253c370178732651f2217a54c222b473e`，2026-12-27 首钉）。文中引用位置为 v1.6.2 源码实测。
> 标注：正文陈述为已定事实；**【核注】**＝起草给定结论与仓库/参考仓现状的出入，已按实测修正；**【推导】**＝由已定事实推出、未见明文的条目。

---

## 1. 基准定义

基准声明（逐字）：

> **ARL-Next v1.6.2 能做的事，在 4zreark 里都能用同一个概念名、同一种操作路径完成；它更强的地方对齐它，4zreark 更强的地方保持现状。**

- 基准钉版 **v1.6.2**（上游 main，SHA 见 §9；✅ 2026-12-30 季度重基线，v1.6.2 相对 v1.6.1 的新能力对齐见 §2 末尾「v1.6.2 增量」小节）。**季度按其 CHANGELOG 重基线**，重基线时只对齐新能力，不追溯已拒绝项（§7）。
- 技术栈对比：

| 项 | ARL-Next v1.6.2 | 4zreark |
| --- | --- | --- |
| 后端 | Python 3.13 / Flask-RESTX / Celery / RabbitMQ / MongoDB | Go 1.26 / Gin / PostgreSQL 16 / River |
| 前端 | Vue 3 | React 18 + TypeScript |
| 许可证 | GPL-3.0（`reference/ARL-Next/LICENSE` 实测） | AGPL-3.0（本仓 LICENSE） |
| 规模 | 后端约 9.1 万行 Python（排除 `backend/test` 4.27 万行：`app` 77,253 ＋ `ARL-NPoC` 6,213 ＋ `osint_service` 7,335 ＋ 根脚本 637 ＝ 91,438，实测） | 约 22.9 万行 Go（排除 vendored `third_party` 4.08 万行，实测 228,823）＋ 6.0 万行 TS（实测 59,648） |

- **结论：只借产品设计与形态，不搬代码。** 栈不同（Python/Mongo → Go/PG）、许可证不同（GPL-3.0 → AGPL-3.0，借鉴设计不抄 GPL 代码，沿用 AGENTS.md §2.11/§2.13）。
- 与既有两份分析的关系：

| 文档 | 日期 | 结论 | 本文如何继承 |
| --- | --- | --- | --- |
| `docs/reports/ARL-Next2-gap-analysis.md` | 2026-11-10 | 十二项差距里十一项已落地 | 能力差距已基本关闭，本文不重复能力清单 |
| `docs/reports/ARL-Next-v1.5-porting-candidates.md` | 2026-12-16 | 只借「判定点」不搬模块；§3.3 流水线判定点为移交项 | 本轮解决**形态对齐**五件事：概念、旅程、页面语法、资产视图、Agent 入口（§2–§5）；判定点收进 P3（§6） |

---

## 2. 概念映射（ARL-Next → 4zreark）

| ARL-Next 概念 | 本仓对应 | 动作（落点阶段） |
| --- | --- | --- |
| `asset_group` 集团（`backend/app/routes/assetGroup.py`） | 无对应（`workspaces` 是多租户遗留，`models/user.go:68`） | 新建 `project_groups` 表 ＋ `projects.group_id`，只归集不授权（P2） |
| `asset_scope` 资产组（`frontend/src/views/AssetScope.vue`） | `projects` ＋ `seeds` | 界面改称「资产组」；`/seeds` 原计划并为「资产范围」页签，✅ 2026-12-28 改道采集目标页 `/collection?tab=targets`（§3 变更注） |
| `policy` 策略（`backend/app/routes/policy.py`） | `task_templates`（`docs/sql/schema_init.sql:141`） | 提升为策略页：三档预设 ＋ 四面板 ＋ 立即下发（P1）。三档＝fast / normal / deep（快速发现 / 标准发现 / 完整发现），ARL 原生在下发弹窗的扫描插件预设按钮（`reference/ARL-Next/frontend/src/views/TaskList.vue:1258-1267`），**不在策略页**；四面板＝策略行展开区四段（域名与资产发现 / 端口与服务 / Web 发现 / 漏洞与风险扫描，`reference/ARL-Next/frontend/src/views/Policy.vue:82-107`）。本仓承载：四面板进策略页本体；三档预设按旗舰交付落在策略页（预设条），任务下发表单是否同时保留预设入口由 P1 设计稿定 |
| `task` 任务 | `tasks`（17 种类型，`models/task.go:13-36`） | 状态显示「进行中 · 阶段名」；批量操作；结果按维度页签（P1） |
| `task_schedule` 计划任务 ＋ `scheduler` 资产监控（`backend/app/routes/task_schedule.py`、`PlanningTasks.vue`） | `cruise_tasks`（`docs/sql/schema_init.sql:414`）/ `monitoring_plans`＋`runs`（`repo/repo.go:43`）/ 采集计划 `collection_plans`（`docs/sql/migration_collection_plan.sql:3`）三套并列 | 前端并成「巡航」单表（✅ 2026-12-28 修订，此前叫「计划与调度」，见 §3 变更注）；后端收 `service/schedule` 门面，**表不合并**（P1） |
| 12 维资产视图（站点/子域名/IP/证书/服务/文件泄露/URL/C段/指纹统计/WIH/风险/Nuclei，`AssetSearch.vue:1195-1207`） | site / domain / ip 粒度已有（`repo/assets_query.go:17-26`；另有 record 原始记录粒度） | 补服务/证书/文件泄露/C段/指纹统计/WIH 页签（P2） |
| 四档范围检索（全库/已纳管/按集团/指定资产组，`backend/app/helpers/asset_scope_filter.py` `VALID_SCOPE_MODES=("all","managed","group","scope")`） | 只能按项目筛 | 列表接口加 `group`/`scope` 维度（P2） |
| `ChainDrawer` 画像抽屉（`frontend/src/components/ChainDrawer.vue`） | 资产详情抽屉 | 扩成跨维度画像（P2） |
| `site_note` 站点时间线笔记（`SiteNoteDrawer.vue`/`SiteNoteCell.vue`；`backend/app/services/site_note_service.py` 按站取多条） | `sites.note` 单条文本（`docs/sql/migration_site_governance.sql:5`） | 新表 `site_notes`，旧值迁为首条（P2） |
| MCP 中心（11 工具 ＋ 密钥 ＋ 审计 ＋ 试跑台，`mcp-server/server.py` 实测 11 个工具；`McpCenter.vue` 审计页签/密钥管理/在线试跑台） | 工具数**不写死**【核注：基线曾写死 91→107，注册表随批次漂移（2026-12-28 威胁情报组 6 工具、采集目标与巡航工具组（toolRegistry 第 4 组 collectionTools）先后入册，内置助手共用同一注册表），一律以 `toolRegistry()` 注册表实况为准——治理页、SKILL.md、`tools/list` 均由注册表生成】＋ 治理面板埋在设置页（`SettingsPage.tsx:629`） | 独立 `/mcp` 页（P1）＋ 5 个同名聚合工具（P5，命名对齐见 §6 P5） || 系统设置五域 ＋ 斜杠检索（`SystemSettings.vue:1634-1638` 五域；`:4061` 按 `/` 聚焦跨域检索） | 设置 10 页签（`SettingsPage.tsx:243-690`）＋ 工具箱 11 页签（`ToolkitPage.tsx:47-57`）平铺 | P4 重组（§6 P4） |
| 代理池三域 scan / osint / intel（`backend/app/services/proxy_service.py:34` `TRAFFIC_DOMAINS`） | `internal/outbound` 按模块单出口【核注：本仓模块名为 `fingerprint_sync/nuclei/tool_download/intel/recon/notify` 六个，`internal/outbound/outbound.go:88`；scan/osint/intel 是 ARL 侧的域，非本仓现状】 | `proxy_nodes` 表 ＋ 三域策略（P4；本仓模块→三域的归组映射待 P4 设计稿定义，见 §6 P4） |
| GitHub 泄露研判工作台（`GithubManage.vue`：研判备注、已屏蔽仓库管理、triage_note） | githubleak 页面在「发现」区（`frontend/src/components/layout/nav.ts:90`，监控列表形态 `GitHubLeakMonitorPage.tsx`） | 迁威胁情报模块并改工作台形态（P3） |
| 字典武器库三栏式（分类/清单/内容分栏，`SystemSettings.vue:890-910` split 布局） | 字典页 ＋ 热词学习（`frontend/src/pages/dictionaries/DictionariesPage.tsx:248` 自动学习页签） | 改三栏式（P4） |
| 备份恢复 / 在线更新界面（`SystemSettings.vue:1506-1513` `BackupRestorePanel`/`SystemUpdatePanel`） | 备份恢复无界面（`cmd/backup` 仅 CLI）；在线更新已有界面——顶栏版本徽标＋更新弹窗（`frontend/src/components/system/SystemUpdateDialog.tsx:29`：轮询 `/system/version`、有新版点亮，弹窗含下载/校验/替换/重启各阶段；挂 `components/layout/Header.tsx:10`；后端路由 `router/router.go:125,173,190` 已通），缺前置检与在途互斥 | 补界面、前置检与互斥（P4）：备份恢复界面为新建，在线更新只补前置检与在途互斥，不重建已有弹窗 |

**v1.6.2 增量**（✅ 2026-12-30 重基线登记；对齐状态按本轮实现更新）：

| v1.6.2 新能力 | 本仓对应 | 采纳与落地 |
| --- | --- | --- |
| 策略任务下发绑定资产组闭环＋目标快速带入＋实时越界告警＋风险巡航原子站点打包（`Policy.vue` 下发弹窗、`POST /api/task/policy/` `related_scope_id`/`use_scope_sites`） | 策略页下发弹窗（UI-DESIGN §6.6）＋ 资产级命中已有的种子/站点数据源（`GET /api/seeds?project_id`、`GET /api/assets?kind=site`） | **采纳**：目标来源分段＋快捷带入芯片＋越界软预检（✅ 2026-12-30 落地，§6.6）。偏离：越界为**软提示**（本仓种子＝授权起点而非穷尽边界，不加后端硬校验）；**无「未探测」类目**（种子行无探测状态字段）；风险巡航形态本仓无对应（不采纳其 `use_scope_sites` 后端参数） |
| 全链路 IPv4 区间录入（`192.0.2.1-15` 同 C 简写 / 跨 C 全区间，`backend/app/utils/ip.py`） | 目标解析 `detectTargetType/parseTargets`（仅 域名/IP/CIDR/URL） | **部分采纳**：同 C 段简写在前端展开为最少 CIDR 列表（计数预告不变）；跨 C 全区间不采纳（授权边界要求目标可枚举，提示改用 CIDR） |
| 资产侦查目标粘贴 http/https URL 提取主机名（`helpers/task.py` `url_target_to_host`） | `validateScanTargets` 已支持 URL 目标（`service/task_service.go:62-77`） | **已具备**，无动作 |
| 域名/站点黑名单通配符＋文件指纹热重载（`backend/app/utils/blacklist.py`） | 黑名单＝`config scanner.deny_domain_suffixes/deny_cidrs` 配置化 ＋ 泛解析一票否决（AGENTS §2.1/§3.1） | **不采纳**：黑名单模型不同（本仓为配置化后缀/CIDR 全局禁扫，非文件词表），热重载语义不适用 |
| TYC/ICP 双轨解耦＋断点续跑＋封禁探活自愈（`osint_service/clients/job_runner.py` 等） | onboard 异步 jobs ＋ `watchOnboardJobs` 轮询跟进（`service/onboard_service.go:128-352`） | **已有等价**（异步采集＋自动跟进任务）；逐源断点续跑/封禁探活留 P3 企业测绘向导一并评估 |
| fuzz 域名黑名单绕过修复、MassDNS 发包前过滤等安全修复 | 本仓无 massdns/fuzz 域名同构链路（子域走 `scanner/`＋泛解析守卫） | 上游修复，不适用 |

---

## 3. 目标信息架构（导航树）

三层壳不动：侧栏 6 模块（✅ 2026-12-28 增「对话」，紧跟总览排第 2 项）→ 页头工作区（≥2 个才显示）→ 页内页签；唯一事实源 `frontend/src/components/layout/nav.ts`。下表为目标成员（P1 改导航与新页骨架，P2/P3/P4 逐页充实）：

> **变更注（✅ 2026-12-28，信息收集模块重设计）**：信息收集模块的工作区目标形态改为 **资产 / 采集 / 调度 / 武器库**——新增「采集」工作区（`/collection` 采集目标，单成员工作区，页面规格 UI-DESIGN §6.24、接口契约 [collection-targets.md](collection-targets.md)）；原「任务」工作区改称「调度」，成员 `/planning` 由「计划与调度」改称「巡航」（路径与页面内页签不变）；原「测绘」工作区撤销，`/enterprise` 及其四个页签并入采集目标页（旧地址重定向，见下表）。武器库原样保留。下表按修订后形态登记。
>
> **变更注（✅ 2026-12-30）**：信息收集第四工作区「武器库」改称「配置」——只改页头 Tab 文案与文档，`/fingerprints` `/pocs` `/dictionaries` `/sources` 路径与成员不变（术语惯例：只改界面文案，不动路由路径与代码标识符）。

| 模块 | 工作区 | 成员页面（路径 · 名称） |
| --- | --- | --- |
| 总览 | — | `/` 统一首页（不动） |
| 对话 | — | `/chat` 对话（✅ 2026-12-28，本仓独有：紧跟总览排第 2 项，AI 工具循环入口，会话进 URL `/chat/:id`；无工作区，页头不留页签） |
| 信息收集 | 资产 | `/projects` 资产组 · `/assets` 资产搜索 · `/events` 变更时间线 · `/topology` 资产图谱 · `/vulnerabilities` 资产漏洞 |
| 信息收集 | 采集 | `/collection` 采集目标（✅ 2026-12-28 新页：`targets` 种子／企业候选／发现候选合并表 ＋ `enterprise` 企业 ＋ `digital` 数字资产 ＋ `docs` 本地文档 ＋ `icp` 备案查询，五页签） |
| 信息收集 | 调度 | `/tasks` 任务管理 · `/policies` 策略（新） · `/planning` 巡航（原「计划与调度」，路径与页内页签不变） · `/tasklogs` 运行日志 |
| 信息收集 | 配置（✅ 2026-12-30 改称，原「武器库」） | `/fingerprints` 指纹库 · `/pocs` POC 与模板 · `/dictionaries` 字典 · `/sources` 数据源（原样保留） |
| 威胁情报 | — | `/intel` 漏洞情报 · `/github-leaks` 代码泄露 · `/watch` 关注与订阅 |
| 代码审计 | 不变 | ARL 无对应物，本仓独有 |
| 系统 | 接入 | `/mcp` MCP 中心（新） · `/users` 用户 · `/audit` 审计日志 |
| 系统 | 运维 | `/nodes` 节点 · `/queue` 队列 · `/tools` 工具箱 · `/settings` 设置 |

表中「—」的三种语义（定案）：**总览**的「—」＝无工作区，页头不留页签；**对话**的「—」＝无工作区模块（✅ 2026-12-28），落地页 `/chat` 即模块本体，页头同样不留页签（同总览形态）；**威胁情报**的「—」＝无聚合工作区，三个成员页面沿用现状的「单页工作区」形态（`nav.ts` 实测：每页自成一个工作区，页头 3 个页签即页面本身，页内不渲染页签条）。P1 把 `/pocs` 挪入武器库、`/github-leaks` 挪入本模块后，威胁情报仍保持此形态。「采集」工作区只有 `/collection` 一个成员，同属单页工作区形态。
被并入页面与去向（旧地址一律重定向，沿用 `frontend/src/App.tsx` 既有 `<Route><Navigate>` legacy 模式；✅ 2026-12-28 起按下表右列生效，原 query（`?project_id=` 等）保留）：

| 旧地址 | 去向 |
| --- | --- |
| `/seeds` | `/collection?tab=targets`（✅ 2026-12-28；原「并资产组页签（资产范围）」的 P2 计划作废，改道采集目标页） |
| `/enterprise` | `/collection?tab=enterprise`（✅ 2026-12-28；旧 `?tab=` 值映射：identity→enterprise、digital→digital、docs→docs、icp→icp） |
| `/digital-assets` `/local-documents` | `/collection?tab=digital`、`/collection?tab=docs`（✅ 2026-12-28） |
| `/verifications` | 资产组（未落地，路由保留直达） |
| 指纹评分（`/assets/fingerprint-scores`） | 资产搜索 |
| 关系图 `/relations` | 资产图谱 |
| `/cruise` | `/planning`【推导：目标「调度」工作区无 `/cruise`，由「巡航单表」合并三套调度推出】 |

P1 交付导航与骨架：`/policies`、`/planning`、`/mcp` 三个新页建骨架并挂进 `nav.ts`；`/enterprise` 已有路由与页面（`frontend/src/App.tsx:194`，已在项目工作区挂页签），P1 换骨架并承接数字资产 / 备案 / 本地文档归并；其余成员按上表改归属；`/pocs` 从威胁情报移入武器库、`/github-leaks` 从信息收集「发现」移入威胁情报均为 P1 挪位置，页面充实分别落在 P3/P4。

---

## 4. 术语表

| ARL-Next | 本仓界面术语 | 本仓载体 |
| --- | --- | --- |
| asset scope 资产组 | 资产组 | `projects` |
| asset group 集团 | 集团 | `project_groups`（新） |
| policy 策略 | 策略 | `task_templates` |
| 计划任务 ＋ 持续监控 | 巡航（✅ 2026-12-28 修订，原「计划与调度」） | cruise ＋ plans 门面 |
| 资产搜索 | 资产搜索 | `assets` |
| 画像 | 资产画像 | 详情抽屉 |
| 纳管 | 纳管 | 已确认资产 |
| 武器库 | 配置（✅ 2026-12-30 改称） | 指纹 / POC / 字典 / 数据源 |

规则：**只改界面文案与文档，不改表名、路由路径、代码标识符。**

---

## 5. 旅程基准（六步）

六步走通即 ARL-Next 用户的完整主场旅程。每步三行：ARL 怎么做 / 本仓现状 / 差什么（落到阶段号）。

| # | 步骤 | ARL 怎么做 | 本仓现状 | 差什么 |
| --- | --- | --- | --- | --- |
| 1 | 建组（手工混填 IP/CIDR/域名；企业测绘向导为进阶） | `AssetScope.vue` 单表单混填目标，`SyncToScopeModal.vue` 一键纳管；进阶走企业测绘（天眼查/FOFA，`TycTaskModal.vue`、`EnterpriseOsintPanel.vue`） | 资产组（`/projects`）与采集目标（`/collection`，✅ 2026-12-28 起含种子与候选）两页两步；种子 7 类无混填单表单 | 建组单页混填（P2 资产组归并）；集团层（P2）；企业测绘向导（P3） |
| 2 | 选策略（三档预设） | `Policy.vue`/`policy.py`：插件开关、自定义模板模式（`custom_template_mode`）等面板化配置 | `task_templates` 表已有（`schema_init.sql:141`），但只在任务表单里选，无独立策略页 | 策略页：三档预设 ＋ 四面板 ＋ 立即下发（P1） |
| 3 | 下发任务 | `TaskList.vue` 状态胶囊 ＋ 批量操作；任务类型从策略带出 | `/tasks` 创建已有 17 种类型；列表缺阶段名状态、筛选不进 URL、无批量 | 任务列表改形：状态「进行中 · 阶段名」／指标卡即筛选／筛选进 URL／批量操作（P1） |
| 4 | 看结果（任务详情按维度页签） | `TaskDetail.vue` 按结果维度开页签（site/domain/ip/cert/service/fileleak/url/cip…） | 任务详情已有维度页签（`TaskDetailPage.tsx:49-65`，15 个页签按产物过滤） | 基本对齐；剩余为步骤 3 的列表侧改形（P1） |
| 5 | 资产搜索（四档范围 × 维度页签） | `AssetSearch.vue` 四档范围（`asset_scope_filter.py`）× 12 维页签（`:1195-1207`）＋ 服务端导出 | `/assets` 只有 site/domain/ip 粒度（`repo/assets_query.go:17-26`） | 维度页签补齐（服务/证书/文件泄露/C段/指纹统计/WIH）＋ 四档范围检索（均 P2） |
| 6 | 计划与调度 | `PlanningTasks.vue` 单表管计划任务与资产监控，自动刷新、状态过滤 | 三套并列：自动巡航（`/cruise`）、资产监控（monitoring_plans）、采集计划（collection_plans） | 「巡航」单表（`/planning`）＋ `service/schedule` 门面（P1；✅ 2026-12-28 改称） |

出口（分步口径，与 §6 P1 一致）：熟悉 ARL-Next 的人不看文档，能按 §5 走通六步。P1 收口第 2/3/4/6 步完全对齐 ARL 操作路径；第 1 步「建组单页混填」、第 5 步「四档范围检索」落在 P2——P1 收口时这两步骨架就位（术语与导航对齐，暂走项目＋种子两页与 site/domain/ip 检索），P2 补齐混填单表单与四档范围后全六步闭环。

---

## 6. 阶段范围与出口标准

| 阶段 | 内容 | 出口标准 |
| --- | --- | --- |
| **P0 基线固化** | 本契约 ＋ AGENTS/UI-DESIGN 对齐 ＋ `scripts/ci_db.sh`（一次性 CI 数据库：up/apply/env/test/psql/down，容器 `zreark-ci-pg@127.0.0.1:25433`，绝不触碰其它容器）【核注：脚本已随 P0 入库；2026-12-28 收敛为只跑部署镜像并把连接变量一并导出，见出口标准】 ＋ 空库建表复测 ＋ 带库门禁 | 契约评审通过；门禁全绿，不计任何豁免。带库门禁跑在部署镜像上：`bash scripts/ci_db.sh test` 的镜像取自 docker-compose.yml（现 `postgres:16-alpine`，与 ci.yml 的 service 同镜像），拉不下来直接失败、不回退——musl 下 `en_US.utf8` 按码点排（同一组值排成 `A,B,a,b`），Debian 系镜像（`postgres:16`、`pgvector/pgvector:pg16`）排成 `a,A,b,B`，门禁跑在别的镜像上会漏掉部署镜像上的排序问题（2026-12-28 实测）。本仓不依赖 pgvector：`docs/sql` 无 `vector` 类型，唯一扩展是 `pg_trgm`。脚本与 ci.yml 同时导出 `TEST_POSTGRES_DSN`——`internal/githubleak` 的 store 用例只认它，不设就整批静默跳过；原先登记的「3 个 store 用例需要 pgvector」是误诊，真因是隔离库缺 `projects` 表（`NewStore` 存量回填引用它），已在用例公共助手里预建修复 |
| **P1 概念对齐** | 术语与导航重排；策略页；计划与调度单表；`tasks.is_scheduled` 假开关收敛【核注：写入方仅巡航内部标记一处（`service/cruise_service.go:297`），排除性读取一处（`service/stale_task_reaper.go:114`）；对外输入面（HTTP API 与 MCP 建任务/编辑任务）均已移除，无任何调度器消费 `cron_expr`】；任务列表改形（阶段名状态 / 指标卡即筛选 / 筛选进 URL / 批量操作）；MCP 中心独立页。**不改表结构** | 分步走通 §5 六步旅程：第 2/3/4/6 步完全对齐 ARL 操作路径；第 1/5 步骨架就位（术语与导航对齐；混填单表单与四档范围检索 P2 补齐后全六步闭环，口径见 §5 出口） |
| **P2 资产域** | 集团层（`project_groups` ＋ `projects.group_id`）；维度页签补齐（服务/证书/文件泄露/C段/指纹统计/WIH）＋ `site_endpoints` 加 `service`/`product`/`version`（现表无这三列，`docs/sql/migration_site_endpoints_reconcile.sql:26-37`）；四档范围检索；画像抽屉；站点时间线笔记；站点截图（默认关，rod 实现）；多工作表 XLSX 导出 | 资产页签集合与 ARL 12 维一一对应【核注 2026-12-27：现落地 11 档——「风险」「Nuclei」推迟（数据出口与独立/合并形态待设计稿），规格外保留「记录」档（接口/爬虫视图的承载粒度），端点暂不带「(URL)」后缀；每档计数徽标推迟（需新增一次聚合取回的计数端点），徽标落地前页签不带计数、不显示 0——这四项是本出口标准的在途偏离，收敛于本阶段出口复核；偏离明细登记在 UI-DESIGN §6.10】 |
| **P3 测绘与武器库** | 企业测绘向导（企业名 → 候选 → 自动建组）；GitHub 泄露研判工作台（状态流转 / 噪音仓库屏蔽 / 代码阅读器 / 导出）；自建 nuclei 模板工作台（受限协议拦截 ＋ 在线单目标调试 ＋ 元数据守卫）；弱口令扫描器补实（SSH/MySQL/Redis 原生实现，默认关）；12-16 报告 §3.3 仍开着的流水线判定点（catch-all 去噪接线、418/421 空体准入、错误态统一响应早退、基础设施指纹特赦、fileLeak 动态备份字典、泛解析父域探测、上游 DNS 熔断、证书 SAN 回灌、WIH chunk 瀑布） | 企业名进、资产组出，全程一个入口 |
| **P4 系统域** | 设置五域重组 ＋ 脏状态 ＋ 斜杠检索；代理节点池与三域策略 ＋ 探活（本仓模块→三域归组映射待 P4 设计稿定义——§2 核注只登记六个出站模块名，scan/osint/intel 是 ARL 侧的域；【推导：初步倾向 recon / fingerprint_sync / nuclei / tool_download → scan，intel / notify → intel，osint 在本仓无对应、并入 scan 或 intel，最终以设计稿为准】）；River 队列并发热调（Queues Remove+Add 换容量）；系统更新前置检与互斥（在途 409）；备份恢复界面（包装 `cmd/backup`） | 设置页可检索、改了没保存有提示 |
| **P5 Agent 面** | MCP 聚合工具 5 个（`get_attack_surface_summary` / `get_enterprise_profile` / `search_assets` 多维增强 / `list_asset_groups` / `list_policies`，命名对齐 ARL `mcp-server/server.py` 同名工具）；`create_task` 同目标 10 分钟幂等；SKILL.md 导出（工具分层 ＋ 黄金法则：先鸟瞰、定向搜、画像限 3–8 个高价值目标）；MCP 中心只读试跑台；代码审计技能按需路由（✅ 2026-12-27 定案，不变量见 §8） | 外部 agent 按 SKILL 一次走通「鸟瞰 → 定向搜 → 画像」 |

---

## 7. 明确不采纳（每条一句理由）

| 项 | 理由 |
| --- | --- |
| MongoDB「任务结束同步资产库」语义 | 本仓采集流式实时入库，无批量回灌窗口 |
| Python PoC 插件池与进程内 import 执行 | 安全模型不符，本仓 PoC 只走 neutron 隔离执行（AGENTS.md §2.3/§2.9） |
| ARL 二值指纹引擎与 `webapp.json` 数据 | GPL 数据不可并入，本仓 DSL 引擎更强 |
| 三语 i18n | 本仓只做简体中文、不做 i18n（AGENTS.md §6.2） |
| Fluent 2 视觉与五色板 | 视觉走 docs/UI-DESIGN.md 令牌，不引入第二套视觉语言 |
| 侧栏拖拽排序 | 三层导航模型已定案，侧栏单层不折叠 |
| Legacy SSE 与 stdio 桥、ScopeSentry 兼容端点 | 兼容层只服务 ARL 自身生态，本仓对外面是 MCP |
| C 段/指纹统计物化表 | PG `GROUP BY` 视图即可，不值得加表加同步 |
| Nginx Basic Auth 前置层 | 本仓自持 JWT ＋ RBAC，不引入旁路认证面 |

---

## 8. 红线与不变量

- AGENTS.md §2 的十三条硬规则全部不变：授权边界、出站通道、PoC 不可信、危险能力默认关、证据先于结论、凭据不落盘、按用户隔离、依赖方向、校验守门等。
- 集团层只做归集与汇总：所有查询仍带 `project_id`；跨项目聚合走显式 `group_id` 参数且受权限码约束。
- 术语变更不动表名/路由/代码标识符；旧地址一律重定向。
- 新表一律 `bigserial`；幂等 SQL 进 `docs/sql/`；既有表只加列。
- **代码审计技能按需调用，无默认技能**（✅ 2026-12-27 定案；✅ 2026-12-28 对话模块补第三种选择来源）：技能只影响「看什么、按什么顺序看」，不改工具权限与判定枚举；技能由信号匹配、显式指定或**模型按意图加载**（对话 `load_skill` 工具，AI 判断需要时加载）三者之一才会注入，无信号且无指定则不注入；任何路径都不得回退到某个默认技能。选择原因（手动指定 / 按内容信号 / 模型按意图加载）随 `skill.loaded` 事件 payload.source 下发，不落 `skill_usage.source` 列（该列仍记调用来源）。
- 已登记待收敛问题：

| 问题 | 收敛阶段 |
| --- | --- |
| `tasks.is_scheduled`/`cron_expr` 有字段无消费者 | ✅ P1 已交付：假开关收敛（对外输入面移除，仅巡航内部标记 ＋ reaper 排除读取；`cron_expr` 维持无调度器消费，表结构不动） |
| 三套调度并列（cruise / monitoring / collection plans） | P1 门面 |
| 指纹 / GitHub token / 数字资产导入路由重复 | P4 顺手收口（GitHub token 部分 ✅ 2026-12-28 已收口：/api/github-tokens 七条删除，检索池与仓库访问令牌统一挂 /api/github/*；指纹与数字资产导入路由仍待 P4） |
| JS 审计流水线模块未接线 | P3 判定点一并处理 |

---

## 9. 参考与版本登记

- 基准：**ARL-Next v1.6.2**，上游 `owl234/ARL-Next` main，HEAD SHA **`fe84a9fc8b0327bf7ada1c492e49609a2786bccd`**（2026-12-27 发布 v1.6.2 后的贡献墙 commit；本仓审阅克隆 `arl-next-review-20261230`），钉版日期 **2026-12-30**（首钉 v1.6.1 `ec75ac0253c370178732651f2217a54c222b473e` @2026-12-27），**季度重基线**（按上游 `CHANGELOG.md`；重基线只对齐新能力，不改 §7 已拒绝项）。`reference/` 整目录不入库（`.gitignore:17`）。
- 既有分析：`docs/reports/ARL-Next2-gap-analysis.md`（2026-11-10）、`docs/reports/ARL-Next-v1.5-porting-candidates.md`（2026-12-16；其 §3.3 判定点的落地清单以该文为准，本文只登记阶段归属）。
- 同层契约：`docs/contracts/intel-module.md`（情报模块路由契约与偏离登记）。
