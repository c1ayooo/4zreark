# AGENTS.md — 4zreark

给编码 agent 的项目章程：先读 §2 硬规则，再动代码。视觉与页面规格在
[docs/UI-DESIGN.md](docs/UI-DESIGN.md)，两份文档同笔维护。

**标注**：**✅ 既定**＝来自 4zrecon / 4zreark 的现有代码、原型图，或你已确认的决定；
**🔶 提案**＝本文起草时的建议，未经确认，可以改，改了就回写本文。

## 1. 这个仓是什么

4zreark 是**资产侦察与漏洞管理平台**的下一代：保留现有 4zreark 的全部功能（信息收集、资产图谱、
代码审计哨兵、节点与队列、通知、管理），在其上新增**漏洞情报**的八项能力。两条主线在一个平台里汇合：

```text
信息收集（已有，全量保留）                    漏洞情报（新增）
种子 → 子域 / 端口 / 指纹 / 爬虫 → 资产图谱 → 巡航    多源聚合(01) → AI 研判(02) → T0–T4 分级(03)
企业 / 备案 / 数字资产 → 测绘引擎 → 泄露监控         → 防投毒审计(04) → 归档与验证(05)
                     ↘ 情报 × 资产 ↙               → 关注匹配(06) → 订阅告警(07) → 态势(08)
```

产品名与项目名都叫 **4zreark**。与 4z 生态其他仓的关系：

| 仓 | 角色 | 本仓怎么用 |
| --- | --- | --- |
| [`c1ayooo/4zreark`](https://github.com/c1ayooo/4zreark)（现有发布仓） | **代码基座**：本仓由它整体移植而来 | 目录、表结构、路由、前端结构全部保留；只改 module 路径与环境变量前缀（🔶 见 §7.1） |
| [`4zrecon`](https://github.com/c1ayooo/4zrecon) | 内核库：指纹匹配、POC 选择、漏洞情报同步、GitHub 检索、模板仓同步、内容守卫与隔离区 | **以 go.mod 依赖引入**，不复制源码 |
| `4zrecon-template`（私有数据仓） | fingers / pocs / entries / aliases / dicts（dirscan 学得词表，2026-12-28 起本仓写入与消费，内核校验不感知该目录） | 经 `4zrecon/source` 同步，校验通过后换入 |

已确认的决定（2026-12-23）：全量整合 4zreark 功能；新仓 ＋ 整体移植；"命中我方资产"＝关注词库 ＋ 真实资产。
导航（2026-12-25 三模块定案，三层模型；2026-12-28 增「对话」，紧跟总览排第 2 项；2026-12-30 增「模板工坊」，
排威胁情报后、系统前——三个对外发布＋学习审批＋发布配置收拢，UI-DESIGN §6.28）：侧栏常驻 7 项（总览 / 对话 /
信息收集 / 代码审计 / 威胁情报 / 模板工坊 / 系统，单层不折叠），页头 Tab ＝ 当前模块内的工作区（≥2 个才显示），
页内页签 ＝ 工作区成员页面；导航层术语「漏洞情报」改「威胁情报」（§3.2 能力编号章节的「漏洞情报」字样不动），
统一首页 `/` 三视角（UI-DESIGN §3、§6.1；唯一事实源 `frontend/src/components/layout/nav.ts`）。

**产品形态基准**（✅ 2026-12-27 用户定案：P0–P5 全做）：产品形态对齐 **ARL-Next v1.6.1**，
[docs/contracts/arl-baseline.md](docs/contracts/arl-baseline.md) 是唯一事实源（只借产品设计形态、不搬 GPL 代码；
季度按上游 CHANGELOG 重基线，只对齐新能力）。界面术语映射：项目 → **资产组**、任务模板 → **策略**、
巡航 / 监测计划 / 采集计划 → **巡航**（✅ 2026-12-28 修订，原「计划与调度」；页面 `/planning` 路径与
页内页签不变），新增集团层 `project_groups`；
术语只改界面文案与文档，不改表名、路由路径、代码标识符（契约 §4）。

**采集目标页与信息收集导航**（✅ 2026-12-28 用户拍板，信息收集模块重设计 A 环节）：信息收集模块的
工作区为 **资产 / 采集 / 调度 / 配置**（✅ 2026-12-30 第四工作区「武器库」改称「配置」，只改界面文案，路径与成员页面不变）。「采集」工作区 `/collection`（UI-DESIGN §6.24，契约
[docs/contracts/collection-targets.md](docs/contracts/collection-targets.md)）把种子（原 `/seeds`）、
企业候选、发现候选（原资产组详情「发现候选」面板）合成一张采集目标表，并把原 `/enterprise` 的
企业身份 / 数字资产 / 本地文档 / 备案查询接成同页页签（`?tab=` 取 targets / enterprise / digital / docs / icp，
五个平铺页签）；旧地址 `/seeds` `/enterprise` `/digital-assets` `/local-documents` 全部重定向并保留
原 query。两条总原则：① 页面只留操作与数据，删掉说明文字与次要标签——删完看不懂就改布局；
② 每次修改兼顾用户体验、开发体验与 Agent（MCP）体验，且不破坏现有功能（既有 API 只新增不改形状，
旧 MCP 工具不删，页面上现有的每个操作都仍可达）。

## 2. 硬规则

1. **项目种子就是授权边界。** 所有会发包的信息收集（子域、端口、爬虫、目录、探测）只在项目范围内执行。
   全局禁扫名单（`scanner.deny_domain_suffixes`、`deny_cidrs`）与范围守卫不可绕过。
2. **出站流量走受控通道。** `internal/outbound`（按模块代理）＋ `internal/safehttp`（拦截回环、链路本地、
   云元数据 `169.254.0.0/16` 与 `100.100.100.200`、CGNAT `100.64.0.0/10`）；`/api/scan/*` 过元数据守卫；
   git 调用带 `GitSafeEnv` / `GitSafeConfigFlags`；tarball 解包拒绝非常规条目与 `..`。
   **代理型出口节点（2026-12-28，c 代理型节点）的受控豁免**：出口是平台自己监督的本机 rem 客户端
   （`127.0.0.1:<端口>` 上带随机凭据的 SOCKS5），`internal/safehttp` 的**可信本机出口登记处**
   （`TrustLocalProxy`，只收环回字面 IP）只由隧道监督进程在引擎拉起后写入、停掉时撤销；出口复判
   （`internal/outbound/policy.go`）与连接级校验两道守卫都只对已登记的 ip:port 放行，手工录入的环回
   代理照常被拒，直连拨号器与请求级 `CheckHost` 不认登记处，目标本身的判定不因走代理放松。
   任务出口 URL（含凭据）只经派发指令（WebSocket 内存态）下发或本机现场解析，绝不进 `tasks.config`、
   任务日志与 API 响应（`internal/scanegress`、`service/task_egress.go`）。
3. **PoC 是不可信数据。** 采集、归档、展示的 PoC / 模板 / 脚本只做静态解析与审计；运行只进隔离环境
   （`--network none` 或 `--internal`、镜像白名单、内存与 CPU 上限）。前端按文本渲染，禁用 `dangerouslySetInnerHTML`。
4. **危险能力默认关闭。** 漏洞扫描、自动验证、弱口令、PoC、gogo POC、对外推送、AI 自动生成模板默认 off，
   管理员显式开启并留审计。AI 研判按配置的触发范围运行，每次调用计入用量与成本。
5. **证据先于结论。** T4、"已验真"、"可下载"、"可发布"只能由机器证据触发；未验证的产物不可下载、不可发布。
   AI 产出必带 `AI` 标识，引用的证据必须能在原文逐字找到，否则降置信度。**指纹相似 ≠ 漏洞存在**：
   情报 × 资产命中只产事件，不自动建漏洞记录。
6. **凭据不落盘、不回显。** 密钥只走环境变量；落库走 AES-256-GCM 信封加密（`internal/secretbox`）；
   JWT 默认密钥下控制面拒绝启动；节点 token 只存哈希、只显示一次；日志脱敏；导出包与 API 响应不含明文；
   界面只显示掩码。
7. **按用户隔离。** 关注清单、订阅规则、推送渠道、站内通知都是用户私有数据：每条查询带 `user_id` 约束，
   跨用户读写一律 404；每个仓储方法配一条跨用户隔离测试。
8. **依赖方向不可逆。** 4zrecon 不得 import 本仓；本仓通过接口注入（`intel.DB`、`brief.Intel / KBSearch / SkillIndex`）。
   指纹↔POC 绑定契约改动三处同笔：`poc/select.go` ＋ 两份 `docs/bindings.md`。
9. **校验守门不可绕过。** 模板仓换入前必跑 `template.Validate`（error 阻断）；PoC 模板进扫描链前过禁扫名单
   与元数据守卫。**PoC 执行引擎 = neutron 进程内库**（c1ayooo/neutron fork，vendor 于
   `third_party/neutron`，本地目录 replace；2026-12-24 起 nuclei 二进制与
   `internal/nucleiruntime` 已整体移除）——引擎无 panic 隔离/速率限制/在途取消，
   适配层 `internal/pocengine` 已补齐（每模板 recover + 墙钟硬超时 + 全局节流），
   改动执行路径时不得绕过这三层。靶场验证（sentinel_pocverify）的 nuclei 模板兜底同样走 neutron：目标在
   docker --internal 网络内宿主不可达，由沙箱把平台二进制复制进隔离容器，以 busybox 子命令
   `<self> neutron-runner`（internal/pocengine.RunnerMain）执行同一引擎，容器隔离模型不变。
10. **移植与重构分开提交。** 整体移植只做机械替换，不顺手改逻辑；基座的已知缺陷
    （巨型函数、`repo` / `api` 测试覆盖不足、被吞掉的错误）移植完成后再逐项修。
11. **搬代码注明来源。** 自 4zrecon / `c1ayooo/4zreark` 移植的文件在包注释与 NOTICE 写来源。4zrecon 是 AGPL-3.0，
    现有 4zreark 没有 LICENSE 文件，本仓的许可需你定（🔶）。
12. **仅限已授权的资产与漏洞测试。**
13. **不重复造轮子。** 新增任何功能前，先在 GitHub 上搜索同类实现（WebSearch / GitHub 搜索，不限生态、
    面向整个开源社区），评估是否已有成熟方案可直接复用或移植。优先级：现成库 > 移植改造 > 自研。
    引入依赖前核查维护状态与许可证（GPL/AGPL 传染，参照第 11 条；借鉴设计不抄 GPL 代码）。
    确需自研时，在包注释写明"为什么 GitHub 上的现成方案不适用"。
    补充（2026-12-28）：对话工具循环用的 `adk` 是既有依赖 eino（§4.1）的子包，属复用不算新增依赖。

## 3. 功能地图

### 3.1 信息收集（✅ 已有，全量保留）

| 模块 | 内容 | 主要代码 |
| --- | --- | --- |
| 种子与项目 | 7 类种子（domain / cidr / company / repo / app / dict / cert），项目即授权边界 | `service/project_ops_service.go`、`service/seed_*` |
| 采集目标页 | **可见性≠操作权限**（2026-12-29：后四个页签全角色可见，写仍按权限码；后端只读接口 `RequireAnyPermission("digital:read","asset:read")`）＋ `/collection`（信息收集「采集」工作区，✅ 2026-12-28）：种子／企业候选／发现候选合并表（只读聚合 `GET /api/collection/targets`，三表 UNION 不落新表，按调用方可读源过滤——种子 `governance:read`、企业候选 `digital:read`、发现候选 `asset:read`，user/viewer 只见发现候选）＋ 企业 / 数字资产 / 本地文档 / 备案查询四页签；旧地址 `/seeds` `/enterprise` `/digital-assets` `/local-documents` 全部重定向并保留 query；种子启停 `PUT /api/seeds/:id`（停用后计划保留但不再展开批次），采集 / 删除 / 候选处理等写动作走各源既有接口，本页不发起对目标的新探测 | `repo/collection_targets_repo.go`、`api/collection_handler.go`、`service/governance_collection_service.go`、`pages/collection/`、`hooks/useSeedWrite.ts` |
| 发现流水线 | 子域 → 接管 → 端口 → 指纹 → 爬虫 → JS / 接口 / 目录 / 敏感；分阶段采集 S1–S5；**泛解析一票否决**（2026-12-29：随机子域 3 发 ≥2 解析即判泛解析，按根域缓存、解析失败放行；候选转正 / 记录入库 / 根域枚举三口统一拦截，`service/wildcard_guard.go`） | `service/pipeline/`、`scanner/`、`internal/recon/`、`service/collection_*` |
| 指纹 | 模板仓规则（4zrecon-template `fingers/` regexps → DSL，`source='fingers-template'`，随 commit 同步自动更新）＋ fingers_http 快照（c1ayooo/fingers 镜像，双通道：`go:embed` 出厂兜底 ＋ kernel fingers 仓运行期同步热更新 `source='fingers'`，2026-12-25 起）＋ 内置种子与手工规则、**指纹候选被动学习**（`sites.icon_mmh3` 聚类未覆盖图标簇 → `fingerprint_candidates` 待审 → 人工确认转正 `source='learned'`，未确认不参与匹配；每 6 小时自动一轮，候选待审在模板工坊「指纹反哺」页签，UI-DESIGN §6.28）、**指纹反哺发布**（learned 规则手动回灌模板仓 `fingers/http/<分类>.yaml`，与 PoC 发布共用 poc_publish 队列/开关/工作克隆；发布令牌独立于 GitHub 凭据两域，secretbox 加密落库、界面只显掩码，三级回退 库内→ZRE_PUBLISH_TOKEN→仓库访问令牌环境变量链（`kernel.GithubToken()`，不经统一解析器）；模板工坊「指纹反哺」页签手动触发，全部写审计）、DSL 表达式、指纹评分；第三方规则源（wappalyzergo / webanalyze / dddd / ehole / goby / fingers 上游同步）已于 2026-12-24 整体移除——指纹事实源 = 模板仓 + fingers_http 快照 + 手工 + learned（人工确认） | `service/fingerprint_*`、`internal/kernel/fingerimport.go`、`internal/kernel/fingerssync.go`、`internal/fpscore`、`internal/recon/fingerprint` |
| 企业与数字资产 | 企业股权穿透、ICP 备案回灌种子、APP / 小程序候选池、本地文档（界面 2026-12-28 起由采集目标页 `enterprise / digital / docs / icp` 四页签承载，见「采集目标页」行） | `service/enterprise_*`、`service/icp_*`、`service/digital_*`、`service/localdoc_service.go` |
| 外部数据源 | 测绘引擎（FOFA / Hunter / Quake / ZoomEye / Shodan）、会话托管、GitHub 泄露监控 | `internal/recon/spacemap`、`service/datasource_session_service.go`、`internal/githubleak`；GitHub 凭据两域（仓库访问令牌 / 检索池）统一解析 `service/github_token.go`（顺序见 §7.3-12） |
| 调度与执行 | 任务模板、自动巡航（界面入口＝「调度」工作区 `/planning`「巡航」页签，2026-12-28 由「计划与调度」改称；资产组详情页头部另有巡航弹窗，编辑器共用 `components/cruise/`）、River 队列、节点（**本机自动节点**：master/all 同为控制面、行为等价，`node.local_scan` 控制，§4.2；远程节点分**执行型**与**代理型**——Linux 部署走 `pier/deploy`（瘦安装默认）、隧道走 `pier/tunnel` 的 rem 引擎，见 §5 与 `docs/contracts/nodes-module.md`）、工具运行时自更新（gogo/spray/katana/rem）；**PoC 执行 = neutron 进程内引擎（nuclei 二进制已移除）**：模板仓 `pocs/` 自动导入 PoC 库，扫描经 `internal/pocengine` 执行 | `service/cruise_*`、`service/scan_queue.go`、`service/node_*`、`api/node_*`（部署 / 隧道 / 出口 / 二进制托管）、`service/self_update*.go`、`internal/pocengine`、`service/plugin_service.go` || 资产图谱 | 站点 / 端点 / 路由 / 原始记录、变更事件（IP 比较前剥单主机 CIDR 后缀 `/32`、`/128`，不再把「x/32 → x」误判为属性变化刷屏）、关系图、DSL 检索、资产星图 | `repo/assets_*`、`service/event_query_service.go`、`service/relation_service.go` |
| 代码审计哨兵 | 仓库提交监控 → AI 判定 → 发现与产物 → 靶场验证 | `service/sentinel_*`、`cmd/pocsmith` |
| 漏洞与验证 | 扫描漏洞管理、复核台账、验证状态、指纹触发的自动验证 | `service/vuln_*`、`internal/vulnverify`、`internal/verifyrunner` |
| 平台 | 用户与 RBAC、API Key、MCP（119 工具、11 个工具组，含采集目标与巡航组 `mcp_tools_collection.go`，2026-12-28）、审计、报告导出、系统设置、通知 | `middleware/`、`service/mcp_*`、`report/`、`service/notify/` |

#### 3.1.1 指纹流水线：落库链路、口径与节拍（✅ 2026-12-28 定案；本段独立成段，便于合并）

**指纹怎么落库（✅）**：`fingerprint_hits` / `sites.tech` / `sites.tech_status` 有两个写入方，幂等并存：

- **扫描侧**：执行器 `handleResult` 把流水线识别出的技术栈与规则名原样带进资产域
  （`RawRecord.Tech` / `Fingerprints`，`service/task_executor.go`，说明见 `ingestAssetRecords`），
  `repo.ImportRecords` 按规则名写命中行、合并 `sites.tech`、置 `tech_status='done'`。
  规则名 → rule_id 按 **`lower(name)`** 匹配（流水线报的名字大小写不固定；函数索引
  `fingerprint_rules_lower_name_idx`，迁移 `docs/sql/migration_fingerprint_rules_lower_name_idx.sql`），
  命中与未匹配在一条 CTE 里按键精确对账；库里没有的名字计入 `UnmatchedRules` 并进
  `SkippedRuleNames`，这是「该补规则」的信号，不伪造 rule_id。
- **探测侧**：探活复核（AutoVerify / 手动核验 → `VerifyService` → `FingerprintService.ApplyToSite`）
  的 `Match` 走两条通道：条件树 / 旧版扁平规则用 `evalCondition`；**expression 规则**（库内绝大多数：
  fingers 快照 / 种子 / 模板仓 / learned）经 `scanner/fingerprint.DSLEngine` 求值
  （`FingerprintRepo.ListExpressionRules` → `DSLEngine.LoadExpressionRules`，带 gram 预筛；本机实测
  内置 4539 条规则对 256KB 正文，逐条线性求值单次 21.5 秒，预筛后 0.6–1.1 秒）。命中经 `SaveHits` 写 `evidence.source='dsl_probe'`，
  `PruneHits` 只清本轮评估过且由探测侧自己写的行（扫描侧结论不会被抹），`UpdateSiteProfile`
  合并 `sites.tech` 并置 `tech_status='done'`。规则集进程级缓存 60 秒，写规则时 `Invalidate`。
- 2026-12-28 之前的缺陷（两条链各断一环，叠加成命中表恒 0 行、`sites.tech` 恒空、`tech_status`
  恒 pending）：执行器在并入前把 `Tech` 剥空并声称由探活复核补写，而探活复核的规则加载器只取
  条件树规则、`Match` 也只评估条件树。**不要再把指纹从资产记录里剥出去**。

**口径（✅）**：

- `tech_status`：`pending` = 还没有识别出任何技术栈 / 规则；`done` = 有技术栈或规则命中。写入点
  三处：扫描侧 `ImportRecords`（`Tech` 或 `Fingerprints` 非空）、探测侧 `UpdateSiteProfile`（本轮有
  命中）、爬虫侧 `MarkAuthPortals`（Auth-Portal）。零命中的探测不抹技术栈、不翻状态。
- `FingerprintRepo.ListRules` 只返回条件树 / 旧版扁平规则（旧治理列表与组件 CVE 的产品名来源依赖
  这个口径）；expression 规则一律走 `ListExpressionRules`。
- 扫描器输出的是**规则库里的名字**：DSL 规则名与 `Server` 头硬编码表的显示名（Nginx / OpenResty）
  只差大小写时按小写去重，只留一条（`scanner/fingerprint/fingerprint_scanner.go`）。`Server: openresty`
  由内置种子 `openresty`（`internal/recon/fingerprint/seeds/web-server.yaml`，`header = "openresty"`）
  识别，启动时 `SyncSeedRules` 幂等落库（`source='seed'`）；上游收编后这条种子可删。
- **存量回填**：`scan_results` 一直存着 `technologies` / `fingerprints`，修复前丢的只是资产域这一份。
  回填走 `POST /api/governance/replay-results`（`ReplayService.Replay`，对 `WantsFingerprints` 的任务类型
  会把它们带回 `ImportRecords`，重复回放幂等，单任务最多取 20000 条结果），不另写 SQL 绕过资产域
  唯一写入口。

**节拍与日志（✅）**：

- 端口扫描段是流水线的节拍器（`hostSem=4` 台主机并发 × 单主机耗时），单主机耗时的下限是 gogo 的
  `-d`（socket/HTTP 超时；gogo 对开放端口先等 banner，HTTP 服务必等满）。`-d` 按档位给
  （`service/pipeline/port_module.go` `gogoTimeoutSec`）：quick / top1000 / top2000 / top5000 用 **5 秒**，
  full / custom 沿用 10 秒。`-d` 不是节流，速率护栏仍是 `-t` 线程数与 `hostSem`。指纹阶段自身容量
  （rate/4 个 worker）远大于端口段到达率，是 input-starved，调吞吐先看端口段。
- 流水线模块的 `Logf` 经 `PipelineConfig.ModuleLogSink` 落 `task_logs`（执行器在构造流水线之前
  `attachModuleLogSink`；流水线在 `Start()` 里构建模块链后才接线）。链上每个会写 `Logf` 的模块都要在
  `StreamingPipeline.wireModuleLogSink` 里列出，新增模块时别漏。

### 3.2 漏洞情报（01–08）

| # | 能力 | 基座已有（直接扩展） | 4zrecon 提供 | 本仓实现 |
| --- | --- | --- | --- | --- |
| 01 | 全域漏洞情报聚合 | `internal/recon/vulnmonitor`（长亭、奇安信 TI、微步、OSCS、Seebug、启明星辰、Aliyun AVD、Struts2 公告 ＋ 3 个 GitHub 雷达）；`service/intel_service.go`；`internal/recon/githubpoc` ＋ `triage` | `intel`：NVD、CISA KEV、GHSA、EPSS、GitHub PoC 仓库检索（`Run`、快通道 `RunFastLane`、`SearchVulns`），表 `vuln_cves` / `vuln_cpe_products` / `vuln_pocs` / `vuln_sync_state` | 统一实体归并器 `service/intel_merge.go`（`IntelMergeService`：按 `(synced_at, id)` 水线增量，别名表 `vuln_intel_aliases` 是归并主键，无 CVE 的发 `VP-` 编号）；`repo/intel_merge_repo.go`。**统一实体列表 / 态势 / 关注匹配 / 研判只看 `vp_id` 非空的实体**，被吸收的源记录行不进这些口径 |
| 02 | AI 智能漏洞研判 | `internal/llm`（eino OpenAI 兼容层、错误分类、重试、用量记账）；`service/sentinel_judge*.go`（`compose.Graph` 编排、严格 JSON 裁决、证据逐字校验 `applyEvidenceCheck`）；`sentinel_deep.go` | — | `service/intel_report_service.go`（五段固定结构报告、质量分、证据逐字校验、`AnalyzePending` 按触发范围批量）；`service/intel_exposure_service.go`（FOFA / 鹰图语句 ＋ 本地语法校验，不走模型）；落库与读取 `repo/intel_analysis_repo.go` |
| 03 | PoC 可信度分级 T0–T4 | `triage` 五档裁决；`service/nuclei_service.go` 的 `verified: true` 门槛；哨兵产物的 `verified` 状态与 `verified_at` | — | 晋级全部由数据库按证据放行、只升不降：T1/T2 `IntelPocRepo.SetEvidenceMaturity`，T3/T4 `IntelMergeRepo.PromoteMaturity`（T3 = pass＋快照＋权威来源载体，T4 = `verified` 载体；`verified` 只由验证流水线经 `MarkVerified` 写入）；入口 `IntelPocService.RecomputeMaturity`。紧迫度 `ComputeUrgency`；高危待捕 `ListHunting` ＋ `RunHunting` |
| 04 | AI 防投毒与代码安全审计 | `internal/recon/triage`（恶意特征表 ＋ 预编译二进制判定）；`sentinel_deep.go` 的 LLM 代码审计；`internal/evidenceguard` | `ghintel/guard.go`（`Inspect`：safe / suspicious / dangerous；`Sanitize`：去控制字符）；`ghintel/quarantine`（SHA-256 内容寻址隔离区）；`rules.json` 91 条凭据规则 | L1（`service/intel_poc_service.go`，归档时恒跑）＋ L2（`service/poc_audit_service.go`＋`poc_audit_container.go`＋`poc_audit_llm_proxy.go`，`intel.audit.l2_enabled` 默认关；生产每载体起 docker `--internal` 隔离网络与 `debian:bookworm-slim` 容器（512MB/1CPU，runner 需要 glibc），容器只读请求与一次性代理令牌，模型密钥/厂家请求头/真实出网只留宿主代理，`poc-audit-runner` 不持密钥；直连仅测试接缝，不静默降级）；结果追加 `vuln_intel_poc_audits`，实体投毒风险取全载体最大值 |
| 05 | PoC 自动归档与验证工作台 | `service/poc_service.go`、`nuclei_service.go`、`nuclei_denylist.go`、`internal/pocengine`（neutron 进程内执行）；`internal/verifyrunner`；`internal/sentinelsandbox`；`service/sentinel_repro.go`、`sentinel_pocverify.go`、`cmd/pocsmith` | `source`（模板仓按 commit 同步、原子换入、回退、退避） | 载体索引 `vuln_intel_pocs`：GitHub 仓库载体走归档下载（`ArchiveArtifact` / `ArchiveEntity`），内容已在本地的不出网直接接入（`service/intel_adopt.go`：哨兵 verified 产物、PoC 库模板）；快照 `vuln_intel_poc_snapshots`；HTTP 报文推演 `DeriveHTTPPairs`（不发包）；离线案件 `service/intel_case.go`；模板仓发布 `service/template_publisher.go`（队列 `poc_publish`，`poc_publish.enabled` 默认关） |
| 06 | 个人资产监控与精准匹配 | `service/intel_asset_match.go`（情报 × 站点指纹 → 系统级 `watch_hits` ＋ `asset_events`，刻意不建漏洞记录） | `intel/link.go`（资产指纹令牌与 CPE 的交集匹配；`LinkAssetsToVulns` 绑定内核自己的 assets 表用不上，纯函数 techTokens / cpeTokens / techAliases 已移植到 `internal/componentprofile/cpe_link.go`） | 关注清单 `service/watch_service.go`；命中引擎 `service/watch_match_service.go`（词库级：按用户私有，`(updated_at, id)` 水线增量匹配、命中持久化，生效词库变更或首次运行时全量重算，生效词库为空时命中清零）＋ `service/intel_asset_match.go`（资产级：系统级、全体可见，全量无状态重算，只关联 KEV 或成熟度 ≥ T1 的实体，三个桥＝受影响组件 CPE 键 / PoC 模板边 / 内置词库分组，新落的站点指纹下一轮即关联）；仓储 `repo/intel_match_repo.go`；内置产品库 `service/watch_seed.go`（启动时幂等落库） |
| 07 | 自定义漏洞订阅与即时告警 | `service/notify`（钉钉 / 飞书 / 企业微信 / Telegram / 邮件 / Webhook；级别门槛、来源开关、冷却、脱敏） | — | 订阅规则 `service/sub_service.go`（`sub_rules`）；投递器 `service/notify/delivery.go`（`DeliverIntel`：规则匹配 → 渠道 → 去重 → 每用户每日 20 条额度 → 脱敏），投递记录 `notify_deliveries`；投递评估走 `notify_deliver` 队列并按情报去重 |
| 08 | 漏洞态势与数据可视化 | `repo/dashboard_repo.go`；前端 recharts 用法 | — | 聚合 `repo/intel_stats_repo.go`；接口 `/api/intel/stats/{overview,trends,distribution,feeds,poison}`；页面 `pages/intel/OverviewPage.tsx`（UI-DESIGN §6.1） |

### 3.3 两条主线在哪交汇

| 交汇点 | 做法 | 复用 |
| --- | --- | --- |
| 命中我方资产 | 两级结果，任一命中即出现在情报列表「命中我方」（`?mine=1`）：① **词库级**——生效关注词库（关注清单，按用户私有）匹配情报的标题 / 摘要 / 描述 / 受影响组件 / 标签；② **资产级**——情报受影响组件（CPE）≡ 项目内站点识别出的指纹产品，给出站点；站点来自信息收集（种子 → 扫描 → 指纹），**不在这里手工填**。资产级只关联「值得处置」的情报（KEV 或成熟度 ≥ T1）：指纹不带版本，一个产品名下全部历史 CVE 都「可能受影响」，不过滤就是噪音。**配置入口**：威胁情报 → 关注与订阅 → 关注清单（模式 / 内置分组启停 / 自定义产品），配置一变即排队全量重算；情报列表「命中我方」的空状态会指出两个来源各自缺什么、去哪配（`GET /api/watch/match/status`） | `service/intel_asset_match.go`、`service/watch_match_service.go`、`internal/componentprofile/cpe_link.go`、`componentprofile.MineCVEEdges`、`fingerprint_hits` |
| 资产页里的情报 | 资产详情展示与之相关的情报与漏洞 | 现有的资产漏洞维度 |
| 站点可达性验证 | 站点可达性验证页 `/verifications`：可达性历史与失败原因、强制复验、批量核验、失联删除，按项目批量重置 attempts 后下一轮回归立即重跑；漏洞级验证状态仍落漏洞管理台账，不经此页 | `service/verification_ops_service.go`（探测复用 `VerifyService`）、`service/vuln_verify_service.go` |
| 扫描漏洞 ↔ 情报实体 | 扫描发现的漏洞留在 `vulnerabilities`，经 `intel_id` 与 `cve_id[]` 关联情报实体，两张表不合并 | `repo/vuln_repo.go` |
| 总览 | 统一首页 `/`：跨域"需要处理"条 ＋ 漏洞（原型 P01）/ 资产（原仪表盘 ＋ 资产总览合并）/ 代码审计（原哨兵总览）三视角；`/dashboard`、`/asset-overview`、`/sentinel` 重定向到对应视角 | `repo/dashboard_repo.go`、`pages/home/HomePage.tsx` |
| 通知与订阅 | `/watch`（通知中心 / 关注清单 / 订阅规则 / 推送渠道 / 命中记录，五段页签）；全局通知（通知渠道 / 通知对象 / 发送历史）在系统设置「全局通知」页签 | `service/notify/`、`service/watch_service.go`、`service/sub_service.go`、`pages/watch/` |
| 采集目标与巡航入口 | `/collection`（信息收集「采集」工作区，✅ 2026-12-28）：「采集目标」页签是种子 / 企业候选 / 发现候选的合并表（只读聚合 `GET /api/collection/targets`，按调用方可读的源过滤——种子 `governance:read`、企业候选 `digital:read`、发现候选 `asset:read`，user/viewer 仍能看到原详情页可见的发现候选）；企业 / 数字资产 / 本地文档 / 备案查询四个页签承接原 `/enterprise`。写动作走各源既有接口（种子收集 / 删除 / 启停 `PUT /api/seeds/:id`、候选转种子 / 忽略 / 接受 / 拒绝），本页不发起对目标的新探测。巡航入口在「调度」工作区 `/planning`（导航名与页面标题 2026-12-28 由「计划与调度」改称「巡航」，路径不变） | `repo/collection_targets_repo.go`、`api/collection_handler.go`、`pages/collection/`、`hooks/useSeedWrite.ts` |
| 采集来的 PoC 进情报 | 哨兵发布的已验证 nuclei 产物、`pocs` 库、GitHub 雷达结果，都挂到情报实体的载体索引上 | `service/sentinel_finding.go`、`service/poc_service.go` |
| 资产组详情页（✅ 2026-12-28 重排） | `/projects/:id` 一条主线 头部 → 采集进度条 → 页内页签（资产 / 子域名 / 端点 / 端口 / 漏洞 / 采集目标 / 变更，`?tab=`）。头部五个数字、四个采集阶段（企业征信 → 备案 → 测绘引擎 → 子域，各自独立判定状态，箭头只是展示顺序）与巡航摘要来自聚合接口 `GET /api/projects/:id/collection-overview`：**任一数据源读失败整个响应失败，不回半截数据、不显示成 0**；任一阶段进行中前端每 5 秒轮询、全部终态即停；同一信号（`overview.running`）也驱动资产 / 子域名 / 端点 / 端口数据页签运行中 5 秒轮询（✅ 2026-12-30），后端执行器配套「满批或满 10 秒即落库」（`task_executor` `lastFlushAt`）——小产出任务此前要等阶段收尾才可见。巡航（`cruise_tasks`，与资产组一对多）入口在头部按钮与巡航弹窗，新建 / 改周期 / 启停 / 运行日志都在弹窗里；监控计划（`monitoring_plans`）与巡航是两套表，计划的增删改只在「采集目标」页签 | 页面壳 `pages/projects/ProjectDetailPage.tsx`、页签组件 `pages/projects/detail/`、巡航公共组件 `components/cruise/`；聚合 `api/collection_overview_handler.go`、`service/collection_overview_service.go`、`repo/collection_overview_repo.go`；契约 `docs/contracts/project-detail.md`；视觉 UI-DESIGN §6.12 |
| 对话与 AI 工具循环 | 侧栏第 2 项「对话」（紧跟总览；`/chat`，登录即可、按 `user_id` 隔离），是三大模块接入 AI 的唯一入口：eino adk 工具循环（单轮 8 次迭代上限，SSE 请求内运行、不新增队列）；工具面与外部 Agent（MCP）统一走 `Dispatch`（逐工具总闸 → scope 校验 → 执行 → 审计，助手读写都记审计）；助手主体是不落库的虚拟 key（角色→scope：viewer/user 只读），项目维度工具须显式传 `project_id`；入口工具目录静态 31 个按模块分组；技能三来源（手动指定 / 按内容信号 / 模型按意图 `load_skill`）；写工具与 AI 研判默认关（独立开关 ＋ 确认卡，确认时复核 scope／开关／边界）；模型能力探测 `supports_tools`，不支持时退纯文本；统一实体口径只看 `vp_id` 非空，PoC 一律按文本返回、不执行，不提供任何修改成熟度或验真状态的工具；按用途覆盖模型配置与统一用量记账（`llm_usage` 全调用点，对话按用户每日 token 额度）。接口契约与路由 `/api/chat/*` 登记在 `docs/contracts/intel-module.md` §C.13 | `service/chat_session_service.go`、`service/chat_adk.go`、`service/chat_persona.go`、`service/chat_settings.go`、`service/mcp_dispatch.go`、`service/mcp_tools_intel.go`、`service/llm_usage_record.go`、`service/llm_settings_service.go`、`repo/chat_tool_call_repo.go`、`api/chat_handler.go` |
## 4. 架构

### 4.1 技术栈（✅ 沿用基座）

| 层 | 选型 |
| --- | --- |
| 后端 | Go 1.26、Gin、pgx/v5（无 ORM）、PostgreSQL 16（schema `zre`）、River、robfig/cron、gorilla/websocket、golang-jwt/v5、viper、eino、goja、rod |
| 内核 | `github.com/c1ayooo/4zrecon`（go.mod 依赖，唯一三方依赖是 yaml.v3） |
| 前端 | React 18、TypeScript（strict）、Vite 5、antd 6、Tailwind、TanStack Query、zustand、axios、react-router-dom、lucide-react、recharts、@xyflow/react（图谱画布）、framer-motion、dayjs、clsx + tailwind-merge、@fontsource-variable 字体 |
| 部署 | Docker 多阶段镜像 ＋ docker-compose（postgres ＋ app ＋ pocsmith）；不引入 Redis / MongoDB |
| 节点轮子 | `github.com/c1ayooo/4zatom`（ops：SSH 拨号与连接模型，v0.1.0）与 `github.com/c1ayooo/4zrouter`（`pier/deploy` 上传/起进程/健康检查、`pier/tunnel` rem 与 gost 引擎，v1.0.0），经 go.mod 按 tag 引入；只 import 这两个包，**不得 import `pier/gostcmd`**（它把 gost 全组件注册进进程）；引擎一律子进程驱动 |

### 4.2 部署拓扑（✅）

```text
浏览器 ─► master（控制面） :8080  Web / REST / JWT / API Key
                          :9443  节点专用 TLS 网关（只暴露 /api/node/* 与 /health）
             River 队列 · 巡航调度 · 落库 ──pgx──► PostgreSQL 16
                 ▲ WebSocket ＋ HTTPS（不连数据库）
             worker × N（数据面）：只认 platform_url ＋ 可吊销的 node token
          pocsmith（独立进程）：消费 PoC 复现与靶场验证队列，经 docker.sock 起隔离容器
```

角色 `master / worker / all`；worker 不持有数据库账号。**master 与 all 同为控制面、行为等价**（✅ 2026-12-28 本机自动节点）：控制面启动即注册本机节点（`scanner_nodes.is_local=true`，节点页标「本机」）并默认启用本地回退，`node.local_scan=false` 可显式关闭本机执行、回退纯派单；派单无可用节点且本机兜底可用时直接回退本机执行、不提示，只有本机节点被停用且没有可用远程节点（或本机扫描被显式关闭）时，才在任务运行日志与 last_error 写入「暂无可用扫描节点」，满 10 轮后放慢重试（30s），接入节点或启用本机后自动执行。

**执行型瘦安装**（2026-12-28，Linux 默认）：SSH 一键部署只上传节点配置、网关证书与引导脚本 `bootstrap.sh`（0700，内含节点密钥），worker 二进制由目标机首次启动经节点网关自取 `GET /api/node/binary`（带节点密钥、校验平台 CA），版本比对走 `GET /api/node/binary/version`（纯文本，解压后内容 sha256 前 12 位）；工具与字典连上平台后经 `/api/node/tools` 自同步（字典回退内置词表）。部署成功以节点上线判定（等 3 分钟；超时保留节点与隧道并给排查指引）。`full_upload: true` 或 Windows 目标机保留完整上传。平台托管的 worker 二进制缺失时，启动自动用自身二进制 gzip 种子一份（master 与 worker 同二进制；操作者显式准备的托管包优先）——见 `api/node_deploy_thin.go`、`api/node_binary_seed.go`。

### 4.3 分层与请求流（✅）

```text
router/      组装路由与中间件链（统一挂 /api，无版本前缀）
 └ api/      *_handler.go：解析参数 → 调 service → utils.Success / Error
    └ service/  *_service.go：业务编排；后台协程一律经 service.GoSafe
       └ repo/  *_repo.go：唯一允许写 SQL、唯一允许 import pgx 的层
internal/    纯能力包（kernel、llm、pocengine、nucleiruntime→已删、safehttp、outbound、secretbox…），不 import gin / repo
scanner/     子域、端口、Web、指纹、漏洞扫描器      report/  报告生成
frontend/    React SPA，构建产物由后端从磁盘托管在 /static
```

- 启动顺序：配置 →（worker 角色到此返回）→ 数据库自检（缺表退出码 2）→ 运行期幂等 DDL → JWT 默认密钥守卫
  → 节点网关 → 执行器 → 队列 → 调度器 → 路由 → HTTP → 优雅停机（先停队列，再停执行器，最后关连接池）。
- 响应包：`{code, message, data}`；分页另带 `total / page / size`，参数 `page`、`page_size`（默认 10，上限 100）。
  业务错误走 HTTP 200 ＋ 非零 `code`；认证、参数、权限、未找到用真实状态码。
- 认证：JWT（HS256）＋ `token_version` 吊销；角色 `admin / operator / user / viewer` ＋ 权限码；
  空库经 `/api/auth/bootstrap` 建首个管理员；API Key（前缀 `zr_`）只用于 MCP 与对外接口。

### 4.4 后台任务（✅ 沿用；新增队列见规则）

| River 队列 | 用途 | 并发 / 超时 |
| --- | --- | --- |
| `scan` | 侦察任务 `scan_task` | 默认 5 / 24h，重试 3 |
| `sentinel_collect`、`sentinel_judge` | 哨兵采集与判定 | 4、8 / 30m |
| `sentinel_repro` 及 PoC 靶场验证队列 | 由 `cmd/pocsmith` 消费 | 各 1 |
| `sentinel_artifacts` | 哨兵产物生成 | 1 / 25m |
| `collection_gate` | 采集结果的 AI 影子判定 | 4 / 30m |
| `intel_ingest`、`intel_signal`、`intel_report`、`poc_audit`、`watch_match`、`notify_deliver` | 情报模块：归并、内核信号对齐（KEV / EPSS / 裸标题回填——归并一轮后排一次，按批 5000 行、时间片 2 分钟，追不平 `river.JobSnooze(0)` 续排；不内联在归并里：EPSS 首次到位是 43 万行的整表 UPDATE，一条语句必撞 statement_timeout）、按范围研判、防投毒审计、关注匹配（全量作业＝资产级全量重算 ＋ 逐用户词库级增量；单用户作业＝关注清单配置变更或手动重算触发的全量重算；增量积压时返回 `river.JobSnooze(0)` 续排）、订阅投递 | 2、1、2、2、2、4 / 10m |
| `poc_publish` | 三类对外发布到模板仓（同一队列串行：PoC 载体 `pocs/`、learned 指纹 `fingers/http/`、学得词表 `dicts/dirscan/`，`poc_publish.enabled` 默认关） | 1 / 20m |

- 并发预算 `ComputeConcurrencyBudget`：超出连接池上限时按"Gate → 情报队列 → 通用队列 → 探测"的顺序压，不动 `scan`。
- **情报模块队列**（✅）：`intel_ingest`（归并）、`intel_signal`（内核信号对齐，归并作业收尾触发 ＋ 定时器兜底）、
  `intel_report`（按触发范围研判）、`poc_audit`（L1/L2 审计）、`watch_match`（关注匹配）、`notify_deliver`（订阅投递）
  共用一个 River 客户端（`service/intel_queue.go`），
  `poc_publish`（模板仓发布，单 worker 串行，三个 worker：PoC 载体 / learned 指纹 / 学得词表路径候选——候选经字典页「路径发布」页签人工审批，驳回同时拉黑 `dict_learning.denied`；发布内容经模板同步回灌 `dictionaries`，字典名 `dirscan-learned-<分类>`）单独一个（`service/template_publisher.go`、`service/dict_publish.go`）。触发：内核同步每轮结束
  （`kernel.SyncScheduler.SetAfterRound`）、vulnmonitor 每轮落库（`WithAfterPoll`）、模板仓同步回调、启动首轮；
  作业内部需要续排时用 `river.JobSnooze(0)`（参数去重对运行中的作业也生效，再入队同参数作业会被吸收）。
  并发预算项 `Intel` / `Publish`，压减顺序 Gate → 情报队列 → 通用队列 → 探测；两个客户端都挂在优雅停机链上。
- **对话不新增队列**（✅ 2026-12-28）：AI 工具循环在 SSE 请求内运行（`POST /api/chat/conversations/:id/messages`
  与旧路径 `/api/sentinel/conversations/:id/messages` 同一服务实现），不新增 River 队列、不动并发预算；
  写操作确认在会话内同步完成（confirm 端点），无后台作业。模型按用途覆盖（对话 / 情报研判 / 流水线判定）
  与能力探测见 `service/llm_settings_service.go`。

### 4.5 数据模型

**既有表一律不动**（✅）：`projects`、`seeds`、`sites`、`site_endpoints`、`site_routes`、`raw_records`、
`asset_events`、`fingerprint_rules`、`fingerprint_hits`、`tasks`、`task_jobs`、`task_logs`、`scan_results`、
`vulnerabilities`、`vuln_reviews`、`pocs`、`vulnverify_jobs`、`vuln_intel`、`vuln_intel_analysis`、
`vuln_intel_settings`、哨兵的 `repo` / `commit` / `judgment` / `finding` / `artifact` / `run` / `run_event`、
`notify_configs`、`notifications`、`notification_reads`、`notify_cooldowns`、`users`、`roles`、`permissions`、
`api_keys`、`token_blacklist`、`operation_logs`、`app_settings`、`llm_usage`、`github_leak_*`、`github_token_pool`。

**4zrecon 内核的表随库引入**（✅，`intel/schema.sql`）：`vuln_cves`、`vuln_cpe_products`、`vuln_pocs`、
`vuln_sync_state`。它们是 NVD / KEV / GHSA / EPSS 的采集暂存，由归并任务写入统一情报实体。

**新增与扩展**（🔶 v0 草案，落地以 `docs/sql/` 为准）：

| 实体 | 表 | 说明 |
| --- | --- | --- |
| 情报实体（扩展） | `vuln_intel` ＋ 新列 | `vp_id`（`VP-YYYY-NNNNNN`，唯一）、`maturity`、`urgency`、`kev`、`kev_date_added`、`epss`、`epss_percentile`、`summary_zh`、`verify_form`、`first_seen_at`、`ai_quality_score`、`poison_risk` |
| 外部编号 | `vuln_intel_aliases` | `intel_id`、`id_type`、`id_value`（唯一）；跨源归并的依据 |
| 载体 | `vuln_intel_pocs` | 情报实体下的 PoC / 模板 / 脚本 / HTTP 报文索引；与 `pocs`（扫描模板库）、哨兵 `artifact` 靠来源字段关联，不复制内容 |
| 归档快照 | `vuln_intel_poc_snapshots` | 仓库、commit、版本、大小、时间 |
| HTTP 报文 | `vuln_intel_http_pairs` | 变量、原始请求、推演响应、匹配表达式、cURL |
| 审计结果 | `vuln_intel_poc_audits` | L1 / L2、风险级、投毒风险、质量分、命中位置（jsonb）、模型、理由 |
| AI 研判（扩展） | `vuln_intel_analysis` ＋ 新列 | 现有表只有结构没有写入方；补齐五段报告、质量分、投毒风险、用量 |
| 排查指纹 | `vuln_intel_exposure_queries` | FOFA / 鹰图语句与校验时间 |
| 内置产品库 | `watch_product_groups`、`watch_product_words` | 分类、分组、路径标签、核心标记、词条 |
| 关注清单 | `user_watch_settings`、`user_watch_groups` | `user_id`、生效模式、分组启停、自定义词 |
| 命中记录 | `watch_hits` | 词库命中与资产命中统一记录，带 `match_type` |
| 订阅规则 | `sub_rules` | 按用户 |
| 渠道（扩展） | `notify_configs` ＋ `user_id` | 空值表示系统级；个人渠道按用户隔离 |
| 投递记录 | `notify_deliveries` | 规则 × 情报 × 渠道、状态、去重键 |
| 代理型出口节点（c 代理型节点，2026-12-28） | `node_tunnels`（`migration_node_tunnels.sql`）＋ `proxy_nodes` 加 `source`（manual / tunnel）与可空 `tunnel_id` ＋ `tasks` 加可空 `egress_id` | 隧道密钥、带 wrapper 的 LINK、SOCKS 凭据走 secretbox 信封加密落 `node_tunnels`（仓储 `ensureCipher` 式闸门拒明文），接口与界面只给掩码；出口在代理池里是 `type=socks5 · host=127.0.0.1 · source=tunnel` 一行；`tasks.egress_id` 只是引用，出口 URL 不落库 |
| 对话（扩展） | `conversation` ＋ `pinned_at` | 会话置顶时间（timestamptz）；会话列表置顶优先 ＋ 分页搜索（`ListConversationPage`，索引 `conversation_user_pin_idx`） |
| 工具调用台账 | `chat_tool_calls` | 对话模块每次工具调用的参数（jsonb，12KB 截断）、结果文本、状态（running/ok/error/pending_confirm/executing/denied；executing＝确认已原子认领、执行中的瞬态，终态不可改写）、耗时、会话与用户；行 id 即对外 call_id（SSE `tool.*` 事件与 confirm 端点按行定位）；不带外键；进启动自检必需表（`repo/repo.go` requiredTables ＋ `apply_all.sh` REQUIRED_TABLES 两处同笔），缺表拒绝启动 |
| 用量归属（扩展） | `llm_usage` ＋ `user_id`、`conversation_id` | 非对话调用两列写空串（统计口径 `= ''` 即非对话）；对话按用户与会话归账，purpose='chat' 是每日 token 额度（`chat.assistant.daily_token_quota`，默认 200000）的口径 |
既有表里 24 位十六进制 `oid` 与 `bigserial` 两种主键并存，不动；**新增表一律 `bigserial`**。

### 4.6 关键口径（✅ 已定案 2026-12-23；改动先改这里，代码以此为准）

- **严重度**：`critical / high / medium / low / unknown`，界面显示 严重 / 高危 / 中危 / 低危 / 待评。
  外部源的中文分级（如 `vulnmonitor` 输出的 `低危 / 中危 / 高危 / 严重`）在入库映射层统一转换。
- **成熟度**（情报实体的属性，取其所有载体中可信度最高的证据）：

  | 级别 | 文案 | 判定 |
  | --- | --- | --- |
  | T0 | 公告 | 只有公告或情报记录，没有任何公开 PoC |
  | T1 | 线索 | 有 PoC 线索（仓库提及、未归档或未通过校验），但没有可用的已归档载体 |
  | T2 | 归档 | 至少一份载体通过结构 / 语法校验与 L1 静态审计，并已本地归档 |
  | T3 | 权威 | 载体来自权威源（官方 `verified: true` 模板、厂商公告 PoC、Exploit-DB），或通过严格校验与防误报校验 |
  | T4 | 实战验真 | 有机器复现证据（靶场 / 差分复现 / 剧本判定通过），证据可追溯 |

  晋级只由证据驱动：T4 只能由验证流水线写入；人工只能降级并记录理由，不能手动升到 T4。
- **代码等级**：质量分 0–100 → `S ≥ 90`、`A 80–89`、`B 70–79`、`C < 70`（按原型的 95/S、92/S、88/A 推断）。
- **投毒风险**：取该漏洞全部载体审计结果的最大值；≥40% 显示"疑似投毒"（≥70% 用红色），计入总览"投毒预警 & 噪音拦截"的计数。
- **紧迫度指数**：0–100，`round(min(100, 30×KEV + 25×EPSS百分位 + 20×(CVSS/10) + 成熟度加分[T4=25/T3=15/T2=8/T1=3/T0=0] + 10×命中我方资产))`；情报列表默认以 CVE 编号为准（2026-12-25 修订：编号新→旧、同年内序号大在前——紧迫度偏爱 KEV+T3 的多年老漏洞，作默认会让 2010-2017 老 KEV 霸屏）；紧迫度降序为次选排序，高危待捕队列仍按紧迫度。**写入纪律**（2026-12-25）：公式只在 `repo.urgencyExpr` 一处拼装；同一条 UPDATE 里改了 KEV / EPSS / 成熟度的语句必须把**更新后的值**代入（SET 列表里读 `v.列` 拿到的是本语句更新前的旧值，信号同步曾因此让 38 万实体的紧迫度缺 EPSS 项），命中增删后对涉及的实体调 `RecomputeUrgency`（分批，不动 updated_at）；存量纠正用 `docs/sql/backfill_intel_urgency.sql`（幂等，逐批提交）。**自愈兜底**（2026-12-28）：`intel_signal` 每轮信号追平后跑 `IntelMatchRepo.RepairUrgency`——按公式全表比对、分批 5000（一条语句选批＋修回，`SKIP LOCKED` 不与应用抢锁）、1 分钟时间片，没修完 `JobSnooze(0)` 续排。归并批尾的批量重算没有兜底，批中断（停实例、重算超时）即漂移且没有别的写入点会再碰这些实体（urgency 不参与任何水线），开发库曾因此漂了 5917 行。
- **高危待捕**：严重或高危且成熟度 < T2 的情报实体，后台持续为其检索新载体。
  检索动作在 `internal/kernel/hunt.go`（`HuntPoCs`：按 CVE 名单查 GitHub → 写内核 `vuln_pocs`，限速与收工条件对齐内核 `syncPoCs`），
  编排在 `service/intel_hunt.go`（`IntelPocService.Hunt`：按 `vuln_intel.hunted_at` 轮转，每 5 分钟 20 个实体、同一实体 7 天不重查；
  查完跑载体管道把线索落索引、实体到 T1；顺带把内核每轮聚合写的未入索引线索补进载体）。
  总闸 `intel.kernel.poc_enabled`（设置键或 `ZRE_INTEL_POC=1`，默认关——关着时不检索，成熟度只会出现 T0 与模板仓 T3）。
- **载体类型**：`nuclei_yaml`、`script`（python / ruby / powershell / go / shell…）、`http_pair`、`advisory`；
  用途 `attack`（攻击）/ `verify`（验证）。
- **验证形态**：`remote_http`（远程 HTTP / 网络验证）、`remote_net`（非 HTTP 网络协议）、`local`（本地触发）、
  `logic`（逻辑缺陷，无需流量验证）、`unknown`；界面显示中文。

## 5. 目录结构

```text
.                        # Go module 根（没有 backend/ 子目录）
├── AGENTS.md  NOTICE  Dockerfile  docker-compose.yml  .github/workflows/
├── main.go               # 启动与装配
├── config/  router/  middleware/  api/  service/  repo/  models/  internal/  scanner/  report/  cmd/
├── docs/
│   ├── backend/guide/    # 既有文档（部分已过期，见 §7.3）
│   ├── sql/              # 幂等 SQL：schema_*.sql / migration_*.sql / apply_all.sh
│   ├── prototypes/       # 情报模块原型图 P01–P08（🔶 建议从仓库根目录迁入）
│   └── UI-DESIGN.md
└── frontend/src/{api,components,hooks,layouts,lib,pages,store}
```

**代码放哪**（✅）：

- 情报：`service/intel_*.go`、`api/intel_v2_handler.go`（统一实体 `/api/intel`）与既有 `api/intel_handler.go`
  （`/api/vuln-intel`）、`repo/intel_*_repo.go`，不另起一套。路由契约与偏离登记在 `docs/contracts/intel-module.md`。
- 4zrecon 的调用集中在适配包 `internal/kernel/`（数据库接线、intel 同步调度、模板同步管理器、指纹导入），
  业务编排仍在 `service/`。存量例外（搬自内核包，待收进 kernel）：`service/intel_poc_service.go` 与
  `service/intel_adopt.go` 直接用 `ghintel` / `ghintel/quarantine`，`service/template_publisher.go` 直接用
  `intel.GitSafe*` 与 `template.Validate`；新代码不要再直接 import 4zrecon。
- 内核 v0.2.0 采用登记（2026-12-28，节点泳道「采用内核 v0.2.0」）：内核把宿主侧可离线测试的逻辑下沉为
  导出 API（`intel.HuntPoCs/HuntPoCsWith`、`intel.SchemaSQL`、`intel.BootstrapNVDCursor`、
  `intel.DeriveHTTPPairs`、`intel.Publisher/PublishTarget/RedactAuth`、`finger.RuleToDSL`、
  `ghintel.ScanLines/PoisonRiskScore/ParseRepoURL`、`source.CleanArchiveName`），宿主已删除与之重复的实现：
  `internal/kernel/hunt.go` 只剩 `PgxPool→intel.Store` 接线壳（`HuntResult` 为内核类型别名，检索场景测试随
  实现移入内核 `intel/hunt_test.go`）；`internal/kernel/sync.go` 的 NVD 游标引导改调
  `intel.BootstrapNVDCursor`；`EnsureSchema` 直接执行 `intel.SchemaSQL()`（`intel_schema.sql` 副本与漂移比对
  测试删除）；regexps→DSL 翻译改调 `finger.RuleToDSL`（正则/字面量分流改按内核 matcher 的 hasRegexMeta）；
  新增 `internal/kernel/adopt.go` 承接推演 / 条目名 / URL 解析的一行转发壳，service 层经它调用、不新增对
  4zrecon 的直接 import。`service/intel_poc_service.go` 删除模板推演段、tar 条目名过滤、GitHub URL 解析与
  L1 补充规则 / 投毒打分（改调 `ghintel.ScanLines` / `ghintel.PoisonRiskScore`）；`l1QualityScore`/
  `qualityGrade`（§4.6 已定案口径）与 `kernelLeadMalicious`（宿主 triage 特征表）按口径留在宿主。
  `service/template_publisher.go` 的 PoC 发布 git 流程改调 `intel.Publisher`（提交身份仍为 4zreark）；
  指纹发布的「读克隆现状→追加规则」编辑流内核 Publisher 尚不覆盖，git 外壳（ensureClone/syncBranch/gitOut
  一组）仍留本文件供 `service/fingerprint_publish.go` 使用。
- 关注与订阅：`service/watch_*.go`、`service/sub_*.go`、`api/watch_handler.go`；投递并入 `service/notify/delivery.go`。
- 代理型出口节点（c 代理型节点，2026-12-28）：引擎编排在 `api/node_egress_tunnel.go`（与回连型
  `api/node_tunnel.go` 共用 pier 的 rem 引擎、注册表与等待节奏；接入经 `POST /api/nodes/deploy` 的
  `kind=proxy` 分流），数据面在 `service/node_tunnel_service.go`（加解密、掩码、状态落库、隧道探活）与
  `repo/node_tunnel_repo.go`；代理池里隧道行的处理（探活、编辑限制、删除拒绝）在
  `service/proxy_pool_service.go`；任务出口的内存态通道在 `internal/scanegress`，执行器接线在
  `service/task_egress.go`，派发在 `api/node_hub.go`；前端在 `pages/nodes/components/`
  （`ProxyDeployFields`、`EgressNodesSection`）与节点页的类型切换。依赖基线（AGENTS §9
  登记，2026-12-28）：4zrouter@v1.0.0 的 require 清单会把 gin 经 MVS 顶到 v1.12.0，
  还直接 require validator v10.30.1 与 sse v1.1.0（validator 在请求绑定上是行为面变更）；
  本仓只 import 4zrouter 的 pier/（不用 gin），go.mod 以三条 replace 把 gin v1.9.1 ＋
  validator v10.14.0 ＋ sse v0.1.0 钉回并入前的审计基线，未被任何包 import 的
  mongo-driver/v2 与 goccy/go-yaml 两个间接依赖随 tidy 出清。
- 情报模块开关管理面与高危待捕检索：`service/intel_module_settings.go`（全部 §C.12 键的定义表、
  校验与操作日志审计；`PUT /api/vuln-intel/settings` 的 `module` 对象）、`service/intel_hunt.go`（检索轮转）、
  `internal/kernel/hunt.go`（GitHub 检索适配）、`api/intel_v2_handler.go` 同文件复用；前端 `pages/intel/components/IntelSettingsModal.tsx`（仅管理员）。
- 防投毒审计：L1 规则在 `service/intel_poc_service.go`，L2 编排在 `service/poc_audit_service.go`，
  容器执行与网络在 `service/poc_audit_container.go`，宿主模型代理在 `service/poc_audit_llm_proxy.go`；
  容器内 runner 为 `internal/pocengine/audit_runner.go`（busybox 子命令 `poc-audit-runner`，main 与 pocsmith 均已注册）。
- 指纹反哺发布与发布配置：发布配置（独立令牌/仓址）`service/publish_config.go`、
  发布编排 `service/fingerprint_publish.go`、接口 `api/publish_config_handler.go`
  （`/api/publish/config*`、`/api/governance/fingerprint-publish*`）、DSL→regexps 翻译器
  `internal/recon/fingerprint/publish.go`、fingers YAML 视图与整树校验 `internal/kernel/fingerspublish.go`、
  发布日志表 `fingerprint_publish_log` 与 `poc_publish_log`（迁移 `migration_poc_publish_log.sql`）；前端集中在模板工坊（2026-12-30，`pages/workshop/` 四页签，共用 `components/publish/PublishConfigForm.tsx`——候选待审、发布动作与三份日志的唯一管理面，旧入口已移除、上下文里的发布按钮保留，UI-DESIGN §6.28）。词表发布含路径与子域两种 kind（✅ 2026-12-30 子域闭环：`ExtractSubdomainLabel` 首标签计频晋升不变，新增 `dict_learning_roots` 记录标签×根域观测，候选评分＝任务数×独立根域数×分类（env/api/admin/app/ops/data/misc），发布 `dicts/subdomain/<分类>.txt`，回灌 `subdomain-learned-<分类>`（type=subdomain，子域任务字典下拉直接可选）；`dict_path_candidates` 加 `kind` 列复用一张候选表（唯一键 (kind,value)），迁移 `migration_dict_subdomain_publish.sql`）。同日追加（用户拍板「定期拉仓自动落地可见」与「发布建议算法」）：
  ① 官方 nuclei 镜像导入——`tree/nuclei`（14000+ 模板）此前无人消费，`ScanNucleiMirror` 只导
  critical/high 带 CVE（source='mirror'，首启 onChange 实测导入 2844 个），随 `IndexPocLibrary`
  进情报载体（与 directory 同为 T3 权威来源）；② 同步可见性——模板工坊「模板仓」页签
  （`/workshop/repo` 五页签之一，`api/template_sync_handler.go`；kernel 投影 `SyncStatusView`
  不泄 4zrecon/source 类型，main 闭包适配 `service.TemplateSyncControl`）：状态卡
  （commit/同步时间/phase/连续失败）＋四类落地计数＋手动强制同步（异步趟，写审计）＋间隔热调
  （设置键 `template_sync`，`kernel.TemplateSyncCfgDynamic` 每拍重求值，改后下一拍生效）；
  ③ dicts 回灌挂 commit 变化（此前每日一次，onChange 链调 `DictSyncService.Sync`）；
  ④ 发布建议算法——`DictPublishAdvice` 三档（publish≥70 分 / discard=硬排或<35 / review 中间），
  评分＝通用性45＋可信度20＋语义价值25＋增量价值10；硬排（直接放弃）：单站点/单根域、纯数字、
  ≥32 位无分隔串、子域已在内置 subdomains 词表；理由串可解释存 `advice`/`advice_reason`
  （迁移 `migration_dict_publish_advice.sql`，生成候选时刷新）；「按建议处理」一键
  （`POST /dict-learning/publish/apply-advice`，dictionary:write＋审计）：批准全部发布档 pending＋
  驳回全部放弃档 pending（复用拉黑闭环），待酌档留人工。
- 指纹候选与 fingers 快照热更新：候选服务 `service/fingerprint_candidate_service.go`、
  候选仓储 `repo/fingerprint_candidate_repo.go`、接口 `api/fingerprint_candidate_handler.go`
  （挂 `/api/governance/fingerprint-candidates*`），前端在模板工坊「指纹反哺」页签候选段；
  fingers 快照仓同步适配在 `internal/kernel/fingerssync.go`（main.go 装配，
  `ZRE_FINGERS_REPO` / `ZRE_FINGERS_REF` / `ZRE_FINGERS_DIR` 可覆盖）。
- 前端：导航「模块→工作区→页签」三层模型唯一事实源 `components/layout/nav.ts`（2026-12-30 起侧栏 7 模块，第 6 项「模板工坊」，`pages/workshop/` 四页签），页内页签条
  `components/layout/WorkspaceTabs.tsx`，路由角色护栏 `components/common/RoleRoute.tsx`；情报页面在
  `pages/intel/`（`/` 态势、`/intel` 列表与详情），关注与订阅在 `pages/watch/`，个人设置在 `pages/account/`，
  全局通知管理页签在 `components/notify/`（挂系统设置）。
- 节点部署与隧道：Linux 一键部署的上传/起进程/健康检查走 `pier/deploy`，rem 隧道走
  `pier/tunnel` 的 rem 引擎（注册表存 `tunnel.Engine`，gost 中继引擎留位），宿主编排仍在
  `api/node_deploy_handler.go` 与 `api/node_tunnel.go`（代理型出口在 `api/node_egress_tunnel.go`）；
  隧道记录落 `<数据目录>/tunnels/`（0600，`datadir.DataRoot()`），不再放会被清理的 tmp。
  SSH 主机指纹信任只有一套台账 `<数据目录>/ssh_known_hosts.json`（`internal/creds` 单写、
  pier 只读核对，格式与 pier 的 HostKeys 一致）。目标机只支持 Linux（pier 的限制），
  Windows 保持 SFTP ＋ PowerShell 原路径；只开放 keyboard-interactive 的 sshd 走 pier 之前的
  回退路径，能力不回退。瘦安装的引导脚本生成、等待上线与二进制托管种子在
  `api/node_deploy_thin.go` 与 `api/node_binary_seed.go`（见 §4.2）。节点路由契约与偏离登记在
  `docs/contracts/nodes-module.md`；部署 / 隧道 / 出口的运行手册在
  `docs/backend/guide/nodes.md`。
- 采集目标页与详情页采集目标合并（2026-12-29）：详情页「采集目标」页签直接内嵌 `pages/collection/components/TargetsPanel.tsx`（带 `project_id` 过滤），不再各写一份实现；`TargetsTab.tsx` 只保留 计划与批次 / 企业采集 / GitHub 监控 三个子分段，原种子表与 `DiscoveryCandidatesPanel` 移除，种子「重建计划」已平移到合并表种子行（`TargetsPanel` 也支持固定资产组内嵌）。`- 采集目标页（✅ 2026-12-28）：`pages/collection/`（`CollectionPage.tsx` 页面壳 ＋ `tabs.ts` 页签清单与角色档 ＋
  `projectFilter.ts` 资产组筛选读写 ＋ `components/TargetsPanel.tsx` 合并表 ＋ `components/EnterprisePanel.tsx`
  企业页签（含采集进度行）＋ 原 `pages/enterprise/components/` 的弹窗、股权树、备案查询与原
  `pages/digital-assets/`、`pages/local-documents/` 两页整体平移；原 `pages/seeds/`、`pages/enterprise/` 页面
  文件已删）；接口封装 `api/collection.ts`；最近访问资产组 `store/collection.ts`（zustand persist）；种子写操作
  `hooks/useSeedWrite.ts`（`useSeedDelete` / `useSeedSetEnabled` / `useSeedCollect`，入参 id 数组——`SeedsPage.tsx`
  记过的教训：同一件事两个写入口，校验、提示和权限判断必然分叉，所以合并表的写操作只此一份）。资产组详情
  「采集目标」页签是另一份实现（收集 `pages/projects/detail/useCollectSeeds.ts`、删除为页内单条 mutation，
  接口相同）——两条泳道并行各写一份，合并时原样保留，🔶 是否并为一份待终审定。后端只读聚合
  `repo/collection_targets_repo.go`（`CollectionRepo.ListTargets`，行带种子的 `capability`
  与企业候选的 `evidence`）＋ `api/collection_handler.go`、种子启停 `SeedRepo.SetSeedEnabled` ＋
  `api/governance_handler.go`（`UpdateSeed`）。
- GitHub 凭据：统一解析器 `service/github_token.go`（按用途 `repo_access` / `search` / `git_auth` 三档写死顺序；
  `RepoTokenDisplay` 供 `/api/github/repo-token` 展示）；仓库访问令牌与检索池管理接口 `api/github_token_handler.go`
  （`/api/github/*`）；检索池存储 `internal/githubtokens`；存量凭据迁移 `service/github_token_migrate.go`。
- 资产组详情页（✅ 2026-12-28 重排）：页面壳 `pages/projects/ProjectDetailPage.tsx` 只管 URL（`?tab=` / `?sub=`）、
  查询与弹窗，页签组件与页面私有件在 `pages/projects/detail/`（`DetailHeader` / `CollectionProgressBar` /
  `AssetsTab` / `DomainsTab` / `EndpointsTab` / `PortsTab` / `VulnsTab` / `TargetsTab` / `EventsTab` / `CruiseDialog` /
  `AssessmentDialog` / `useCollectSeeds.ts`）；巡航编辑器与运行日志是公共组件 `components/cruise/CruiseEditDialog.tsx`
  与 `CruiseLogsDialog.tsx`（`/planning` 与资产组详情共用一份，新建走 `mode="create"`）。聚合接口
  `GET /api/projects/:id/collection-overview`、端口聚合 `GET /api/projects/:id/ports`：处理器
  `api/collection_overview_handler.go`、编排 `service/collection_overview_service.go`（仓储经
  `CollectionOverviewStore` 接口注入，单测用假实现不连库）、SQL 只在 `repo/collection_overview_repo.go`；
  路由契约 `docs/contracts/project-detail.md`。
- 情报载体 → 模板工坊分级处置（✅ 2026-12-30）：转换服务 `service/intel_template_convert.go`
  （`RunIntelConvertRound` 分级处置：高危好利用转 neutron 模板 T3+/T4 自动入 pocs、
  T2 待审；其余归档模板仓 archive/；script 走 AI（LLM 流水线判定用途）生成草稿，
  产物带 ai-generated 标识不自称 verified）、台账 `repo/intel_convert_repo.go`
  （migration_intel_template_converts.sql，进必需表清单）、队列 `intel_convert`
  （intel_queue 第 7 worker，归并收尾联动）、归档发布作业 `intel_archive_publish`
  （poc_publish 队列第四种）、API `api/workshop_convert_handler.go`
  （`/api/workshop/intel-convert/*`，契约 intel-module §C.14）、前端
  `pages/workshop/IntelConvertPage.tsx`（工坊「情报转换」页签）。
- 指纹候选与 fingers 快照热更新（2026-12-28，信息收集模块重设计 D 环节；契约
  [docs/contracts/collection-mcp.md](docs/contracts/collection-mcp.md)）：工具定义
  `service/mcp_tools_collection.go`（`list_collection_targets` / `collect_seeds` /
  `set_seed_enabled` / `list_cruises` / `upsert_cruise`，挂 `toolRegistry`——治理域之后的第 4 组，
  注册表共 11 组 119 工具，此分支前为 10 组 112）；
  服务接缝 `service/governance_collection_service.go`（治理域采集目标合并表与种子启停）、
  `service/cruise_query_service.go`（`CruiseService.ListCruisesByProject`）；底层
  `repo/collection_targets_repo.go`（三表 UNION 合并视图）与 `SeedRepo.SetSeedEnabled`
  沿用预登记实现。scope 决策：巡航并入治理域（`governance:read/write`，不新增 cruise
  scope，目录文案已回写 `mcp_scopes.go`）；合并表用 AnyScopes（注册表第 4 个——此前
  `list_projects` / `get_project` / `list_asset_groups` 三个工具的 AnyScopes 是
  assets/projects 双权限回落），且按调用方可读源逐段过滤；
  `vuln_scan`/`bruteforce`/`full` 巡航另需 `scans:run`（新建按请求值、更新/启用按更新后终值判定）。
  `list_seeds` 标废弃指向 `list_collection_targets`，旧工具不删。
- 任务运行节奏（2026-12-29，动态限速第一批）：`GET/PUT /api/tasks/:id/throttle`（读 `task:read`、
  写 `task:write`）与 MCP `get_task_throttle` / `set_task_throttle` 共用 `service/task_throttle.go`；
  管理面覆盖落 app_settings `task.throttle.<id>`，同一份非敏感快照写 `tasks.config.throttle`，
  executor 每 2 秒读取，本机与远程 worker 都在后续目标 / 新工具上生效，不强杀在途进程。
  `service/pipeline/throttle.go` 是热更新信号量与节奏唯一事实源；`service/resource_budget.go`
  限制单进程全部 gogo / katana / spray / httpx 的进程与线程总量（`ZRE_SCAN_TOOL_PROCESSES` /
  `ZRE_SCAN_TOOL_THREADS` 可覆盖），单任务另有工具进程闸。第二层 `service/autothrottle.go`
  默认开启（`ZRE_AUTOTHROTTLE=0` 关闭）：load1/GOMAXPROCS ≥0.85 连续 3 次降档、≥1.5 连续
  2 次紧急降档、≤0.55 连续 6 次恢复，倍率 100/75/50/35/25，变化后 15 秒观察期；executor
  Start/Stop 纳入启停链，任务注册/注销与 RuntimeThrottle 人工基值分离，自动倍率不被轮询覆盖。
  内存压力并入同一负载因子：MemAvailable 压力 ≥85% 降档、≥95% 紧急降档；无头浏览器仅 100%
  档启动且全进程串行（普通域 100 页、无头域 30 页），降档时 SPA 退普通爬取。
  UI 在任务设置弹窗显示人工基值、全局预算、自动倍率与内存压力（UI-DESIGN §6.9）。
- 子域自动入种子（2026-12-29）：`service/auto_seed.go` 在 `AssetService.ImportRecords` 的扫描链成功后
  幂等创建 `capability.source=discovered` 的 domain 种子，只收项目现有 domain 种子的同根子域，
  新根域仍走人工候选；泛解析否决、本机/远程资产链共用。开关 `GET/PUT /api/projects/:id/auto-seed`
  （`project:read/write`）存 app_settings `project.auto_seed.<id>`，缺键默认开，详情采集目标页可配置。
  一键侦察域名默认只扫输入域名，`expand_company=true` 才反查并扩企业；brute 根域泛解析 0 候选跳过，
  QPS 按任务速率推导，子域与端口共用主机并发闸；crt.sh 由 `ActiveScanner.runSubfinder` 默认接入。
## 6. 约定（✅ 沿用基座）

### 6.1 后端

- 文件命名：`api/*_handler.go`、`service/*_service.go`、`repo/*_repo.go`、`middleware/<feature>.go`、`internal/<capability>/`。
- 接收者与构造：`func (h *XxxHandler)`、`func (s *XxxService)`、`func (r *xxxRepo)`、`NewXxx()`。仓储对外是接口，内部结构体不导出。
- 错误：仓储返回 `repo.ErrNotFound` / `repo.ErrDuplicate`；服务层用 `fmt.Errorf("…: %w", err)` 包装并翻成中文；处理器映射到 `utils.ErrCode*`。
- 上下文：仓储首参 `ctx`；处理器传 `c.Request.Context()`；后台任务用带超时的 `context.Background()`。
- 日志：标准库 `log`，不引第三方日志库（`internal/lz` 是 4zreco 迁移包依赖的最小 zap 兼容垫片，落到标准库）。用户可见的错误信息一律中文。
- 后台协程一律 `service.GoSafe(name, fn)`，不裸写 `go func()`（notify / queue 等不能反向 import service 的包，本地实现同语义的 recover 包装）。
- 配置：`config/config.yaml` ＋ `ZRE_*` 环境变量覆盖（环境变量优先）；密钥只走环境变量。

### 6.2 前端（工程约定沿用基座；视觉按 UI-DESIGN）

- 目录：`pages/<feature>/XxxPage.tsx`，页面私有组件放同目录 `components/`；`api/<feature>.ts` 导出 `xxxApi` 对象与 TS 类型。
- 服务端状态只走 TanStack Query；queryKey 用数组 `['feature', ...filters, page]`；变更后按前缀失效；列表查询带 `placeholderData: keepPreviousData`。
- 客户端状态只用 zustand；不引入第二套状态库。
- 样式只用 Tailwind 令牌类与 UI-DESIGN §2 的令牌，页面里不写任意色值。
- 加载、错误、空三种状态每个列表都要显式处理；错误给重试入口；统计数据失败不能显示成 0。
- 数据里的 `href` 一律过 `safeExternalURL`；危险操作走 `useConfirm`；提示走统一 toast。
- 外链、下载、复制都是显式点击；页面不做自动跳转。
- 图标只用 lucide-react；文案简体中文；不做 i18n。

### 6.3 SQL 与迁移

- 只用 PostgreSQL；无 ORM；参数化 SQL（`$1…$n`）；列名走白名单，绝不拼接用户输入。
- 迁移是幂等 SQL 文件，放 `docs/sql/`，按内容命名（`schema_*.sql` / `migration_*.sql` / `backfill_*.sql`，
  不用数字前缀），由 `apply_all.sh` 统一执行；新表要加进启动自检的必需表列表。
- 表名、列名 snake_case；时间一律 `timestamptz`；复杂结构用 `jsonb`；检索用 `pg_trgm` ＋ `ILIKE`；
  业务键建唯一索引，写入用 `ON CONFLICT` 保持幂等。
- 基座没有软删除；新增的用户数据表（规则、渠道）建议带 `deleted_at`（🔶）。

### 6.4 测试

- 标准库 `testing`，不引 testify；外部服务用 `httptest` 假服务；文件类用 `t.TempDir()`。
- 不写靠 `sleep` 等定时器的测试，用可注入的 `Sleep` / `Now` 接缝与 `Wait`。
- 需要数据库的集成测试放 `test/`，未设置 `ZRE_PG_PASSWORD` 时自动跳过。
- 每个对外行为配测试。跨用户隔离、SSRF 拦截、凭据脱敏、AI 证据校验四类必须有专门用例。
- 路由快照基线测试（`ZRE_ROUTE_SNAPSHOT`）照用；改路由必跑。

### 6.5 注释、文案与语言

- 文档注释与关键设计注释用中文，写清"为什么"（基座的现有风格）；用户可见字符串中文；代码、标识符、英文漏洞标题保持原文。
- 文档只写当前实现；删掉的能力不留描述。

## 7. 整体移植与源码审阅结论

### 7.1 整体移植要做的机械替换

| 项 | 规模 | 做法 |
| --- | --- | --- |
| module 路径 `github.com/c1ayooo/4zreark` | 1066 处、492 个 Go 文件 | 全量替换后 `gofmt -l .` 必须为空 |
| 环境变量前缀 `ZRE_` | 约 130 个变量名；高频：`ZRE_PG_PASSWORD`(70)、`ZRE_SECRET_KEY`(38)、`ZRE_JWT_SECRET`(16)、`ZRE_CHROME`(11) | Go、TS、YAML、Shell、文档、Dockerfile 一起替换 |
| 品牌字符串 | `frontend/index.html` 标题与描述、页脚 `4zreark · c1ayoo`、`WWW-Authenticate: Bearer realm="4zreark-mcp"`、UA `4zreark-collect/1.0`、镜像 `ghcr.io/c1ayooo/4zreark`、API Key 前缀 `zr_` | **产品名不变，全部保留** |

已定（2026-12-23）：module 路径保留 `github.com/c1ayooo/4zreark`、环境变量前缀保留 `ZRE_`，**不做**机械替换；开发仓位于工作区 `4zreark/` 子目录。
验收：`go build` / `go vet` / `go test ./... -count=1` 全绿；路由快照零差异；`tsc --noEmit`、`npm run lint`、`npm run build` 通过。

### 7.2 移植时不要顺手改的

- 基座的已知缺陷（巨型函数、`repo` / `api` 测试覆盖不足、被吞掉的错误）。
- 两套主键并存、`models/` 里遗留的 `bson` tag、`setupRouter` 的结构。
- 配置键名、表名、路由路径、环境变量语义。

### 7.3 源码审阅结论（动手前自行复核）

1. **三套情报表不互通。** 基座的 `vuln_intel`、4zrecon 的 `vuln_cves` / `vuln_cpe_products`、扫描用的 `vulnerabilities` 各自独立。统一情报实体落在扩展后的 `vuln_intel`，其余只当采集器或关联表（§4.5）。
2. **KEV 两边都采。** 4zrecon 把它写成 CVE 行上的 `kev` 标记，基座把 KEV 当一个情报源写行。统一成情报实体上的标记。
3. **中文严重度。** `vulnmonitor` 输出 `低危 / 中危 / 高危 / 严重`，入库前必须映射（§4.6）。
4. **两个容易误读的文件。** `service/auto_verify_service.go` 是站点存活探测，`service/replay_service.go` 是历史结果回灌，都不是 PoC 验证或 HTTP 重放。
5. **`pocs.origin` 约束与代码不一致。** CHECK 只允许 `manual / intel / import`，但 `service/sentinel_finding.go` 写入 `sentinel`。
6. **AI 研判默认关。** `vuln_intel_analysis` 的写入在 `service/intel_report_service.go`，受 `intel.analysis.enabled`（默认 false）与触发范围 `intel.analysis.scope`（默认 manual）控制；开关不开时手动触发会返回明确的中文错误。
7. **钉钉与飞书加签算法不同。** 钉钉：key 是密钥，消息是 `timestamp\n密钥`；飞书：key 是 `timestamp\n密钥`，消息体为空。两家官方算法本就如此，不要"统一"。
8. **通知不是订阅。** 基座的通知是全球广播 ＋ 每用户已读状态；订阅规则、个人渠道、投递去重是另一套（`service/sub_service.go`、`service/notify/delivery.go`），不要混进全局通知。
9. **基座的 `/notify` 与 `/vuln-intel` 目前只对管理员和操作员开放。** 关注清单、订阅规则、个人渠道属于个人数据，权限要拆：个人 Tab 对所有角色开放（🔶）。
10. **部分文档已过期。** `getting-started.md`、`development.md`、`configuration.md`、`scanners.md`、`introduction.md` 还在讲 MongoDB / Redis 时代；以 `README.md`、`architecture.md`、`queue.md`、`database.md` 为准。
11. **前端缺两个库。** 基座前端没有代码高亮和 Markdown 渲染依赖；情报详情的代码查看器与报告渲染需要新增（UI-DESIGN §11）。
12. **GitHub token 分两域、按用途解析。** 仓库访问令牌（模板仓/指纹仓同步、内核同步、高危待捕、工具自更新）：`ZRE_GITHUB_TOKEN` → `~/.config/4zrecon/github.env` 的 `GH_TOKEN` → `app_settings github.repo_token`；检索配额（泄露监控、dork 检索、PoC 富化与载体下载、仓库种子展开）：`GITHUB_TOKEN` → 检索池按剩余配额 → 仓库访问令牌兜底；哨兵 git 认证：检索池轮转 → 仓库访问令牌 → 匿名。泄露监控不走 `internal/githubleak` 的内嵌池轮换（`SetTokenPool` 注入已删），每轮 syncOnce 经解析器取号，轮换粒度 2 分钟；检索池与仓库令牌全空时监控停摆（`Enabled=false`）而非匿名轮询。取号只经 `service/github_token.go`（两条有意独立的例外：发布令牌链 库内→`ZRE_PUBLISH_TOKEN`→`kernel.GithubToken()` 不经解析器；平台自更新的 release 查询 `ghGet` 匿名无 token）；`internal` 包不得 import `service`，内核与 toolruntime 的取号由 `main.go` 注入。日志只打来源枚举，不打值。

## 8. 命令

```sh
# 后端
gofmt -l .                               # 必须为空
go build ./... && go vet ./...
go build -trimpath -ldflags="-s -w" -o 4zreark .

# 带库测试（需要数据库的用例未设置 ZRE_PG_PASSWORD 时自动跳过，所以完整门禁必须带库跑）
bash scripts/ci_db.sh test               # 起库 → 建表 → go test ./... -count=1
bash scripts/ci_db.sh test ./repo/...    # 参数透给 go test
bash scripts/ci_db.sh up && bash scripts/ci_db.sh apply && eval "$(bash scripts/ci_db.sh env)"
                                         # 只要一个库自己跑：127.0.0.1:25433，连接变量一并导出
bash scripts/ci_db.sh psql -c '\dt zre.*'              # 进容器查库
bash scripts/ci_db.sh down                            # 收尾删容器
# 镜像是部署镜像（取自 docker-compose.yml，现 postgres:16-alpine）：musl 下 en_US.utf8 按码点排、
# 大小写敏感，Debian 系镜像排法不同，门禁必须跑在部署真正用的镜像上。镜像拉不下来直接失败、不回退；
# 25433 被占（含 docker compose 起的 postgres）也直接失败。
# env 同时导出 TEST_POSTGRES_DSN：githubleak 的 store 用例只认它，不设就静默跳过。

# 路由快照（改路由必跑）
# CONFIG_PATH 必须写 ../：go test 的工作目录是包目录 router/，写 config/config.yaml 读不到文件直接 FAIL（本地实测复现）
CONFIG_PATH=../config/config.yaml ZRE_ROUTE_SNAPSHOT=/tmp/routes.tsv go test ./router -run TestRouteSnapshot -v

# 前端
cd frontend
npm ci
npx tsc --noEmit
npm run lint
npm run build

# 本地起全栈
docker compose up -d postgres            # 再执行下面这行建表
PGURL='postgres://zre:pass@127.0.0.1:25433/zreark?sslmode=disable' bash docs/sql/apply_all.sh
docker compose up -d --build app
```

## 9. 交付纪律

- 每个改动自测四件事：`gofmt -l .` 为空；`go build` / `go vet` / `go test` 全绿；`tsc --noEmit` 与 `npm run lint`
  零错误；动了路由就跑路由快照。
- 动了 UI，先改 `docs/UI-DESIGN.md` 的对应条目；动了 §4.6 的口径，先改本文。
- 新增 River 队列或调度器，必须纳入并发预算与优雅停机链。
- 新增外部依赖要在说明里写理由；新增出站域名要进出站白名单并补 SSRF 测试。
- 没有判定标准的"待办"不写进代码注释，写成 issue。
- 不提交密钥、`data/`、含授权目标信息的本地文档。

## 10. 已定决策（2026-12-23，用户授权按最优设计定案）

1. **基座与路径**：整体移植自 `c1ayooo/4zreark`；开发仓在工作区 `4zreark/` 子目录；module 路径
   `github.com/c1ayooo/4zreark` 与 `ZRE_` 环境变量前缀不变。
2. **口径**：§4.6 全部定案（T0–T4 晋级、S ≥90 / A 80–89 / B 70–79 / C <70、投毒风险阈值 40%、
   紧迫度公式、高危待捕＝critical/high 且 T<T2）。
3. **数据模型**：§4.5 定案——统一实体落 `vuln_intel` 扩展列；`notify_configs` 加 `user_id`（空＝系统级）；
   新表一律 `bigserial`。
4. **权限**：`/intel`、`/watch` 个人页面登录即可用（所有角色）；管理动作沿用现有权限码。
5. **前端依赖**：v1 不新增运行时依赖——代码高亮由 CodeViewer 自绘（UI-DESIGN §2.5 主题），
   AI 报告 Markdown 走 `MarkdownLite` 模式（禁原始 HTML）；不够用再评估 shiki / react-markdown。
6. **许可**：AGPL-3.0；NOTICE 注明 4zrecon（AGPL-3.0）与 c1ayooo/4zreark 的移植来源。
7. **导航**：侧栏常驻 7 项（总览 / 对话 / 信息收集 / 代码审计 / 威胁情报 / 模板工坊 / 系统，单层不折叠）＋ 页头 Tab
   ＝ 当前模块内的工作区（≥2 个才显示）＋ 页内页签 ＝ 工作区成员页面（2026-12-25 三模块定案；
   2026-12-28 增「对话」（紧跟总览排第 2 项），代码审计「AI 对话」工作区改「技能库」；
   2026-12-30 增「模板工坊」（第 6 项，威胁情报后：三个对外发布＋指纹候选待审＋词表候选审批＋发布配置，
   上下文里的发布按钮保留）；UI-DESIGN §3、§6.28；
   导航模型唯一事实源 `frontend/src/components/layout/nav.ts`）。
8. **原型未覆盖页面**：推送渠道、通知中心、登录/设置按 UI-DESIGN §6.4.3 / §6.5 建议实现；
   全局搜索 v1 做跳转占位（回车跳 `/intel?q=`）。
9. **产品形态基准**（2026-12-27）：钉 **ARL-Next v1.6.1**，季度按上游 CHANGELOG 重基线（只对齐新能力，
   不追溯已拒绝项）；唯一事实源 [docs/contracts/arl-baseline.md](docs/contracts/arl-baseline.md)。
10. **界面术语与导航**（2026-12-27）：按契约执行——项目改称「资产组」、新增集团层 `project_groups`；
    导航成员与界面术语按契约 §3/§4 分阶段落地（UI-DESIGN §3/§4/§8 同步标注）。
11. **重构范围按「三刀」**（2026-12-27）：`service/task_executor.go` 按阶段拆文件、调度收
    `service/schedule` 门面、`main.go` 按域装配；不做全量重排。
12. **代码审计技能按需调用**（2026-12-27）：无默认技能；技能自带信号，由确定性选择器按代码内容匹配。
13. **对话独立模块**（2026-12-28）：侧栏第 2 项「对话」（紧跟总览；`/chat`，会话号进 URL），登录即可、按 `user_id`
    隔离，是三大模块接入 AI 的唯一入口；工具面统一——外部 Agent（MCP）与内置助手共用注册表与
    `Dispatch`（逐工具总闸 → scope 校验 → 执行 → 审计；助手来源读写都记审计，外部 API Key 维持只记写），
    每分钟限流只对外部 Key，助手按用户每日 token 额度（默认 20 万）管控；工具循环用 eino adk
    `ChatModelAgent`（既有依赖的子包，非新增依赖），单轮 8 次模型代次上限；技能三来源
    （手动指定 / 按内容信号 / 模型按意图 `load_skill`），`skill_usage.source` 仍记调用来源不变；
    写工具与 AI 研判（`request_intel_analysis`）默认关，各自独立开关，执行走确认卡并复核 scope／开关／边界；
    对话不新增 River 队列；统一用量记账（全模型调用点写 `llm_usage`），按用途覆盖模型配置。

## 11. 参考文档

- 本仓：[docs/UI-DESIGN.md](docs/UI-DESIGN.md)（§12 是原型图 P01–P08 的索引）。
- 4zrecon：`AGENTS.md`（内核的硬规则）、`docs/bindings.md`（绑定契约）。
- 基座：`docs/backend/guide/` 下的 `architecture.md`、`queue.md`、`database.md`、`nodes.md`。
