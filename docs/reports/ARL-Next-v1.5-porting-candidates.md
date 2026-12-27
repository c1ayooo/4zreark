# ARL-Next v1.5.x 可移植设计清单（4zreark 视角）

> 分析对象：ARL-Next **v1.5.4**（本地 `/home/c1ay/ARL-Next`，`owl234/ARL-Next`，GPL-3.0，Python 3.13 + Celery + MongoDB + Vue 3）与上游 **v1.6.0**（2026-12-15 发布，仅读 CHANGELOG）。
> 本项目：4zreark（Go + Gin + PostgreSQL/River + React 18/AntD 6），HEAD `55ad2ee`。
> 分析日期：2026-12-16。方法：7 个只读对照（任务调度 / 资产模型 / 扫描流水线 / Nuclei 与指纹 / 代理与运维 / GitHub 泄露·情报·企业测绘·MCP / 前端），主控对高价值项做了抽查复核，并在本地 PostgreSQL 上跑了带库全量测试做基线。
> 与 [`ARL-Next2-gap-analysis.md`](./ARL-Next2-gap-analysis.md)（2026-11-10）的关系：那份的 12 项差距里 11 项已落地，本文**不重复**；本文覆盖的是 v1.5.0–v1.5.4 五个版本（均晚于上轮分析日期）与上轮未展开的设计层内容。
> 证据标注：**【复核】** 主控读过两侧代码或实际执行确认；**【代理报告】** 对照审计给出 `file:line` 但未逐行复核；**【疑似】** 需运行时验证或取决于产品定位。

## 0. 结论先行

1. **ARL-Next 这 5 个版本里，真正值得拿过来的是二十来个「判定点」和「收口方式」，不是功能模块。** 4zreark 在队列持久化、告警、备份、指纹引擎、去重键、子域被动源、治理面这些地方已经更强（见 §5）。
2. **最有价值的借鉴是「用 ARL 已踩过的坑修 4zreark 自己的缺陷」**（§2）：ARL v1.5.4 专门修的「迟到消息把已完成任务覆盖掉」「终态重复投递」正是 4zreark 现在网关与派单路径上的同类问题。
3. **最大的三个能力缺口**：资产域没有「服务」视图；catch-all 默认页去噪器写好了但没接进任务流水线；扫描出口代理字段有三个断点全没接。
4. **许可证红线**：ARL-Next 是 GPL-3.0。**只借鉴设计思路与判定规则，不复制源码、不导入其数据文件**（含 8894 条 `webapp.json` 指纹与其停用词表）。4zreark 目前没有 LICENSE，一旦并入 GPL 代码再对外分发就有传染义务。
5. **版本提示**：本地参考副本是 v1.5.4，上游已是 v1.6.0（§6）。本轮没有改动本地副本。

## 1. 建议处理顺序

| 序 | 内容 | 理由 |
|---|---|---|
| 1 | 修 §7.2–§7.5 的四个确定性故障 | 与移植无关，但其中一个在扫描结果导入主路径上 100% 失败 |
| 2 | CI 接 PostgreSQL（`docs/reports/` 上一份架构分析里的 H-4） | §7 的四个故障全部是「带库测试一跑就露」的类型 |
| 3 | §2 第一梯队 | 借 ARL 的守卫思路修派单归属、终态覆写、重试认领 |
| 4 | §3.1 出网三件、§3.2 Nuclei 安全壳 | 小改动、直接收敛已知的安全缺口 |
| 5 | §3.3 扫描流水线判定点、§3.4 资产域 | 误报与可用性的主体收益 |
| 6 | §3.5–§3.7 | 增量能力与交互 |

## 2. 第一梯队：借 ARL 的设计修 4zreark 自己的缺陷

| 项 | ARL 做法 | 4zreark 落点 | 成本 |
|---|---|---|---|
| 终态守卫 + 条件更新 | 所有终态收敛更新带 `status $nin [DONE,STOP,ERROR]` 并校验 `modified_count`（`celerytask.py:282-292,554-565`）；收敛前二次回查（`scheduler.py:750-762`） | 【复核】`api/node_gateway_handler.go:219-245` 允许节点写 `status` 且无状态机；`api/node_hub.go:181` 派单无条件覆盖 `node_id`。repo 层加 `UpdateFieldsGuarded(notInStatuses)`，三处接入：网关 UpdateTask、Dispatch 落 node_id、StaleReaper | 小-中 |
| 恢复/重试路径清认领 | 恢复认领时清空 `worker_node/boot_id`（`task_recovery.py:519-521`） | 【复核】`RetryTask` 更新集无 `executor_id`，而 `ClaimExecution` 要求为空（`repo/task_repo.go:741-750`）。补 `"executor_id": ""` | 小 |
| 取消/失败路径的资源收口清单 | 失败信号里异步冲统计、清临时文件、释放槽位（`celerytask.py:293-318`） | 【复核】HTTP 结果上传 `e.flushResults` 只在完成路径调用一次（`service/task_executor.go:1972`），取消与中断路径直接返回（`:1511-1518`），远程 worker 内存缓冲里的尾部结果丢失；结果攒批逐条失败后仍清空（`:1496-1504`）。终态返回前补一次尽力上传；失败条目保留重试并设上限 | 小 |
| 常驻循环与单轮超时分离 | Celery 任务级软超时与循环心跳分离 | 【复核】情报轮询把 5 分钟单轮超时的 ctx 交给常驻循环（`service/intel_service.go:148-152,331-350`）；handler 与 main 各建一个实例（`router/router.go:467`、`main.go:493`） | 小 |
| 终态统计容错回写 | stop/error/OOM 路径都补写统计，失败不阻断主流程（`utils/task_statistics.py:47-68`） | 【代理报告】失败/回收路径不写 `result_stats`（`service/stale_task_reaper.go:62-85`） | 小 |

## 3. 第二梯队：值得移植的能力

### 3.1 出网与运维

| 项 | ARL 做法 | 4zreark 现状 | 落地方式 | 成本 |
|---|---|---|---|---|
| 扫描出口代理盖进任务 | scan 域策略解析成 nuclei `--proxy`（`nuclei_scan.py:160-189`） | 【复核】`models.Task` 有 `Proxy` 字段但 `service/task_*`、`service/pipeline/` 无人消费；nuclei 执行器支持 `options.Proxy`（`scanner/vulnscan/nuclei/executor.go:46-48`）却无调用方赋值 | 创建任务时解析并盖章进 `task.Config.Proxy`，worker 只消费随任务下发的配置（与 nuclei 黑名单同构） | 小-中 |
| 通用多出口池 | 4 协议节点池 × 3 域 × 4 策略（`proxy_service.py`） | 【复核】`resilience.ProxyPool`（轮转+指数封禁）只在 `internal/enterprise/qcc_resilience.go`、`internal/icp/miit/client.go` 两处构造；`internal/outbound` 每模块恒为单出口 | 把 ProxyPool 提升为 outbound 通用件，模块 override 增 `failover`/`round_robin` | 中 |
| 禁扫名单热改 | `security_policy` 存库 + TTL + 版本号失效（`security_policy.py:24-67`） | 【复核】全局禁扫名单只有只读 `GET /api/scanner/denylist`（`router/router.go:776`）；nuclei 黑名单已是「KV ∪ config + 创建任务时盖章」 | 复用 `service/nuclei_denylist.go` 的模式，语义：只对之后创建的任务生效 | 小-中 |
| 数据源凭据探活分层 | 草稿优先不落库；fofa/quake/securitytrails/zoomeye 先调免扣额度接口回显余量（`intel_probe_service.py`） | 【代理报告】`service/source_service.go:164` 必须先落库才能测，无余量查询、无批量 | `TestDraft` + 按 kind 的配额探针表 | 中 |
| 更新前置检与互斥 | 运行中任务数预检（`routes/system_config.py:944-958`）；并发更新锁返回 409（`updater.py:565-567`） | 【代理报告】`service/system_update.go` 无任务预检与在途锁 | 更新前查在队/运行数；状态机加 `updating` 原子位 | 小 |
| 运行时建表收敛进迁移 | — | 【复核】9 张表只有代码内 `CREATE TABLE`，`apply_all.sh` 在空库上因此必然失败（§7.2） | 新增 `migration_runtime_tables.sql`，同步 `apply_all.sh` 收尾清单与 `repo/repo.go` 的 `requiredTables` | 小 |
| app 容器 healthcheck | Worker 就绪探活 + 容器 healthcheck | 【复核】`/health` 已有（`router/router.go:52`），compose 的 app 服务无 healthcheck | 一行 `wget -qO- http://127.0.0.1:8080/health` | 小 |

### 3.2 Nuclei 与指纹

| 项 | ARL 做法 | 4zreark 现状 | 落地方式 | 成本 |
|---|---|---|---|---|
| 受限协议拦截 + severity 白名单 | 遍历全部协议块拦截含 `code`/`headless`/`file`/`workflows` 的模板（`nuclei_template_service.py:372-385,440`） | 【代理报告】`internal/nucleiruntime/custom.go:12-31` 只解析 YAML + author | 保存/校验/导入三入口拒绝并明确报错 | 小 |
| 在线调试安全壳 | 目标规范化 + 容器服务名/回环/链路本地/元数据拦截 + DNS 解析后复检 + 30s 短超时 + 报错摘要（`nuclei_template_service.py:180-256`、`routes/nuclei.py:488-624`） | 【复核】`/api/nuclei/scan` 只有禁扫名单检查，未挂元数据守卫（守卫只挂在 `/api/scan/*` 组，`router/router.go:585-590`） | nucleiGroup 挂 `MetadataTargetGuard()`；handler 补回环/元数据校验 | 小-中 |
| 推送级别可配 | `nuclei_push_severities` 白名单 + 独立开关（`utils/push.py:433-478,623-627`） | 【代理报告】`service/pipeline/vuln_module.go:547` 硬编码只推 critical/high | app_settings 加 KV | 小 |
| 指纹泛化原子拦截 | 引擎层与校验层双用「泛化词/短值/通用头」判定（`expr.py:175-255`） | 【代理报告】4zreark 只有语法校验（`internal/recon/fingerprint/custom.go:31`） | **词表自建**，不抄 GPL 词表 | 中 |

### 3.3 扫描流水线判定点

| 项 | ARL 做法 | 4zreark 现状 | 落地方式 | 成本 |
|---|---|---|---|---|
| catch-all 去噪接线 + 跨 IP 聚类 | 双防线：同 IP 入口级聚类 + 跨 IP `(status,length_bin,title,server)` ≥10 收敛，下游全阻断（`commonTask.py:908-1195`） | 【复核】`internal/recon/pipeline` 只被 `internal/recon/recon.go` 引用，而后者无外部调用方；【代理报告】`service/pipeline` 的探活/指纹阶段不做 catch-all 去噪 | 在 `service/pipeline` 增一个写库前的去噪步骤，复用现成的 `vhostdedup`；补跨 IP 桶，只打标不剔除 | 中 |
| 418/421 空体准入 + 网关路径回退 | 空体丢弃；网关端口根路径 ≥400 时按 6 条固定路径回退（`checkHTTP.py:27-118`） | 【代理报告】`service/pipeline/http_probe_module.go:137-155` 只要状态码 >0 全入库 | `webscan.HttpxScanner.Probe` 与 httpx 分支各加判定 | 小-中 |
| 错误态统一响应早退 | 双随机基线一致命中 {400,418,421,502,503,504} 即跳过字典爆破（`fileLeak.py:268,332-345`） | 【代理报告】软 404 基线只在 2xx/3xx 建立（`scanner/webscan/soft404.go:136-139`） | `buildSoft404Signature` 增加错误态分支 | 小 |
| 基础设施指纹 vs 业务指纹 | `is_infra_fingerprint` / 业务特赦，避免把有业务指纹的站点当默认页误杀（`autoTag.py:32-55`、`commonTask.py:1054-1056`） | 【代理报告】无此区分 | 指纹模块打 `infra_only` 标，供上一项做特赦 | 小 |
| fileLeak 动态备份字典 | 域名切词 × 路径末段 × 8 后缀（`fileLeak.py:600-655`） | 【代理报告】`scanner/webscan/fileleak.go:66-202` 24 条固定路径 | 每站约 30 条候选，预算仍封顶 | 小 |
| 泛解析父域级探测 | 按子节点数聚簇选父域、上限 200、120s 预算、CNAME 交集 ≥0.5（`tasks/scheduler.py:454-695`） | 【代理报告】只在 base 域判定（`internal/recon/brute/brute.go:175-179`），深层泛解析区漏判 | 爆破后对命中 ≥3 子域的中间域复测 | 中 |
| 上游 DNS 熔断冷却 | 失败 ≥2 次进入 60s×2ⁿ 冷却，全冷却时取最早截止节点兜底（`dns_client.py:41-74`） | 【代理报告】`internal/recon/dnsres/dnsres.go:34-82` 只有轮转 | Pool 加 per-server 健康态 | 小 |
| 证书 SAN 回灌子域 | 对每个 ip:port 证书提 SAN 入库再解析（`tasks/domain.py:880-913`） | 【代理报告】指纹阶段采集了 SAN 但未回灌 | scope 内回灌一轮，只回灌一次防环 | 小 |
| WIH chunk 瀑布展开 | HTML → Webpack/Vite/Next chunk 四级展开（`services/wih/chunk_parser.py`） | 【代理报告】`internal/recon/wih/extract.go:34-46` 仅 5 条词法规则 | JS 正文喂给提取器，每站 chunk 上限约 50 | 中 |
| 弱口令扫描器补实 | 28 个协议爆破插件，`check_app → verify` 两段契约（`ARL-NPoC/xing/plugins/brute/`） | 【复核】`scanner/vulnscan/weak_password_scanner.go:129-156` 的 `trySSH` 只读 banner 即返回 false | Go 原生补 SSH/MySQL/Redis，接进流水线（默认关闭） | 中 |

### 3.4 资产与数据

| 项 | ARL 做法 | 4zreark 现状 | 落地方式 | 成本 |
|---|---|---|---|---|
| 删除路径收敛 + 删项目补漏 | 统一级联入口，显式依赖边界（`asset_cascade_service.py`） | 【复核】`DeleteProject`（`repo/project_ops_repo.go`）内没有任何对 `vulnerabilities`、`collection_plans`、`github_leak_findings`、`asset_icons` 的清理；【代理报告】AI 影子 4 表同样漏 | 不移植应用层引擎（PG 外键已承担主体）：三条站点删除路径收敛为 repo 单函数；DeleteProject 补显式 DELETE；孤儿审计 SQL 进 SelfCheck | 中 |
| 资产域服务视图 | 按 `(ip, port_id)` 合流，弱服务名让位握手结果，保留 `product/version/sources`（`service_fusion.py`） | 【复核】`site_endpoints` 无 service/product/version 列；【代理报告】服务识别结果只落任务域 `scan_results`，随保留期清掉 | 加 4 列 + 统一 upsert + DSL `service=` 字段 | 中 |
| `last_seen` 可筛可排 | 26 集合统一发现/更新时间筛选排序 | 【代理报告】DSL 字段表无 `last_seen`（`repo/assets_dsl.go:17-26`），排序只认 `first_seen`/`risk` | DSL 加字段 | 小 |
| XLSX 多工作表按筛选导出 | 流式写入、单表 5 万行截断并用响应头通报（`task_excel_export.py`、`export.py:92-99`） | 【代理报告】已有 excelize 基建与公式注入防护，缺多工作表 | `ExportAssets` 加 `format=xlsx` | 小-中 |

### 3.5 MCP

【代理报告】4zreark 工具广度与治理强于 ARL，缺的是：项目级攻击面鸟瞰工具（一条聚合 SQL）、企业画像只读工具、`create_task` 的同目标短窗幂等去重（防 agent 循环发起扫描）、读工具的调用审计、面向外部 agent 的 `SKILL.md` 导出。另外【复核】README 引用的 `docs/mcp-agent-guide.md` 不存在（文档断链）。多协议传输不必做：现代客户端都支持 Streamable HTTP 单 POST，stdio 可用社区代理。

### 3.6 GitHub 泄露与情报

【代理报告】4zreark 在去重键、抑制清单、熵值闸、历史回溯上更强。缺口：Token 池轮内切备（限流/401 时整轮中断，`internal/githubleak/service_run.go:253-268,663-668`）；commit/issue 检索通道（只打 `/search/code`）；检索限定符（`service.go:657-661` 自述待补）；通知分级闸；同文件内容变更联动（良性编辑也会产生新行通知）；命中结果 CSV 导出；CVE 雷达的 PoC 质量评分与 GHSA/CVE Services 富化；Release 雷达的 Release→Tag→Commit 三级回退与 ETag 304；研究员雷达的基线差集（能发现「转公开」的仓库）。落地前置是先修情报轮询的 ctx 缺陷（§2）。

### 3.7 任务与调度

【代理报告】升并发做不到：River 队列的 `MaxWorkers` 在启动时固定（`service/scan_queue.go:109-111`），节点页调大 `max_tasks` 会被夹回；可行路径是 `Queues().Remove` + `Add` 换容量。这就是上一轮暂缓的「并发热扩缩容」里唯一值得做的半边，容量探测推荐继续暂缓。其余：阶段级容错与 `phase_errors` 汇总（前置是先拆 `executeStreamingPipeline`）；任务列表的「资产产出」筛选；巡航的批量执行/停用端点。

### 3.8 前端

按「界面做减法」原则筛选后只剩四项【代理报告】：系统设置的 13 个平铺页签按域分组 + 统一脏状态 + 三选一离开确认（现在改了没保存无任何提示，`SettingsPage.tsx` 无 `beforeunload`）；任务列表的筛选进 URL（现在全在 `useState`，进详情再返回就丢，而资产页早已是 URL state）；任务列表的状态指标卡（点击即筛选）；批量操作前的「可折叠对象清单」（列出将删除哪几项，是事实不是警告文案）。

## 4. 暂缓

- 发包阶段跨节点租约：先确认多节点大字典爆破/端口扫描确有丢包证据；单节点无收益。
- 资产组体系（集团 → 范围 → 企业）：整体移植要动权限与全部查询；若痛点只是「集团多项目聚合」，做只读分组标签即可。
- 站点截图：产品功能而非判定技术；接了 catch-all 去噪之后才有干净的跳过条件。
- MCP 多协议与 stdio 桥接：见 §3.5。
- v1.6.0 的站点时间线笔记：4zreark 已有单条 `sites.note` 与资产事件时间线，价值待评估。

## 5. 不建议移植（4zreark 已覆盖或更强）

- 队列重启对账、AMQP 重投熔断、RabbitMQ 节点名固定：ARL 的复杂度来自消息可能丢失；River/PG 持久化 + 三重防双跑 + 僵尸回收已覆盖。
- 指纹引擎 Aho-Corasick 预筛：4zreark 的 n-gram 倒排预筛更强，还能从正则里提取必需字面量；cert 维度 4zreark 独有。
- ARL 指纹数据 `webapp.json`（8894 条）：GPL 数据，且格式不兼容，不导入。
- 任务结果 → 资产库同步与 `sync_summary`：4zreark 流式实时入库，无「结束同步」语义。
- 派生表 `cip`/`stat_finger`/`service` 物化与重建：PG `GROUP BY` 足够，物化只增加一致性负担。
- 告警通道、备份恢复、低内存档位、OOM 分级、Puppeteer 轮转、字典哨兵迁移、容器编排级守护：形态不同或 4zreark 已更强。
- 国际化、侧栏拖拽排序、五色主题、KeepAlive 本体：无出海信号；「返回列表丢状态」的正解是 URL state。
- nmap 存活探测决策矩阵：端口统一走 gogo，无对应阶段。
- 快应用维度、详情原位补全、独立 OSINT 微服务：数据源形态不同。

## 6. 上游 v1.6.0 增量（仅依据 CHANGELOG，未读源码）

| 变更 | 对 4zreark 的意义 |
|---|---|
| 站点时间线笔记（独立集合、抽屉、`has_note` 筛选、批量追加、导出与 MCP 只读返回） | 见 §4 |
| 资产搜索四档范围筛选 + MCP 多作用域检索 | 依赖资产组模型，4zreark 以项目为单位，不适用 |
| CVE 雷达服务端分页、按最近 PoC 活跃度排序、2 小时游标重叠窗、每 CVE 最多 30 条 PoC | 【疑似】活跃度排序与重叠窗口值得看源码 |
| 推送只在至少一个渠道实际送达时才标记已发，72 小时内可补推 | 通知送达可靠性的思路，4zreark 通知目前失败只记日志 |
| 更新互斥锁（在途返回 409）与请求体/超时上限 | 与 §3.1「更新前置检与互斥」一致 |
| 跨资产组多选删除按每条记录的真实归属隔离，防越界删除 | 4zreark 批量删除应同样逐条校验项目归属 |
| Fluent 2 视觉升级与企业色板 | 不移植，4zreark 有自己的设计体系 |

本地参考副本需更新到 v1.6.0 才能对这些做源码级评估。

## 7. 本轮顺带的基线实测（本地 PostgreSQL 16.16，隔离临时库）

在容器 `4zreco-pg` 里建了临时库与临时角色，按 `docs/sql/apply_all.sh` 建表后跑 `go test ./... -count=1`，结束后已全部删除，未触碰既有库。结果：**1146 通过 / 12 失败 / 56 跳过**，64 个包通过、3 个包失败，耗时 26 秒。CI 里这些带库用例因没有数据库而全部跳过，所以下面的问题在 CI 上不可见。

### 7.1 失败分类

| 类别 | 数量 | 用例 |
|---|---|---|
| 确定性缺陷（§7.3） | 3 | `TestReplayScanResults`、`TestG5RelationsAndEvents`、`TestSiteListWithRecentRecords` |
| 确定性缺陷（§7.4） | 2 | `TestRolePermissions`、`TestRequirePermissionMiddleware` |
| 空库缺运行时对象 | 2 | `TestProjectLifecycleAndSeedRestart`（`river_job` 由应用启动时建）、`TestFingerprintRulePage`（依赖启动时同步的 dddd 规则） |
| 环境限制 | 3 | `internal/githubleak` 三个 store 用例，需要 pgvector【更正 2026-12-28：与 pgvector 无关。把 `TEST_POSTGRES_DSN` 真正指上去后，这三个用例在 `postgres:16-alpine` 与 `pgvector/pgvector:pg16` 上失败样貌相同——隔离库缺 `projects` 表，`NewStore` 的存量回填 UPDATE 引用它；此前因没设该变量一直静默跳过，从未真正跑过。已在用例公共助手 `openTestDB` 里预建该表，`scripts/ci_db.sh` 与 ci.yml 同时导出 `TEST_POSTGRES_DSN`，本仓不依赖 pgvector】 |
| 已知存量 | 1 | `TestProbeFallsBackToMobileUA` |
| 未定性 | 1 | `TestProbeHTTPAndCertBoundedRetries` |

### 7.2 `apply_all.sh` 在空库上必然失败【复核】

`migration_github_leak_project.sql:5` 报 `relation "github_leak_findings" does not exist`，脚本以退出码 1 结束（连续两次复现）。该表只在 `internal/githubleak/store.go:31` 运行时创建。另：脚本不设 `search_path`，README 快速上手能成功是因为**角色名恰好等于 schema 名**（都叫 `zre`）；换个角色名表会落到 `public`，而应用按 `search_path=zre` 连接，启动自检报「缺少必需的表」。

### 7.3 `asset_events` 合并 UPDATE 传了 SQL 未引用的参数【复核】

`repo/event_repo.go:51` 与 `:74` 的 UPDATE 引用 `$1 $2 $4 $7`，却传了 7 个参数。pgx v5.11.0 的 `Prepare` 把参数类型传 `nil`、完全依赖服务端推断（模块缓存 `conn.go:359`），未被引用的 `$3` 推断不出类型，服务器日志为 `could not determine data type of parameter $3`，事务随之中断。事件类型为 `attribute_change` 时 100% 触发，影响 `ImportRecords`（`repo/assets_repo.go:784`）与探活（`service/verify_service.go:219`）。写了一个 AST 扫描器确认全仓库只有这一条语句有此问题（`fmt.Sprintf` 拼出的语句已排除误报）。推测是依赖升级到 pgx v5.11.0 后暴露。

### 7.4 RBAC 迁移顺序错误，全新部署的 operator 缺读权限【复核】

`migration_rbac_read.sql` 用 `UPDATE roles ... WHERE name='operator'` 授权，但按字母序它排在 `migration_rbac_roles.sql` 之前执行。临时库账本的时间戳证实：前者 04:07:01.053，后者 04:07:01.077，相差 24 毫秒。UPDATE 静默匹配 0 行并被记为已应用。结果是全新库的 operator 没有 `governance:read`、`fingerprint:read`、`source:read`、`dictionary:read`、`digital:read`、`task:read`（admin 同样没有，只是中间件对 admin 硬放行所以看不出来）。

### 7.5 其余观察

- 测试清理语句 `test/cycle_change_trigger_test.go:27` 写成 `DELETE FROM run_targets WHERE project_id = $1`，该表没有 `project_id` 列，错误被 `_, _ =` 忽略。
- 全量运行期间服务器记录到 2 次 `null value in column "id" of relation "dictionaries"`，对应语句未被记录，未定性。

### 7.6 对上一份架构分析的更正

上一份报告的 M-6「`fingerprint_hits` 无外键，单站点删除留孤儿行」**不成立**：`docs/sql/schema_fingerprint.sql:22-24` 已补 `fingerprint_hits_site_fk ... ON DELETE CASCADE`，在 `apply_all.sh:63` 的清单里，临时库里约束也在。残留的只是注释过时（`repo/project_ops_repo.go:202` 仍写着「无外键」）与个别没跑过该迁移的旧部署。

## 8. 未覆盖范围

- ARL v1.6.0 的源码（本地副本为 v1.5.4）。
- 标【代理报告】的条目未逐行复核，动手前请按给定位置确认。
- 两侧运行时行为均未验证；没有执行 ARL-Next 的任何代码。
- ARL 的前端组件内部、`routes/icp.py` 的天眼查分支、`mcp_asset.py` 画像聚合细节未逐行审。
