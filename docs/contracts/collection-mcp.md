# 采集目标与巡航 MCP 工具契约（collection-mcp）

> 本文是信息收集模块重设计 **D 环节（MCP 工具收口）** 的接口契约与决策记录：
> 采集目标三件事（列表 / 触发采集 / 停用启用）＋ 巡航两件事（查询 / 设置），
> 工具定义在 `service/mcp_tools_collection.go`，服务接缝在
> `service/governance_collection_service.go`（治理域采集目标/种子启停）与
> `service/cruise_query_service.go`（按资产组列巡航）。
> **本环节不新增任何 HTTP 路由**；MCP 工具经 tools/list 与 tools/call 暴露，
> 自动纳入工具总闸（`mcp_tool_switches`）与分钟级速率配额，与其它工具同一治理面。
> 改工具形状先改本文再改代码（AGENTS §9）。

## 1. 工具清单（service/mcp_tools_collection.go）

| 工具 | 语义 | Scopes（全部满足） | AnyScopes（任一） | 注解 |
| --- | --- | --- | --- | --- |
| `list_collection_targets` | 采集目标合并表：七类种子（src=seed）＋企业候选域名（src=enterprise）＋被动发现候选（src=discovery），只读 | — | `governance:read` `enterprise:read` `assets:read` | readOnly |
| `collect_seeds` | 触发种子收集（异步；只对 domain/company/cert 生效；停用与重复入队跳过并在 skipped 说明） | `governance:write` | — | write |
| `set_seed_enabled` | 停用/启用种子（停用后计划保留、不再展开批次） | `governance:write` | — | write |
| `list_cruises` | 巡航查询（page/page_size/search/project_id；凭据只回掩码） | `governance:read` | — | readOnly |
| `upsert_cruise` | 巡航新建/编辑合一（传 cruise_id 即更新，未传字段保持不变；enabled 控制启停） | `governance:write` | — | write |

参数与返回的权威形状以代码里的 `InputSchema` 为准；工具描述即给 Agent 的说明，
改参数必同步描述。

### 1.1 list_collection_targets 细节

- 参数：`project_id`（绑定 key 可省略，走 `optionalProject`）、`src`
  （seed/enterprise/discovery）、`status`、`keyword`、`limit`（1–100，默认 50）。
- 返回 `{items, total, limit, sources}`：`sources` 是本次实际包含的来源段——
  key 缺某段读权限时变短，Agent 以此判断数据覆盖面。
- **按调用方可读源过滤**（本契约的关键决策）：合并表工具用 AnyScopes（注册表第 4 个——
  此前 `list_projects` / `get_project` / `list_asset_groups` 三个工具的 AnyScopes 是
  assets/projects 双权限回落，不承担分域数据门禁），可见性扩大但数据逐段过滤——
  `governance:read`→种子段、`enterprise:read`→企业候选段、`assets:read`→发现候选段。
  指定 `src` 而缺对应权限时明确报错；
  只有一部分来源可读时逐段取回按创建时间归并（每段上限 100 条）。
- 行的 `src`＋`id` 是复合主键（各源表主键不同，统一转字符串）；写路径不在本工具：
  种子行用 `collect_seeds`/`set_seed_enabled`，候选行的接受/拒绝仍在页面
  （HTTP `POST /projects/:id/candidates/decide`、`/enterprise-entities/candidates/*`）。
- 状态口径：seed=`enabled/disabled`，discovery=`pending/accepted/rejected`，
  enterprise=`candidate/imported/rejected`（各源原生值，不做映射翻译）。
- 底层查询 `repo.CollectionRepo.ListTargets`（三表 UNION，见
  `repo/collection_targets_repo.go`），分页口径默认 10、上限 100。

### 1.2 upsert_cruise 细节

- 新建必填：`name`、`cron_expr`（5 段 cron）、`project_id`（未绑定 key 必显式传，
  绑定 key 固定自己的资产组）；新建默认停用，`enabled=true` 立即启用。
- 更新：所有字段可选、未传保持不变；`cruise_id` 不存在或越出 key 边界按
  「不存在或不在授权范围」报；改归属资产组同样过 key 边界校验。
- `kind` 创建后不可改（与 `models.CruiseTaskUpdateRequest` 无 kind 字段一致）。
- **危险能力闸**（AGENTS 硬规则 4）：`task_type` 为 `vuln_scan`/`bruteforce`/`full`
  （`full` 是全量预设，执行器固定开漏洞扫描——`task_executor.go` 的 `TaskTypeFull`
  分支，与前端 `CruiseEditDialog` 的 `VULN_TASK_TYPES` 同口径），或
  `config.scan_types` 命中漏洞扫描 / 弱口令 / gogo PoC 模块（按
  `pipeline.ModuleSetFromScanTypes` 的归一化与别名拼写比对，如 `vuln`、`weak_pwd`）
  时，额外要求密钥持有 `scans:run`。新建段按请求值判定，在触碰数据层之前拒绝；
  更新/启用段按「本次请求落库后的完整状态」判定（`task_type`/`config` 未传沿用
  既有巡航值），在归属校验之后、任何写库与启停动作之前拒绝——只传 `cruise_id`
  ＋`enabled` 的启停同样过闸。
- **凭据只写不回显**：`digital`（数字资产巡航配置）可传，落库走 secretbox 信封
  加密（`repo/cruise_repo.go` 的 encrypt/decrypt）；所有返回（列表/详情/更新回读）
  统一过 `maskCruiseForMCP`，password/cookie 只显示掩码——与 HTTP
  `maskCruiseDigital` 同口径。
- MCP 创建的巡航 `created_by`/`workspace_id` 为零值（API key 没有这两维）。

## 2. scope 决策记录

| 决策 | 内容 | 理由 |
| --- | --- | --- |
| 巡航并入治理域 | `list_cruises`/`upsert_cruise` 用 `governance:read`/`governance:write`，不新增 cruise scope | 巡航与种子/监控计划同属采集调度域；scope 是密钥级白名单，与 RBAC 角色权限码（`cruise:write`，`docs/sql/migration_rbac_roles.sql:29`）是两套体系，不再另开一档。已回写 `mcp_scopes.go` 的目录文案（读治理/改治理两行） |
| 危险巡航加闸 | `vuln_scan`/`bruteforce`/`full` 巡航（含 `config.scan_types` 命中危险模块）在 governance:write 之上要求 `scans:run`，新建与更新/启用两段都判 | 漏洞扫描与弱口令是 AGENTS 硬规则 4 的危险能力；`full` 全量预设执行器固定开漏洞扫描，不能只认 `vuln_scan`/`bruteforce`。先例是 `preview_seed` 的 live 运行时闸（`mcp_tools_governance.go`） |
| 合并表用 AnyScopes | 三个读权限任一即可见，数据逐段过滤 | 对齐 HTTP 侧意图：发现候选页面挂 `asset:read`（`router/router.go:341`）、企业候选挂 `digital:read`（`router/router.go:935`）、种子挂 `governance:read`（`router/router.go:296`）；`assets:read` 是未指定 scope 的默认回落，故必须配逐段过滤，不能只扩大可见性（口径先例见 `mcp_tools_aggregate.go` 头注） |

## 3. 兼容与废弃

- 旧工具**一律不删**。`list_seeds` 描述改为「已废弃，请改用
  list_collection_targets（…）」，实现不变；
  `list_plans`（监控计划）与巡航是两套表两套接口，保持原样；
  企业域工具原样不动（本就没有企业候选类工具）。
- `preview_seed`/`create_seed` 的 kind 枚举补上缺失的 `cert`
  （后端 `service/governance_service.go` 的 seedKinds 本就支持七类，纯 schema 文案修复）。

## 4. 依赖的后端改动（预登记沿用）

本环节沿用了设计复核阶段预登记在 `4zreark-ui` 检出的两处后端（本检出原样落地，
合并时如与 UI 泳道版本冲突以同一语义收敛）：

- `repo/collection_targets_repo.go`：`CollectionRepo.ListTargets`——种子/
  企业候选/发现候选三表 UNION 合并视图（`CollectionTarget`、
  `CollectionTargetFilter`，分页默认 10 上限 100）。依赖 master 既有要素：
  `enterprise_candidates` 表（`docs/sql/migration_enterprise_collector.sql:27`）、
  `whereBuilder`（`repo/assets_query.go:213`）。
- `repo/cycle_repo.go`：`SeedRepo.SetSeedEnabled`——种子启停（接口声明＋实现），
  停用后 `DuePlans` 因 `s.enabled` 条件不再展开该种子的计划。

HTTP 侧的 `GET /api/collection/targets`、`PUT /api/seeds/:id` 由采集目标页泳道
落地，不在本文范围。

## 5. 测试清单（service/mcp_tools_collection_test.go）

- 注册与 scope 声明：五个工具在注册表、scope/AnyScopes 与目录一致、
  `list_seeds` 标废弃、kind 枚举含 cert。
- 权限门：AnyScopes 拒无关 key；`src` 缺对应读权限明确报错；
  写工具缺 `governance:write` 拒；项目边界（`optionalProject`/`resolveKeyProject`）。
- 调用链到正确服务：治理域无库报「数据层未初始化」（GovernanceService.stores）、
  巡航域无库报「数据库未就绪」（CruiseService.store），两段文案不同，
  借此证明走对了下游服务。
- 危险能力闸：vuln_scan/bruteforce/full 及 scan_types 命中（含执行器别名写法）
  要求 scans:run，port_scan 不要求；更新路径按更新后的完整状态判定
  （`cruiseUpdateTouchesDangerous` 判定表，含「只传 cruise_id + enabled」用例）。
- 凭据脱敏专项：`maskCruiseForMCP` 头尾掩码、短值全掩码、空值保持、nil 不 panic。
- 纯函数：`collectionTargetReadableSrcs` 来源推导、
  `cruiseTouchesDangerousScan` 判定表。

带库集成用例（`TestListCollectionTargets` 等）未设置 `ZRE_PG_PASSWORD` 时自动跳过；
本环节未起库，路由零改动故未跑路由快照。
