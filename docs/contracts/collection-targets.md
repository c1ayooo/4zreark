# 采集目标页契约（collection-targets）

> 范围：信息收集模块重设计 **A 导航与采集目标页**（2026-12-28）。本文只登记这一块新增与变更的
> 路由、重定向和页面地址；资产组详情页重排、任务详情页签去重、MCP 工具收口各自另案登记，合并时
> 并入本文或各建条目。视觉与页面规格以 [UI-DESIGN.md §6.24](../UI-DESIGN.md) 为准，导航树以
> [arl-baseline.md §3](arl-baseline.md) 为准。
> 标注：**✅**＝已实现；**🔶**＝提案。

## 1. 导航

唯一事实源 `frontend/src/components/layout/nav.ts`。信息收集模块的工作区：**资产 / 采集 / 调度 / 配置**（✅ 2026-12-30「武器库」改称「配置」，只改界面文案）。

| 工作区 | 落地路径 | 成员页面 | 角色 |
| --- | --- | --- | --- |
| 资产 | `/projects` | `/projects` 资产组 · `/assets` 资产搜索 · `/events` 变更时间线 · `/topology` 资产图谱 · `/vulnerabilities` 资产漏洞 | 不变 |
| 采集 | `/collection` | `/collection` 采集目标（单成员工作区） | ROLE_ALL |
| 调度 | `/tasks` | `/tasks` 任务管理 · `/policies` 策略 · `/planning` **巡航**（原「计划与调度」，路径不变） · `/tasklogs` 运行日志 | ROLE_OPS |
| 配置（原「武器库」，✅ 2026-12-30 改称） | `/fingerprints` | 不变 | 不变 |

原「测绘」工作区（`/enterprise`）撤销并入「采集」；原「任务」工作区改称「调度」。

## 2. 页面地址与重定向（✅ 2026-12-28）

| 地址 | 页面 / 去向 | 说明 |
| --- | --- | --- |
| `/collection` | 采集目标页，默认 `?tab=targets` | 路由 ROLE_ALL |
| `/collection?tab=targets` | 合并表：种子／企业候选／发现候选 | 全部角色；按调用方可读的源出行（§3） |
| `/collection?tab=enterprise` | 企业（原 `/enterprise`「企业身份」） | 仅 ROLE_OPS |
| `/collection?tab=digital` | 数字资产（原 `/digital-assets`） | 仅 ROLE_OPS |
| `/collection?tab=docs` | 本地文档（原 `/local-documents`） | 仅 ROLE_OPS |
| `/collection?tab=icp` | 备案查询（原「企业身份」内的 ICP 区） | 仅 ROLE_OPS |
| `/seeds` | → `/collection?tab=targets` | `QueryRedirect`：保留原 query（`/seeds?project_id=N` → `/collection?tab=targets&project_id=N`）；目标自带的键与原 query 同名时以目标为准（按键合并，不是字符串拼接） |
| `/enterprise` | → `/collection?tab=enterprise` | `App.tsx` 的 `LegacyEnterpriseRedirect`：保留原 query，旧 `?tab=` 值映射 identity→enterprise、digital→digital、docs→docs、icp→icp，非法 / 缺省→enterprise（先删旧 `tab` 再写新值，不会出现两个 `tab`） |
| `/digital-assets` | → `/collection?tab=digital` | 保留原 query |
| `/local-documents` | → `/collection?tab=docs` | 保留原 query |
| `/cruise` | → `/planning` | 不变 |
| `/runs` | → `/planning?tab=batches` | 不变 |

- 合并表筛选一并进 query string：`?project_id=`（0 / 缺省＝全部资产组）、`?type=`（seed|enterprise|discovery）、
  `?status=`、`?q=`、`?page=`。切页签保留 `?project_id=` 等其余参数。
- 「最近访问的资产组」记在浏览器本地（zustand persist `collection-storage`）；`?project_id=` 深链优先。
- 随页面搬家同步改指向的入口：首页资产视角「资产组分布」的种子列（`/seeds?project_id=` →
  `/collection?tab=targets&project_id=`）、巡航页「发现与巡检」的待确认候选列与副标题、发现轮通知的
  文案与 `link`（`service/discovery_service.go`：`/projects/:id` → `/collection?tab=targets&project_id=:id`）、
  资产组详情页 `CollectOverviewCard`（「去确认候选域名」→ `/collection?tab=targets&project_id=:id&type=enterprise&status=candidate`）
  与 `ProjectAssessmentCard`（数字资产 / 种子下钻）、巡航编辑弹窗里「任务进度在…查看」的文案。

## 3. 接口（✅ 2026-12-28；只新增，既有接口形状不变）

### 3.1 `GET /api/collection/targets` —— 采集目标合并表（只读聚合）

UNION `seeds` ＋ `enterprise_candidates` ＋ `asset_candidates` 三表成一页行，不复制内容、不落新表；
写路径仍是各源既有接口。排序 `created_at desc, src, src_id desc`（翻页不重不漏）。

- 权限：`RequireAnyPermission("governance:read", "digital:read", "asset:read")`——与三个源各自的列表接口
  同档（`GET /seeds` governance:read、`GET /enterprise-entities/candidates` digital:read、
  `GET /projects/:id/candidates` asset:read）。**只返回调用方可读的源**：admin 三源全出；operator 三源
  全出；user / viewer 只有 `asset:read`，只见发现候选。这样 user/viewer 仍能看到今天在资产组详情页
  可见的发现候选，也不会经合并表读到原本 403 的种子值（授权目标信息）。
- 查询参数：

  | 参数 | 类型 | 说明 |
  | --- | --- | --- |
  | `project_id` | int64 | 0 / 缺省＝全部资产组 |
  | `type` | `seed` \| `enterprise` \| `discovery` | 只看一个源；缺省＝调用方可读的全部源。指定了不可读的源 → 403 |
  | `status` | string | 各源原生状态值：种子 `enabled` / `disabled`；企业候选 `candidate` / `imported` / `rejected`；发现候选 `pending` / `accepted` / `rejected` |
  | `q` | string | 值模糊匹配（ILIKE，`%` `_` 按字面处理） |
  | `page` / `page_size` | int | 默认 1 / 10，`page_size` 上限 100 |

- 响应：`{code, message, data: Row[], total, page, size}`，`Row`：

  | 字段 | 类型 | 说明 |
  | --- | --- | --- |
  | `src` | `seed` \| `enterprise` \| `discovery` | 来源表；前端行键用 `src:id` |
  | `id` | string | 源表主键（企业候选在 API 层本就是字符串，三类统一转字符串） |
  | `project_id` | int64 | 归属资产组 |
  | `kind` | string | 种子七类 / `domain`（企业候选恒为域名）/ 发现候选 `kind` |
  | `value` | string | 目标值 |
  | `source` | string | 发现候选：`crtsh` / `engine`；其余空 |
  | `entity_name` | string | 企业候选的归属企业；其余空 |
  | `confidence` | int | 发现候选 0–100；其余 0 |
  | `status` | string | 见查询参数 `status` |
  | `created_at` | timestamptz | 创建时间（三表都没有 `updated_at`） |
  | `decided_at` | timestamptz \| null | 发现候选的决策时间 |
  | `capability` | object \| null | 种子的能力配置（与 `GET /seeds` 的 `capability` 同一份，详情抽屉展示）；候选行与无配置的种子为 null |
  | `evidence` | string | 企业候选的 证据＝站点 ＋ 备案号（与 `GET /enterprise-entities/candidates` 的 `evidence` 同算式）；其余源为空串 |

- 错误：`type` 取值非法 → 400；`type` 指定了调用方不可读的源 → 403；一个可读源都没有 → 403（中间件）。

### 3.2 `PUT /api/seeds/:id` —— 种子启停

- 权限：`seed:write`（与 `DELETE /api/seeds/:id` 同档）。
- 请求体：`{"enabled": boolean}`（必填）。
- 语义：只改 `seeds.enabled`。计划仍存在，但 `DuePlans` / `ChangeTriggeredPlans` 的 where 已带
  `s.enabled`，停用后不再为它展开批次；重新启用即恢复原定节奏。
- 响应：`{code: 0, message: "已更新"}`；`id` 非法或缺 `enabled` → 400；种子不存在 → 404。

### 3.3 复用的既有接口（形状不变）

合并表与页签里的写动作全部走各源既有接口：`POST /projects/:id/seeds/collect`（种子收集，`seed:write`，
只对 domain / company / cert 种子生效）、`DELETE /api/seeds/:id`、
`POST /enterprise-entities/candidates/confirm|reject`（`digital:write`）、
`POST /projects/:id/candidates/decide`、`POST /projects/:id/discovery/run`（`asset:write`）、
`/enterprise-entities*`、`/digital-assets*`、`/digital-candidates*`、`/local-documents/*`、`/icp/queries*`。

## 4. 不变量

- 旧地址全部重定向且保留原 query；`/cruise` → `/planning`、`/runs` → `/planning?tab=batches` 不动。
- 既有 API 不改形状，只新增；`/api/collection/*` 组里原有的 `/plans` 两条不受影响。
- 原 `/seeds`（ROLE_ALL）与 `/enterprise`（ROLE_OPS）的角色档分别由 `/collection` 的 `targets` 页签与
  后四个页签承接，不收紧也不放开。
- 本页不发起对目标的新探测：采集动作只把种子排进既有串行收集队列（AGENTS 硬规则 1、4）。
