# 资产组详情页接口契约（project-detail）

> 本文档登记资产组详情页 `/projects/:id` 重排（UI-DESIGN §6.12「详情页」）**新增**的只读接口与
> 共用组件去向。原则：既有接口一律不改形状，只新增；接口形态要改，先改本文再改代码。
> 口径以 [AGENTS.md](../../AGENTS.md) §4.3 / §4.6 为准，视觉以 [UI-DESIGN.md](../UI-DESIGN.md) 为准。
> 页面路由（`/projects/:id?tab=…`）登记在 UI-DESIGN §4，本文只管 HTTP 接口。

## 1. 聚合接口 `GET /api/projects/:id/collection-overview`

详情页头部关键数字、采集进度条、巡航摘要一次取齐（之前要 `collection-state` ＋ `collect-overview` ＋
`cruise/status` ＋ `GET /cruises` 四五个请求，且巡航无法按资产组过滤）。

- 权限码：`project:read`（与 `/projects/:id/collection-state`、`/collect-overview` 同档）。
- 分层：SQL 在 `repo/collection_overview_repo.go`，编排在 `service/collection_overview_service.go`
  （`CollectionOverviewService.Build`，仓储经接口注入以便单测），处理器 `api/collection_overview_handler.go`，
  路由注册在 `router/router.go` 的资产组路由段。
- **响应不含任何种子值、扫描目标、企业关键词以外的授权目标信息**：巡航摘要刻意不带 `targets`，
  企业 / 备案阶段只回计数与状态。`user` / `viewer` 角色本就能读 `GET /cruises`（仅登录态）与
  `collect-overview`（`project:read`），本接口不扩大可见面。
- **任一数据源读取失败即整体失败**（`code` 非零、中文原因）：头部数字宁可显示「—」＋重试，
  也不能因某个子查询失败而显示成 0。

### 1.1 响应 `data`

```json
{
  "project_id": 12,
  "counts": { "sites": 120, "domains": 45, "endpoints": 300, "vulns": 7, "pending": 3 },
  "stages": [
    { "key": "enterprise", "label": "企业征信", "status": "running", "found": 32,
      "running_jobs": 1, "detail": "", "updated_at": "2026-12-28T10:00:00+08:00" },
    { "key": "icp",        "label": "备案",     "status": "done",    "found": 18,
      "running_jobs": 0, "detail": "", "updated_at": "2026-12-27T09:12:00+08:00" },
    { "key": "engine",     "label": "测绘引擎", "status": "error",   "found": 240,
      "running_jobs": 0, "detail": "测绘引擎查询失败：会话过期", "updated_at": null },
    { "key": "domain",     "label": "子域",     "status": "running", "found": 45,
      "running_jobs": 1, "detail": "子域枚举", "updated_at": "2026-12-28T10:05:00+08:00" }
  ],
  "tasks": [
    { "id": "…24 位 hex", "name": "信息收集 · 示例", "type": "collection", "status": "running",
      "progress": 45, "current_module": "subdomain", "created_at": "…", "started_at": "…" }
  ],
  "cruises": [
    { "id": "…24 位 hex", "name": "每日资产巡航", "status": "enabled", "cron_expr": "0 2 * * *",
      "schedule_label": "每天 02:00", "kind": "scan", "task_type": "subdomain",
      "target_source": "project", "last_run_at": "…", "next_run_at": "…", "last_status": "success",
      "last_task_id": "…" }
  ],
  "running": true
}
```

| 字段 | 口径 |
| --- | --- |
| `counts.sites` | `sites` 本组行数 |
| `counts.domains` | 本组站点按 `host` 去重数（与 `GET /assets?kind=domain` 的 `total` 同口径） |
| `counts.endpoints` | `site_endpoints` 经站点归属本组的行数（与 `collection-state.endpoints` 同口径） |
| `counts.vulns` | `vulnerabilities` 经 `task_id → tasks.project_id` 关联本组的行数（漏洞表无 `project_id`） |
| `counts.pending` | `asset_candidates.status='pending'` ＋ `enterprise_candidates.status='candidate'` |
| `stages[]` | 固定四项、固定顺序（enterprise → icp → engine → domain）；各自独立判定，不表示串行依赖 |
| `stages[].status` | `running`（进行中作业数 > 0，子域阶段含排队中任务）｜`error`（最近一条失败：企业 / 备案表是 `status='error'`，任务是 `failed`）｜`done`（有成功记录，或最近一条是 `done` / `canceled`）｜`idle`（从未跑过）；优先级 running > error > done > idle。任务的 `cancelled` / `paused` 既不算进行中也不算成功记录，只看有没有 `completed` |
| `stages[].found` | 企业征信＝`enterprise_entities` 行数；备案＝`icp_filings` 行数；测绘引擎＝`asset_candidates` 行数；子域＝站点去重 host 数 |
| `stages[].running_jobs` | 企业征信＝`enterprise_jobs.status='running'`；备案＝`icp_queries.status in (queued,running)`；测绘引擎＝`seed_collection_jobs.status in (queued,running)`；子域＝`tasks.status in (pending,running)` |
| `stages[].detail` | 失败原因（最近一条的 `error` / `last_error`，仅 `error` 态带出）；`running` 态：子域＝进行中任务的当前模块名（`progress_details.current_module` 原值，前端映射中文），测绘引擎＝`收集队列 N 个作业`；其余空串 |
| `tasks[]` | 本组最近 5 条任务（`created_at` 倒序），供进度条「子域」阶段显示进行中任务 |
| `cruises[]` | `cruise_tasks.project_id = :id` 的全部巡航（`updated_at` 倒序），**不含 `targets` / `config` / `digital`**；编辑前仍需 `GET /cruises/:id` 取全量 |
| `cruises[].schedule_label` | 中文 cron 摘要（`service.CronScheduleLabel`）：`M H * * *`→`每天 HH:MM`；`M H * * D`→`每周X HH:MM`（D 支持 0–7 与 SUN…SAT）；`M H D * *`→`每月 D 日 HH:MM`；`0 * * * *`→`每小时`；`0 */N * * *`→`每 N 小时`；`*/N * * * *`→`每 N 分钟`；含列表 / 区间的表达式与其余形态原样返回 |
| `running` | 任一阶段 `status == "running"`；前端据此决定是否每 5 秒轮询 |

### 1.2 错误

| 情形 | HTTP | `message` |
| --- | --- | --- |
| `id` 非法 | 400 | `非法资产组 ID` |
| 资产组不存在 | 404 | `资产组不存在` |
| 数据源读取失败 | 200 ＋ `ErrCodeDatabaseError` | 仓储层中文上下文：`统计资产组规模失败: …` / `统计企业采集阶段失败: …` / `统计备案查询阶段失败: …` / `统计发现轮阶段失败: …` / `统计信息收集任务阶段失败: …` / `读取资产组任务失败: …` / `读取资产组巡航失败: …`；不回半截响应 |

## 2. 端口聚合 `GET /api/projects/:id/ports`

「端口」页签的数据源——此前项目级没有端口视图（`site_endpoints` 只按入口逐行列出）。

- 权限码：`project:read`。SQL 在 `repo/collection_overview_repo.go`（`ListProjectPorts`），处理器
  `api/collection_overview_handler.go`。
- 参数：`q`（端口号前缀匹配，可空）、`page`（默认 1）、`page_size`（默认 20，上限 100）。
- 口径：`site_endpoints e JOIN sites s ON s.id = e.site_id WHERE s.project_id = :id`，
  `GROUP BY e.port, e.scheme`，`hosts` ＝ `count(distinct e.host)`，`sites` ＝ `count(distinct e.site_id)`，
  `last_seen` ＝ `max(e.last_seen_at)`；按 `hosts` 倒序、再按端口升序。

```json
{ "code": 0, "message": "success", "data": [ { "port": 443, "scheme": "https", "hosts": 120, "sites": 130, "last_seen": "…" } ],
  "total": 3, "page": 1, "size": 20 }
```

## 3. 共用组件去向（2026-12-28）

| 组件 | 原位置 | 现位置 | 说明 |
| --- | --- | --- | --- |
| `CruiseEditDialog` | `pages/planning/components/` | `components/cruise/` | 抽到公共位置；props 改为 `mode: 'create' \| 'edit'`——create 态调 `POST /api/cruises`（此前 `cruiseApi.createCruise` 全仓无调用点），归属资产组可由 `lockProjectId` 锁定；`/planning` 与资产组详情页共用 |
| `CruiseLogsDialog` | `pages/planning/components/` | `components/cruise/` | 同步抽出，内容不变 |
| `ProjectAssessmentCard` | `components/projects/` | 删除，内容改为 `pages/projects/detail/AssessmentDialog.tsx` | 评估卡片本体删除；重新评估 / 风险下钻 / 立即清理三项操作收进详情页「更多 → 资产面评估」 |
| `CollectOverviewCard` | `components/projects/` | 删除 | 头部数字与进度条由聚合接口承接；采集任务表与质量信号并进详情页「采集目标 → 企业采集」子分段 |
| `GitHubMonitorPanel` / `DiscoveryCandidatesPanel` / `OnboardDialog` / `ProjectFormDialog` | `components/projects/` | 不动 | 详情页继续引用 |

## 4. 既有接口（形状不变，详情页仍在用）

| 接口 | 用途 |
| --- | --- |
| `GET /api/projects/:id` | 资产组资料（名称 / 编码 / 地区 / 图标 / 暂停态 / 集团） |
| `GET /api/projects/:id/collect-overview` | 「企业采集」子分段：采集任务表与质量信号 |
| `GET /api/projects/:id/seeds/collect/jobs` ＋ `POST …/seeds/collect` | 「收集队列」与「立即采集」/「收集选中」/「全部收集」 |
| `GET /api/seeds?project_id=`、`GET /api/seeds/domain-counts`、`POST /api/seeds`、`POST /api/seeds/batch`、`DELETE /api/seeds/:id`、`POST /api/seeds/:id/restart-preview|restart` | 种子表与重建计划 |
| `GET/POST/PUT/DELETE /api/plans*`、`GET /api/runs?project_id=`、`POST /api/runs/:id/execute` | 监控计划与执行批次 |
| `GET /api/projects/:id/candidates*`、`POST /api/projects/:id/discovery/run` | 发现候选 |
| `/api/cruises*` | 巡航弹窗的建 / 改 / 启停 / 执行 / 日志 / 删除（写接口 `cruise:write`） |
| `/api/projects/:id/github-monitor/*` | GitHub 监控子分段 |
| `GET /api/assets?…&project_id=`、`/api/vulnerabilities?project_id=`、`GET /api/changes?project_id=` | 资产 / 子域名 / 端点 / 漏洞 / 变更页签 |
