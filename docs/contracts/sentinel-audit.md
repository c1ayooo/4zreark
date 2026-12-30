# 契约：仓级 AI 审计（sentinel-audit）

状态：✅ 定案（2026-12-30，ArgusMind 融合·全量落地）。本文件是审计任务工作区的
唯一事实源：路由、状态机、预算键、证据口径、MCP 工具。偏离必须回写本文。

## 0. 定位与硬边界

- 三层模型：`sentinel_audit_session`（仓库@SHA 一次审计）→ `sentinel_audit_unit`
  （语言×风险类别）→ `sentinel_audit_chain`（Source→Sink 证据链）。
- 存量表（repo/commit/judgment/finding/artifact/run）不动；链路经 `finding_id`
  挂现有发现闭环，机器验证仍由 pocsmith 写 `finding.verified_at`。
- **证据纪律**：链路 `verdict ∈ {vulnerable, not_vulnerable, inconclusive}`，
  证据不足/失败/超预算一律不是 `not_vulnerable`；`confirmation_status` 与
  verdict 正交，只有质疑者 `ai_confirmed` 才落 finding；「AI 复核通过」≠「已验真」。
- 链路节点必须带 `path/sha/line_start/line_end`，snippet 逐字来自该 SHA 的
  mirror 读取；路径硬校验（相对、无 `..`、文件存在于该 SHA）。
- 模型调用全部记 `llm_usage`（purpose=`sentinel_audit`）并计入会话预算。

## 1. 状态机

### session.status

```
draft → planning → awaiting_approval → running ⇄ paused
                     │（auto_approve 直达 running）      ├→ completed
                     │                                  ├→ budget_exhausted
                     │                                  ├→ failed
                     └→ rejected / cancelled ───────────┘（cancelled 任意态可达）
```

- `awaiting_approval`：计划已生成待人工编辑/批准；批准接口带回编辑后的 plan。
- `paused`：纯状态位；worker 每步检查，非 running 即 `river.JobSnooze(30s)`，
  恢复置 running 后自然续跑，无需重建作业。
- `budget_exhausted`：tokens 或墙钟超限；已完成链路保留，未完成按失败计。

### unit.status：`pending / running / completed / failed / skipped / carried_over`

### chain.status：`pending / running / completed / failed / skipped`

### chain.verdict（分析器三态）与 confirmation_status（质疑者四态）

| 字段 | 取值 | 说明 |
| --- | --- | --- |
| verdict | `vulnerable` / `not_vulnerable` / `inconclusive` | 链路分析结论；分析失败时 verdict 保持空、status=failed |
| confirmation_status | `ai_confirmed` / `ai_refuted` / `inconclusive` / `needs_review` | 独立上下文质疑者复核；只对 vulnerable/inconclusive 触发 |

## 2. 预算键（session.budgets jsonb，缺项回落 yaml 默认）

| 键 | 默认（config.SentinelAuditConfig） | 说明 |
| --- | --- | --- |
| `max_tokens` | 2,000,000 | 会话 token 总预算（prompt+completion） |
| `max_tokens_per_chain` | 200,000 | 单链路预算 |
| `max_chains_per_unit` | 50 | 单单元最多链路 |
| `max_branch_fanout` | 4 | 链路分析单步分叉上限 |
| `max_chain_depth` | 12 | 单链路最多节点 |
| `max_wall_minutes` | 120 | 会话墙钟上限 |
| `tool_iterations` | 12 | 工具循环单次上限 |

预算扣减是单条条件 UPDATE（`stats.tokens_used + delta ≤ budgets.max_tokens`），
失败即拒绝并把会话置 `budget_exhausted`；不允许事后把超支链路改判安全。

## 3. 路由（前缀 `/api/sentinel`，权限码沿用 `sentinel:read` / `sentinel:write`）

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| POST | `/audit/sessions` | write | 创建会话 `{repo_id, sha, mode, base_sha?, scope?, budgets?, model?, auto_approve?}`；sha 过十六进制校验且 mirror 存在 |
| GET | `/audit/sessions` | read | 分页列表，筛选 `repo_id/status` |
| GET | `/audit/sessions/:id` | read | 会话详情＋units 汇总 |
| GET | `/audit/sessions/:id/units` | read | 单元列表（分页） |
| GET | `/audit/sessions/:id/chains` | read | 链路列表（分页，筛 verdict/confirmation_status/status/unit_id） |
| GET | `/audit/sessions/:id/events` | read | `after_seq` 续传（复用 run/run_event，run_type='audit'） |
| POST | `/audit/sessions/:id/approve` | write | body=编辑后的 plan；冻结计划并入队 unit sink 作业 |
| POST | `/audit/sessions/:id/pause` / `resume` / `cancel` | write | 状态位操作 |
| POST | `/audit/sessions/:id/chains/:chainId/requeue` | write | 手动重跑单链（failed/skipped） |
| POST | `/audit/sessions/:id/chains/:chainId/recheck` | write | 第二意见：可选 `model` 覆盖，新开质疑者上下文 |
| GET | `/repos/:id/tree` | read | `?sha=&path=&limit=` 文件树（blob 列表，truncated 标记） |
| GET | `/repos/:id/file` | read | `?sha=&path=&limit=` 读文件（256KiB 截断） |
| GET | `/commits/:id/judgments` | read | 多判定列表（既有 `ListJudgmentsByCommit`） |

## 4. River 作业链（队列 `sentinel_audit`，MaxWorkers=cfg.Audit.Workers，JobTimeout 10m）

```
sentinel_audit_plan{SessionID}
  → (approve) sentinel_audit_unit_sink{SessionID, UnitID}      逐单元
      → sentinel_audit_chain{SessionID, ChainID}               逐链路
          → sentinel_audit_chain_confirm{SessionID, ChainID}   vulnerable/inconclusive 时
  → sentinel_audit_finalize{SessionID}                          收尾统计
```

- 作业全部 `river:"unique"`（按 SessionID/UnitID/ChainID 去重）；幂等：重复投递
  由数据库状态短路（已 completed 的 unit/chain 直接跳过）。
- 失败语义照 `sentinelJobError`：限流 snooze 5 分钟、配置/永久错误 JobCancel；
  chain/unit/session 落 error 字段，绝不静默改判。
- 会话暂停＝状态位；worker 每步检查 `session.status != running` 即 Snooze(30s)。

## 5. ai_confirmed 的落发现路径（共享 finalize）

`finalizeSecurityFinding(ctx, commitID, judgmentID, verdict, opts)` 由三处共用：
内部 `Judge` 命中、MCP `sentinel_submit_judgment`（新增可选 `enqueue_pipeline`，
默认 false 保持旧行为）、审计链路 `ai_confirmed`。包含：建/取 finding → grade →
`enrichFindingAsync` → `EnqueueArtifactsOrDefault`（severity high/critical 或 S 级）
→ `notifyJudgeHit`。审计链路的 judgment `model = "audit:<session_id>"`，
`(commit_id, model)` 幂等——同一会话重复确认不重复落判定。

## 6. 增量审计

`mode=incremental` 必带 `base_sha`：`git diff --name-only base..sha` 得变更面 →
计划阶段的 path_scope 聚焦受影响路径；上一 completed 会话中路径与变更面不相交的
链路整行复制为新会话 `carried_over` 链路（verdict/confirmation 继承，不重跑）。

## 7. MCP 工具

| 工具 | scope | 说明 |
| --- | --- | --- |
| `sentinel_list_tree` | sentinel:read | {repo_id, sha, path?, limit?} |
| `sentinel_read_file` | sentinel:read | {repo_id, sha, path, limit?} |
| `sentinel_list_audit_sessions` | sentinel:read | {repo_id?, status?, page?, page_size?} |
| `sentinel_get_audit_session` | sentinel:read | {session_id}（含 units/chains 汇总） |
| `sentinel_list_audit_chains` | sentinel:read | {session_id, unit_id?, verdict?, confirmation?, page?, page_size?} |
| `sentinel_create_audit_session` | sentinel:write + llm:invoke | 同 POST /audit/sessions |
| `sentinel_submit_judgment`（改） | sentinel:write | 新增可选 `enqueue_pipeline`；走共享 finalize |

## 8. 前端

- 导航：代码审计模块第 5 工作区「审计任务」（`/sentinel/audit`，详情 `/sentinel/audit/:id`，
  ROLE_ALL；写操作按钮后端 403 兜底）。旧 `/sentinel/audit/tasks` 重定向改指新页。
- 列表页：会话表＋新建弹窗；详情页：双栏工作台（左=计划编辑/TODO/事件，右=链路画布），
  事件↔链路互定位；发现详情挂 `FindingChainCard`。
- 视觉与组件规格见 UI-DESIGN §6.24。

## 9. 补充语义（E2E 后定案，2026-12-30）

- **completed 的判定**：finalize 在「无 pending/running 工作项且全部单元终态」时把
  会话置 completed——**存在 failed 链路不阻塞完成**（失败是结果之一，重跑通道兜底）；
  覆盖率统计里能看到 failed 数。
- **completed 会话上的链路重跑**：允许（第二意见同理）。结论刷新、发现重建（同
  judgment 幂等），会话状态不再翻转。
- **暂停中的会话**：finalize 只刷新统计不收尾；恢复后继续。
- **audit 作业的会话闸**：`running / planning / completed` 放行，`paused` →
  Snooze(30s)，其余终态静默放弃（幂等，不算失败）。
