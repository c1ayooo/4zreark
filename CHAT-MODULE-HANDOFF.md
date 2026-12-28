# 对话模块 · 收尾清单（2026-12-28 17:00 封版）

本文件登记「对话独立模块」改造在**当前提交点的完成状态与全部未完成事项**。
按用户指示封版：不等 CI、不等工作流收尾，先全部提交。分支 `feat/chat-module`，
隔离 worktree `4zreark-chat/`，基座 master `663e65b`（主仓 master 现已被另一条
工作流线推进到 `cdf162a`）。

## 一、已完成的提交（4 个）

| 提交 | 内容 |
| --- | --- |
| `54736d1` | eino v0.9.22 → v0.9.24；MCP `Dispatch` 统一入口＋chat 虚拟主体（非持久化合成 key） |
| `46f43c1` | 6 个情报 MCP 工具（intel:read/intel:write）；会话分页/置顶/搜索；`chat_tool_calls` 台账；`llm_usage` 归属列；模型用途配置；`GET /api/llm/usage`；迁移 `docs/sql/migration_chat_module.sql` |
| `efb4130` | adk 工具循环（MaxIterations=8、token 预算、load_skill 三来源）；`/chat` 前端整页（多会话并行流式）；写操作闸门＋确认/拒绝端点；设置页工具能力徽标与用量卡；SKILL.md 分层与 initialize 按 key 生成；非对话模型调用点统一记账；AGENTS/UI-DESIGN/arl-baseline/intel-module 四文档同笔 |
| `5d4f999` | 手工终审修复：确认流 TOCTOU 双执行加固（`ClaimForConfirm` 原子认领 pending_confirm→executing、`Deny` 互斥、`Confirm` 只从 executing 收尾）＋ R-T8 权限边界测试 `test/chat_route_permission_test.go` |

## 二、已验证的门禁（手工跑过，全绿）

- `gofmt -l` 为空；`go build` / `go vet` 通过；无库 `go test ./...` 全绿
- `tsc --noEmit` / `npm run lint` / `npm run build` 零错误
- 路由快照先拍后比零差异（623 条路由，chat 相关 12 条）
- 带库全套（独立容器 `postgres:16-alpine`，端口 25434，已回收）除下述两个主仓既有缺陷用例外全绿

## 三、未完成事项

### 1. 独立三视角终审未跑完（工作流被用量上限与凭据失效打断，默认放弃）
- 原运行 `dwfrun-f485be69`：16:10 停于 individual-plan 账号 1308（限额）。
- 16:45 按用户指示改走 bigmodel-api key（settings-only AmendWorkflow，同模型同档位）
  → 新运行 **`dwfrun-6125402d-7ef7-4358-ba01-901dae96d442`**，16:47 停于 bigmodel-api
  1308，随后该账号**登录态过期（auth_failed）**——不会再自动续跑。
- 未做：安全与权限 / 设计与契约 / 文档与测试 三个独立复核员的审查（三次启动均被掐）。
  手工已做过安全/权限视角（产出即 `5d4f999`），另两个视角未覆盖。
- **用户已拍板封版（不等 CI、全部提交），默认放弃该运行**，直接走下面的合并流程。
- 若日后想补三路独立复审：重新登录 bigmodel-api 后 `ResumeWorkflowRun`
  （`dwfrun-6125402d`，已完成步骤从 journal 回放），其剩余即
  「三路独立复审 → 门禁复跑 → 收尾提交 → 报告」；若运行在其他 key 上续跑并完成，
  子代理模型需改回 `account:bigmodel-individual-coding-plan/GLM-5.3-Flash$high`
  （用户「到点了再换回去」，settings-only AmendWorkflow）。

### 2. 合并回 master（未做）
- `git merge feat/chat-module`（或 rebase 到 `cdf162a`）。
- 预期冲突文件：`router/router.go`、`service/mcp_scopes.go`、`service/mcp_skill_export.go`、
  `service/mcp_service.go`、`docs/sql/apply_all.sh`、`repo/repo.go`、`AGENTS.md`、
  `docs/UI-DESIGN.md`、`frontend/src/components/layout/nav.ts`。
- 合并后跑 `bash scripts/ci_db.sh test`（25433）与前端三门禁；改路由必跑路由快照。

### 3. 上线前必做
- **先灌库再启新二进制**：对 dev 库执行 `docs/sql/apply_all.sh`
  （启动自检要求 `chat_tool_calls` 表存在；zre schema 需 `PGOPTIONS='-c search_path=zre,public'`）。
- 浏览器实测 `/chat`（多会话、流式、工具卡片、确认卡）与侧栏顺序：
  **总览 / 对话 / 信息收集 / 代码审计 / 威胁情报 / 系统**。

### 4. 主仓既有缺陷（与本分支无关，文件未被本分支改动，建议 master 单独修）
- `TestDictPathCandidatePipeline`：在复用库上被自己的驳回回写残留（dict_learning denied=t）
  卡死；首次运行必过，主仓 ci_db 每次全新容器故从未暴露。
- `TestVulnVerifyEnqueueDedup`：满载下与 river 队列竞态（断言在途任务数），单跑稳定通过。

### 5. 遗留小问题
- `IntelDetailPage.tsx` 把规则生成的 FOFA/鹰图语句标成「AI 生成」（既有误标，非本模块引入）。
- 前端 `ChatWorkspace.tsx` 已成无路由引用的遗留死代码（`api/chat.ts` 保留旧签名保其过 tsc），
  可在后续清理。
