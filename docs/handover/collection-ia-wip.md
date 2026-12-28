# 信息收集模块重设计：中断时的交接（2026-12-28 17:05）

按用户指示「所有变更先提交、不管 CI、未完成的写到一个文档里一并提交到远端」。
本工作流在 16:47 因模型用量上限（code 1308）中断，本文档记录设计定案、各泳道状态与剩余工作。

## 设计定案（用户已拍板，不要改方向）

- 导航：信息收集下的种子 / 企业信息 / 数字资产 / 本地文档 / 备案合并为一个「采集目标」工作区，地址 `/collection?tab=targets|enterprise|digital|docs|icp`；旧地址 `/seeds`、`/enterprise`、`/digital-assets`、`/local-documents` 重定向；调度工作区「计划与调度」改名「巡航」（路径 `/planning`）。
- 资产组详情页：头部＝一行关键数字＋[立即采集]＋[巡航]＋更多菜单；巡航弹窗复用 CruiseEditDialog；采集进度条数据不够时新增聚合接口 `GET /api/projects/:id/collection-overview`。
- 任务详情页签：删「爬虫」页签留「URL」（爬虫的「目标」列并入 URL 表）；「端口」与「Web服务」合并为「端口与服务」页签（上下两段，不按单表合并）；**不设「来源」列**——`ListURLsByTask` 只查 `type='crawler'`（`repo/result_repo.go:559`），来源恒为爬虫，没有信息量。
- MCP：新增 5 个工具（`list_collection_targets`、`collect_seeds`、`set_seed_enabled`、`list_cruises`、`upsert_cruise`），巡航并入治理域 scope，`vuln_scan`/`bruteforce` 巡航在 governance:write 之上加 `scans:run` 运行时闸；旧工具全部保留，描述标废弃；工具面 112→117。
- 用户两条总原则：① 删掉多余的标语、说明文字和次要标签，删完看不懂就改布局；② 每次改动同时让用户体验、开发体验、AI Agent（MCP）体验都变好，且不破坏现有功能。

## 分支一览（都已推送到 `github.com/c1ayooo/4zreark`）

| 分支 | 基线 | 内容 | 状态 |
| --- | --- | --- | --- |
| `feat/collection-ia-tasks` | `cdf162a` | 任务详情页签去重：`50cc2ea` | 完成（自述 tsc/lint/build 通过） |
| `feat/collection-ia-mcp` | `cdf162a` | `68dd87c`（沿用预置后端：collection_targets_repo 与 SetSeedEnabled）＋`66dc73a`（5 个新工具、scope、契约文档） | 完成 |
| `feat/collection-ia-nav` | `cdf162a` | /collection 页面骨架、企业/数字资产/备案/本地文档组件迁入 `pages/collection/`、采集目标合并表后端、`nav.ts`、`App.tsx` 路由、`store/collection.ts` 等 | 在途，wip 提交，未提交过正式实现 |
| `feat/collection-ia-detail` | `cdf162a` | 详情页拆分 `pages/projects/detail/*`、巡航弹窗移到 `components/cruise/`、`collection-overview` 聚合接口（api/repo/service＋测试）、`router.go` | 在途，wip 提交 |
| `feat/collection-ia` | `564bbb1` | 串行版遗留：导航与预置后端（`api/collection_handler.go`、`api/governance_handler.go`、`repo/cycle_repo.go`、`router/router.go`、`repo/collection_targets_repo.go`＋测试、AGENTS、UI-DESIGN、arl-baseline、nav.ts）＋本文件 | 在途，wip 提交 |

## 各块剩余工作

### 导航与采集目标页（`feat/collection-ia-nav`）

- 收尾：完成 `/collection` 各页签与合并表的联通，删除不再使用的旧页面文件，`ProjectsPage` 里指向 `/seeds`、`/enterprise` 的链接改指新地址，旧地址重定向齐全。
- 跑 `npx tsc --noEmit`、`npm run lint`、`npm run build`；删掉解释性文字与次要标签。
- 注意：它与 `feat/collection-ia` 上的串行版遗留有重叠，合并时要去重（见下）。

### 资产组详情页（`feat/collection-ia-detail`）

- 收尾：头部一行数字＋[立即采集]＋[巡航]＋更多菜单；进度条用聚合接口，任务运行中每 5 秒轮询、无任务在跑时停轮询；统计失败显示错误与重试，不显示成 0；删除旧卡片组件（CollectOverviewCard、ProjectAssessmentCard 已删，检查引用）。
- 测试：聚合接口 service 层单测（不连库，仓储用假实现）已带，确认通过；前端三件套。
- **用户报告的痛点要复核**：「任务未完成的情况下企业信息内看不到数据」——详情页与企业面板的展示条件需要在浏览器里确认。

### 任务页签、MCP 工具

已完成，无剩余实现工作；等合并与统一门禁。

## 合并时要注意

- **基线不同**：泳道基于 GitHub master `cdf162a`，`feat/collection-ia` 在 `564bbb1`。合并泳道会把 `cdf162a` 一并带入；PR 相对 master 只显示泳道改动，属正常。
- **串行版遗留与泳道重叠**：`feat/collection-ia` 上的 `repo/collection_targets_repo.go`、`repo/cycle_repo.go` 的 SetSeedEnabled、router.go、api 两个 handler 与 nav/mcp 泳道重叠。MCP 泳道的 `68dd87c` 已经「原样沿用」了 `collection_targets_repo.go` 与 SetSeedEnabled 两个 hunks——合并时以泳道版本为准，串行版遗留里其余独有改动（nav.ts、AGENTS、UI-DESIGN、arl-baseline、api 两个 handler）逐一比对保留。
- 建议合并顺序：导航 → 资产组详情页 → 任务页签 → MCP。
- 之后：文档同步（AGENTS、UI-DESIGN、docs/contracts、导航 `nav.ts` 为唯一事实源）→ 独立终审（界面、开发、Agent 三视角）→ 最强门禁（gofmt/build/vet/go test 不连库、tsc/lint/build、路由快照）→ 推送建 PR（不自动合并）→ CI 修绿。

## 还没验证的

- **真实浏览器走查没做**：新导航、采集目标页、巡航入口与弹窗、任务页签、企业信息在任务未完成时的数据展示，都要点一遍再算完成。
- 带库用例本地没跑（未设 `ZRE_PG_PASSWORD` 自动跳过），交给 CI；不要在开发库上跑测试。
- **CI 没跑**：本次提交是用户指示的「先提交、不管 CI」，在途代码未保证能编译。

## 环境与约束

- 检出：`/home/c1ay/文档/zcode/4zrecon/.workflow/repos/` 下的 `4zreark-ui`（集成分支）与 `4zreark-ui-<lane>`（各泳道），origin 都已指回 GitHub。
- 工作流：运行 `dwfrun-082b931b`（stopped/provider），脚本 `.zcode/workflow-drafts/collection-ia.dwf.ts`；已关闭自动续跑，计划在用户自有 KEY 的额度 18:23:59 重置后切回 `account:bigmodel-individual-coding-plan` 续做。
- 中断前的未提交改动备份在 `.workflow/state/wip-20261228-1612/`。
- 主检出 `/home/c1ay/文档/zcode/4zrecon/4zreark` 与 :8080 开发实例都没动；Go 命令带 `GOWORK=off`；推送经 askpass（GH_TOKEN）与代理 `127.0.0.1:7897`。
- 信息收集缺陷的第二批清单见节点侧交接文档 `docs/handover/nodes-wip.md` 末节。
