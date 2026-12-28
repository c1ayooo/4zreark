# 节点方案与仓库整合：中断时的交接（2026-12-28 17:05）

这份文档是按用户指示写的：「所有变更先提交、不管 CI、未完成的写到一个文档里一并提交到远端」。
两条工作流（节点改造、信息收集重设计）在 16:47 因模型用量上限（code 1308）中断，本文档记录节点改造这条线的已完成、在途、未开始与后续步骤，供续做时对照。

## 已经发布到远端的成果（不在本仓）

| 仓库 | 版本 | 内容 |
| --- | --- | --- |
| `c1ayooo/4zatom` | v0.1.0 | 公共积木库：`ops`（4zops 的 ops/ 子集）、`herald`、`internal/sshtest` |
| `c1ayooo/4zrouter` | v1.0.0 | 4zpier 的 `pier/{deploy,tunnel,gostcmd}` 并入，新增 rem 引擎 |
| `c1ayooo/4zrecon` | v0.2.0 | 内核下沉 24 个新 API，独立复核通过 |
| rem v0.3.1 实测 | — | 出口型（目标机 `-s`、平台 `-c LINK -l socks5`）与回连型判定测试通过；反向拓扑（平台 `-s` 再开 socks5）不通，本期不做 |

## 本仓分支一览

所有分支都已推送到 `github.com/c1ayooo/4zreark`。基线：除注明外都是 `564bbb1`（GitHub master 已到 `cdf162a`，合并/PR 时注意）。

| 分支 | 内容 | 状态 |
| --- | --- | --- |
| `feat/nodes-atom-local` | 本机自动节点：`node.local_scan`（默认开、显式 false 可关、`ZRE_NODE_LOCAL_SCAN`）、master/all 等价、main.go 本机执行器与本地回退、`scanner_nodes.is_local`（`docs/sql/migration_node_is_local.sql`）、节点接口与页面「本机」标记、等待节点提示按停用场景分流 | 完成，提交 `b2156e3`，自述检查全绿 |
| `feat/nodes-atom-kadopt` | 采用 4zrecon v0.2.0：适配层与 service 删除约 1000 行与内核重复的实现（hunt、游标引导、EnsureSchema、regexps→DSL、推演/条目名/URL 解析、L1 补充规则与投毒打分、发布器、错误脱敏） | 完成，提交 `0bbc8cb`、`6705ac6` |
| `feat/nodes-atom-fpfix` | 指纹落库修复：执行器不再剥空技术栈，规则名按 `lower(name)` 映射（`d1b682c`）＋一个 wip 提交（临时基准测试文件 `scanner/fingerprint/zz_tmp_bench_test.go`） | 在途，回归测试与吞吐问题未做完 |
| `feat/nodes-atom-wheels` | 接入轮子：隧道与部署改调 4zrouter/pier（12 个文件改动＋新增 `api/node_deploy_pier_test.go`） | 在途，wip 提交，未验证编译 |
| `wip/flash-node-tunnel` | 早期 flash 模型写的同一批隧道/部署改动 | 仅留档备份，**不要合入**——与 wheels 是同一工作的两个版本，以 wheels 为准 |
| `feat/nodes-atom` | 本文件所在分支 | 尚未合入任何泳道 |

## 各块剩余工作

### 接入轮子（`feat/nodes-atom-wheels`，在途）

- 完成 `api/node_tunnel.go`（SSH 起服务端、提取 LINK、本机起客户端、恢复逻辑改调 `4zrouter/pier/tunnel` 的 rem 引擎；隧道记录从 /tmp 的 json 改到 datadir，0600）与 `api/node_deploy_handler.go`（上传、起进程、健康检查改 `pier/deploy`）。
- 主机指纹信任只用一套机制：优先把现有 `internal/creds` 作为拨号器注入 pier，不行再换 `4zatom/ops` 的信任记录并删掉重复那套。
- 对外 HTTP 接口形状不变；Windows 的 PowerShell 路径不动；密钥、LINK、SOCKS 凭据不进日志；SQL 只在 repo 层；后台协程走 GoSafe。
- 更新受影响测试（假 rem 脚本或 pier 注入点），跑 gofmt、`go build ./...`、`go vet`、`go test ./api/...`。

### 指纹流水线（`feat/nodes-atom-fpfix`，在途）

- 已修「识别到了却没落库」：执行器不再剥空技术栈，规则名按 `lower(name)` 映射。
- 剩余：确认回归测试覆盖根因并先失败后通过；处理诊断指出的指纹阶段吞吐瓶颈（1632 个站点 80 多分钟只完成 1 个）；跑 gofmt/build/vet 与 `go test ./service/... ./scanner/...`；`zz_tmp_bench_test.go` 是临时文件，决定去留。

### 代理型节点（未开始）

设计已定：目标机跑 `rem -s`，平台 `rem -c <LINK> -l socks5://user:pass@127.0.0.1:<port>`，SOCKS 凭据平台侧随机生成。

- 幂等 SQL（`docs/sql/`，按内容命名，`apply_all.sh` 与启动自检登记）：新表 `node_tunnels`（bigserial、timestamptz、状态与探测结果 jsonb）；`proxy_nodes` 加 `source`（manual/tunnel）与可空 `tunnel_id`；`tasks` 加可空 `egress_id`。
- 服务：隧道密钥、LINK、SOCKS 凭据用 `internal/secretbox` 加密落库，接口与界面只给掩码；调 `4zrouter/pier/tunnel`；启动恢复、删除或吊销时联动停止；探测结果定时更新。
- 出口进代理池：`proxy_nodes` 一行 type=socks5、host=127.0.0.1、source=tunnel；`internal/outbound` 三域策略不改接口即可选它。
- 任务出口：带 `egress_id` 时给 gogo/spray 传 `--proxy`、katana 传 `-proxy`；safehttp 与范围守卫不放松；端口扫描经 SOCKS 只能 connect 探测，文档注明。
- 界面：接入向导加「执行型 / 代理型」切换、出口节点列表与状态（先在 `docs/UI-DESIGN.md` 登记）。
- 测试：argv 组装、加密落库与掩码、出站解析到隧道出口（均不连库）。

### 执行型瘦安装（未开始）

- 部署只上传 rem 与引导配置（节点密钥、platform_url、platform_ca），用 `pier/deploy` 装成服务；worker 本地无二进制或版本落后时经隧道自取 `/api/node/binary`（带节点密钥、校验平台 CA），工具走 `/api/node/tools`；平台侧等节点心跳上线即算成功。
- 「完整上传」保留为可选项（请求字段默认瘦安装），接口形状不变，Windows 路径不动。
- 测试：引导脚本参数组装、首次启动自取逻辑（httptest 假网关）。

## 后续步骤（按原定工作流顺序）

1. 合并各泳道到 `feat/nodes-atom`（顺序：接入轮子 → 本机自动节点 → 内核采用 → 指纹修复；代理型节点与瘦安装随后第二批合入）。
2. 文档同步（AGENTS §4.2/§5、`docs/backend/guide/nodes.md` 重写、docs/contracts 路由登记、UI-DESIGN 核对、NOTICE 补 4zatom 与 4zrouter 来源）。
3. 独立终审（重点：凭据是否明文、safehttp 与范围守卫是否被放松、SQL 是否跑出 repo 层、后台协程是否裸 go、文档与实现是否一致）。
4. 最强门禁：gofmt、`go build ./...`、`go vet`、`go test ./...`（不连库）、`npx tsc --noEmit`、`npm run lint`、`npm run build`、路由快照对比（`CONFIG_PATH=../config/config.yaml ZRE_ROUTE_SNAPSHOT=<file> go test ./router -run TestRouteSnapshot`，工作目录 router/）。
5. 推送并建 PR（不自动合并）；等 GitHub Actions CI（含带库测试与 govulncheck）修到绿。
6. CI 绿后给 4zpier、4zops、4zherald 推送 README 迁移说明并归档（**目前都还没归档**）。

## 环境与约束

- 检出：`/home/c1ay/文档/zcode/4zrecon/.workflow/repos/` 下的 `4zreark`（集成分支）与 `4zreark-<lane>`（各泳道）；各泳道检出的 origin 已指回 GitHub。
- 工作流：节点改造运行 `dwfrun-a105ede1`（stopped/provider），脚本 `.zcode/workflow-drafts/4z-仓库整合与节点方案实施4zatom--4zrouter--4zrecon--4zreark.dwf.ts`；已关闭自动续跑，计划在用户自有 KEY 的额度 18:23:59 重置后切回 `account:bigmodel-individual-coding-plan` 续做。
- 中断前的未提交改动备份在 `.workflow/state/wip-20261228-1612/`；早期 flash 版补丁在 `.workflow/state/wheels-flash-wip.patch`。
- **CI 没跑**：本次提交是用户指示的「先提交、不管 CI」，在途代码未保证能编译。
- 带库测试只能在 CI 或 `scripts/ci_db.sh` 的专用容器里跑，不要连 127.0.0.1:25433 的开发库。
- 主检出 `/home/c1ay/文档/zcode/4zrecon/4zreark` 与 :8080 开发实例都没动。
- Go 命令带 `GOWORK=off`（上层有 go.work）；GitHub 推送经 askpass（`~/.config/4zrecon/github.env` 的 GH_TOKEN）与代理 `127.0.0.1:7897`，凭据不落盘不回显。

## 后续第二批（信息收集缺陷，尚未开始）

1. crt.sh 进任务流水线子域源（现在只有 quake/zoomeye＋brute；crt.sh 只在独立发现轮且每项目最多 5 根域）。
2. 泛解析一票否决加到候选转正、建站、探测、入种子各处（现在只有 brute 一层过滤）。
3. brute 跳过泛解析根域＋目标级并发（200 目标串行、每目标 1351 次 DNS 探测太慢）。
4. 一键侦察默认只扫输入域名＋子域，「全种子库」改勾选。
5. email 指纹规则用了 Go 正则不支持的前瞻 `(?!`，整条被跳过。
6. 子域自动入种子（用户已定）：同根域子域发现即 upsert domain 种子（`source=discovered`，幂等）＋建站；新根域仍走候选人工确认（授权边界）；泛解析否决前置到入种子之前；项目级开关默认开。
