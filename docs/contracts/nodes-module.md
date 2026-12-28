# 节点模块路由契约（nodes-module）

> 本文档登记**节点域**（本机自动节点、执行型 / 代理型节点、瘦安装、出口隧道与任务出口）
> 新增或变更的路由，是这些接口的唯一契约：接口形态要改，先改本文再改代码。范围、口径与
> 安全规则以 [AGENTS.md](../../AGENTS.md) §2/§4.2 为准；运行手册（部署流程、隧道细节、
> 已知限制）在 [docs/backend/guide/nodes.md](../backend/guide/nodes.md)；视觉在
> [UI-DESIGN.md](../UI-DESIGN.md) §6.22/§6.24。响应包沿用 `{code, message, data}`（AGENTS §4.3）；
> 凭据不落盘、不回显，接口只出掩码（AGENTS §2.6）。

## 0. 范围与不变量

- 基线：`99bb250`（P0–P5 合入后的主干）。相对基线，主 Web 路由**新增 3 条、其余只改请求 /
  响应形状**；节点网关新增 1 条（不在主 Web 路由快照内，见 §D）。
- 全局不变量：
  1. 节点密钥只存哈希、只显示一次；SSH 凭据只在部署请求内存在，不落库、不写日志、不进响应。
  2. 隧道密钥、带 wrapper 的 LINK、SOCKS 凭据经 `internal/secretbox` 信封加密落
     `node_tunnels`（`docs/sql/migration_node_tunnels.sql`）；没有 `ZRE_SECRET_KEY` 直接拒绝接入，
     不降级成明文；接口与界面只给掩码。
  3. 出口 URL（含凭据）只经派发指令（WebSocket `scan`）下发到 worker 内存，或本机执行时现场
     解析；**绝不进** `tasks.config`、任务日志与任何 API 响应。
  4. 节点域所有写操作（接入、探测、删除、出口管理）写 `operation_logs`（`auditEgress`，
     `api/node_egress_tunnel.go`）。

## A. 主 Web 路由（`router/router.go`，路由快照内）

### A.1 新增（相对基线 +3）

| 方法 路径 | 权限 | 用途 |
| --- | --- | --- |
| `GET /api/nodes/egress` | 登录 | 出口隧道列表：`{list, total}`，每行是 `node_tunnels` 的掩码视图（`service.NodeTunnelView`：SOCKS 用户名首字符＋`***`，口令与 LINK 永不回显）＋内存态实时状态 |
| `POST /api/nodes/egress/:id/probe` | admin | 立即探测一条出口（不经 30 秒监督周期），结论落库；返回 `{id, running, ok, detail, at}`。该 id 此刻没有在跑的隧道时 404（提示重新接入） |
| `DELETE /api/nodes/egress/:id` | admin | 删出口节点：停引擎与可信登记、删 `node_tunnels` 行与代理池出口行、删代理型 `scanner_nodes` 行（写审计 `node.egress.delete`） |

`:id` 是 `node_tunnels.id`（int64）。`GET /api/nodes/egress` 登录即可读（出口行本身在代理池页
是管理员视图，这里只给状态概览）；探测与删除会改动平台出口行为，与 `/api/nodes/deploy` 同档位只给管理员。

### A.2 变更形状（路径与既有字段不变，只增）

| 路由 | 变更 |
| --- | --- |
| `GET /api/nodes`（列表与详情） | 节点对象加 `is_local`（`models/scanner.go:43`）：控制面启动注册的本机节点为 `true`，节点页据此标「本机」 |
| `POST /api/nodes/deploy` | 请求加三个可选字段：`kind`（`worker` 执行型，缺省｜`proxy` 代理型，其他值 400）、`full_upload`（true 恢复完整上传；Windows 恒完整上传）、`socks_port`（代理型的本机 SOCKS 端口，缺省从 10800 起自动分配）。`kind=proxy` 的响应在原有字段上追加 `kind` 与 `tunnel` 对象（`backend`/`mode=egress`/`id`/`relay_host`/`relay_port`/`socks_port`/`socks_username`（掩码）/`proxy_node{id,type,host,port}`），首次信任主机指纹时照旧带 `host_fingerprint`；执行型响应字段不变（`output` 改为 pier 状态摘要，见 §B.1） |
| `POST /api/tasks`、`PUT /api/tasks/:id` | 请求加可选 `egress_id`（代理池行 id）：创建与更新都校验「存在且是 socks5」（`service.ValidateTaskEgress`），不过时创建/更新被拒（业务错误，中文原因）；出口隧道此刻没在跑时任务派发失败并取消 River 作业 |
| `PUT /api/network/proxy/nodes/:id` | `source=tunnel` 的行（代理型出口）只允许改名称 / 地区 / 备注 / 启用；地址、类型与凭据改动返回 `ErrProxyNodeManaged`（受控豁免只认引擎登记的那个 ip:port） |
| `DELETE /api/network/proxy/nodes/:id` | `source=tunnel` 的行拒绝删除（避免留下没有出口的隧道记录与假在线节点），提示到节点页删对应节点 |
| `POST /api/network/proxy/nodes/:id/probe`、`POST /api/network/proxy/probe-all` | 隧道行走隧道探测（经引擎拨目标机），不走手工代理的探活路径 |

代理池整组挂在 `AdminMiddleware` 下（`router/router.go:681`），上述限制是组内行为细化。

## B. 节点网关路由（`SetupNodeGatewayRouter`，`/api/node/*`，节点密钥鉴权）

### B.1 新增

| 方法 路径 | 用途 |
| --- | --- |
| `GET /api/node/binary/version` | 纯文本返回当前托管 worker 二进制的版本（解压后内容 sha256 前 12 位，与自更新同一口径）。瘦安装引导脚本（`api/node_deploy_thin.go`）用它判断本地 worker 是否需要重新自取，避免整包下载只为比对版本 |

鉴权与其余 `/api/node/*` 相同：`NodeAuthMiddleware`（节点密钥，哈希比对），经节点专用 TLS 端口
（默认 9443）；本路由**不在主 Web 路由快照内**。托管包来源与种子逻辑见 `api/node_binary_seed.go`
（AGENTS §4.2「执行型瘦安装」）。

## C. 数据与安全边界（路由背后的不变量）

- `scanner_nodes` 加 `is_local`（`docs/sql/migration_node_is_local.sql`）；`node_tunnels`
  新表（`docs/sql/migration_node_tunnels.sql`），`proxy_nodes` 加 `source`（manual / tunnel）与
  可空 `tunnel_id`，`tasks` 加可空 `egress_id`。既有表列只增不改。
- 代理型出口是平台自己监督的本机 rem 客户端（`127.0.0.1:<port>`）：`internal/safehttp` 的
  可信本机出口登记处只在引擎拉起后登记、停掉即撤销，且只收环回字面 IP；出站两道守卫
  （`internal/outbound/policy.go` 出口复判、`NewProxyAwareDialer` 连接级校验）只对已登记的
  `ip:port` 放行；手工录入的环回代理照常被拒，直连拨号器与请求级 `CheckHost` 不认登记处。
- 主机指纹信任只有一套台账 `<数据目录>/ssh_known_hosts.json`（`internal/creds` 单写、TOFU
  判定、pier 只读核对）；换钥场景走请求字段 `overwrite_fingerprint: true`（基线已有字段）。

## D. 路由快照

改 `router/router.go` 必跑（AGENTS §8；基线快照 604 条）：

```sh
CONFIG_PATH=../config/config.yaml ZRE_ROUTE_SNAPSHOT=/tmp/routes.tsv \
  go test ./router -run TestRouteSnapshot -v
```

本批相对基线的快照差异恰好是 §A.1 的 3 条（`api.(*NodeHandler).ListEgressTunnels / ProbeEgressTunnel /
DeleteEgressTunnel`）；`GET /api/node/binary/version` 挂在节点网关路由器上，不出现在该快照里。

## 变更记录

- 2026-12-28 节点泳道（a 接入轮子 / b 本机自动节点 / c 代理型节点 / d 执行型瘦安装）落地，本文创建并登记
  §A/§B/§C 全部条目：Web 新增出口三路由；`/api/nodes` 加 `is_local`；`/api/nodes/deploy` 加
  `kind` / `full_upload` / `socks_port`（`kind=proxy` 响应追加 `kind` 与 `tunnel`）；任务两路由加
  `egress_id`；代理池对 `source=tunnel` 行的编辑 / 删除 / 探活限制；节点网关加
  `GET /api/node/binary/version`。偏离基线行为处：部署成功判定收紧为「等节点上线」（3 分钟，超时保留
  节点与隧道）；执行型 Linux 部署的 `output` 由启动命令输出改为 pier 状态摘要（上传 / 启动 / 健康检查
  结论与首次信任的主机指纹）。
