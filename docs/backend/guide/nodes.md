# 节点管理 (Node Management)

节点管理页用于签发/吊销节点密钥、查看在线状态和调度扫描任务。当前架构是
**Master–Worker + River 队列 + 节点密钥**：

- **Master（控制面）**：持有 PostgreSQL 和 River 队列，负责 Web/API、巡航、治理、
  情报轮询，以及通过**独立的 HTTPS/WSS 节点网关**（默认 9443）把任务推给 worker。
- **Worker（扫描节点）**：**不连接数据库**，只持有平台节点网关地址和一个可吊销的节点密钥。
  它主动连节点网关的 WSS 接单，通过 HTTPS 回传任务状态、进度、结果和 POC 请求。
- **本机自动节点（✅ 2026-12-28）**：`master` 与 `all` 同为控制面、行为等价——控制面启动即注册
  本机节点（`scanner_nodes.is_local=true`，节点页标「本机」）并默认启用本机扫描
  （`node.local_scan`，默认 true）；显式 `false` 关闭本机执行、回退纯派单（旧行为的 master）。

Web UI/管理 API 仍然在 `server.port`（默认 8080）；节点数据面走
`node.gateway_port`（默认 9443，TLS），**不共用 Web 端口**。

节点侧不再出现数据库账号或连接串。即使 worker 被逆向，拿到的也只是平台签发的
节点密钥；该密钥可以在节点页随时重置或吊销，吊销后 HTTP 与 WebSocket 都会返回 401。

## 调度模型

- Master 的 River worker 从 `scan` 队列领取任务，然后选一个已连接、有容量、能力匹配的
  worker，通过 WebSocket 发送 `scan` 指令。
- Worker 收到指令后执行流水线；任务状态/进度/结果通过 `/api/node/*` HTTP 接口回传，
  由 Master 统一写 `tasks`、`scan_results`、资产表和漏洞表。
- 一个扫描任务对应一条 River 作业，由**一个**节点执行；多个任务会在节点之间分摊，
  单个任务不会拆到多个节点并行。
- 节点心跳通过 WebSocket 上报：CPU、内存、当前任务数、能力、标签、最后心跳时间。
- 节点页的“停用”会阻止 Master 继续向该节点派单；已在执行的任务继续完成。停用**本机节点**
  意味着平台自身不再执行扫描：此时若没有可用远程节点，任务会在运行日志与 last_error 里
  看到提示「暂无可用扫描节点：本机节点已停用且没有可用的远程节点……」，在节点页启用本机
  或接入可用远程节点后自动恢复。
- 「暂无可用扫描节点」提示只在两种走不通的情况下出现：本机节点被停用且没有可用远程节点，
  或本机扫描被 `node.local_scan=false` 显式关闭。派单失败但本机兜底可用时直接回退本地执行，
  不提示、不计入等待轮数；连续 10 轮等待后放慢重试（30s）。
- 控制面每隔 3 个心跳周期（最少 90 秒）把没有心跳的节点标为离线。
- 升级前的 `task_jobs(kind='scan')` 排队作业会在控制面启动时迁移到 River；
  `/api/queue` 那套通用队列仍使用 `task_jobs(kind='job')`，与扫描队列互不影响。

## 节点密钥

- 在节点页点“添加节点”，平台创建节点并返回**一次性密钥**（只显示一次）。
- 平台库中只存密钥的 SHA-256（`scanner_nodes.token_hash`），不存原文。
- 节点配置里只写：

  ```yaml
  node:
    role: worker
    platform_url: "https://master:9443"
    platform_ca: "/opt/4zreark-worker/config/node-gateway.crt"
    token: "<平台签发的密钥>"
    max_tasks: 5
  ```

- **重置密钥**：旧密钥立即失效，在线连接被断开，节点需要用新密钥重连。
- **吊销密钥**：清空哈希、节点置为离线、断开 WebSocket；之后该节点无法再连接平台。
- 节点被删除或密钥被吊销后，Master 不会再向它派单。

## 节点网关（独立 TLS 端口）

- `server.port`（默认 8080）只用于 Web UI 和管理 API；`/api/node/*` **不再挂在 Web 端口**。
- `node.gateway_port`（默认 9443）是节点专用 TLS 网关，只暴露 `/api/node/*` 和 `/health`。
- 默认自动生成自签证书，存放在 `node.tls_dir`（默认 `data/node-tls`）；也可以配置
  `node.tls_cert` / `node.tls_key` / `node.tls_ca` 使用自己的证书。
- worker 通过 `node.platform_ca` 信任该证书；一键部署会把证书上传到 worker 并自动写入。
- 直连部署时 `platform_url = https://<平台主机>:9443`；
  rem 反连时 `platform_url = https://127.0.0.1:<隧道端口>`，隧道目标为
  `127.0.0.1:9443`（不是 8080）。
- 如果证书是自签的，平台重启会复用同一张证书；删除 `tls_dir` 会重新生成，已有 worker
  需要重新部署或更新 `platform_ca`。

## SSH 一键部署

节点页的“一键部署”可以用 SSH 密码或私钥把节点装到目标主机：

1. 选择目标系统：**Linux amd64** 或 **Windows amd64**。
2. 填写 SSH 主机、端口、用户名，以及密码或私钥（私钥支持口令）。
3. 平台上传节点引导配置：`config/config.yaml`（只含 `node.role=worker`、
   `platform_url`、节点密钥与并发配置，**不含数据库账号**）与 `config/node-gateway.crt`。
   Linux 默认走**瘦安装**（见下节），不随部署上传 worker 二进制；请求字段
   `full_upload: true` 或 Windows 目标机才把 worker 二进制一并上传。
4. Linux 由 [`4zrouter`](https://github.com/c1ayooo/4zrouter) 的 `pier/deploy` 托管启动
   （见下节）；Windows 用 PowerShell 在隐藏窗口启动 `worker.exe`。
5. worker 自动连回 Master，节点页显示在线；瘦安装会等节点上线才把部署判定为成功
   （响应 message 为「节点已部署并上线」）。

Linux 安装目录默认 `/opt/4zreark-worker`，Windows 默认 `C:\4zreark-worker`。Windows 的
配置位于 `C:\4zreark-worker\config\config.yaml`，日志为 `worker.log` / `worker.err.log`。

### 瘦安装（Linux 默认；2026-12-28 起）

瘦安装把部署载荷压到最小：**只上传节点配置、网关证书与引导脚本 `bootstrap.sh`**（0700，
内含节点密钥，与 `config/config.yaml` 同一暴露面），worker 二进制、扫描工具与字典都
不随部署传输：

- **worker 自取**：目标机首次启动时，引导脚本经节点网关拉取 `/api/node/binary`
  （带 `Authorization: Bearer <节点密钥>`，`--cacert` 校验平台 CA；rem 反连时该地址
  就是隧道入口 `https://127.0.0.1:<隧道端口>`），解压成 `./worker` 后 `exec` 启动。
- **版本判断**：版本即二进制内容的 SHA-256 前 12 位（与自更新同一口径）。引导脚本先
  探测 `GET /api/node/binary/version`（纯文本），与本地 `sha256sum ./worker` 比对：
  一致就不下载；本地没有 worker 时直接拉整包；**平台探测不到时先用本地已有的启动**，
  落后版本由连上平台后的心跳自更新校准（可用性优先）。下载失败重试 3 次后仍无二进制
  才失败退出。
- **工具与字典**：不上传。worker 连上平台后按 `/api/node/tools` 清单自行同步；字典
  回退二进制内置词表（子域/目录爆破不受影响）。
- **成功判定**：部署响应等节点第一次连上网关（hello 握手）才判定成功，超时 3 分钟
  报「未连上平台」并附目标机日志尾部与排查顺序；**超时不删节点、不拆隧道**——节点
  可能仍在慢链路上下载，连上即自动恢复。
- **目标机要求**：`curl` 或 `wget`（优先 curl），加上 `gzip` / `sha256sum`（常规
  Linux 都有）；都没有时用 `full_upload` 完整上传。
- **平台侧托管**：`/api/node/binary` 的来源是 `ZRE_WORKER_BINARY` 或默认的
  `data/dist/worker-linux-amd64.gz`；文件缺失且平台自身运行在 linux/amd64 时，启动
  会自动把平台可执行文件 gzip 成托管包（master 与 worker 同二进制），日志记
  `[NodeBinary]`。操作者手工准备的托管包永远优先，不会被覆盖。
- **引导脚本的引导**：pier 路径由托管单元 `exec ./bootstrap.sh`（`sh bootstrap.sh`
  语义相同）；keyboard-interactive 回退路径由 `nohup ./bootstrap.sh` 拉起——脚本
  `exec ./worker` 保住进程号，两种托管看到的 pid 都是 worker 自己的。

`full_upload: true` 保留旧行为：worker 二进制、字典与托管工具随部署一并推到目标机
（离线内网、目标机无 curl/wget 时用）。Windows 目标机只有完整上传一条路，该字段
对它不生效。

#### Linux 部署走 pier/deploy（2026-12-28 起）

Linux 目标机的上传、起进程、健康检查交给 `pier/deploy`（`v1.0.0`），与 rem 隧道用的
`pier/tunnel` 同出一个仓：

- **上传**按 SHA-256 增量：完整上传是 worker、`config/config.yaml`（0600）、
  `config/node-gateway.crt`，与目标机上摘要一致就不重传；字典与托管工具仍经部署请求的
  SFTP 会话推送，失败只记日志。瘦安装（默认）不含 worker，改传引导脚本 `bootstrap.sh`
  （0700），字典与托管工具不上传（见上节）。
- **启动**用 pier 的 nohup 托管（不往主机装 systemd 单元）：安装目录下多出三个点文件
  `.zreark-worker.start.sh`（启动脚本）、`.zreark-worker.pid`、`.zreark-worker.log`；
  worker 日志看后者，不再是 `worker.log`。重复部署幂等：文件没变不重启，变了才重启。
- **健康检查**是「起来 2 秒后进程还活着」，没过按部署失败回滚（节点记录删除）。
- pier 之前部署的 worker（进程号记在 `worker.pid`）在重新部署时先被停掉，避免同一
  节点密钥两个进程并存。
- **口令认证的回退**：pier 依赖的 `4zatom/ops` 只发 `password`、不回退
  keyboard-interactive。目标机 sshd 只开放 keyboard-interactive（部分 Debian/Ubuntu）
  时，pier 的认证过不去，平台自动改沿本次请求已认证的 SSH 会话走 pier 之前的
  SFTP ＋ nohup 路径（进程号仍记在 `worker.pid`、日志仍是 `worker.log`），部署能力不回退。

主机指纹信任全平台只有一套台账 `<数据目录>/ssh_known_hosts.json`（`ZRE_DATA_DIR` 覆盖
根；格式与 pier 的 HostKeys 一致，平铺的 `host:port → SHA256 指纹`，0600）。TOFU 判定只在
`internal/creds` 一处：Linux 部署前先做一次不发凭据的探测并记录/校验，pier 随后按台账核对
它那条连接，不在部署路径里写台账。旧版 `{"entries": {…}}` 包裹格式的台账首次读取时自动
摊平迁移，指纹不丢；台账读不进来时报错而不是当成空台账。首次信任的指纹写进平台日志并
回显在部署响应的 `output` 里，供操作者核对。

### Windows 二进制

一键部署 Windows 需要提前构建好 `worker-windows-amd64.exe`：

```bash
# 仓库根目录（Go module 根，没有 backend/ 子目录）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o worker-windows-amd64.exe .
```

把生成的文件放到 server 可执行文件同目录，或配置：

```yaml
node:
  windows_binary: "/path/to/worker-windows-amd64.exe"
```

目标 Windows 需要启用 OpenSSH Server（带 SFTP 子系统）和 PowerShell。

### 自动 rem 反连（推荐）

部署页默认开启“自动 rem 反连”。只需要填 SSH 主机/端口/用户名，以及密码或私钥，
平台会自动完成：

1. 检查目标机是否有 rem；没有就把 Master 侧 rem 上传到 `/usr/local/bin/rem`
   （约 3MB；Master 侧由工具运行时管理，也可用 `node.rem_binary` 指定路径）。
2. 在目标机启动 rem 服务端（默认 relay 端口 `18421`，`-k` 通道密钥自动生成）。
3. 从目标机 rem 日志提取带 wrapper 加密参数的完整 LINK。
4. 在 Master 本机启动 rem 反向转发客户端（默认隧道端口 `18080`）：
   `rem -c <LINK> -r port://127.0.0.1:18080/127.0.0.1:9443`，
   目标机 `127.0.0.1:18080` 的流量经隧道回到 Master 并进入 `127.0.0.1:9443`（节点网关 TLS 端口）。
5. 从目标机探测 `https://127.0.0.1:18080/health`，确认隧道真的通到节点网关。
6. 部署 worker，并自动把 `platform_url` 设为 `https://127.0.0.1:18080`。

要点：

- relay 端口必须允许 Master 访问（云安全组/防火墙）；隧道端口只绑定目标机
  `127.0.0.1`，不会暴露到公网。
- 通道密钥与 LINK 记录在 Master 的 `<数据目录>/tunnels/<node_id>.json`（0600，目录 0700；
  默认 `data/tunnels`，`node.tunnel_dir` 可覆盖）。rem 的链路认证是 `-k` 共享密钥 +
  wrapper 加密，没有 relay URL 级 user:pass；relay 端口暴露面应尽量收窄（安全组只放行
  Master IP）。通道密钥必须随机生成（pier 的 `RandomPassword`，16 字节 → 22 字符）：
  rem **不写 `-k` 时用的是它源码内置的公开默认口令**，任何拿到 rem 的人都能连上；而
  32 字符及以上的密钥 rem 会走另一条派生路径并报 `crypto/aes: invalid key size 48`，
  所以长度固定在 16 字节。
- 删除/吊销节点会停止 Master 侧客户端；目标机上的 rem 服务端进程会保留，需要手动停止
  或重启目标机。
- **隧道由 `pier/tunnel` 的 rem 引擎监督**（2026-12-28 起）：目标机服务端的拉起/复用、
  带 wrapper 的 LINK 现场提取、本机客户端的进程监督（退出按退避重启）与端口探测都在
  引擎里；平台只提供目标机的 SSH 会话、落记录、按节点 ID 登记引擎。服务端启动命令比
  旧版多两个参数：`-i <主机>`（把公告地址固定为平台可达的地址）与 `--no-sub`（关掉 rem
  缺省监听全部地址的 `:29999` subscribe 端口），本机客户端同样带 `--no-sub`——**rem
  二进制必须认这两个参数**（官方 v0.3.1 实测可以）。
- **平台启动时会自动恢复已有隧道**（后台执行，不拖慢启动）：按记录交给引擎监督；上一
  进程留下的客户端还活着就先停掉再接管。SSH 凭据只在部署请求内存在，恢复时到不了
  目标机，只能拿记录里的 LINK 重连——LINK 里的 wrapper 参数由目标机 rem 服务端每次
  启动时生成，目标机重启过服务端的，记录里的 LINK 失效：引擎观察窗里客户端起来又
  退出，平台丢掉这条记录（日志文件保留）、在日志里提示**重新部署**，不会每次启动再等。
  目标机端口暂时不通的记录保留，下次启动再试。旧版放在 tmp 目录（会被 48 小时清理
  扫掉）的记录读一次、恢复成功后迁到数据目录。平台优雅停机时停掉全部引擎。
- **请求结束后引擎到不了目标机**（没有凭据）：隧道断了而目标机服务端没重启过时，
  引擎用已知的 LINK 重连；服务端重启过就只能重新部署。
- **rem 二进制必须是含反向转发修复、且认 `-i` 与 `--no-sub` 的构建**：官方 v0.3.0 的
  反向端口转发数据面不通（fork 补丁见 `~/rem` 仓 commit “fix: 反向端口转发数据面不通”，
  判定测试 `ZRE_REM_VERDICT=1 go test ./internal/toolruntime/ -run TestRemReverseForwardVerdict`）。
  官方发布修复后可换回官方 release。
- 反向拓扑（目标机只能主动外连、平台当 `-s` 一侧再开 `-l socks5`）实测不通，本期不做；
  平台永远当客户端一侧。
- rem 反连目前只支持 Linux 目标机；Windows 目标机关掉该开关走直接部署。
- 目标机 sshd 如果禁用了密码认证，请在部署页改用私钥登录。

### 代理型出口节点（2026-12-28 起；本段只登记「c 代理型节点」这一块）

节点分两种形态：**执行型**（上面的流程，目标机跑 worker）与**代理型**——目标机只跑 rem 服务端、
不装 worker、不领任务；平台侧起一个带随机凭据的 SOCKS5 出口，扫描流量从目标机的网络位置出去，
在代理池里是一行 `socks5 · 127.0.0.1:<端口> · 来源 隧道`。接入入口仍是节点页的接入向导，
「节点类型」选「代理型」（接口 `POST /api/nodes/deploy` 带 `kind: "proxy"`，复用同一套 SSH 拨号、
主机指纹台账与 rem 落位）。

接入流程（`api/node_egress_tunnel.go`）：

1. 前置条件：Master 运行在 Linux；平台已安装 rem（工具运行时）；已配置 `ZRE_SECRET_KEY`——
   隧道密钥、带 wrapper 的 LINK、SOCKS 凭据经 `internal/secretbox` 加密落 `node_tunnels`，没有
   主密钥直接拒绝接入，不降级成明文。
2. 建一条 `scanner_nodes` 记录（`type = proxy`、`max_tasks = 0`、永不接任务），SSH 到目标机确认
   rem 落位（没有就从平台上传）。
3. 随机生成通道密钥（`tunnel.RandomPassword(16)`）、SOCKS 用户名与口令；挑一个空闲本机端口
   （请求 `socks_port` 指定，缺省从 `10800` 起找第一个没被占用、也没被别的隧道记录用着的端口）。
4. 调 4zrouter/pier/tunnel 的 rem 引擎（出口型）：目标机 `rem -s tcp://0.0.0.0:<relay> -i <host> -k <key> --no-sub`，
   本机 `rem -c <LINK> -l socks5://<用户>:<口令>@127.0.0.1:<端口> --no-sub`。**数据面探测通过才算接入
   成功**：引擎经本机 SOCKS5 带凭据握手并穿隧道连一次目标机，不是「客户端进程活着」。任何一步失败都回滚
   （停引擎、顺手停掉目标机刚拉起的服务端、删节点）。
5. 在代理池建出口行（`proxy_nodes`：`type=socks5`、`host=127.0.0.1`、`source=tunnel`、`tunnel_id`），
   把 `127.0.0.1:<端口>` 登记成**可信本机出口**，节点置在线。

运行与恢复：

- 引擎被监督：隧道断了客户端按退避自动拉起；每 30 秒一轮探测结论写回 `node_tunnels.status`、代理池行的
  `last_probe_result` 与节点状态（代理型节点没有 worker 心跳，节点页的状态就是隧道探测的结论）。
- 平台重启按 `node_tunnels` 恢复（`RestoreRemTunnels` 内，与回连型同一口径：节点已删除 / 吊销的记录清掉）。
  LINK 由目标机服务端每次启动重新生成，持久化的 LINK 只能**尽力恢复**：目标机 rem 服务端没重启过就能
  恢复；重启过（LINK 换了）则恢复不了，记录保留并标「需重新部署」（节点离线、出口从池里摘掉），重新接入即可。
- 节点删除 / 密钥吊销联动：停引擎、撤销可信登记、删 `node_tunnels` 行与代理池出口行；目标机侧的 rem
  服务端不动（没有目标机凭据）。代理池页对隧道行不提供删除（提示到节点页处理对应节点），地址、类型与凭据
  不可编辑，只能改名称 / 地区 / 启用。

安全边界（硬规则 2 的受控豁免）：`safehttp` 对回环 / 链路本地 / 云元数据 / CGNAT 一律禁止直连，
代理型节点的出口是 `127.0.0.1`，所以 `internal/safehttp` 增加了**可信本机出口登记处**——只由隧道监督
进程在引擎拉起后写入、停掉时撤销，且只接受环回地址的字面 IP。三域策略的出口复判（`internal/outbound/policy.go`）
与连接级校验（`NewProxyAwareDialer`）两道守卫都只对「已登记的 ip:port」放行；手工录入的环回代理照常被拒，
直连拨号器与请求级 `CheckHost` 不认登记处，扫描目标本身的 safehttp 判定在代理之外照常生效。

出口的两种用法：

- **三域策略**（系统设置 · 代理池）直接选它：scan / osint / intel 域的出网走该出口。
- **任务出口**：任务带 `egress_id`（`POST /api/tasks` 的 `egress_id`，创建页「出口节点」下拉，信息收集
  的阶段子任务随父任务）。出口 URL 含凭据，**只经派发指令（WebSocket `scan` 指令）下发到 worker 的
  内存里**，或在本机执行时现场解析，绝不进 `tasks.config`、任务日志与任何 API 响应；端口扫描（gogo
  `--proxy`）、目录扫描（spray `--proxy`）、爬虫（katana `-proxy`）三个工具经它出网，工具层打印命令行时
  抹掉凭据。出口解析不到、不是 socks5、或隧道此刻没在跑时任务不派发，带着明确原因失败——不让流量从
  worker 本机发出。Go 原生探测不走任务出口，仍走 scan 域策略。

已知限制：

- **目标机的 relay 端口必须能被平台访问**（云安全组/防火墙放行平台 IP）：出口流量与接入时/监督期的
  数据面探测都经它进目标机网络；端口不通时接入直接失败，运行中把节点与出口标「不通」。
- 端口扫描经 SOCKS 只能 connect 探测，不能 SYN；速度与精度都不如直连。
- 目标机只能主动外连、平台当 `-s` 一侧再开 `-l socks5` 的反向拓扑实测不通，本期不做；平台永远当客户端一侧。
- rem 缺省在本机开一个监听全部地址的 subscribe 端口（`:29999`），本仓一律加 `--no-sub` 关掉，没有开放
  这个开关。
- **默认口令**：rem 不写 `-k` 通道密钥、SOCKS 监听不写用户名口令时，用的是它源码内置的公开默认口令——
  谁拿到 rem 都能连。所以出口型隧道的通道密钥与 SOCKS 用户名/口令都强制随机生成（22 字符通道密钥，
  32 字符及以上 rem 会报 `crypto/aes: invalid key size 48`），经 secretbox 加密落库，接口与界面只给掩码。
- SOCKS 凭据在 rem 客户端的进程参数里（平台主机上 `ps` 可见），这是 pier 引擎的既定形态；出口只绑回环，
  别的机器连不上它。
- 平台侧 rem 二进制需认 `-i`、`-l`、`--no-sub`，且反向数据面依赖含补丁的构建（见上文自动 rem 反连的限制）。
- 接口：`GET /api/nodes/egress`（出口列表，掩码视图，登录可读）、`POST /api/nodes/egress/:id/probe`
  （立即探测）、`DELETE /api/nodes/egress/:id`（删隧道、代理池出口行与代理型节点）；后两者仅管理员。

### 网络与代理

如果不使用自动反连，worker 仍然只需要**出站**访问平台（WebSocket + HTTP）：

- 平台有公网地址/端口映射：直接填平台地址，不需要中继。
- 目标机只能通过现成代理访问平台：在部署页“代理”里填 `socks5://...` 或 `http://...`。
- 平台在 NAT 后面、目标机也访问不到平台：必须有公网中继；自动 rem 反连就是为此设计的。

worker 配置对应字段：

```yaml
node:
  proxy: "socks5://user:pass@relay:1080"   # 或 http://relay:8080
```

也支持环境变量 `ZRE_NODE_PROXY`。

### 要求与限制

- Linux 目标机要求 Master 运行在 linux/amd64；Windows 目标机使用单独构建的 exe。
- 瘦安装（Linux 默认）只传引导配置，worker 二进制由目标机经节点网关自取（要求
  `curl`/`wget`）；`full_upload: true` 恢复完整上传。工具与字典两种模式下都不依赖
  预置：worker 连上平台后按清单自同步，字典回退内置词表。
- SSH 用户需要对安装目录有写权限（Linux 默认 `/opt` 通常需要 root 或 sudo）。
- SSH 密码/私钥只在该请求内使用，不落库、不写日志；请求本身应走 HTTPS。
- SSH 主机身份走 TOFU known-hosts（唯一台账 `<数据目录>/ssh_known_hosts.json`）：首次连接
  记录指纹并在日志与部署响应里回显，之后指纹不一致直接拒绝；主机重装后在部署请求里带
  `overwrite_fingerprint: true`（显式替换，部署页暂未暴露该字段）再部署。不再忽略主机密钥。
- 部署完成后返回启动结果（`output`）；瘦安装还会等节点上线（超时 3 分钟），超时信息
  附目标机日志尾部。若 worker 未上线，Linux 看 `.zreark-worker.log`
  （回退路径与 Windows 看 `worker.log`）和节点页状态。

## 配置

Master / 单机：

```yaml
postgres:
  host: "127.0.0.1"
  port: 25433
  user: "zre"
  password: ""
  dbname: "zreark"
  schema: "zre"
  sslmode: "disable"

node:
  role: "all"        # all | master（同为控制面，行为等价）
  local_scan: true   # 本机扫描开关：默认开（注册本机节点＋无远程节点时本地兜底）；false 只派远程
  name: ""
  max_tasks: 5
  heartbeat_interval: 30
```

Worker：

```yaml
node:
  role: "worker"
  platform_url: "https://master:9443"
  token: "<节点密钥>"
  proxy: ""                # 可选：socks5://user:pass@relay:1080
  name: "worker-hk-1"
  max_tasks: 10
  heartbeat_interval: 30
  capabilities: ["subdomain", "port_scan", "fingerprint", "vuln_scan", "crawler", "dir_scan", "sensitive"]
  tags: ["overseas"]
```

命令行/环境变量（生产环境建议用配置文件或环境变量传密钥，命令行参数会出现在 `ps` 里）：

```bash
./server --role worker \
  --platform-url https://master:9443 \
  --node-token '<节点密钥>' \
  --node-name worker-hk-1 \
  --max-tasks 10

ZRE_NODE_ROLE=worker \
ZRE_PLATFORM_URL=https://master:9443 \
ZRE_NODE_TOKEN='<节点密钥>' \
ZRE_NODE_NAME=worker-hk-1 \
ZRE_NODE_MAX_TASKS=10 \
./server
```

Worker 侧仍需要扫描工具、字典、`pocs/` 等运行资产；但不需要 `postgres` 配置，也不需要
能访问数据库的网络。**不要把含真实数据库密码的 `config.yaml` 拷到 worker**——worker 模式
虽然会忽略 `postgres` 段，但文件本身仍会被逆向读出。

## 部署一个分布式集群

1. **控制面**（一台）：`node.role=master`，连接 PostgreSQL；启动后在节点页“添加节点”，
   保存返回的密钥。
2. **扫描节点**（可多台）：`node.role=worker`，只配置 `platform_url` + `token`；
   启动后会自动连上控制面并出现在节点列表。
3. Worker 需要能**出站访问**控制面的 HTTP/WebSocket 端口；不需要给 Worker 开放入站端口。
4. 创建任务后，Master 会把任务派给已连接的 worker；结果由 Master 统一落库。

> 安全提示：节点密钥等同于该节点的登录凭证，泄露后请立即在节点页重置或吊销。
> Master 的 PostgreSQL 不应暴露到公网；Worker 不再需要数据库账号。

## 故障处理

- **Worker 断线**：Master 的派单调用失败，River 会将作业重试；Worker 恢复后重连即可。
- **Worker 被吊销**：WebSocket 断开，重连返回 401，Worker 停止重连并退出连接循环。
- **Worker 被强制杀死**：River 作业在 `JobTimeout + 1h`（默认 25 小时）后由 rescued 机制回收；
  正常退出时作业会立即 snooze 回队列。需要更快恢复可先对任务点“重试”。
- **队列积压**：增加 Worker 数量，或提高 Worker 的 `max_tasks`（启动时生效）。
- **单个任务很慢**：当前是任务级调度，单个任务只在一个节点上跑；需要单任务并行时，
  应拆成多个任务提交。
