# 外部工具目录

二进制查找由 **toolruntime** 统一管理（`internal/toolruntime`），解析序：

1. `ZRE_TOOL_<NAME>_PATH` 环境变量
2. `data/bin/tools/<os>/<name>` —— toolruntime 托管（**首选，更新落点**）
3. `tools/<os>/<name>` —— 本目录 vendored（兜底）
4. `PATH`

本目录只提交说明与 `.gitignore`，二进制不入库。
PoC 执行不走任何外部二进制：漏洞扫描、自动验证与靶场验证全部使用内置
neutron 进程内引擎（`internal/pocengine`，c1ayooo/neutron fork vendor 于
`third_party/neutron`，兼容 nuclei 模板格式）。

## 受管工具（toolruntime 自动下载 / 校验 / 更新 / 回滚）

| 工具 | 用途 | 来源 |
|---|---|---|
| `gogo` | 端口 / 协议识别 / 主动指纹 / 内置 poc | chainreactors/gogo releases（checksums 校验 + flag 探针门） |
| `spray` | 目录扫描 / 备份探测 / 指纹与爬虫增强 | chainreactors/spray releases |
| `katana` | 爬虫 | projectdiscovery/katana releases |
| `httpx` | HTTP 探活（S2） | projectdiscovery/httpx releases |
| `rem` | 节点部署反向隧道 | **必须用本仓 fork 构建**（~/rem，官方 v0.3.0 反向转发不通） |

> **UA 注入缺口**：`spray` 目前没有注入同站 UA。已用 `spray -h` 确认 v1.3.2
> 支持 `-H/--header`（及 `--host` 自定义 Host 头），接入待做；
> `gogo` 属 L4 探测，不携带 HTTP UA，不在此约束内。

状态/更新/回滚：Web 工具箱「更新策略」页签（`/tools?tab=updates`），或
`GET|POST /api/tools[/{name}/check|update|rollback]`。
worker 节点经节点网关按清单自动同步（心跳携带 tools_hash），无需手工安装。

## 非受管

| 工具 | 用途 | 说明 |
|---|---|---|
| `enscan` | 企业信息（可选，生产默认用原生 internal/enterprise） | 需手工放置 |
| `chromium` | 报告 PDF / headless / SPA 爬虫 | 平台自带下载（browser 运行时），系统安装的副本标「环境外部」 |

## rem 的构建（fork release 为主，本地构建兜底）

下载/更新走 c1ayooo/rem release（toolruntime 托管，含反向转发补丁）。
需要本地重建时：

```bash
git clone https://github.com/c1ayooo/rem && cd rem
GOPROXY=https://goproxy.cn CGO_ENABLED=0 go build -trimpath \
  -tags "forceposix osusergo netgo" -ldflags "-w -s" \
  -o data/bin/tools/linux/rem . && chmod 755 $_
# 换装判定（升级后跑）：
ZRE_REM_VERDICT=1 go test ./internal/toolruntime/ -run TestRemReverseForwardVerdict -v
```
