package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// 执行型瘦安装：部署只上传引导配置（节点配置、网关证书、引导脚本），worker 二进制
// 不随部署上传——目标机首次启动时由引导脚本经节点网关自取 /api/node/binary（带节点
// 密钥、校验平台 CA；反向隧道时该地址就是隧道入口 127.0.0.1:<tunnelPort>），托管
// 工具与字典也一并省去：连上平台后 worker 按清单经 /api/node/tools 自同步，字典
// 回退二进制内置词表。部署的成功判定从「进程起来了」收紧为「节点心跳上线」。
//
// 完整上传保留为可选项（请求字段 full_upload，默认瘦安装）；Windows 目标机只有
// 完整上传一条路（引导脚本依赖 POSIX shell，且 pier 只支持 Linux 目标机）。

const (
	// thinBootstrapName 是引导脚本在目标机安装目录下的文件名。里面含节点密钥，
	// 以 0700 落盘（仅属主可读写执行）：pier 托管要求相对路径的 argv[0] 是带
	// 执行位的已声明文件，脚本以 shebang 直接 exec，不经 `sh`。
	thinBootstrapName = "bootstrap.sh"
	// thinBootstrapMode 是引导脚本的目标机权限：0700。
	thinBootstrapMode = 0o700
	// thinOnlineWait 是瘦安装部署后等节点首次上线（连上网关并完成握手）的时限：
	// 里面含首次二进制下载，链路慢时也给足余量。超时不删节点不拆隧道——节点可能
	// 正在慢链路上下载，报错并给排查指引，由操作者决定去留。
	thinOnlineWait = 3 * time.Minute
	// thinOnlineCheckStep 是等待上线的轮询间隔。
	thinOnlineCheckStep = 2 * time.Second
)

// thinInstallNote 是瘦安装响应里 output 的固定说明行（响应字段形状不变，只加内容）。
const thinInstallNote = "瘦安装：worker 二进制未随部署上传，目标机首次启动时经节点网关自取；" +
	"工具与字典由 worker 连上平台后按清单自行同步（字典回退内置词表）"

// thinBootstrapInput 是生成引导脚本的参数。节点密钥会以明文出现在脚本里——与
// config/config.yaml 落在目标机的既有模型一致，脚本以 0700 落盘（仅属主）。
type thinBootstrapInput struct {
	dir         string
	platformURL string
	token       string
}

// thinBootstrapScript 生成瘦安装的引导脚本：本地没有 worker 或版本落后时经网关
// 自取并解压，然后 exec 启动（exec 保住 pid，pier 的 nohup 托管与健康检查看到的
// 始终是同一个进程）。脚本要点：
//   - 版本即二进制内容的 SHA-256 前 12 位（与平台 X-Worker-Version / 自更新同一
//     口径），本地 sha256sum 即可比对，不需要额外工具；
//   - 平台版本探测不到（网关暂时不可达）时先用本地已有的 worker 启动，落后版本
//     由连上平台后的心跳自更新校准——可用性优先，不让一次探测失败变成死节点；
//   - 下载失败重试 3 次；最终仍无二进制可用时带着明确指引退出，托管方（pier 的
//     健康检查 / nohup）会如报告知部署失败。
//   - 依赖目标机有 curl 或 wget（curl 优先）；都没有时给出改用完整上传的指引。
//
// 所有参数经 shellQuote 以单引号安全字面量内联，脚本本身不读环境变量。
func thinBootstrapScript(in thinBootstrapInput) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# 4zreark worker 引导脚本（瘦安装）——平台在部署时生成，请勿手改。\n")
	b.WriteString("# 本地没有 worker 或版本落后时经节点网关自取，然后 exec 启动；\n")
	b.WriteString("# 节点密钥在本脚本与 config/config.yaml 里，两者均为 0600。\n")
	b.WriteString("set -u\n")
	fmt.Fprintf(&b, "cd %s || exit 1\n", shellQuote(in.dir))
	fmt.Fprintf(&b, "BASE=%s\n", shellQuote(in.platformURL))
	fmt.Fprintf(&b, "TOKEN=%s\n", shellQuote(in.token))
	b.WriteString("AUTH=\"Authorization: Bearer $TOKEN\"\n")
	b.WriteString("CA='config/node-gateway.crt'\n")
	b.WriteString(`
fetchout() {
  if command -v curl >/dev/null 2>&1; then
    curl -sf --cacert "$CA" -H "$AUTH" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --ca-certificate="$CA" --header="$AUTH" -O - "$1"
  else
    return 9
  fi
}
fetchfile() {
  if command -v curl >/dev/null 2>&1; then
    curl -sf --cacert "$CA" -H "$AUTH" -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --ca-certificate="$CA" --header="$AUTH" -O "$2" "$1"
  else
    echo "目标机缺少 curl 或 wget，无法自取 worker 二进制；请改用完整上传（full_upload）部署" >&2
    return 9
  fi
}
`)
	b.WriteString(`
need_fetch=1
if [ -x ./worker ]; then
  local_ver=$(sha256sum ./worker 2>/dev/null | cut -c1-12)
  remote_ver=$(fetchout "$BASE/api/node/binary/version" 2>/dev/null | tr -d '[:space:]')
  if [ -n "$remote_ver" ]; then
    if [ "$remote_ver" = "$local_ver" ]; then
      need_fetch=0
    fi
  else
    # 平台版本探测不到：先用本地的，连上平台后心跳自更新会校准
    need_fetch=0
  fi
fi

if [ "$need_fetch" = 1 ]; then
  echo "$(date '+%Y-%m-%d %H:%M:%S') 正在从平台获取 worker 二进制…"
  i=1
  while [ "$i" -le 3 ]; do
    if fetchfile "$BASE/api/node/binary" .worker.gz && gzip -t .worker.gz 2>/dev/null; then
      if gzip -dc .worker.gz > .worker.new && chmod 755 .worker.new && mv -f .worker.new ./worker; then
        rm -f .worker.gz
        break
      fi
    fi
    echo "第 $i 次获取失败，2 秒后重试" >&2
    i=$((i + 1))
    sleep 2
  done
fi

if [ ! -x ./worker ]; then
  echo "worker 二进制不可用：检查平台是否托管了 worker 二进制（data/dist/worker-linux-amd64.gz 或 ZRE_WORKER_BINARY）、目标机是否有 curl/wget、隧道与网关是否可达" >&2
  exit 1
fi
exec ./worker
`)
	return b.String()
}

// uploadThinFiles 是瘦安装回退路径（目标机只开 keyboard-interactive、pier 认证
// 过不去）的 SFTP 上传：只传节点配置、网关证书与引导脚本，不传二进制/字典/工具。
func uploadThinFiles(client *ssh.Client, dir string, configYAML, caPEM, bootstrap []byte) error {
	sc, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("建立 SFTP 失败: %w", err)
	}
	defer sc.Close()

	dir = strings.ReplaceAll(dir, "\\", "/")
	if err := sc.MkdirAll(dir + "/config"); err != nil {
		return fmt.Errorf("创建安装目录失败: %w", err)
	}
	if err := writeSFTPFile(sc, dir+"/config/config.yaml", configYAML, 0o600, true); err != nil {
		return fmt.Errorf("上传配置失败: %w", err)
	}
	if len(caPEM) > 0 {
		if err := writeSFTPFile(sc, dir+"/config/node-gateway.crt", caPEM, 0o644, true); err != nil {
			return fmt.Errorf("上传节点网关证书失败: %w", err)
		}
	}
	if err := writeSFTPFile(sc, dir+"/"+thinBootstrapName, bootstrap, thinBootstrapMode, true); err != nil {
		return fmt.Errorf("上传引导脚本失败: %w", err)
	}
	return nil
}

// linuxThinStartCommand 是瘦安装回退路径的启动命令：nohup 调引导脚本（它自取
// 二进制后 exec 成 worker，进程号不变），起来 2 秒后进程还在就回 WORKER_STARTED
// ——此刻多半还在下载二进制，真正的成功判定是之后的节点上线。
func linuxThinStartCommand(dir string) string {
	q := shellQuote(dir)
	return "cd " + q + " && rm -f worker.pid" +
		" && (nohup ./" + thinBootstrapName + " >> worker.log 2>&1 & echo $! > worker.pid)" +
		" && sleep 2 && if kill -0 $(cat worker.pid) 2>/dev/null; then echo WORKER_STARTED; else echo WORKER_FAILED; tail -n 40 worker.log; fi"
}

// fetchRemoteLogTail 拉目标机上两种托管日志（pier 的 .<服务名>.log 与旧路径的
// worker.log）的尾部。等待上线超时时附在错误信息里，帮操作者看清是下载失败还是
// 启动失败。读取失败返回空串（部署本来就已失败，不再叠加噪音）。
func fetchRemoteLogTail(ctx context.Context, client *ssh.Client, dir string) string {
	cmd := "tail -n 30 " + shellQuote(dir+"/."+workerServiceName+".log") + " 2>/dev/null\n" +
		"tail -n 30 " + shellQuote(dir+"/worker.log") + " 2>/dev/null\n"
	out, err := runSSHCommand(ctx, client, cmd, nil, 10*time.Second)
	if err != nil {
		return ""
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return ""
	}
	return "\n目标机日志尾部：\n" + trimOutput(out, 2000)
}

// waitNodeOnline 轮询 check 直到它为真、超时或 ctx 取消。interval 与 timeout
// 由调用方注入：生产用秒级，测试用毫秒级（不依赖真实心跳节奏）。
func waitNodeOnline(ctx context.Context, check func() bool, interval, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if check() {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(interval):
		}
	}
}

// waitNodeFirstOnline 等节点第一次连上网关：优先看 hub 的活连接（握手即算），
// 回退看库里的 online 状态（覆盖 hub 短暂不可用的窗口）。
func (h *NodeHandler) waitNodeFirstOnline(ctx context.Context, nodeID string, timeout time.Duration) bool {
	return waitNodeOnline(ctx, func() bool {
		if h.hub.NodeConnected(nodeID) {
			return true
		}
		if n, err := h.nodeService.GetNodeByID(nodeID); err == nil && n != nil && n.Status == models.NodeStatusOnline {
			return true
		}
		return false
	}, thinOnlineCheckStep, timeout)
}

// thinOnlineTimeoutMessage 是等待上线超时的提示：部署本身（上传/拉起/进程存活）
// 已成功，这里给的是「为什么还没连上平台」的排查顺序。
func thinOnlineTimeoutMessage(dir string) string {
	return fmt.Sprintf("节点已在目标机启动，但 %s 内未连上平台。排查顺序："+
		"① 目标机是否有 curl/wget；② 平台是否托管了 worker 二进制（data/dist/worker-linux-amd64.gz 或 ZRE_WORKER_BINARY，缺失时平台会自动用自身二进制补一份）；"+
		"③ 反向隧道是否还在（节点页看隧道状态）。节点与隧道已保留，连上后即自动恢复；确认不再需要可在节点页删除。", thinOnlineWait)
}

// NodeConnected 报告节点当前是否有一条活的网关连接（hello 握手即建立）。
// 瘦安装用它把「部署成功」从进程存活收紧到节点上线。nil 安全：hub 未装配的
// 测试环境里恒为 false，调用方会回退查库。
func (h *NodeHub) NodeConnected(nodeID string) bool {
	if h == nil {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[nodeID] != nil
}
