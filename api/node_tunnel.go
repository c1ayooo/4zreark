package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/toolruntime"
	"github.com/c1ayooo/4zreark/service"

	"github.com/c1ayooo/4zrouter/pier/tunnel"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// rem 反向隧道（gost 退役后的唯一部署隧道）：
//
//	目标机:  rem -s tcp://0.0.0.0:<relayPort> -i <host> -k <key> --no-sub   （SSH nohup 拉起）
//	master:  rem -c <LINK> -r port://127.0.0.1:<tunnelPort>/127.0.0.1:<platformPort>
//
// 本文件只做宿主编排：rem 二进制定位、目标机 rem 上传（SFTP）、隧道端到端
// 校验与记录持久化。服务端拉起、LINK 现场提取（带 wrapper 的那一行）、本机
// 客户端的进程监督与恢复，全部走 4zrouter/pier/tunnel 的 rem 引擎
// （NewRem/Start/Stop/StopTarget）；gost 引擎（tunnel.NewGost，Engine 接口的
// 另一实现）保留作中继场景的扩展位，本文件只依赖 Engine 接口。
//
// LINK 是目标机 rem 服务端打印的带 wrapper 加密参数的完整链接，每次服务端
// 重启都会重新生成，必须现场提取而不是持久化复用（引擎在每轮监督时经
// TargetRunner 重新提取）。worker 连 https://127.0.0.1:<tunnelPort>，流量经
// 隧道回 master 拨节点网关。
//
// 已知限制（与 pier/tunnel 文档一致）：
//   - 反向转发的可用性依赖含补丁的 rem 构建，官方 v0.3.0 数据面不通；
//     toolruntime 分发的 rem 二进制必须是含补丁的构建。
//   - 平台冷启动恢复只重连本机客户端（用记录里的 LINK）：pier 引擎的监督
//     循环每轮都要经 TargetRunner 到目标机拉起服务端并现场提取 LINK，而
//     启动恢复时 SSH 凭据早已随请求结束丢弃，无法满足这个前提——所以恢复
//     入口保留最小重拉路径，恢复失败提示重新部署。
//   - 反向拓扑（平台当 -s 一侧）实测不通，平台永远当客户端一侧。
//
// 密钥纪律：通道密钥与 LINK 只存在于记录文件（0600）与进程参数；引擎日志
// 先经 pier 的 redact 再落文件，本文件写入前再按本地密钥脱敏一遍。日志、
// API 响应与错误信息一律不出现明文。

// remTunnelInfo 记录平台侧隧道客户端的规格与进程，节点删除/吊销时据此停止
// 隧道。文件权限 0600，Key 与 Link 是敏感字段。Mode 为空按回连（callback）
// 算；预留 egress（代理型出口）给后续节点形态使用。
type remTunnelInfo struct {
	PID          int       `json:"pid"`
	NodeID       string    `json:"node_id"`
	Mode         string    `json:"mode,omitempty"`
	PlatformPort int       `json:"platform_port"`
	TunnelPort   int       `json:"tunnel_port"`
	RelayPort    int       `json:"relay_port"`
	RelayHost    string    `json:"relay_host"`
	Key          string    `json:"key"`
	Link         string    `json:"link"`
	LogPath      string    `json:"log_path"`
	CreatedAt    time.Time `json:"created_at"`
}

// tunnelDir 是隧道记录目录：默认 data/tunnels（随数据目录持久化，跨重启
// 恢复），可用 node.tunnel_dir 覆盖。旧版放在 data/tmp/tunnels——tmp 目录
// 有 48 小时清理，会把记录扫掉，所以新记录一律写持久目录，旧文件在恢复时
// 迁移过来。
func tunnelDir() string {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.TunnelDir) != "" {
		return cfg.Node.TunnelDir
	}
	return filepath.Join(datadir.BinRoot(), "..", "tunnels")
}

// legacyTunnelDir 是旧版的记录目录（data/tmp/tunnels），只读用于迁移。
func legacyTunnelDir() string {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.TunnelDir) != "" {
		return "" // 显式配置了目录的部署没有旧目录
	}
	return filepath.Join(datadir.TmpDir(), "tunnels")
}

func tunnelFilePath(nodeID string) (string, error) {
	// 审计 M4：路径拼接后必须仍位于隧道目录内——用 Rel 做最终边界校验，
	// 不信任节点 ID 的形态（纵深防御，注册侧另有白名单）。
	base := tunnelDir()
	full := filepath.Join(base, nodeID+".json")
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("非法节点 ID: %q", nodeID)
	}
	return full, nil
}

func findRemBinary() (string, error) {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.RemBinary) != "" {
		p := cfg.Node.RemBinary
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
		return "", fmt.Errorf("node.rem_binary 指向的文件不存在: %s", p)
	}
	// toolruntime 托管优先（data/bin/tools 下的受管版本，带校验与回滚）
	if p := toolruntime.Default().ResolveToolPath("rem"); p != "" {
		return p, nil
	}
	exe, _ := os.Executable()
	for _, p := range []string{"/tmp/rem", filepath.Join(filepath.Dir(exe), "rem"), filepath.Join(filepath.Dir(exe), "..", "rem")} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("找不到 rem 二进制：请先经工具运行时安装（POST /api/tools/rem/update），或配置 node.rem_binary")
}

// ensureTargetRem 确认目标机有 rem；没有就上传平台侧 rem（约 3MB）。
// pier 引擎只拉起不分发，目标机二进制的落位是宿主（平台）的责任。
func ensureTargetRem(client *ssh.Client) (string, error) {
	candidates := []string{"/usr/local/bin/rem", "/usr/bin/rem", "/opt/rem/rem", "/root/rem"}
	if sc, err := sftp.NewClient(client); err == nil {
		for _, p := range candidates {
			if _, err := sc.Stat(p); err == nil {
				_ = sc.Close()
				return p, nil
			}
		}
		_ = sc.Close()
	}

	local, err := findRemBinary()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(local)
	if err != nil {
		return "", fmt.Errorf("读取本地 rem 失败: %w", err)
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		return "", fmt.Errorf("建立 SFTP 失败: %w", err)
	}
	defer sc.Close()
	if err := sc.MkdirAll("/usr/local/bin"); err != nil {
		return "", fmt.Errorf("创建 /usr/local/bin 失败: %w", err)
	}
	if err := writeSFTPFile(sc, "/usr/local/bin/rem", data, 0o755, true); err != nil {
		return "", fmt.Errorf("上传 rem 失败: %w", err)
	}
	return "/usr/local/bin/rem", nil
}

// sshTargetRunner 把部署请求的 SSH 连接适配成 pier 引擎的 TargetRunner：
// 引擎在目标机上的每条命令（拉起服务端、cat 日志、探测端口）都经它执行。
// 命令串里含通道密钥，绝不能进错误信息——runSSHCommand 的错误只带传输层
// 原因，不带命令本身，直接透传即可。
func sshTargetRunner(client *ssh.Client) tunnel.TargetRunner {
	return tunnel.TargetRunnerFunc(func(ctx context.Context, cmd string) (string, error) {
		timeout := 30 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			if d := time.Until(dl); d > 0 {
				timeout = d
			}
		}
		out, err := runSSHCommand(client, cmd, nil, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			return out, err
		}
		return out, nil
	})
}

// remEngineLogf 返回写隧道日志文件的 logf。pier 在引擎侧已按密钥/LINK/
// SOCKS 凭据脱敏，这里再按本文件的敏感值兜底一遍（硬规则：凭据不进日志）。
// 日志文件 0600，只落文件不进平台标准输出。
func remEngineLogf(path string, secrets ...string) func(string, ...any) {
	return func(format string, args ...any) {
		line := fmt.Sprintf(time.Now().Format("[2006-01-02 15:04:05] ")+format, args...)
		for _, s := range secrets {
			if s != "" {
				line = strings.ReplaceAll(line, s, "[已脱敏]")
			}
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		defer f.Close()
		_, _ = fmt.Fprintln(f, line)
	}
}

// tunnelEngines 是本进程存活期间的隧道引擎注册表：节点删除/吊销时据此停
// 引擎（引擎 Stop 会停掉本机客户端进程）。进程重启后注册表为空，停止依赖
// 记录文件里的 PID 兜底。值是 Engine 接口：rem 之外留 gost 中继引擎的位。
var tunnelEngines = struct {
	mu      sync.Mutex
	engines map[string]tunnel.Engine
}{engines: map[string]tunnel.Engine{}}

func registerTunnelEngine(nodeID string, eng tunnel.Engine) {
	tunnelEngines.mu.Lock()
	defer tunnelEngines.mu.Unlock()
	if old, ok := tunnelEngines.engines[nodeID]; ok && old != nil {
		old.Stop()
	}
	tunnelEngines.engines[nodeID] = eng
}

func popTunnelEngine(nodeID string) tunnel.Engine {
	tunnelEngines.mu.Lock()
	defer tunnelEngines.mu.Unlock()
	eng := tunnelEngines.engines[nodeID]
	delete(tunnelEngines.engines, nodeID)
	return eng
}

// startNodeRemTunnel 用 pier 的 rem 引擎把隧道跑起来：目标机服务端由引擎
// 经 runner 拉起（进程存活则复用），LINK 现场提取，本机客户端被监督（退出
// 按退避重启），目标机端口被周期探测。就绪判定是引擎同时拿到 LINK 且客户
// 端进程在跑，超时后带脱敏日志尾部报错。
func startNodeRemTunnel(runner tunnel.TargetRunner, info *remTunnelInfo) (tunnel.Engine, error) {
	remPath, err := findRemBinary()
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(tunnelDir(), info.NodeID+".log")
	spec := tunnel.RemSpec{
		Bin:          remPath,
		Mode:         tunnel.RemCallback,
		TargetRunner: runner,
		TargetHost:   info.RelayHost,
		TargetPort:   info.RelayPort,
		Key:          info.Key,
		CallbackPort: info.TunnelPort,
		PlatformPort: info.PlatformPort,
		Subscribe:    false, // rem 默认在全网地址开 :29999 subscribe 端口，一律关掉
	}
	logf := remEngineLogf(logPath, info.Key)
	eng, err := tunnel.NewRem(spec, logf)
	if err != nil {
		return nil, fmt.Errorf("构造 rem 引擎失败: %w", err)
	}
	// 引擎的监督生命周期独立于本次 HTTP 请求（请求结束后 SSH 连接关闭，
	// 引擎退回「沿用已知 LINK 重连」路径），所以用后台 context。
	if err := eng.Start(context.Background()); err != nil {
		return nil, fmt.Errorf("启动 rem 引擎失败: %w", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		rec := eng.Record()
		if rec.Link != "" && eng.Status().Running {
			info.PID = rec.PID
			info.Link = rec.Link
			info.LogPath = logPath
			info.CreatedAt = time.Now()
			if err := persistTunnelRecord(info); err != nil {
				eng.Stop()
				return nil, err
			}
			return eng, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	eng.Stop()
	return nil, fmt.Errorf("rem 隧道未就绪（目标机 %s:%d）:\n%s",
		info.RelayHost, info.RelayPort, trimOutput(readFileTail(logPath, 3000), 3000))
}

// persistTunnelRecord 把隧道记录写进持久目录，文件权限 0600（Key 与 Link
// 都在里面）。
func persistTunnelRecord(info *remTunnelInfo) error {
	if err := os.MkdirAll(tunnelDir(), 0o700); err != nil {
		return fmt.Errorf("创建隧道目录失败: %w", err)
	}
	recPath, err := tunnelFilePath(info.NodeID)
	if err != nil {
		return err
	}
	data, err := json.Marshal(info)
	if err != nil {
		return err
	}
	if err := os.WriteFile(recPath, data, 0o600); err != nil {
		return fmt.Errorf("写入隧道记录失败: %w", err)
	}
	return nil
}

// loadTunnelRecord 读节点当前的隧道记录：先持久目录，再旧 tmp 目录（迁移
// 期）。返回记录与所在目录。
func loadTunnelRecord(nodeID string) (*remTunnelInfo, string, error) {
	for _, dir := range []string{tunnelDir(), legacyTunnelDir()} {
		if dir == "" {
			continue
		}
		path := filepath.Join(dir, nodeID+".json")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var info remTunnelInfo
		if err := json.Unmarshal(data, &info); err != nil {
			return nil, dir, err
		}
		if info.NodeID == "" {
			info.NodeID = nodeID
		}
		return &info, dir, nil
	}
	return nil, "", os.ErrNotExist
}

// stopLocalRemTunnel 在节点删除/吊销时停止平台侧隧道客户端：先停注册表里
// 的引擎（监督中的客户端），再用记录里的 PID 兜底（冷恢复拉起的裸进程），
// 最后清掉记录与日志。目标机侧的服务端不动——它上面可能还挂着别的客户端，
// 与旧版行为一致。
func stopLocalRemTunnel(nodeID string) {
	// 审计 M4：非法 ID 直接返回，不触碰任何文件
	if _, err := tunnelFilePath(nodeID); err != nil {
		return
	}
	if eng := popTunnelEngine(nodeID); eng != nil {
		eng.Stop()
	}
	info, _, err := loadTunnelRecord(nodeID)
	if err == nil && info.PID > 0 && processAlive(info.PID) {
		_ = terminateProcess(info.PID)
		for i := 0; i < 30; i++ {
			if !processAlive(info.PID) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if path, err := tunnelFilePath(nodeID); err == nil {
		_ = os.Remove(path)
	}
	if legacy := legacyTunnelDir(); legacy != "" {
		_ = os.Remove(filepath.Join(legacy, nodeID+".json"))
	}
	if info != nil && info.LogPath != "" {
		_ = os.Remove(info.LogPath)
	}
}

// respawnLocalRemClient 冷启动恢复用：按记录里的 LINK 直接重拉本机客户端。
// 这条路径不碰目标机（SSH 凭据只在部署请求内存在），LINK 只在目标机服务端
// 没重启过时有效；失败即提示重新部署。旧版语义原样保留。
func respawnLocalRemClient(info *remTunnelInfo) error {
	remPath, err := findRemBinary()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(tunnelDir(), 0o700); err != nil {
		return fmt.Errorf("创建隧道目录失败: %w", err)
	}
	logPath := info.LogPath
	// 旧版记录的 LogPath 指向 data/tmp/tunnels（48 小时清理会扫掉目录），
	// 不在当前隧道目录里的旧路径一律换到新目录，避免向已消失的目录写文件。
	if logPath == "" || filepath.Dir(logPath) != tunnelDir() {
		logPath = filepath.Join(tunnelDir(), info.NodeID+".log")
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("打开隧道日志失败: %w", err)
	}
	cmd := exec.Command(remPath,
		"-c", info.Link,
		"-r", fmt.Sprintf("port://127.0.0.1:%d/127.0.0.1:%d", info.TunnelPort, info.PlatformPort),
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	detachCmd(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("启动本地 rem 失败: %w", err)
	}
	info.PID = cmd.Process.Pid
	info.LogPath = logPath
	// 子进程在独立会话里运行；用 Wait 回收，避免停止后留下 zombie。
	service.GoSafe("rem-tunnel-wait", func() { _ = cmd.Wait() })
	_ = logFile.Close()

	if err := persistTunnelRecord(info); err != nil {
		_ = terminateProcess(info.PID)
		return err
	}

	time.Sleep(2 * time.Second)
	if !processAlive(info.PID) {
		_ = os.Remove(mustTunnelRecordPath(info.NodeID))
		return fmt.Errorf("本地 rem 已退出:\n%s", readFileTail(logPath, 3000))
	}
	return nil
}

func mustTunnelRecordPath(nodeID string) string {
	path, err := tunnelFilePath(nodeID)
	if err != nil {
		return ""
	}
	return path
}

func readFileTail(path string, max int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := string(data)
	if len(s) > max {
		s = s[len(s)-max:]
	}
	return s
}

// RestoreRemTunnels 在平台启动时恢复已有的 rem 反连隧道：
//   - 进程还活着且 cmdline 匹配：跳过；
//   - 进程已死：用记录里的 LINK 重新拉起（目标机服务端没重启过才有效，
//     失败即提示重新部署）；
//   - 节点已删除/吊销：停掉进程并清掉记录。
//
// 旧版放在 data/tmp/tunnels 的记录会被读到并迁到 data/tunnels；显式配置了
// node.tunnel_dir 的部署没有旧目录。
func RestoreRemTunnels() {
	dirs := []string{tunnelDir()}
	if legacy := legacyTunnelDir(); legacy != "" && legacy != tunnelDir() {
		dirs = append(dirs, legacy)
	}
	nodes := service.NewNodeService()
	restored := 0

	seen := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var info remTunnelInfo
			if err := json.Unmarshal(data, &info); err != nil {
				continue
			}
			nodeID := info.NodeID
			if nodeID == "" {
				nodeID = strings.TrimSuffix(e.Name(), ".json")
			}
			if seen[nodeID] {
				// 持久目录优先：旧目录里的同名记录是新记录的过期副本，直接清掉。
				if dir == legacyTunnelDir() {
					_ = os.Remove(path)
				}
				continue
			}
			seen[nodeID] = true

			node, err := nodes.GetNodeByID(nodeID)
			if err != nil || node.TokenHash == "" || node.RevokedAt != nil {
				stopLocalRemTunnel(nodeID)
				continue
			}

			marker := fmt.Sprintf("port://127.0.0.1:%d", info.TunnelPort)
			if info.PID > 0 && processAlive(info.PID) && processMatches(info.PID, marker) {
				continue
			}

			if err := respawnLocalRemClient(&info); err != nil {
				log.Printf("[rem] 恢复节点 %s 的隧道失败（目标机 rem 服务端可能已重启，需重新部署）: %v", nodeID, err)
				continue
			}
			restored++
			log.Printf("[rem] 已恢复节点 %s 的隧道（127.0.0.1:%d -> %s:%d）",
				nodeID, info.TunnelPort, info.RelayHost, info.RelayPort)
			// 从旧 tmp 目录恢复成功的，把记录迁到持久目录并清掉旧文件。
			if dir == legacyTunnelDir() {
				_ = persistTunnelRecord(&info)
				_ = os.Remove(path)
			}
		}
	}
	if restored > 0 {
		log.Printf("[rem] 启动恢复完成，共恢复 %d 条隧道", restored)
	}
}
