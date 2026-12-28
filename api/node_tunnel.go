package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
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

// rem 反向隧道（gost 退役后的唯一部署隧道）。隧道本身由 4zrouter/pier/tunnel 的 rem
// 引擎驱动——目标机服务端的拉起与复用、带 wrapper 的 LINK 现场提取、本机客户端的
// 进程监督（退出按退避重启）与端口探测都在引擎里；本文件只做宿主编排：
//
//   - 目标机侧会话：引擎的每条目标机命令经 TargetRunner 执行，实现是部署请求里
//     那条 SSH 连接（sshTargetRunner）；目标机缺 rem 时由 ensureTargetRem 经 SFTP
//     上传（引擎只拉起不分发）；
//   - 隧道记录：规格、进程号与 LINK 落 <数据目录>/tunnels/<node_id>.json（0600），
//     冷启动恢复与节点删除/吊销都按它来；
//   - 引擎注册表：本进程存活期间按节点 ID 找到引擎去停；
//   - 冷启动恢复 RestoreRemTunnels：没有目标机凭据，用记录里的 LINK 尽力重拉。
//
//	目标机:  rem -s tcp://0.0.0.0:<relayPort> -i <host> -k <key> --no-sub
//	平台:    rem -c <LINK> -r port://127.0.0.1:<tunnelPort>/127.0.0.1:<platformPort> --no-sub
//
// LINK 由目标机服务端每次启动时重新生成，必须现场提取；worker 连
// https://127.0.0.1:<tunnelPort>，流量经隧道回平台拨节点网关。
//
// 两条限制与引擎一致：
//   - SSH 凭据只在部署请求内存在。请求结束后引擎到不了目标机，监督循环退化为
//     「沿用已知 LINK 重连」：目标机服务端没重启过时隧道断了能恢复；重启过（LINK
//     换了）只能重新部署。
//   - 反向转发的可用性依赖含补丁的 rem 构建，官方 v0.3.0 数据面不通；toolruntime
//     分发的 rem 二进制必须是含补丁、且认 -i 与 --no-sub 两个参数的构建。
//
// 密钥纪律：通道密钥与 LINK 只存在于记录文件（0600）与进程参数；引擎日志先经
// pier 脱敏，再由本文件兜底抹掉带 wrapper 的链接形态，才落日志文件（0600）。
// 平台标准输出、API 响应与错误信息里不出现明文。

// remTunnelInfo 记录平台侧隧道客户端的规格、进程号与 LINK，节点删除/吊销与冷启动
// 恢复都据此处理。文件权限 0600：Key 与 Link 是敏感字段。
type remTunnelInfo struct {
	PID          int       `json:"pid"`
	NodeID       string    `json:"node_id"`
	PlatformPort int       `json:"platform_port"`
	TunnelPort   int       `json:"tunnel_port"`
	RelayPort    int       `json:"relay_port"`
	RelayHost    string    `json:"relay_host"`
	Key          string    `json:"key"`
	Link         string    `json:"link"`
	LogPath      string    `json:"log_path"`
	CreatedAt    time.Time `json:"created_at"`
}

// 引擎就绪的等待节奏。变量便于测试缩短。
var (
	remStartWait   = 60 * time.Second // 部署期：目标机服务端拉起 ＋ 平台侧客户端起来
	remRestoreWait = 15 * time.Second // 冷启动只多等一段服务端端口可达
	remStableFor   = 2 * time.Second  // 客户端起来后存活多久才算恢复成功
)

// tunnelDir 是隧道记录目录：默认 <数据目录>/tunnels（持久，跨平台重启恢复），
// node.tunnel_dir 可覆盖。
func tunnelDir() string {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.TunnelDir) != "" {
		return cfg.Node.TunnelDir
	}
	return filepath.Join(datadir.DataRoot(), "tunnels")
}

// legacyTunnelDir 定位旧版的记录目录（tmp 目录下的 tunnels，随 tmp 的 48 小时清理被
// 扫掉）。只在没显式配置 node.tunnel_dir 时存在：恢复时读一次、恢复成功后迁走。
// 是变量：datadir 的 tmp 目录约定在进程内缓存，测试换不了环境变量，只能整个替换。
var legacyTunnelDir = defaultLegacyTunnelDir

func defaultLegacyTunnelDir() string {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.TunnelDir) != "" {
		return ""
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

func tunnelLogPath(nodeID string) string {
	return filepath.Join(tunnelDir(), nodeID+".log")
}

// remBinaryLocator 定位平台侧 rem 二进制；变量便于测试换成假 rem 脚本。
var remBinaryLocator = findRemBinary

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

// ensureTargetRem 确认目标机有 rem；没有就上传平台侧 rem（约 3MB）。引擎只拉起不分发，
// 目标机二进制的落位是宿主的责任。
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

	local, err := remBinaryLocator()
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

// verifyTargetTunnel 从目标机本机访问 https://127.0.0.1:<tunnelPort>/health，确认反向隧道真的通到节点网关。
func verifyTargetTunnel(ctx context.Context, client *ssh.Client, tunnelPort int) error {
	probe := fmt.Sprintf("https://127.0.0.1:%d/health", tunnelPort)
	cmd := "if command -v curl >/dev/null 2>&1; then curl -sk -m 5 " + shellQuote(probe) +
		"; elif command -v wget >/dev/null 2>&1; then wget --no-check-certificate -qO- -T 5 " + shellQuote(probe) +
		"; else ss -ltn | grep -q " + shellQuote(":"+fmt.Sprint(tunnelPort)+" ") + " && echo '{\"status\":\"ok\"}'; fi"

	var last string
	for i := 0; i < 5; i++ {
		out, _ := runSSHCommand(ctx, client, cmd, nil, 20*time.Second)
		last = out
		if strings.Contains(out, `"status":"ok"`) {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("隧道未打通，目标机访问 https://127.0.0.1:%d/health 失败:\n%s", tunnelPort, trimOutput(last, 2000))
}

// sshTargetRunner 把部署请求的 SSH 连接适配成引擎的 TargetRunner：引擎在目标机上
// 的每条命令（拉起服务端、cat 日志取 LINK、探测隧道端口）都经它执行。错误只带
// 传输与退出状态，不带命令本身——命令串里有通道密钥。
func sshTargetRunner(client *ssh.Client) tunnel.TargetRunner {
	return tunnel.TargetRunnerFunc(func(ctx context.Context, cmd string) (string, error) {
		timeout := 30 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			if d := time.Until(dl); d > 0 {
				timeout = d
			}
		}
		return runSSHCommand(ctx, client, cmd, nil, timeout)
	})
}

// remLinkShape 匹配带 wrapper 参数的完整链接（含上一轮的旧 LINK）。
var remLinkShape = regexp.MustCompile(`tcp://[^\s'"]*wrapper=[^\s'"]*`)

// remTunnelLog 把引擎日志逐行追加到节点的隧道日志文件（0600，只落文件、不进平台
// 日志）。pier 已按当前 LINK、通道密钥与 SOCKS 凭据脱敏；这里再兜底：通道密钥与
// 任何「带 wrapper 的 tcp:// 链接」形态一并抹掉——上一轮的旧 LINK 不在 pier 的
// 脱敏名单里，而它同样含通道密钥。
type remTunnelLog struct {
	mu   sync.Mutex
	path string
	key  string
}

func (w *remTunnelLog) logf(format string, args ...any) {
	line := remLinkShape.ReplaceAllString(fmt.Sprintf(format, args...), "[已脱敏链接]")
	if w.key != "" {
		line = strings.ReplaceAll(line, w.key, "[已脱敏]")
	}
	line = time.Now().Format("2006-01-02 15:04:05 ") + strings.TrimSpace(line)
	w.mu.Lock()
	defer w.mu.Unlock()
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintln(f, line)
}

// remEngineOptions 是本平台装配一台 rem 引擎所需的宿主侧参数。
type remEngineOptions struct {
	remBin    string // 平台侧 rem 二进制
	logPath   string // 引擎日志文件
	remoteRem string // 目标机 rem 路径；空为 /usr/local/bin/rem
}

// newRemEngine 按隧道记录装配 pier 的 rem 引擎（回连型），不启动。两种目标机执行器
// 共用这一份规格：部署期是 SSH 会话，冷启动恢复是记录的只读替身。
func newRemEngine(info *remTunnelInfo, runner tunnel.TargetRunner, opt remEngineOptions) (*tunnel.Rem, error) {
	spec := tunnel.RemSpec{
		Bin:          opt.remBin,
		Mode:         tunnel.RemCallback,
		TargetRunner: runner,
		TargetHost:   info.RelayHost,
		TargetPort:   info.RelayPort,
		Key:          info.Key,
		RemoteRem:    opt.remoteRem,
		CallbackPort: info.TunnelPort,
		PlatformPort: info.PlatformPort,
		// rem 缺省在全部地址上开 :29999 的 subscribe 端口，一律关掉
		Subscribe: false,
	}
	lg := &remTunnelLog{path: opt.logPath, key: info.Key}
	return tunnel.NewRem(spec, lg.logf)
}

// tunnelEngines 是本进程的隧道引擎注册表：节点删除/吊销按节点 ID 找到引擎去停。
// 值是 Engine 接口——rem 之外留着 gost 中继引擎（tunnel.NewGost）的位。
var tunnelEngines = struct {
	mu      sync.Mutex
	engines map[string]tunnel.Engine
	closing bool
}{engines: map[string]tunnel.Engine{}}

// registerTunnelEngine 登记引擎；同一节点已有引擎的先停掉旧的（重新部署）。平台
// 已在停机收尾时不再登记，直接停掉新引擎，免得停机后又漏一个无人监督的进程。
func registerTunnelEngine(nodeID string, eng tunnel.Engine) bool {
	tunnelEngines.mu.Lock()
	defer tunnelEngines.mu.Unlock()
	if tunnelEngines.closing {
		eng.Stop()
		return false
	}
	if old := tunnelEngines.engines[nodeID]; old != nil && old != eng {
		old.Stop()
	}
	tunnelEngines.engines[nodeID] = eng
	return true
}

func popTunnelEngine(nodeID string) tunnel.Engine {
	tunnelEngines.mu.Lock()
	defer tunnelEngines.mu.Unlock()
	eng := tunnelEngines.engines[nodeID]
	delete(tunnelEngines.engines, nodeID)
	return eng
}

// StopRemTunnels 在平台优雅停机时停掉全部隧道引擎（本机客户端随平台退出）；下次
// 启动由 RestoreRemTunnels 按记录重拉。停机后不再登记新引擎（见 registerTunnelEngine）。
func StopRemTunnels() {
	tunnelEngines.mu.Lock()
	tunnelEngines.closing = true
	engines := tunnelEngines.engines
	tunnelEngines.engines = map[string]tunnel.Engine{}
	tunnelEngines.mu.Unlock()
	for _, eng := range engines {
		eng.Stop()
	}
}

// resetTunnelEngines 供测试：停掉全部引擎并把注册表恢复成可登记状态。生产路径上
// 平台只停机一次，不需要「重新开放登记」。
func resetTunnelEngines() {
	tunnelEngines.mu.Lock()
	engines := tunnelEngines.engines
	tunnelEngines.engines = map[string]tunnel.Engine{}
	tunnelEngines.closing = false
	tunnelEngines.mu.Unlock()
	for _, eng := range engines {
		eng.Stop()
	}
}

// 引擎没在限定时间内跑起来的两种结局：errRemNotReady 是记录里的 LINK 已失效（客户端
// 带着它起来又立刻退出），这条隧道只能重新部署；errRemPending 是暂时起不来（目标机
// 端口不通、rem 二进制缺失一类），记录保留、下次启动再试。
var (
	errRemNotReady = errors.New("rem 隧道未就绪")
	errRemPending  = errors.New("rem 隧道暂未跑起来")
)

// waitRemReady 等引擎拿到 LINK 且本机客户端进程在跑；超时返回 errRemPending，ctx
// 结束返回它的错误。
func waitRemReady(ctx context.Context, eng *tunnel.Rem, wait time.Duration) (tunnel.RemRecord, error) {
	deadline := time.Now().Add(wait)
	for {
		rec := eng.Record()
		if rec.Link != "" && eng.Status().Running {
			return rec, nil
		}
		if err := ctx.Err(); err != nil {
			return rec, err
		}
		if !time.Now().Before(deadline) {
			return rec, errRemPending
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitRemStable 在 waitRemReady 之上再观察 stableFor：客户端带着 LINK 起来之后，进程号
// 没变且还活着才算数。起来又立刻退出的客户端（all control streams closed：LINK 对不上、
// 目标机服务端重启过）在观察窗里现形，返回 errRemNotReady——看进程号而不是「有没有
// 进程在跑」，退出后引擎会另起一个。
func waitRemStable(ctx context.Context, eng *tunnel.Rem, wait, stableFor time.Duration) (tunnel.RemRecord, error) {
	rec, err := waitRemReady(ctx, eng, wait)
	if err != nil {
		return rec, err
	}
	select {
	case <-ctx.Done():
		return rec, ctx.Err()
	case <-time.After(stableFor):
	}
	if st := eng.Status(); !st.Running || st.PID != rec.PID {
		return rec, errRemNotReady
	}
	return eng.Record(), nil
}

// startNodeRemTunnel 在部署请求里把隧道跑起来并登记：引擎经 runner 在目标机拉起
// （或复用）rem 服务端、现场提取 LINK、起本机客户端；客户端带着 LINK 活过观察窗后把
// 记录落盘（0600）。
func startNodeRemTunnel(ctx context.Context, runner tunnel.TargetRunner, info *remTunnelInfo, remoteRem string) error {
	remBin, err := remBinaryLocator()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(tunnelDir(), 0o700); err != nil {
		return fmt.Errorf("创建隧道目录失败: %w", err)
	}
	logPath := tunnelLogPath(info.NodeID)
	eng, err := newRemEngine(info, runner, remEngineOptions{remBin: remBin, logPath: logPath, remoteRem: remoteRem})
	if err != nil {
		return fmt.Errorf("构造 rem 引擎失败: %w", err)
	}
	// 引擎的监督要活过本次 HTTP 请求（请求一结束 SSH 连接就关了），用进程级 context；
	// 这里只拿请求的 ctx 限定「等多久」。
	if err := eng.Start(context.Background()); err != nil {
		return fmt.Errorf("启动 rem 引擎失败: %w", err)
	}
	rec, err := waitRemStable(ctx, eng, remStartWait, remStableFor)
	if err != nil {
		eng.Stop()
		switch {
		case errors.Is(err, errRemPending):
			return fmt.Errorf("%w（目标机 %s:%d）:\n%s", err, info.RelayHost, info.RelayPort, readFileTail(logPath, 3000))
		case errors.Is(err, errRemNotReady):
			return fmt.Errorf("%w（本机客户端起来后又退出，目标机 %s:%d）:\n%s", err, info.RelayHost, info.RelayPort, readFileTail(logPath, 3000))
		}
		return err
	}
	info.PID, info.Link, info.LogPath, info.CreatedAt = rec.PID, rec.Link, logPath, time.Now()
	if err := persistTunnelRecord(info); err != nil {
		eng.Stop()
		return err
	}
	if !registerTunnelEngine(info.NodeID, eng) {
		return errors.New("平台正在停机，隧道未保留")
	}
	return nil
}

// persistTunnelRecord 把隧道记录写进隧道目录：先写临时文件再换名，读到的要么是
// 上一份完整记录、要么是这一份；文件权限 0600（Key 与 Link 都在里面）。
func persistTunnelRecord(info *remTunnelInfo) error {
	if err := os.MkdirAll(tunnelDir(), 0o700); err != nil {
		return fmt.Errorf("创建隧道目录失败: %w", err)
	}
	recPath, err := tunnelFilePath(info.NodeID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	tmp := recPath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("写入隧道记录失败: %w", err)
	}
	if err := os.Rename(tmp, recPath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("写入隧道记录失败: %w", err)
	}
	return nil
}

// loadTunnelRecord 读节点的隧道记录：先隧道目录，再旧版 tmp 目录（迁移期）。
func loadTunnelRecord(nodeID string) (*remTunnelInfo, string, error) {
	if _, err := tunnelFilePath(nodeID); err != nil {
		return nil, "", err
	}
	dirs := []string{tunnelDir()}
	if legacy := legacyTunnelDir(); legacy != "" && legacy != tunnelDir() {
		dirs = append(dirs, legacy)
	}
	for _, dir := range dirs {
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

// removeTunnelRecord 清掉节点的记录（新旧目录）；logPath 非空时一并清掉日志。
func removeTunnelRecord(nodeID string, logPath string) {
	if path, err := tunnelFilePath(nodeID); err == nil {
		_ = os.Remove(path)
	}
	if legacy := legacyTunnelDir(); legacy != "" && legacy != tunnelDir() {
		_ = os.Remove(filepath.Join(legacy, nodeID+".json"))
	}
	if logPath != "" {
		_ = os.Remove(logPath)
	}
}

// discardTunnelRecord 只丢记录、保留日志：隧道已经救不回来（LINK 失效），日志是
// 操作者排查的唯一现场。
func discardTunnelRecord(nodeID string) {
	if info, _, err := loadTunnelRecord(nodeID); err == nil {
		killTunnelProcess(info)
	}
	if eng := popTunnelEngine(nodeID); eng != nil {
		eng.Stop()
	}
	removeTunnelRecord(nodeID, "")
}

// stopLocalRemTunnel 在节点删除/吊销时停止平台侧隧道客户端：先停注册表里的引擎
// （监督中的客户端），再用记录里的进程号兜底（没被引擎接管的旧进程，命令行必须
// 就是这条隧道，防止进程号被复用后误杀），最后清掉记录与日志。目标机侧的服务端
// 不动——此时没有目标机凭据，它上面可能还挂着别的客户端。
func stopLocalRemTunnel(nodeID string) {
	// 审计 M4：非法 ID 直接返回，不触碰任何文件
	if _, err := tunnelFilePath(nodeID); err != nil {
		return
	}
	if eng := popTunnelEngine(nodeID); eng != nil {
		eng.Stop()
	}
	info, _, err := loadTunnelRecord(nodeID)
	logPath := tunnelLogPath(nodeID)
	if err == nil {
		logPath = info.LogPath
		killTunnelProcess(info)
	}
	removeTunnelRecord(nodeID, logPath)
}

// stopRemTunnelOnDeployFailure 是部署后段失败时的回滚：请求里的 SSH 连接还开着，
// 顺手把刚在目标机拉起的 rem 服务端也停掉；成功部署的隧道不走这里。
func stopRemTunnelOnDeployFailure(ctx context.Context, nodeID string) {
	eng := popTunnelEngine(nodeID)
	if r, ok := eng.(*tunnel.Rem); ok {
		stopCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		if err := r.StopTarget(stopCtx); err != nil {
			// 引擎的错误信息已脱敏；服务端留着也无妨，下次部署按 pid 文件复用
			log.Printf("[rem] 停止目标机 rem 服务端失败（目标机上可能残留一个空闲服务端）: %v", err)
		}
		cancel()
	}
	if eng != nil {
		eng.Stop()
	}
	info, _, err := loadTunnelRecord(nodeID)
	logPath := tunnelLogPath(nodeID)
	if err == nil {
		logPath = info.LogPath
	}
	removeTunnelRecord(nodeID, logPath)
}

// killTunnelProcess 按记录停掉一个没被引擎接管的客户端进程：进程活着且命令行就是
// 这条隧道才发 TERM，最多等 3 秒。
func killTunnelProcess(info *remTunnelInfo) bool {
	marker := fmt.Sprintf("port://127.0.0.1:%d", info.TunnelPort)
	if info.PID <= 0 || !processAlive(info.PID) || !processMatches(info.PID, marker) {
		return true
	}
	_ = terminateProcess(info.PID)
	for i := 0; i < 30; i++ {
		if !processAlive(info.PID) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// errNoTargetSession 表示这台引擎的目标机执行器没有到目标机的会话。
var errNoTargetSession = errors.New("没有到目标机的会话（SSH 凭据只在部署请求内存在）")

// recordRunner 是冷启动恢复用的目标机替身。平台重启后没有 SSH 凭据，到不了目标机；
// 能做的只有把记录里上次现场提取的 LINK 当作目标机日志交还给引擎——引擎每轮监督
// 都用 cat <日志文件> 读服务端日志、从里面取带 wrapper 的那一行。它只在目标机
// 服务端没重启过时有效（LINK 没换）；服务端端口是否可达仍由引擎真实探测。
// 隧道端口探测等其余命令无从执行，一律报错：恢复出的隧道在引擎状态里显示为
// 「未探测」，不冒充健康。
type recordRunner struct{ link string }

func (r recordRunner) Run(_ context.Context, cmd string) (string, error) {
	switch {
	case strings.HasPrefix(cmd, "cat "):
		return r.link + "\n", nil
	case strings.Contains(cmd, "nohup "), strings.HasPrefix(cmd, "tail "):
		// 服务端不归平台管（没凭据），当它已在运行；日志尾部只知道已记录的 LINK
		return "", nil
	}
	return "", errNoTargetSession
}

// restoreTunnel 按记录恢复一条隧道并交给引擎监督。返回 errRemNotReady 表示记录里
// 的 LINK 已失效（目标机服务端重启过）——这条隧道只能重新部署；errRemPending 表示
// 暂时起不来（目标机端口不通一类），记录该留到下次启动再试。
func restoreTunnel(info *remTunnelInfo, logf func(string, ...any)) error {
	marker := fmt.Sprintf("port://127.0.0.1:%d", info.TunnelPort)
	// 上一进程留下的客户端还活着（命令行就是这条隧道）：停掉再交给引擎，否则
	// 恢复出的第二个客户端注册不上同一个反向端口；停不掉就沿用它，不接管。
	if info.PID > 0 && processAlive(info.PID) && processMatches(info.PID, marker) {
		if !killTunnelProcess(info) {
			logf("[rem] 节点 %s 的旧隧道进程 %d 停不掉，沿用不接管", info.NodeID, info.PID)
			return nil
		}
	}
	if info.Link == "" {
		return errRemNotReady
	}
	remBin, err := remBinaryLocator()
	if err != nil {
		return err
	}
	// 日志一律落到当前隧道目录：旧记录的 LogPath 可能指向已被清理的 tmp 目录
	logPath := tunnelLogPath(info.NodeID)
	eng, err := newRemEngine(info, recordRunner{link: info.Link}, remEngineOptions{remBin: remBin, logPath: logPath})
	if err != nil {
		return err
	}
	if err := eng.Start(context.Background()); err != nil {
		return err
	}
	rec, err := waitRemStable(context.Background(), eng, remRestoreWait, remStableFor)
	if err != nil {
		eng.Stop()
		if errors.Is(err, errRemPending) {
			return fmt.Errorf("%w（目标机 %s:%d 的 rem 服务端端口未就绪）:\n%s", err, info.RelayHost, info.RelayPort, readFileTail(logPath, 2000))
		}
		return err
	}
	info.PID, info.LogPath = rec.PID, logPath
	if err := persistTunnelRecord(info); err != nil {
		eng.Stop()
		return err
	}
	if !registerTunnelEngine(info.NodeID, eng) {
		return errors.New("平台正在停机，隧道未保留")
	}
	return nil
}

// restoreRemTunnels 是 RestoreRemTunnels 的主体：nodeActive 判断节点是否还该有隧道，
// logf 收恢复日志。返回恢复成功的条数，便于测试。
func restoreRemTunnels(nodeActive func(nodeID string) bool, logf func(string, ...any)) (restored int) {
	newDir, legacy := tunnelDir(), legacyTunnelDir()
	dirs := []string{newDir}
	if legacy != "" && legacy != newDir {
		dirs = append(dirs, legacy)
	}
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
			nodeID := strings.TrimSuffix(e.Name(), ".json")
			path := filepath.Join(dir, e.Name())
			// 隧道目录优先：旧目录里的同名记录是过期副本
			if seen[nodeID] {
				if dir == legacy {
					_ = os.Remove(path)
				}
				continue
			}
			seen[nodeID] = true
			if _, err := tunnelFilePath(nodeID); err != nil {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var info remTunnelInfo
			if err := json.Unmarshal(data, &info); err != nil {
				logf("[rem] 隧道记录 %s 无法解析，已跳过（删除该节点后重新部署可重建）", path)
				continue
			}
			if info.NodeID == "" {
				info.NodeID = nodeID
			}
			if _, err := tunnelFilePath(info.NodeID); err != nil {
				continue
			}
			if !nodeActive(info.NodeID) {
				stopLocalRemTunnel(info.NodeID)
				continue
			}
			if err := restoreTunnel(&info, logf); err != nil {
				if errors.Is(err, errRemNotReady) {
					// LINK 已失效，这条隧道只能重新部署：丢掉记录，别每次启动再等一遍
					discardTunnelRecord(info.NodeID)
					logf("[rem] 恢复节点 %s 的隧道失败（目标机 rem 服务端可能已重启，需重新部署）: %v", info.NodeID, err)
					continue
				}
				// rem 二进制缺失一类环境问题：记录保留，下次启动再试
				logf("[rem] 恢复节点 %s 的隧道失败（记录保留，下次启动重试）: %v", info.NodeID, err)
				continue
			}
			restored++
			logf("[rem] 已恢复节点 %s 的隧道（127.0.0.1:%d -> %s:%d）",
				info.NodeID, info.TunnelPort, info.RelayHost, info.RelayPort)
			if dir == legacy {
				// 记录已重写到隧道目录，旧文件清掉
				_ = os.Remove(path)
			}
		}
	}
	return restored
}

// RestoreRemTunnels 在平台启动时恢复已有的 rem 反连隧道（后台执行，不拖慢启动）：
//   - 节点已删除/吊销：停掉客户端并清掉记录；
//   - 其余：按记录交给引擎监督（restoreTunnel）；记录里的 LINK 已失效的，清掉记录
//     并提示重新部署。
//
// 记录在 <数据目录>/tunnels；旧版留在 tmp 目录下的记录读一次、恢复成功后迁走。
func RestoreRemTunnels() {
	nodes := service.NewNodeService()
	active := func(nodeID string) bool {
		node, err := nodes.GetNodeByID(nodeID)
		return err == nil && node.TokenHash != "" && node.RevokedAt == nil
	}
	service.GoSafe("restore-rem-tunnels", func() {
		n := restoreRemTunnels(active, log.Printf)
		if n > 0 {
			log.Printf("[rem] 启动恢复完成，共恢复 %d 条隧道", n)
		}
		// 代理型出口节点的隧道记录在库里（node_tunnels），按同一口径接着恢复
		if m := restoreEgressTunnels(active, log.Printf); m > 0 {
			log.Printf("[egress] 启动恢复完成，共恢复 %d 条出口", m)
		}
	})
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
