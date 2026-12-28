package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zatom/ops"
	"github.com/c1ayooo/4zrouter/pier/deploy"
	"github.com/c1ayooo/4zrouter/pier/tunnel"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/toolruntime"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// workerServiceName 是 pier/deploy 托管的 worker 服务名：启动脚本、pid 与日志文件
// 都按它命名（<dir>/.<name>.start.sh / .pid / .log），限小写字母、数字与连字符。
const workerServiceName = "zreark-worker"

// deployWorkerTimeout 是一次 Linux 部署（上传、起进程、健康检查）的总时限。
const deployWorkerTimeout = 15 * time.Minute

// DeployNode 通过 SSH 把 worker 二进制和一份只含节点密钥的配置推到目标机并启动。
// 支持密码/私钥认证、Linux/Windows 目标机、可选 SOCKS5/HTTP 代理。
// 请求带 kind=proxy 时是代理型接入（c 代理型节点：目标机只跑 rem，平台侧起 SOCKS5
// 出口并写进代理池），分流到 node_egress_tunnel.go；响应形状在原有字段上追加 kind
// 与 tunnel 的出口字段。
//
// Linux 目标机的上传、起进程、健康检查走 4zrouter/pier/deploy（按摘要增量上传、
// nohup 托管、pid 存活作为健康检查）；目标机只开放 keyboard-interactive 认证时
// pier 的口令认证过不去，改沿本请求的 SSH 会话走 pier 之前的 SFTP ＋ nohup 路径
// （deployLinuxLegacy）。Windows 目标机保持 SFTP 全量上传 ＋ PowerShell 启动
// （pier 只支持 Linux）。主机指纹信任只有一套台账（internal/creds）：Linux 部署
// 前先不发凭据地探测并记录，pier 随后按记录核对；其余 SSH 会话在握手里核对。
// SSH 凭据只在本请求内使用，不落库、不写日志。
// POST /api/nodes/deploy
func (h *NodeHandler) DeployNode(c *gin.Context) {
	var req struct {
		Host          string `json:"host" binding:"required"`
		Port          int    `json:"port"`
		OS            string `json:"os"`
		Username      string `json:"username" binding:"required"`
		Password      string `json:"password"`
		PrivateKey    string `json:"private_key"`
		KeyPassphrase string `json:"key_passphrase"`
		// OverwriteFingerprint 主机重装等合法换钥场景：显式替换 known-hosts 里
		// 的旧指纹（审计 H3）。不传时指纹不匹配的连接直接拒绝。
		OverwriteFingerprint bool     `json:"overwrite_fingerprint"`
		Name                 string   `json:"name"`
		MaxTasks             int      `json:"max_tasks"`
		Capabilities         []string `json:"capabilities"`
		Tags                 []string `json:"tags"`
		PlatformURL          string   `json:"platform_url" binding:"required"`
		Proxy                string   `json:"proxy"`
		Dir                  string   `json:"dir"`
		ReverseTunnel        bool     `json:"reverse_tunnel"`
		RelayPort            int      `json:"relay_port"`
		TunnelPort           int      `json:"tunnel_port"`
		PlatformPort         int      `json:"platform_port"`
		// FullUpload 完整上传（旧形态）：worker 二进制、字典及托管工具随部署一并
		// 推到目标机。缺省走瘦安装——只上传引导配置，worker 由目标机首次启动时
		// 经节点网关自取，工具与字典连上平台后自行同步。Windows 目标机只有完整
		// 上传一条路，该字段对它不生效。
		FullUpload bool `json:"full_upload"`
		// Kind 是节点类型（c 代理型节点）：worker 执行型（默认，原有流程）｜proxy 代理型
		// （目标机只跑 rem，平台侧起 SOCKS5 出口；见 node_egress_tunnel.go）。
		Kind      string `json:"kind"`
		SocksPort int    `json:"socks_port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	switch strings.ToLower(strings.TrimSpace(req.Kind)) {
	case "", deployKindWorker:
	case deployKindProxy:
		h.deployProxyNode(c, proxyDeployInput{
			Host: req.Host, Port: req.Port, Username: req.Username,
			Password: req.Password, PrivateKey: req.PrivateKey, KeyPassphrase: req.KeyPassphrase,
			OverwriteFingerprint: req.OverwriteFingerprint, Name: req.Name,
			RelayPort: req.RelayPort, SocksPort: req.SocksPort, Tags: req.Tags,
		})
		return
	default:
		utils.BadRequest(c, "节点类型只支持 worker 或 proxy")
		return
	}

	targetOS := strings.ToLower(strings.TrimSpace(req.OS))
	if targetOS == "" {
		targetOS = "linux"
	}
	if targetOS != "linux" && targetOS != "windows" {
		utils.BadRequest(c, "目标系统只支持 linux 或 windows")
		return
	}
	// 瘦安装只覆盖 Linux 目标机（引导脚本依赖 POSIX shell）；Windows 恒完整上传。
	fullUpload := req.FullUpload || targetOS == "windows"

	host, err := normalizeSSHHost(req.Host)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	port := req.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		utils.BadRequest(c, "SSH 端口不合法")
		return
	}

	dir := strings.TrimSpace(req.Dir)
	if targetOS == "windows" {
		if dir == "" {
			dir = `C:\4zreark-worker`
		}
		dir, err = normalizeWindowsDir(dir)
	} else {
		if dir == "" {
			dir = "/opt/4zreark-worker"
		}
		err = validateLinuxDir(dir)
		// pier/deploy 要求规范化的绝对路径：去尾斜杠、合并连续斜杠
		if err == nil {
			dir = path.Clean(dir)
		}
	}
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}

	platformURL := strings.TrimRight(strings.TrimSpace(req.PlatformURL), "/")
	if !strings.HasPrefix(platformURL, "http://") && !strings.HasPrefix(platformURL, "https://") {
		utils.BadRequest(c, "平台地址必须以 http:// 或 https:// 开头")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = host
	}
	maxTasks := req.MaxTasks
	if maxTasks <= 0 {
		maxTasks = 5
	}
	if maxTasks > service.MaxNodeWorkers {
		maxTasks = service.MaxNodeWorkers
	}
	caps := req.Capabilities
	if len(caps) == 0 {
		caps = append([]string(nil), config.DefaultNodeCapabilities...)
	}
	proxy := strings.TrimSpace(req.Proxy)
	if proxy != "" && !strings.Contains(proxy, "://") {
		utils.BadRequest(c, "代理地址需要带协议，例如 socks5://relay:1080")
		return
	}

	reverseTunnel := req.ReverseTunnel
	relayPort := req.RelayPort
	tunnelPort := req.TunnelPort
	platformPort := req.PlatformPort
	var remKey string
	if reverseTunnel {
		if targetOS != "linux" {
			utils.BadRequest(c, "rem 反连目前只支持 Linux 目标机")
			return
		}
		if runtime.GOOS != "linux" {
			utils.BadRequest(c, "rem 反连自动化要求 Master 运行在 Linux 上")
			return
		}
		if relayPort <= 0 {
			relayPort = 18421
		}
		if tunnelPort <= 0 {
			tunnelPort = 18080
		}
		if platformPort <= 0 {
			if cfg := config.Loaded(); cfg != nil && cfg.Server.Port > 0 {
				platformPort = cfg.Server.Port
			} else {
				platformPort = 8080
			}
		}
		if relayPort > 65535 || tunnelPort > 65535 || platformPort > 65535 {
			utils.BadRequest(c, "rem/平台端口不合法")
			return
		}
		if relayPort == tunnelPort {
			utils.BadRequest(c, "relay 端口和隧道端口不能相同")
			return
		}
		// 通道密钥用 pier 的随机串：22 字符，URL 与 shell 都安全。rem 对 32 字符及以上的
		// 密钥走另一条派生路径且会报 crypto/aes: invalid key size 48，发不出带 wrapper 的链接。
		key, kerr := tunnel.RandomPassword(16)
		if kerr != nil {
			utils.Error(c, utils.ErrCodeInternalError, "生成隧道密钥失败: "+kerr.Error())
			return
		}
		remKey = key
	}

	// 节点网关走独立 TLS 端口，不复用 Web 端口。
	serverCfg := config.Loaded()
	if serverCfg == nil {
		utils.Error(c, utils.ErrCodeInternalError, "配置未加载")
		return
	}
	gatewayPort := serverCfg.Node.GatewayPort
	if gatewayPort <= 0 {
		gatewayPort = 9443
	}
	gatewayTLS, terr := service.EnsureNodeGatewayTLS(&serverCfg.Node)
	if terr != nil {
		utils.Error(c, utils.ErrCodeInternalError, "准备节点网关 TLS 失败: "+terr.Error())
		return
	}
	if reverseTunnel {
		platformPort = gatewayPort
		platformURL = fmt.Sprintf("https://127.0.0.1:%d", tunnelPort)
	} else {
		gatewayHost := strings.TrimSpace(serverCfg.Node.GatewayHost)
		if u, perr := url.Parse(platformURL); perr == nil && gatewayHost == "" {
			gatewayHost = u.Hostname()
		}
		if gatewayHost == "" {
			gatewayHost = host
		}
		platformURL = fmt.Sprintf("https://%s:%d", gatewayHost, gatewayPort)
	}
	gatewayCAPath := strings.ReplaceAll(filepath.Join(dir, "config", "node-gateway.crt"), "\\", "/")

	// 选择要部署的 worker：Linux 由 pier/deploy 从本地文件流式上传并按摘要增量分发
	// （就是当前进程自己的可执行文件）；Windows 保持原有 SFTP 全量上传，需要预先
	// 构建的 worker.exe。
	var (
		binary   []byte
		fileName = "worker"
		// workerLocal 是 Linux 部署交给 pier 的本地 worker 路径
		workerLocal string
	)
	if targetOS == "windows" {
		fileName = "worker.exe"
		binPath, ferr := findWindowsWorkerBinary()
		if ferr != nil {
			utils.BadRequest(c, ferr.Error())
			return
		}
		binary, err = os.ReadFile(binPath)
	} else {
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
			utils.BadRequest(c, "Linux 一键部署要求 Master 运行在 linux/amd64 上")
			return
		}
		exe, eerr := os.Executable()
		if eerr != nil {
			utils.Error(c, utils.ErrCodeInternalError, "读取当前二进制路径失败: "+eerr.Error())
			return
		}
		workerLocal = exe
	}
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, "读取 worker 二进制失败: "+err.Error())
		return
	}

	// Linux：pier/deploy 拨号前先把目标机指纹按 TOFU 记入台账（不发凭据的探测），
	// pier 随后按台账核对它那条连接。放在建节点之前：连不上就在这里报参数错误，
	// 不留半截节点记录。
	hostFingerprint, firstTrust := "", false
	if targetOS == "linux" {
		probeCtx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
		fp, first, perr := creds.RecordSSHHostKey(probeCtx, host, port, req.OverwriteFingerprint)
		cancel()
		if perr != nil {
			utils.BadRequest(c, hostTrustError(perr))
			return
		}
		hostFingerprint, firstTrust = fp, first
		if first {
			log.Printf("[Deploy] 首次信任 %s:%d 的 SSH 主机指纹 %s（请核对）", host, port, fp)
		}
	}

	// 先创建节点和密钥；部署失败会把节点记录删掉，避免留下无效节点。
	description := "SSH 一键部署（" + targetOS
	if !fullUpload {
		description += " · 瘦安装"
	}
	description += "）"
	node := &models.ScannerNode{
		Name:              name,
		Description:       description,
		Type:              models.NodeTypeWorker,
		IP:                host,
		MaxTasks:          maxTasks,
		Capabilities:      caps,
		Tags:              req.Tags,
		HeartbeatInterval: 30,
	}
	token, err := h.nodeService.CreateNodeWithToken(node)
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	cleanup := func() {
		_ = h.nodeService.DeleteNode(node.ID.Hex())
		if h.hub != nil {
			h.hub.CloseNode(node.NodeID)
		}
	}

	cfgYAML, err := deployConfigYAML(name, platformURL, token, proxy, maxTasks, caps, req.Tags, gatewayCAPath)
	if err != nil {
		cleanup()
		utils.Error(c, utils.ErrCodeInternalError, "生成节点配置失败: "+err.Error())
		return
	}

	// 瘦安装的引导脚本：值在此处都已定形（platformURL 在反向隧道时已是隧道入口），
	// 里面含节点密钥，随 pier 文件或回退 SFTP 以 0700 落到目标机。
	var bootstrapScript string
	if !fullUpload && targetOS == "linux" {
		bootstrapScript = thinBootstrapScript(thinBootstrapInput{dir: dir, platformURL: platformURL, token: token})
	}

	auth, err := sshAuthMethods(req.Password, req.PrivateKey, req.KeyPassphrase)
	if err != nil {
		cleanup()
		utils.BadRequest(c, err.Error())
		return
	}
	// 审计 H3：SSH 部署强制验证主机身份（TOFU known-hosts），不再忽略主机密钥。
	// 首次部署记录指纹，之后不匹配即拒绝——防中间人窃取 SSH 凭据与节点 token。
	hostKeyCB, _, hkErr := creds.SSHHostKeyCallback(host, port, req.OverwriteFingerprint)
	if hkErr != nil {
		cleanup()
		utils.BadRequest(c, hkErr.Error())
		return
	}
	sshCfg := &ssh.ClientConfig{
		User:            req.Username,
		Auth:            auth,
		HostKeyCallback: hostKeyCB,
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		cleanup()
		utils.BadRequest(c, "SSH 连接失败: "+err.Error())
		return
	}
	defer client.Close()

	cleanupTunnel := func() {}
	if reverseTunnel {
		// 目标机 rem 二进制落位（引擎只拉起不分发）；随后隧道交给 pier 的 rem 引擎：
		// 目标机服务端拉起、LINK 现场提取、本机客户端监督与恢复都在引擎里。
		remPath, gerr := ensureTargetRem(client)
		if gerr != nil {
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "准备 rem 失败: "+gerr.Error())
			return
		}
		info := &remTunnelInfo{
			NodeID: node.NodeID, PlatformPort: platformPort, TunnelPort: tunnelPort,
			RelayPort: relayPort, RelayHost: host, Key: remKey,
		}
		if terr := startNodeRemTunnel(c.Request.Context(), sshTargetRunner(client), info, remPath); terr != nil {
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "启动 rem 反连失败: "+terr.Error())
			return
		}
		// 端到端校验：目标机本机访问 https://127.0.0.1:<tunnelPort>/health，确认隧道
		// 真的通到节点网关（引擎的端口探测只到「隧道端口接受连接」）。
		if verr := verifyTargetTunnel(c.Request.Context(), client, tunnelPort); verr != nil {
			stopRemTunnelOnDeployFailure(c.Request.Context(), node.NodeID)
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, verr.Error())
			return
		}
		cleanupTunnel = func() { stopRemTunnelOnDeployFailure(c.Request.Context(), node.NodeID) }
	}

	output := ""
	deployedMessage := "节点已部署，等待连接平台"
	if targetOS == "windows" {
		// Windows 路径保持原样（pier/deploy 只支持 Linux 目标机）
		if err := uploadNodeFiles(client, dir, fileName, binary, []byte(cfgYAML), targetOS, gatewayTLS.CAPEM); err != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "上传节点文件失败: "+err.Error())
			return
		}
		startOut, startErr := runSSHCommand(c.Request.Context(), client, windowsStartCommand(dir), nil, 60*time.Second)
		if startErr != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError,
				fmt.Sprintf("启动 worker 失败: %v\n%s", startErr, trimOutput(startOut, 4000)))
			return
		}
		output = trimOutput(startOut, 8000)
	} else {
		// 旧版（pier 之前）的 worker 进程号记在 worker.pid，pier 的托管只认自己的
		// pid 文件；不清理会与托管实例并存。失败只记日志，不阻断部署。
		stopLegacyWorker(c.Request.Context(), client, dir)
		in := linuxDeployInput{
			host: host, port: port, username: req.Username,
			password: req.Password, privateKey: req.PrivateKey, passphrase: req.KeyPassphrase,
			dir: dir, configYAML: cfgYAML, caPEM: gatewayTLS.CAPEM,
		}
		if fullUpload {
			in.workerLocal = workerLocal
		} else {
			in.bootstrap = bootstrapScript
		}
		deployCtx, cancel := context.WithTimeout(c.Request.Context(), deployWorkerTimeout)
		st, derr := deployLinuxWorker(deployCtx, in)
		cancel()
		viaPier := derr == nil
		if derr != nil && legacyAuthFallback(derr, req.PrivateKey) {
			// 4zatom/ops 的口令认证只发 password、不回退 keyboard-interactive；只开放
			// keyboard-interactive 的 sshd（部分 Debian/Ubuntu）本请求的 SSH 会话已经
			// 连上了，改沿它走本请求会话的上传 ＋ nohup 启动，能力不因 pier 回退。
			log.Printf("[Deploy] pier 部署认证失败，改经本请求的 SSH 会话部署（目标机可能只开放 keyboard-interactive）: %v", derr)
			output, derr = deployLinuxLegacy(c.Request.Context(), client, in)
		}
		if derr != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "部署 worker 失败: "+deployError(derr, req.PrivateKey))
			return
		}
		if viaPier {
			output = describeDeployStatus(st, hostFingerprint, firstTrust)
			if fullUpload {
				// 字典与托管工具不是启动必需：失败只记日志（worker 之后经节点网关按清单
				// 自行同步，子域/目录爆破回退内置字典）——沿用旧版的非阻断语义。回退
				// 路径的 uploadNodeFiles 已经顺带推过，不重复上传。
				uploadExtrasBestEffort(client, dir, targetOS)
			} else {
				output += "\n" + thinInstallNote
			}
		} else if !fullUpload {
			output = thinInstallNote + "\n" + output
		}
		// 瘦安装的成功判定：等节点经引导脚本自取二进制并连上网关（首条连接/心跳）。
		if !fullUpload && !h.waitNodeFirstOnline(c.Request.Context(), node.NodeID, thinOnlineWait) {
			// 不删节点、不拆隧道：节点可能正在慢链路上下载，连上即自动恢复；
			// 确认不要了由操作者在节点页删除。
			utils.Error(c, utils.ErrCodeNodeOffline,
				thinOnlineTimeoutMessage(dir)+fetchRemoteLogTail(c.Request.Context(), client, dir))
			return
		}
		deployedMessage = "节点已部署并上线"
	}

	data := gin.H{
		"node_id":     node.NodeID,
		"name":        name,
		"host":        host,
		"os":          targetOS,
		"install_dir": dir,
		"output":      output,
		"install_mode": gin.H{
			"kind":   "thin",
			"binary": "节点首次启动时经节点网关自取",
		},
	}
	if fullUpload {
		data["install_mode"] = gin.H{"kind": "full", "binary": "已随部署上传"}
	}
	if reverseTunnel {
		data["tunnel"] = gin.H{
			"backend":      "rem",
			"relay_host":   host,
			"relay_port":   relayPort,
			"tunnel_port":  tunnelPort,
			"platform_via": platformURL,
		}
	}
	utils.SuccessWithMessage(c, deployedMessage, data)
}

// opsMessage 去掉 4zatom/ops 的错误分类前缀「ops: 」：库的内部命名不出现在给操作者
// 看的提示里，其余文字原样保留。
func opsMessage(err error) string {
	msg := strings.TrimPrefix(err.Error(), "ops: ")
	return strings.Replace(msg, ": ops: ", ": ", 1)
}

// hostTrustError 把指纹探测阶段的错误整理成给操作者看的提示：指纹不匹配与连接
// 信息无效原样透出（自带下一步指引）；拨号与握手失败归为「SSH 连接失败」；其余
// （台账读写一类）原样报，不冒充连接问题。
func hostTrustError(err error) string {
	msg := opsMessage(err)
	switch {
	case errors.Is(err, creds.ErrHostKeyMismatch), errors.Is(err, ops.ErrInvalid):
		return msg
	case errors.Is(err, ops.ErrCredential):
		return "SSH 连接失败: " + msg
	}
	return msg
}

// deployError 把 pier/deploy 的错误翻成带下一步指引的中文提示。
func deployError(err error, privateKey string) string {
	msg := opsMessage(err)
	switch {
	case errors.Is(err, ops.ErrHostKeyChanged):
		return msg + "。确认是主机重装后，用 overwrite_fingerprint 重新部署可替换指纹"
	case errors.Is(err, ops.ErrCredential):
		if strings.TrimSpace(privateKey) != "" {
			return msg + "。目标机拒绝了这把私钥：确认私钥正确、passphrase 匹配，且公钥已写进目标机的 authorized_keys"
		}
		// 口令认证走到这里说明经本请求 SSH 会话的回退路径也失败了
		return msg + "。请确认 SSH 口令，或改用私钥认证"
	case errors.Is(err, ops.ErrDial):
		return "SSH 连接失败: " + msg
	}
	return msg
}

// legacyAuthFallback 判断 pier 部署失败后是否改走本请求 SSH 会话的旧路径：仅限口令
// 认证、且 pier 报的是握手或认证失败。私钥被拒没有第二条路；拨号与指纹问题换条
// 连接也一样。
func legacyAuthFallback(err error, privateKey string) bool {
	return strings.TrimSpace(privateKey) == "" && errors.Is(err, ops.ErrCredential)
}

func sshAuthMethods(password, privateKey, passphrase string) ([]ssh.AuthMethod, error) {
	if strings.TrimSpace(privateKey) != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("SSH 私钥解析失败: %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	if password == "" {
		return nil, fmt.Errorf("请填写 SSH 密码或私钥")
	}
	// 部分 Debian/Ubuntu 的 OpenSSH 只开放 keyboard-interactive，不开放 password。
	keyboard := ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i := range answers {
			answers[i] = password
		}
		return answers, nil
	})
	return []ssh.AuthMethod{ssh.Password(password), keyboard}, nil
}

func findWindowsWorkerBinary() (string, error) {
	if cfg := config.Loaded(); cfg != nil && strings.TrimSpace(cfg.Node.WindowsBinary) != "" {
		p := cfg.Node.WindowsBinary
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("node.windows_binary 指向的文件不存在: %s", p)
		}
		return p, nil
	}
	exe, _ := os.Executable()
	execDir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(execDir, "worker-windows-amd64.exe"),
		filepath.Join(execDir, "..", "worker-windows-amd64.exe"),
		"worker-windows-amd64.exe",
		"bin/worker-windows-amd64.exe",
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("找不到 Windows worker 二进制：请先执行 GOOS=windows GOARCH=amd64 go build -o worker-windows-amd64.exe .，放到 server 同目录，或配置 node.windows_binary")
}

// linuxDeployInput 是 Linux 一键部署交给 pier/deploy 的入参。SSH 凭据与节点配置
// （含节点密钥）只在本次请求内存在，不落库、不写日志。
type linuxDeployInput struct {
	host       string
	port       int
	username   string
	password   string
	privateKey string
	passphrase string
	// dir 是目标机上的安装目录（规范化绝对路径）
	dir string
	// workerLocal 是平台自身的可执行文件，完整上传时流式上传
	workerLocal string
	// bootstrap 是瘦安装的引导脚本内容（thinBootstrapScript 生成）：非空时
	// 不上传 worker 二进制，改传引导脚本，由目标机首次启动时自取
	bootstrap  string
	configYAML string
	caPEM      []byte
}

// workerPidFile 是 pier 的 nohup 托管写入进程号的文件：<dir>/.<服务名>.pid（pier 把
// 生成文件都做成目录下的点文件，与服务自己的文件不冲突）。
func workerPidFile(dir string) string {
	return path.Join(dir, "."+workerServiceName+".pid")
}

// newWorkerService 把部署描述成 pier 的服务：节点配置与网关证书，加上按安装模式
// 二选一的主文件——完整上传是 worker 二进制本身（Argv 跑 ./worker）；瘦安装是
// 引导脚本（Argv 跑 ./bootstrap.sh，脚本带执行位以 shebang 直接 exec，自取二进制
// 后 exec 成 worker，pid 始终是同一个，nohup 托管与健康检查不受影响）。nohup 托管
// （与 pier 之前的启动方式一致，不往主机装 systemd 单元），健康检查是「起来 2 秒
// 后进程还活着」。配置、证书与引导脚本先物化到 staging 目录（pier 的 Files 收本地
// 文件路径），调用方负责清理 staging。
func newWorkerService(in linuxDeployInput, staging string) (deploy.Service, error) {
	cfgPath := filepath.Join(staging, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(in.configYAML), 0o600); err != nil {
		return deploy.Service{}, fmt.Errorf("写节点配置暂存文件失败: %w", err)
	}
	files := []deploy.File{
		{Remote: "config/config.yaml", Local: cfgPath, Mode: 0o600},
	}
	argv := []string{"./worker"}
	if in.bootstrap != "" {
		bootPath := filepath.Join(staging, thinBootstrapName)
		if err := os.WriteFile(bootPath, []byte(in.bootstrap), 0o600); err != nil {
			return deploy.Service{}, fmt.Errorf("写引导脚本暂存文件失败: %w", err)
		}
		files = append(files, deploy.File{Remote: thinBootstrapName, Local: bootPath, Mode: thinBootstrapMode})
		argv = []string{"./" + thinBootstrapName}
	} else {
		files = append(files, deploy.File{Remote: "worker", Local: in.workerLocal, Mode: 0o755})
	}
	if len(in.caPEM) > 0 {
		caPath := filepath.Join(staging, "node-gateway.crt")
		if err := os.WriteFile(caPath, in.caPEM, 0o600); err != nil {
			return deploy.Service{}, fmt.Errorf("写节点网关证书暂存文件失败: %w", err)
		}
		files = append(files, deploy.File{Remote: "config/node-gateway.crt", Local: caPath, Mode: 0o644})
	}
	return deploy.Service{
		Name:    workerServiceName,
		Dir:     in.dir,
		Files:   files,
		Argv:    argv,
		Restart: deploy.RestartAlways,
		Manage:  deploy.ManageNohup,
		Health: &deploy.Health{
			// 与 pier 之前的「sleep 2 后 kill -0」一致：进程活过头两秒才算起来
			Exec: "sleep 2 && kill -0 \"$(cat " + shellQuote(workerPidFile(in.dir)) + ")\" 2>/dev/null",
			Wait: 20 * time.Second,
		},
	}, nil
}

// deployLinuxWorker 用 pier/deploy 把 worker 部署到 Linux 目标机：文件按 SHA-256
// 增量上传、nohup 托管、pid 存活作为健康检查。pier 按共享台账核对自己的那条
// 连接（台账由 creds 在部署前写好，pier 只读）。
func deployLinuxWorker(ctx context.Context, in linuxDeployInput) (deploy.Status, error) {
	if err := creds.PrepareSSHKnownHosts(); err != nil {
		return deploy.Status{}, err
	}
	keys, err := deploy.OpenHostKeys(creds.SSHKnownHostsPath())
	if err != nil {
		return deploy.Status{}, fmt.Errorf("打开主机指纹台账失败: %w", err)
	}
	staging, err := os.MkdirTemp(datadir.TmpDir(), "node-deploy-")
	if err != nil {
		return deploy.Status{}, fmt.Errorf("创建部署暂存目录失败: %w", err)
	}
	defer os.RemoveAll(staging)
	svc, err := newWorkerService(in, staging)
	if err != nil {
		return deploy.Status{}, err
	}
	d := &deploy.Deployer{
		Keys: keys,
		Logf: func(format string, args ...any) { log.Printf("[Deploy] "+format, args...) },
	}
	h := deploy.Host{
		Addr:       net.JoinHostPort(in.host, strconv.Itoa(in.port)),
		User:       in.username,
		Password:   in.password,
		Key:        in.privateKey,
		Passphrase: in.passphrase,
		Actor:      "4zreark",
	}
	return d.Deploy(ctx, h, svc)
}

// describeDeployStatus 把 pier 的部署状态汇总成给操作者看的文本，占响应的
// output 字段（响应字段形状不变）。
func describeDeployStatus(st deploy.Status, hostFingerprint string, firstTrust bool) string {
	var b strings.Builder
	if st.Running {
		fmt.Fprintf(&b, "WORKER_STARTED（%s/%s，%s 托管，pid %d）\n", st.OS, st.Arch, st.Mode, st.PID)
	} else {
		fmt.Fprintf(&b, "WORKER_FAILED（%s/%s，%s 托管，进程未在运行）\n", st.OS, st.Arch, st.Mode)
	}
	uploaded := 0
	for _, f := range st.Files {
		if f.Uploaded {
			uploaded++
		}
	}
	what := "文件无更新，沿用已在运行的实例"
	if st.Restarted {
		what = "文件有更新，服务已重启"
	}
	fmt.Fprintf(&b, "文件 %d 个，本次上传 %d 个；%s\n", len(st.Files), uploaded, what)
	if st.Health != nil {
		if st.Health.OK {
			b.WriteString("健康检查通过\n")
		} else {
			b.WriteString("健康检查未通过：" + st.Health.Detail + "\n")
		}
	}
	if firstTrust && hostFingerprint != "" {
		fmt.Fprintf(&b, "首次信任该主机的 SSH 指纹 %s，请核对\n", hostFingerprint)
	}
	return strings.TrimSpace(b.String())
}

// workerStopCommand 是「停掉 pid 文件点名的 worker」的 shell：进程活着就 TERM，最多
// 等 5 秒，还在就 KILL，最后删掉 pid 文件；目录或 pid 文件不存在直接成功。
func workerStopCommand(dir, pidFile string) string {
	pid := shellQuote(pidFile)
	return "cd " + shellQuote(dir) + " 2>/dev/null || exit 0\n" +
		"[ -f " + pid + " ] || exit 0\n" +
		"p=$(cat " + pid + ")\n" +
		"kill \"$p\" 2>/dev/null\n" +
		"i=0\n" +
		"while [ $i -lt 25 ] && kill -0 \"$p\" 2>/dev/null; do sleep 0.2; i=$((i+1)); done\n" +
		"kill -0 \"$p\" 2>/dev/null && kill -9 \"$p\" 2>/dev/null\n" +
		"rm -f " + pid + "\n"
}

// stopLegacyWorker 停掉旧版部署（pier 之前）留下的 worker：它的进程号记在
// worker.pid，pier 的 nohup 托管只认自己的 pid 文件，不清理会与托管实例并存
// （同一节点密钥两个进程）。失败只记日志。
func stopLegacyWorker(ctx context.Context, client *ssh.Client, dir string) {
	if err := stopWorkerByPidFile(ctx, client, dir, legacyWorkerPidFile); err != nil {
		log.Printf("[Deploy] 清理旧版 worker 进程失败（可能与新实例并存）: %v", err)
	}
}

// stopManagedWorker 停掉 pier 托管的实例（进程号在 pier 自己的 pid 文件里），
// 给回退到旧路径的部署用。
func stopManagedWorker(ctx context.Context, client *ssh.Client, dir string) error {
	return stopWorkerByPidFile(ctx, client, dir, path.Join(dir, "."+workerServiceName+".pid"))
}

func stopWorkerByPidFile(ctx context.Context, client *ssh.Client, dir, pidFile string) error {
	out, err := runSSHCommand(ctx, client, workerStopCommand(dir, pidFile), nil, 15*time.Second)
	if err != nil {
		return fmt.Errorf("%w %s", err, trimOutput(out, 500))
	}
	return nil
}

// legacyWorkerPidFile 是 pier 之前的部署记录 worker 进程号的文件（相对安装目录）。
const legacyWorkerPidFile = "worker.pid"

// linuxStartCommand 是 pier 之前 Linux 部署的启动命令（回退路径仍在用）：nohup 起
// worker、进程号记进 worker.pid，起来 2 秒后还在就回 WORKER_STARTED，否则回失败
// 与日志尾部。
func linuxStartCommand(dir string) string {
	q := shellQuote(dir)
	return "cd " + q + " && chmod 755 worker" +
		" && rm -f worker.pid" +
		" && (nohup ./worker >> worker.log 2>&1 & echo $! > worker.pid)" +
		" && sleep 2 && if kill -0 $(cat worker.pid) 2>/dev/null; then echo WORKER_STARTED; else echo WORKER_FAILED; tail -n 40 worker.log; fi"
}

// deployLinuxLegacy 是 pier 部署认证失败时的回退：沿本请求的 SSH 会话（已经用
// password 或 keyboard-interactive 认证过）走 pier 之前的那条路——SFTP 上传、
// nohup 启动、起来 2 秒后进程还在算健康。完整上传推二进制＋字典＋托管工具；
// 瘦安装只推节点配置、网关证书与引导脚本。先停掉 pier 托管的实例（若有），
// 避免同一节点密钥两个进程并存。返回目标机的启动输出，占响应的 output 字段
// （形状不变）。
func deployLinuxLegacy(ctx context.Context, client *ssh.Client, in linuxDeployInput) (string, error) {
	if err := stopManagedWorker(ctx, client, in.dir); err != nil {
		log.Printf("[Deploy] 停止 pier 托管的 worker 失败（可能与新实例并存）: %v", err)
	}
	startCmd := linuxStartCommand(in.dir)
	if in.bootstrap != "" {
		if err := uploadThinFiles(client, in.dir, []byte(in.configYAML), in.caPEM, []byte(in.bootstrap)); err != nil {
			return "", fmt.Errorf("上传节点文件失败: %w", err)
		}
		startCmd = linuxThinStartCommand(in.dir)
	} else {
		binary, err := os.ReadFile(in.workerLocal)
		if err != nil {
			return "", fmt.Errorf("读取 worker 二进制失败: %w", err)
		}
		if err := uploadNodeFiles(client, in.dir, "worker", binary, []byte(in.configYAML), "linux", in.caPEM); err != nil {
			return "", fmt.Errorf("上传节点文件失败: %w", err)
		}
	}
	out, err := runSSHCommand(ctx, client, startCmd, nil, 60*time.Second)
	if err != nil {
		return "", fmt.Errorf("启动 worker 失败: %v\n%s", err, trimOutput(out, 4000))
	}
	if !strings.Contains(out, "WORKER_STARTED") {
		return "", fmt.Errorf("worker 未能启动:\n%s", trimOutput(out, 4000))
	}
	return trimOutput(out, 8000), nil
}

// uploadExtrasBestEffort 把字典与托管工具推到 Linux 目标机（走部署请求的 SSH
// 连接）。失败不阻断部署：字典回退内置词表，工具按清单自同步。
func uploadExtrasBestEffort(client *ssh.Client, dir, targetOS string) {
	sc, err := sftp.NewClient(client)
	if err != nil {
		log.Printf("[Deploy] 建立 SFTP 失败，字典与工具将由 worker 自行同步: %v", err)
		return
	}
	defer sc.Close()
	if err := uploadLocalDicts(sc, dir); err != nil {
		log.Printf("[Deploy] 上传字典失败（扫描仍可运行）: %v", err)
	}
	if err := uploadManagedTools(sc, dir, targetOS); err != nil {
		log.Printf("[Deploy] 上传扫描工具失败（worker 将按清单自行同步）: %v", err)
	}
}

func uploadNodeFiles(client *ssh.Client, dir, fileName string, binary, configYAML []byte, targetOS string, caPEM []byte) error {
	sc, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("建立 SFTP 失败: %w", err)
	}
	defer sc.Close()

	dir = strings.ReplaceAll(dir, "\\", "/")
	if err := sc.MkdirAll(dir + "/config"); err != nil {
		return fmt.Errorf("创建安装目录失败: %w", err)
	}
	if err := writeSFTPFile(sc, dir+"/"+fileName, binary, 0o755, targetOS == "linux"); err != nil {
		return fmt.Errorf("上传二进制失败: %w", err)
	}
	if err := writeSFTPFile(sc, dir+"/config/config.yaml", configYAML, 0o600, targetOS == "linux"); err != nil {
		return fmt.Errorf("上传配置失败: %w", err)
	}
	if len(caPEM) > 0 {
		if err := writeSFTPFile(sc, dir+"/config/node-gateway.crt", caPEM, 0o644, targetOS == "linux"); err != nil {
			return fmt.Errorf("上传节点网关证书失败: %w", err)
		}
	}
	// 字典不是启动必需，但子域/目录爆破依赖它；失败只记日志，不阻断部署。
	if err := uploadLocalDicts(sc, dir); err != nil {
		log.Printf("[Deploy] 上传字典失败（扫描仍可运行）: %v", err)
	}
	// 托管工具（gogo/spray/katana/rem）一并推送，部署完即可跑全量模块；
	// 失败只记日志——worker 之后还能经节点网关按清单自行同步。
	if err := uploadManagedTools(sc, dir, targetOS); err != nil {
		log.Printf("[Deploy] 上传扫描工具失败（worker 将按清单自行同步）: %v", err)
	}
	return nil
}

// uploadManagedTools 把 master 托管目录里的工具二进制推到 worker 的
// tools/<os>/ 下。平台上没装的工具跳过（worker 会回退 vendored/PATH，
// 或等清单同步）。
func uploadManagedTools(sc *sftp.Client, remoteDir, targetOS string) error {
	osDir := "linux"
	if targetOS == "windows" {
		osDir = "win"
	}
	remoteRoot := strings.ReplaceAll(remoteDir, "\\", "/") + "/tools/" + osDir
	if err := sc.MkdirAll(remoteRoot); err != nil {
		return err
	}
	mgr := toolruntime.Default()
	for _, name := range toolruntime.SpecNames() {
		path := mgr.BinaryPath(name)
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		bin := name
		if osDir == "win" {
			bin += ".exe"
		}
		if err := writeSFTPFile(sc, remoteRoot+"/"+bin, data, 0o755, osDir == "linux"); err != nil {
			return fmt.Errorf("上传 %s 失败: %w", name, err)
		}
		log.Printf("[Deploy] 已推送工具 %s（%d 字节）", name, len(data))
	}
	return nil
}

// uploadLocalDicts 把 Master 的 config/dicts 一并推到 worker，避免子域/目录爆破被跳过。
// 磁盘目录不存在时使用二进制内置字典，因此单文件部署也能带全词表。
func uploadLocalDicts(sc *sftp.Client, remoteDir string) error {
	remoteRoot := strings.ReplaceAll(remoteDir, "\\", "/") + "/config/dicts"
	if err := sc.MkdirAll(remoteRoot); err != nil {
		return err
	}
	local := findLocalDictsDir()
	if local == "" {
		return uploadEmbeddedDicts(sc, remoteRoot)
	}
	return filepath.WalkDir(local, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(local, p)
		if err != nil || rel == "." {
			return err
		}
		remote := remoteRoot + "/" + strings.ReplaceAll(rel, "\\", "/")
		if d.IsDir() {
			return sc.MkdirAll(remote)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if dir := path.Dir(remote); dir != "." {
			if err := sc.MkdirAll(dir); err != nil {
				return err
			}
		}
		return writeSFTPFile(sc, remote, data, 0o644, false)
	})
}

// uploadEmbeddedDicts 从 go:embed 字典树直接推到 worker。
func uploadEmbeddedDicts(sc *sftp.Client, remoteRoot string) error {
	embedded := config.EmbeddedDicts()
	return fs.WalkDir(embedded, "dicts", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, "dicts"), "/")
		if rel == "" {
			return nil
		}
		remote := remoteRoot + "/" + rel
		if d.IsDir() {
			return sc.MkdirAll(remote)
		}
		data, err := fs.ReadFile(embedded, p)
		if err != nil {
			return err
		}
		if dir := path.Dir(remote); dir != "." {
			if err := sc.MkdirAll(dir); err != nil {
				return err
			}
		}
		return writeSFTPFile(sc, remote, data, 0o644, false)
	})
}

func findLocalDictsDir() string {
	candidates := []string{config.GetDictBasePath(), "config/dicts", "../config/dicts"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "config", "dicts"))
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return ""
}

func writeSFTPFile(sc *sftp.Client, path string, data []byte, mode os.FileMode, chmod bool) error {
	f, err := sc.Create(path)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if chmod {
		if err := sc.Chmod(path, mode); err != nil {
			return err
		}
	}
	return nil
}

func windowsStartCommand(dir string) string {
	d := strings.ReplaceAll(dir, "\\", "/")
	script := "Set-Location '" + d + "'; " +
		"Remove-Item -Force -ErrorAction SilentlyContinue worker.log,worker.err.log; " +
		"$p = Start-Process -FilePath '.\\worker.exe' -WorkingDirectory '" + d + "' -WindowStyle Hidden -PassThru " +
		"-RedirectStandardOutput '" + d + "/worker.log' -RedirectStandardError '" + d + "/worker.err.log'; " +
		"Start-Sleep -Seconds 2; " +
		"if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { 'WORKER_STARTED' } else { 'WORKER_FAILED'; Get-Content '" + d + "/worker.err.log' -Tail 40 }"
	return `powershell -NoProfile -Command "` + script + `"`
}

func normalizeSSHHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	host = strings.TrimPrefix(host, "ssh://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimPrefix(host, "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return "", fmt.Errorf("SSH 主机不能为空")
	}
	if strings.ContainsAny(host, " \t\r\n'\"`$;|&<>") {
		return "", fmt.Errorf("SSH 主机包含非法字符")
	}
	if net.ParseIP(host) == nil {
		if !regexp.MustCompile(`^[A-Za-z0-9.-]+$`).MatchString(host) {
			return "", fmt.Errorf("SSH 主机格式不合法")
		}
	}
	return host, nil
}

func validateLinuxDir(dir string) error {
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("安装目录必须是绝对路径")
	}
	if strings.Contains(dir, "..") {
		return fmt.Errorf("安装目录不能包含 ..")
	}
	if !regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`).MatchString(dir) {
		return fmt.Errorf("安装目录只能包含字母、数字、点、下划线、斜杠")
	}
	return nil
}

func normalizeWindowsDir(dir string) (string, error) {
	p := strings.ReplaceAll(strings.TrimSpace(dir), "\\", "/")
	p = strings.TrimRight(p, "/")
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("安装目录不能包含 ..")
	}
	if !regexp.MustCompile(`^[A-Za-z]:/[A-Za-z0-9._/-]+$`).MatchString(p) {
		return "", fmt.Errorf(`Windows 安装目录格式应为 C:\4zreark-worker`)
	}
	return p, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func deployConfigYAML(name, platformURL, token, proxy string, maxTasks int, caps, tags []string, platformCA string) (string, error) {
	nodeCfg := map[string]interface{}{
		"role":               config.NodeRoleWorker,
		"platform_url":       platformURL,
		"token":              token,
		"name":               name,
		"max_tasks":          maxTasks,
		"heartbeat_interval": 30,
		"capabilities":       caps,
		"tags":               tags,
	}
	if proxy != "" {
		nodeCfg["proxy"] = proxy
	}
	if platformCA != "" {
		nodeCfg["platform_ca"] = platformCA
	}
	data, err := yaml.Marshal(map[string]interface{}{"node": nodeCfg})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// runSSHCommand 在连接上开一个会话执行 cmd，stdout 与 stderr 合并返回。timeout 与
// ctx 任一到期都会关掉会话并报错，不等远端命令自己结束。
func runSSHCommand(ctx context.Context, client *ssh.Client, cmd string, stdin []byte, timeout time.Duration) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	// stdout 与 stderr 由两个协程各自搬运，各用各的缓冲：共用一个 bytes.Buffer 是
	// 数据竞争，输出会被搅乱或丢失。
	var out, errOut bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &errOut
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	service.GoSafe("ssh-session", func() { done <- sess.Run(cmd) })
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	// 回给调用方的是合并后的文本：stdout 在前、stderr 随后，与目标机终端上的先后无关
	merged := func() string {
		joined := out.String()
		if s := errOut.String(); s != "" {
			if joined != "" && !strings.HasSuffix(joined, "\n") {
				joined += "\n"
			}
			joined += s
		}
		return joined
	}
	select {
	case err := <-done:
		return merged(), err
	case <-timer.C:
		_ = sess.Close()
		waitSessionDone(done)
		return merged(), fmt.Errorf("命令超时（%s）", timeout)
	case <-ctx.Done():
		_ = sess.Close()
		waitSessionDone(done)
		return merged(), ctx.Err()
	}
}

// waitSessionDone 等会话协程收尾（会话已关，它很快返回），最多等 2 秒不卡住调用方。
func waitSessionDone(done <-chan error) {
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func trimOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}
