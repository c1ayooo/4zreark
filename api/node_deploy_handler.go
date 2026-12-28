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
	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/toolruntime"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/c1ayooo/4zrouter/pier/deploy"
	"github.com/c1ayooo/4zrouter/pier/tunnel"

	"github.com/gin-gonic/gin"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// pierServiceName 是 pier/deploy 托管的服务名（启动脚本、pid 与日志文件都
// 用它，限小写字母/数字/连字符）。Linux 一键部署的 worker 以 nohup 托管，
// 与旧版启动方式一致（不用 systemd，避免行为差异）。
const pierServiceName = "zreark-worker"

// DeployNode 通过 SSH 把 worker 二进制和一份只含节点密钥的配置推到目标机并启动。
// 支持密码/私钥认证、Linux/Windows 目标机、可选 SOCKS5/HTTP 代理。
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
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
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
		if err = validateLinuxDir(dir); err == nil {
			// pier/deploy 要求规范化的绝对路径，提前收敛（去尾斜杠等）。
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
		// 通道密钥用 pier 的随机串：22 字符、URL 与 shell 都安全。rem 对
		// 32 字符及以上的密钥走另一条派生路径且 v0.3.1 构建直接报错，旧版
		// 「rem-」前缀加 32 位十六进制的 36 字符密钥不再适用。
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

	// 选择要部署的 worker：Linux 由 pier/deploy 从本地文件流式上传并按
	// 摘要增量分发（就是当前进程自身的可执行文件）；Windows 保持原有 SFTP
	// 全量上传路径，需要预先构建的 worker.exe（pier 只支持 Linux 目标机）。
	var (
		workerLocalPath string
		binary          []byte
		fileName        = "worker"
	)
	if targetOS == "windows" {
		fileName = "worker.exe"
		binPath, ferr := findWindowsWorkerBinary()
		if ferr != nil {
			utils.BadRequest(c, ferr.Error())
			return
		}
		binary, err = os.ReadFile(binPath)
		if err != nil {
			utils.Error(c, utils.ErrCodeInternalError, "读取 worker 二进制失败: "+err.Error())
			return
		}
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
		workerLocalPath = exe
	}

	// 先创建节点和密钥；部署失败会把节点记录删掉，避免留下无效节点。
	node := &models.ScannerNode{
		Name:              name,
		Description:       "SSH 一键部署（" + targetOS + "）",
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

	var remEngine tunnel.Engine
	cleanupTunnel := func() {}
	if reverseTunnel {
		// 目标机 rem 二进制落位（引擎只拉起不分发，分发是宿主的责任）。
		if _, gerr := ensureTargetRem(client); gerr != nil {
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "准备 rem 失败: "+gerr.Error())
			return
		}
		info := &remTunnelInfo{
			NodeID:       node.NodeID,
			Mode:         string(tunnel.RemCallback),
			PlatformPort: platformPort,
			TunnelPort:   tunnelPort,
			RelayPort:    relayPort,
			RelayHost:    host,
			Key:          remKey,
		}
		// pier rem 引擎：目标机服务端拉起/复用、LINK 现场提取、本机客户端
		// 监督与恢复，都由引擎完成；部署请求的 SSH 连接经 TargetRunner 注入。
		eng, terr := startNodeRemTunnel(sshTargetRunner(client), info)
		if terr != nil {
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "启动 rem 反连失败: "+terr.Error())
			return
		}
		remEngine = eng
		registerTunnelEngine(node.NodeID, eng)
		// 端到端校验：目标机本机访问 https://127.0.0.1:<tunnelPort>/health，
		// 确认隧道真的通到节点网关（比引擎的端口探测更强）。
		if verr := verifyTargetTunnel(client, tunnelPort); verr != nil {
			stopTargetRelayViaEngine(c, remEngine)
			stopLocalRemTunnel(node.NodeID)
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, verr.Error())
			return
		}
		cleanupTunnel = func() {
			stopTargetRelayViaEngine(c, remEngine)
			stopLocalRemTunnel(node.NodeID)
		}
	}

	var output string
	if targetOS == "windows" {
		// Windows 路径保持原样（pier/deploy 只支持 Linux 目标机）：SFTP
		// 全量上传 ＋ PowerShell 启动，主机指纹经共享台账校验。
		if err := uploadNodeFiles(client, dir, fileName, binary, []byte(cfgYAML), targetOS, gatewayTLS.CAPEM); err != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "上传节点文件失败: "+err.Error())
			return
		}
		startOut, startErr := runSSHCommand(client, windowsStartCommand(dir), nil, 60*time.Second)
		if startErr != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError,
				fmt.Sprintf("启动 worker 失败: %v\n%s", startErr, trimOutput(startOut, 4000)))
			return
		}
		output = trimOutput(startOut, 8000)
	} else {
		// Linux：上传、起进程、健康检查都交给 pier/deploy（增量上传、
		// nohup 托管、pid 存活作为健康检查）。
		st, derr := deployWorkerWithPier(c.Request.Context(), pierWorkerDeploy{
			host:        host,
			port:        port,
			username:    req.Username,
			password:    req.Password,
			privateKey:  req.PrivateKey,
			passphrase:  req.KeyPassphrase,
			retrust:     req.OverwriteFingerprint,
			dir:         dir,
			workerLocal: workerLocalPath,
			configYAML:  cfgYAML,
			caPEM:       gatewayTLS.CAPEM,
		})
		if derr != nil {
			cleanupTunnel()
			cleanup()
			utils.Error(c, utils.ErrCodeInternalError, "部署 worker 失败: "+mapPierDeployError(derr))
			return
		}
		output = describePierDeployStatus(st)
		// 字典与托管工具非启动必需，失败只记日志（worker 之后经节点网关
		// 自行同步；子域/目录爆破回退内置字典）——沿用旧版的非阻断语义。
		uploadExtrasBestEffort(client, dir, targetOS)
	}

	data := gin.H{
		"node_id":     node.NodeID,
		"name":        name,
		"host":        host,
		"os":          targetOS,
		"install_dir": dir,
		"output":      trimOutput(output, 8000),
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
	utils.SuccessWithMessage(c, "节点已部署，等待连接平台", data)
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

// pierWorkerDeploy 是 Linux 一键部署交给 pier/deploy 的入参。SSH 凭据只在
// 本请求内存在，不落库、不写日志。
type pierWorkerDeploy struct {
	host       string
	port       int
	username   string
	password   string
	privateKey string
	passphrase string
	retrust    bool
	dir        string
	workerLocal string
	configYAML string
	caPEM      []byte
}

// newWorkerService 组装 pier 的服务描述——部署形态的唯一构造点，测试直接
// 对它跑 Validate。配置与 CA 先物化到 staging 目录（pier 的 Files 收本地
// 文件路径），调用方负责清理 staging。
func newWorkerService(p pierWorkerDeploy, staging string) (deploy.Service, error) {
	cfgPath := filepath.Join(staging, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(p.configYAML), 0o600); err != nil {
		return deploy.Service{}, fmt.Errorf("写节点配置暂存文件失败: %w", err)
	}
	files := []deploy.File{
		{Remote: "worker", Local: p.workerLocal, Mode: 0o755},
		{Remote: "config/config.yaml", Local: cfgPath, Mode: 0o600},
	}
	if len(p.caPEM) > 0 {
		caPath := filepath.Join(staging, "node-gateway.crt")
		if err := os.WriteFile(caPath, p.caPEM, 0o644); err != nil {
			return deploy.Service{}, fmt.Errorf("写节点网关证书暂存文件失败: %w", err)
		}
		files = append(files, deploy.File{Remote: "config/node-gateway.crt", Local: caPath, Mode: 0o644})
	}
	return deploy.Service{
		Name: pierServiceName,
		Dir:  p.dir,
		Files: files,
		Argv:   []string{"./worker"},
		Restart: deploy.RestartAlways,
		Manage:  deploy.ManageNohup,
		Health: &deploy.Health{
			// pid 文件由 pier 的 nohup 托管写入（.<服务名>.pid），等价于旧版
			// 「sleep 2 && kill -0 $(cat worker.pid)」的存活确认。
			Exec: "kill -0 \"$(cat " + shellQuote(path.Join(p.dir, "."+pierServiceName+".pid")) + "\") 2>/dev/null",
			Wait: 20 * time.Second,
		},
	}, nil
}

// deployWorkerWithPier 用 pier/deploy 把 worker 部署到 Linux 目标机：文件按
// SHA-256 增量上传、nohup 托管（启动脚本＋pid 文件，与旧版启动方式一致）、
// pid 存活作为健康检查。主机指纹走共享台账（creds.OpenHostLedger）。
func deployWorkerWithPier(ctx context.Context, p pierWorkerDeploy) (deploy.Status, error) {
	staging, err := os.MkdirTemp(datadir.TmpDir(), "node-deploy-")
	if err != nil {
		return deploy.Status{}, fmt.Errorf("创建部署暂存目录失败: %w", err)
	}
	defer os.RemoveAll(staging)
	svc, err := newWorkerService(p, staging)
	if err != nil {
		return deploy.Status{}, err
	}
	keys, kerr := creds.OpenHostLedger()
	if kerr != nil {
		return deploy.Status{}, fmt.Errorf("打开主机指纹台账失败: %w", kerr)
	}
	d := &deploy.Deployer{
		Keys: keys,
		Logf: func(format string, args ...any) { log.Printf("[pier] "+format, args...) },
	}
	h := deploy.Host{
		Addr:       net.JoinHostPort(p.host, strconv.Itoa(p.port)),
		User:       p.username,
		Password:   p.password,
		Key:        p.privateKey,
		Passphrase: p.passphrase,
		Retrust:    p.retrust,
		Actor:      "4zreark",
	}
	return d.Deploy(ctx, h, svc)
}

// mapPierDeployError 把 pier 的错误翻成带下一步指引的中文提示。
func mapPierDeployError(err error) string {
	msg := err.Error()
	if errors.Is(err, ops.ErrHostKeyChanged) {
		return msg + "。确认主机重装后，用 overwrite_fingerprint 重新部署可替换指纹"
	}
	if errors.Is(err, ops.ErrCredential) {
		// ops 的口令认证只有 ssh.Password，没有 keyboard-interactive 回退；
		// 只开放 keyboard-interactive 的 sshd（部分 Debian/Ubuntu 配置）会
		// 走到这里，明确告知绕行方式而不是静默失败。
		return msg + "。目标机可能只开放 keyboard-interactive 认证：请改用私钥认证，或在目标机 sshd 开启 PasswordAuthentication 后重试"
	}
	return msg
}

// describePierDeployStatus 把 pier 的部署状态汇总成给操作者看的文本，
// 替代旧版远端启动命令的输出（响应字段形状不变）。
func describePierDeployStatus(st deploy.Status) string {
	var b strings.Builder
	if st.Running {
		fmt.Fprintf(&b, "WORKER_STARTED（%s/%s，%s 托管，pid %d）\n", st.OS, st.Arch, st.Mode, st.PID)
	} else {
		fmt.Fprintf(&b, "WORKER_FAILED（%s/%s，%s 托管，进程未在运行）\n", st.OS, st.Arch, st.Mode)
	}
	if st.Restarted {
		b.WriteString("文件有更新，服务已重启\n")
	} else {
		b.WriteString("文件无变化，沿用已运行的实例\n")
	}
	if st.Health != nil {
		if st.Health.OK {
			b.WriteString("健康检查通过\n")
		} else {
			b.WriteString("健康检查未通过：" + st.Health.Detail + "\n")
		}
	}
	uploaded := 0
	for _, f := range st.Files {
		if f.Uploaded {
			uploaded++
		}
	}
	fmt.Fprintf(&b, "文件清单 %d 个，本次上传 %d 个\n", len(st.Files), uploaded)
	return strings.TrimSpace(b.String())
}

// stopTargetRelayViaEngine 经引擎的 TargetRunner 停掉目标机侧的 rem 服务端，
// 只在部署失败回滚时调用（成功部署要留着服务端给隧道用）。
func stopTargetRelayViaEngine(c *gin.Context, eng tunnel.Engine) {
	if eng == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	if err := eng.StopTarget(ctx); err != nil {
		log.Printf("[rem] 停止目标机 rem 服务端失败（目标机上可能残留一个空闲服务端进程，重部署可复用）: %v", err)
	}
}

// uploadExtrasBestEffort 把字典与托管工具推到目标机（仅 Linux，走部署请求
// 的 SSH 连接）。失败不阻断部署——字典回退内置词表，工具按清单自同步。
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

func runSSHCommand(client *ssh.Client, cmd string, stdin []byte, timeout time.Duration) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	var buf bytes.Buffer
	sess.Stdout = &buf
	sess.Stderr = &buf
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()
	select {
	case err := <-done:
		return buf.String(), err
	case <-time.After(timeout):
		_ = sess.Close()
		return buf.String(), fmt.Errorf("命令超时（%s）", timeout)
	}
}

func trimOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}
