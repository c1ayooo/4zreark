package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c1ayooo/4zatom/ops"
	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zrouter/pier/deploy"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// 回环假主机：口令认证，每个 exec 请求在本机 bash 里真跑——pier/deploy 的每条远端
// 命令（识别主机、按摘要上传、写启动脚本、nohup 拉起、健康检查）都落在一个临时
// 目录上，不碰真主机。keyboardOnly 为真时只开放 keyboard-interactive（部分
// Debian/Ubuntu 的 sshd 配置），用来验证 pier 认证过不去时的回退路径。
type fakeDeployHost struct {
	t            *testing.T
	ln           net.Listener
	signer       ssh.Signer
	password     string
	keyboardOnly bool
	keyboardSeen atomic.Bool

	mu        sync.Mutex
	authTries int      // 收到的认证请求次数（成功与失败都算）
	passwords []string // 走 password 方式送来的口令
}

const fakeHostPassword = "s3cret-pass"

func startFakeDeployHost(t *testing.T, keyboardOnly bool) *fakeDeployHost {
	t.Helper()
	h := &fakeDeployHost{t: t, password: fakeHostPassword, keyboardOnly: keyboardOnly}
	h.signer = newFakeHostSigner(t)
	h.listen(t)
	return h
}

func newFakeHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func (h *fakeDeployHost) listen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.ln = ln
	t.Cleanup(func() { ln.Close() })
	h.serve(ln)
}

func (h *fakeDeployHost) serve(ln net.Listener) {
	config := &ssh.ServerConfig{}
	count := func(c ssh.ConnMetadata) {
		h.mu.Lock()
		h.authTries++
		h.mu.Unlock()
	}
	if h.keyboardOnly {
		config.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, challenger ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			count(c)
			h.keyboardSeen.Store(true)
			answers, err := challenger(c.User(), "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.passwords = append(h.passwords, strings.Join(answers, "\x00"))
			h.mu.Unlock()
			if len(answers) != 1 || answers[0] != h.password {
				return nil, errors.New("denied")
			}
			return nil, nil
		}
	} else {
		config.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			count(c)
			h.mu.Lock()
			h.passwords = append(h.passwords, string(pass))
			h.mu.Unlock()
			if string(pass) != h.password {
				return nil, errors.New("denied")
			}
			return nil, nil
		}
	}
	config.AddHostKey(h.signer)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.handleConn(conn, config)
		}
	}()
}

func (h *fakeDeployHost) handleConn(conn net.Conn, config *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		conn.Close()
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		go h.handleSession(newCh)
	}
}

// handleSession 在一个会话上执行一条命令：本机 bash 真跑，stdin/stdout/stderr 接
// 到通道上，结束后回 exit-status。pier 每条命令各开一个会话。
func (h *fakeDeployHost) handleSession(newCh ssh.NewChannel) {
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		// SFTP 子系统：回退路径与字典/工具上传走它，直接落在（本机）真实文件系统上
		if req.Type == "subsystem" {
			var p struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil || p.Name != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			server, err := sftp.NewServer(ch)
			if err != nil {
				return
			}
			_ = server.Serve()
			return
		}
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &p); err != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		cmd := exec.Command("bash", "-c", p.Command)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		status := 0
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				status = ee.ExitCode()
			} else {
				status = 255
			}
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		ch.Close()
		return
	}
}

// rotate 换一把主机密钥后重新监听同一地址（模拟主机重装）。
func (h *fakeDeployHost) rotate(t *testing.T) {
	t.Helper()
	addr := h.ln.Addr().String()
	h.ln.Close()
	h.signer = newFakeHostSigner(t)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	h.ln = ln
	t.Cleanup(func() { ln.Close() })
	h.serve(ln)
}

func (h *fakeDeployHost) hostPort(t *testing.T) (string, int) {
	host, portStr, err := net.SplitHostPort(h.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func (h *fakeDeployHost) fingerprint() string { return ssh.FingerprintSHA256(h.signer.PublicKey()) }

func (h *fakeDeployHost) authCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.authTries
}

// stopSandboxWorker 停掉假主机（其实就是本机）上 pier 托管起来的假 worker。
func stopSandboxWorker(t *testing.T, dir string) {
	raw, err := os.ReadFile(workerPidFile(dir))
	if err != nil {
		return
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pid > 0 && processAlive(pid) {
		_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
	}
}

// e2eDeployInput 组装一次回环部署的入参：worker 是一个常驻的 shell 脚本。
func e2eDeployInput(t *testing.T, host string, port int, dir string) linuxDeployInput {
	t.Helper()
	worker := filepath.Join(t.TempDir(), "worker")
	if err := os.WriteFile(worker, []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return linuxDeployInput{
		host: host, port: port, username: "root", password: fakeHostPassword,
		dir: dir, workerLocal: worker, configYAML: "node:\n  role: worker\n  token: e2e-node-token\n",
	}
}

// 全链路：creds 先不发凭据地探测并把目标机指纹记入台账 → pier/deploy 打开同一份
// 台账核对自己那条连接 → 上传、nohup 拉起、健康检查通过。目标机换钥后 pier 必须
// 拒绝在它上面发出口令：错误可按 ops.ErrHostKeyChanged 识别，假主机一次认证请求都
// 没收到，已部署的实例也没被动过。
func TestDeployLinuxWorkerSharesLedgerWithPier(t *testing.T) {
	t.Setenv("ZRE_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	host := startFakeDeployHost(t, false)
	name, port := host.hostPort(t)
	dir := t.TempDir()
	t.Cleanup(func() { stopSandboxWorker(t, dir) })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 台账由 creds 记下（不发凭据的探测）
	fp, first, err := creds.RecordSSHHostKey(ctx, name, port, false)
	if err != nil || !first || fp != host.fingerprint() {
		t.Fatalf("首次探测应记录指纹: fp=%s first=%v err=%v", fp, first, err)
	}
	if n := host.authCount(); n != 0 {
		t.Fatalf("探测不应发认证，假主机收到 %d 次", n)
	}

	in := e2eDeployInput(t, name, port, dir)
	st, err := deployLinuxWorker(ctx, in)
	if err != nil {
		t.Fatalf("pier 部署应成功: %v", err)
	}
	if !st.Running || st.Health == nil || !st.Health.OK || st.Mode != "nohup" || st.PID <= 0 {
		t.Fatalf("部署状态应为运行中且健康: %+v", st)
	}
	if st.Trusted != deploy.TrustKnown {
		t.Fatalf("pier 应按台账认下这台主机（known），得到 %q", st.Trusted)
	}
	if n := host.authCount(); n != 1 {
		t.Fatalf("pier 部署应恰好认证一次，假主机收到 %d 次", n)
	}
	// 目标机（本机沙箱）上的落位：worker 可执行、配置 0600、pid 文件指向活着的进程
	if fi, err := os.Stat(filepath.Join(dir, "worker")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("worker 应以 0755 落位: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "config", "config.yaml")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("节点配置应以 0600 落位: %v %v", fi, err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "config", "config.yaml")); err != nil || !strings.Contains(string(raw), "e2e-node-token") {
		t.Fatalf("节点配置内容不对: %v %s", err, raw)
	}
	pidBefore, _ := strconv.Atoi(strings.TrimSpace(readSmallFile(t, workerPidFile(dir))))
	if pidBefore <= 0 || !processAlive(pidBefore) {
		t.Fatalf("假 worker 应在跑: pid=%d", pidBefore)
	}

	// 主机换钥（重装/中间人）：pier 拒绝发口令
	host.rotate(t)
	_, err = deployLinuxWorker(ctx, in)
	if !errors.Is(err, ops.ErrHostKeyChanged) {
		t.Fatalf("换钥后 pier 应报指纹变化，得到: %v", err)
	}
	if n := host.authCount(); n != 1 {
		t.Fatalf("指纹不符时 pier 不应发出任何认证请求，假主机累计收到 %d 次", n)
	}
	if pidNow, _ := strconv.Atoi(strings.TrimSpace(readSmallFile(t, workerPidFile(dir)))); pidNow != pidBefore || !processAlive(pidNow) {
		t.Fatalf("被拒绝的那次部署不应动已部署的实例: pid %d → %d", pidBefore, pidNow)
	}

	// overwrite：操作者确认换钥后台账换成新指纹，pier 重新认下这台主机
	if _, first, err := creds.RecordSSHHostKey(ctx, name, port, true); err != nil || !first {
		t.Fatalf("overwrite 应记录新指纹: first=%v err=%v", first, err)
	}
	st, err = deployLinuxWorker(ctx, in)
	if err != nil {
		t.Fatalf("overwrite 后 pier 部署应成功: %v", err)
	}
	if st.Trusted != deploy.TrustKnown || !st.Running {
		t.Fatalf("overwrite 后的状态不对: %+v", st)
	}
}

// 只开放 keyboard-interactive 的 sshd：4zatom/ops 的口令认证只发 password，pier 过不去
// （ops.ErrCredential），而本请求的 SSH 会话带着 keyboard-interactive 回退连得上——
// 此时改沿它走 pier 之前的 SFTP ＋ nohup 路径，部署能力不因换引擎回退。
func TestDeployLinuxLegacyFallbackForKeyboardInteractive(t *testing.T) {
	t.Setenv("ZRE_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	host := startFakeDeployHost(t, true)
	name, port := host.hostPort(t)
	dir := t.TempDir()
	t.Cleanup(func() {
		// 旧路径的进程号记在 worker.pid
		if raw, err := os.ReadFile(filepath.Join(dir, "worker.pid")); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(raw))); pid > 0 && processAlive(pid) {
				_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	in := e2eDeployInput(t, name, port, dir)
	// pier（ops.Dial）过不去
	_, err := deployLinuxWorker(ctx, in)
	if !errors.Is(err, ops.ErrCredential) || !legacyAuthFallback(err, "") {
		t.Fatalf("只开 keyboard-interactive 时 pier 应报认证失败且判定回退，得到: %v", err)
	}
	if host.authCount() != 0 {
		t.Fatalf("假主机不应收到 password 方式的认证请求（它不开放）: %d", host.authCount())
	}
	if host.keyboardSeen.Load() {
		t.Fatalf("ops.Dial 不该尝试 keyboard-interactive")
	}
	// 本请求的 SSH 会话（password ＋ keyboard-interactive 回退）连得上
	auth, err := sshAuthMethods(fakeHostPassword, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cb, _, err := creds.SSHHostKeyCallback(name, port, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(name, strconv.Itoa(port)), &ssh.ClientConfig{
		User: "root", Auth: auth, HostKeyCallback: cb, Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("带 keyboard-interactive 回退的拨号应成功: %v", err)
	}
	defer client.Close()
	if !host.keyboardSeen.Load() {
		t.Fatalf("假主机应收到 keyboard-interactive 认证")
	}
	out, err := deployLinuxLegacy(ctx, client, in)
	if err != nil {
		t.Fatalf("回退路径部署应成功: %v", err)
	}
	if !strings.Contains(out, "WORKER_STARTED") {
		t.Fatalf("回退路径的输出应含 WORKER_STARTED:\n%s", out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "worker.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pid <= 0 || !processAlive(pid) {
		t.Fatalf("旧路径拉起的假 worker 应在跑: pid=%d", pid)
	}
	if fi, err := os.Stat(filepath.Join(dir, "config", "config.yaml")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("节点配置应以 0600 落位: %v %v", fi, err)
	}
}

func readSmallFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读 %s: %v", path, err)
	}
	return string(raw)
}
