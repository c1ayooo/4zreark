package creds

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c1ayooo/4zatom/ops"
	"golang.org/x/crypto/ssh"
)

// TOFU 语义：首次记录、后续强校验、mismatch 拒绝、overwrite 显式替换。
func TestSSHHostKeyCallbackTOFU(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)

	key1, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := fakeAddr("10.0.0.9:22")

	// 首次连接：TOFU 记录，通过
	cb, _, err := SSHHostKeyCallback("node1", 22, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("node1:22", addr, key1); err != nil {
		t.Fatalf("首次连接应记录并放行: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_known_hosts.json")); err != nil {
		t.Fatalf("known-hosts 文件应落盘: %v", err)
	}

	// 同指纹：放行
	if err := cb("node1:22", addr, key1); err != nil {
		t.Fatalf("同指纹应放行: %v", err)
	}

	// 换指纹：拒绝（中间人/重装）
	if err := cb("node1:22", addr, key2); err == nil {
		t.Fatalf("指纹不匹配应拒绝")
	} else if !strings.Contains(err.Error(), "指纹不匹配") || !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("错误信息应说明指纹不匹配且可用 errors.Is 识别: %v", err)
	}
	// 目录外文件不被触碰（恶意 hostname 已由 JoinHostPort 规避，这里验证记录只在该主机条目）
	entries, err := loadKnownHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries["node1:22"] != ssh.FingerprintSHA256(key1) {
		t.Fatalf("记录应只有 node1 一条: %v", entries)
	}

	// overwrite：显式替换后新指纹放行
	cb2, _, err := SSHHostKeyCallback("node1", 22, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb2("node1:22", addr, key2); err != nil {
		t.Fatalf("overwrite 后应放行新指纹: %v", err)
	}
	// 替换后旧指纹反而不匹配
	cb3, _, _ := SSHHostKeyCallback("node1", 22, false)
	if err := cb3("node1:22", addr, key1); err == nil {
		t.Fatalf("替换后旧指纹应拒绝")
	}
}

// 台账是全平台唯一一份：文件格式必须是 pier/deploy 的 HostKeys 读得懂的平铺
// {host:port: 指纹}，权限 0600，目录 0700。数据目录指向一个尚不存在的子目录：
// t.TempDir() 自己是 0777 过 umask 出来的，权限随环境变，能断言的只有本包创建的目录。
func TestKnownHostsLedgerIsFlatAndPrivate(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	t.Setenv("ZRE_DATA_DIR", dir)

	key, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	if first, err := trustHostKey("10.0.0.9:2222", ssh.FingerprintSHA256(key), false); err != nil || !first {
		t.Fatalf("首次应记录: first=%v err=%v", first, err)
	}
	path := SSHKnownHostsPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// pier 的 OpenHostKeys 就是把整份文件解成 map[string]string
	var flat map[string]string
	if err := json.Unmarshal(raw, &flat); err != nil {
		t.Fatalf("台账应是一份平铺的 map（pier/deploy 读不了别的形状）: %v\n%s", err, raw)
	}
	if flat["10.0.0.9:2222"] != ssh.FingerprintSHA256(key) || len(flat) != 1 {
		t.Fatalf("台账内容不对: %v", flat)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("台账权限应为 0600，得到 %o", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("数据目录权限应为 0700，得到 %o", fi.Mode().Perm())
	}
}

// 复现：本包旧版的包裹格式 {"entries": {…}} 在首次读取时一次性摊平迁移成 pier
// 的平铺格式，已有指纹不丢，之后同一主机的校验照旧生效。
func TestKnownHostsMigratesWrappedFormat(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)
	path := SSHKnownHostsPath()

	key, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(key)
	legacy, err := json.MarshalIndent(map[string]map[string]string{"entries": {"node1:22": fp}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(legacy, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PrepareSSHKnownHosts(); err != nil {
		t.Fatalf("迁移应成功: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var flat map[string]string
	if err := json.Unmarshal(raw, &flat); err != nil {
		t.Fatalf("迁移后应是平铺格式: %v\n%s", err, raw)
	}
	if flat["node1:22"] != fp {
		t.Fatalf("迁移后指纹应保留: %v", flat)
	}
	// 迁移后的台账照常校验：另一把密钥必须被拒绝
	cb, _, err := SSHHostKeyCallback("node1", 22, false)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := GenerateTestHostKey()
	if err := cb("node1:22", fakeAddr("node1:22"), other); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("迁移后指纹不匹配仍应拒绝: %v", err)
	}
	// 幂等：再读一次不报错、不改内容
	if err := PrepareSSHKnownHosts(); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path); string(again) != string(raw) {
		t.Fatalf("二次读取不应再改写台账")
	}
}

// 读不进来的台账不能被空台账顶替：否则记录过指纹的主机会被当成首次接触。
func TestKnownHostsCorruptFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)
	path := SSHKnownHostsPath()
	if err := os.WriteFile(path, []byte("{\"node1:22\": "), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareSSHKnownHosts(); err == nil {
		t.Fatal("台账损坏时应报错")
	}
	key, _ := GenerateTestHostKey()
	if first, err := trustHostKey("node1:22", ssh.FingerprintSHA256(key), false); err == nil || first {
		t.Fatalf("台账损坏时不应把任何指纹记成首次信任: first=%v err=%v", first, err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "{\"node1:22\": " {
		t.Fatalf("台账损坏时文件不应被改写: %q", raw)
	}
}

// hostKeyServer 是只完成密钥交换的回环 SSH 服务：客户端在核对主机密钥后主动
// 断开，走不到认证。auth 记录收到的认证尝试次数，应恒为 0。
//
// 认证回调必须挂着：x/crypto/ssh 对「没有任何认证方法且 NoClientAuth=false」的
// ServerConfig 在握手一开始就断开连接（客户端只看到 EOF），探测拿不到主机密钥。
// 回调一律拒绝并计数，正好把「不该走到认证」量化出来。
type hostKeyServer struct {
	ln     net.Listener
	signer ssh.Signer
	auth   atomic.Int32
}

func startHostKeyServer(t *testing.T) *hostKeyServer {
	t.Helper()
	s := &hostKeyServer{}
	s.signer = newHostSigner(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { ln.Close() })
	s.serve(ln)
	return s
}

func newHostSigner(t *testing.T) ssh.Signer {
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

// serve 在 ln 上接受连接直到 ln 关闭；认证回调只计数、一律拒绝。
func (s *hostKeyServer) serve(ln net.Listener) {
	config := &ssh.ServerConfig{}
	deny := func() (*ssh.Permissions, error) {
		s.auth.Add(1)
		return nil, errors.New("不应走到认证")
	}
	config.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return deny() }
	config.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return deny() }
	config.AddHostKey(s.signer)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sconn, _, _, err := ssh.NewServerConn(c, config)
				if err == nil {
					sconn.Close()
				}
			}(conn)
		}
	}()
}

// rotate 换一把主机密钥后重新监听同一地址（模拟主机重装）。
func (s *hostKeyServer) rotate(t *testing.T) {
	t.Helper()
	addr := s.ln.Addr().String()
	s.ln.Close()
	s.signer = newHostSigner(t)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { ln.Close() })
	s.serve(ln)
}

func (s *hostKeyServer) hostPort(t *testing.T) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func (s *hostKeyServer) fingerprint() string { return ssh.FingerprintSHA256(s.signer.PublicKey()) }

// RecordSSHHostKey：探测不发送任何凭据，按 TOFU 记录；同指纹放行、换指纹拒绝、
// overwrite 替换。
func TestRecordSSHHostKeyTOFUWithoutCredentials(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)
	srv := startHostKeyServer(t)
	host, port := srv.hostPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fp, first, err := RecordSSHHostKey(ctx, host, port, false)
	if err != nil {
		t.Fatalf("首次探测应成功并记录: %v", err)
	}
	if fp != srv.fingerprint() || !first {
		t.Fatalf("首次探测应回报指纹并标记首次信任: fp=%s first=%v", fp, first)
	}
	if _, first, err := RecordSSHHostKey(ctx, host, port, false); err != nil || first {
		t.Fatalf("同指纹再探测应放行且不算首次: first=%v err=%v", first, err)
	}
	if n := srv.auth.Load(); n != 0 {
		t.Fatalf("探测不应发送任何认证请求，实际 %d 次", n)
	}

	// 主机换了密钥：拒绝，台账不被改写
	srv.rotate(t)
	_, _, err = RecordSSHHostKey(ctx, host, port, false)
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("换钥后应报指纹不匹配: %v", err)
	}
	entries, _ := loadKnownHosts()
	if entries[sshHostPort(host, port)] != fp {
		t.Fatalf("拒绝时台账不应被改写: %v", entries)
	}

	// overwrite：替换成新指纹
	newFP, first, err := RecordSSHHostKey(ctx, host, port, true)
	if err != nil || !first || newFP != srv.fingerprint() {
		t.Fatalf("overwrite 后应记录新指纹: first=%v err=%v", first, err)
	}
	if n := srv.auth.Load(); n != 0 {
		t.Fatalf("全程都不应发送认证请求，实际 %d 次", n)
	}
}

// 连不上的目标机：报拨号失败（可重试），不写台账；非法的连接信息透出 ops 的校验错误。
func TestRecordSSHHostKeyDialFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	ln.Close()

	_, _, err = RecordSSHHostKey(context.Background(), "127.0.0.1", port, false)
	if err == nil || !strings.HasPrefix(err.Error(), "SSH 连接失败") {
		t.Fatalf("端口不通应报「SSH 连接失败」: %v", err)
	}
	if _, err := os.Stat(SSHKnownHostsPath()); !os.IsNotExist(err) {
		t.Fatalf("连不上时不应写台账: %v", err)
	}
	_, _, err = RecordSSHHostKey(context.Background(), "bad host", 22, false)
	if !errors.Is(err, ops.ErrInvalid) {
		t.Fatalf("主机名非法应透出 ops 的校验错误: %v", err)
	}
}

type fakeAddr string

func (f fakeAddr) Network() string { return "tcp" }
func (f fakeAddr) String() string  { return string(f) }
