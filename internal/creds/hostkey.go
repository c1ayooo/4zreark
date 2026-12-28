package creds

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/c1ayooo/4zatom/ops"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"golang.org/x/crypto/ssh"
)

// SSH 主机身份验证（审计 H3）：全平台只有一套主机指纹台账，TOFU（Trust On First
// Use）语义：
//   - 首次连接：记录 SHA256 指纹并告知调用方（日志回显），供操作者核对；
//   - 后续连接：指纹必须匹配，不匹配即拒绝（防中间人窃取 SSH 凭据与节点 token）；
//   - 主机重装等合法换钥场景：overwrite 显式替换旧指纹。
//
// 台账存 <数据目录>/ssh_known_hosts.json（ZRE_DATA_DIR 覆盖根），随数据目录走，
// 不入仓库。文件格式与 4zrouter/pier/deploy 的 HostKeys 一致——平铺的
// {"host:port": "SHA256:…"}——因为 Linux 节点部署走 pier/deploy 拨号，而 pier 只认
// 自己那份台账。分工：
//
//   - 本包是台账的唯一写入者，TOFU 判定只有 trustHostKey 一处：Linux 部署前
//     RecordSSHHostKey 不发凭据地探测并记录；其余 SSH 出站拨号（Windows 部署、
//     rem 隧道用的 SSH 会话、凭据探测）在握手里经 SSHHostKeyCallback 走同一处；
//   - pier/deploy 打开同一份台账只做核对：记录里的指纹与目标机密钥不一致就拒绝
//     发出凭据。它不在部署路径里写台账——pier 持有整份台账的内存副本，与别的
//     写入者并发时会用旧副本覆盖整份文件、丢掉别人刚记下的主机。
//
// 本包 2026-12 之前用 {"entries": {…}} 包裹格式，首次读取时一次性摊平迁移，指纹不丢。
// 台账读不进来时原样报错，不用空台账顶替——否则一台记录过指纹的主机会被当成首次接触。

// ErrHostKeyMismatch 是目标机密钥与台账记录不一致（中间人，或主机重装未确认）。
var ErrHostKeyMismatch = errors.New("SSH 主机指纹不匹配")

var knownHostsMu sync.Mutex

// SSHKnownHostsPath 返回台账文件路径。
func SSHKnownHostsPath() string {
	return filepath.Join(datadir.DataRoot(), "ssh_known_hosts.json")
}

// PrepareSSHKnownHosts 在别的读者（pier/deploy 的 HostKeys）打开台账之前调用：
// 确保台账读得进来、旧格式已迁移。读不进来原样报错。
func PrepareSSHKnownHosts() error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	_, err := loadKnownHosts()
	return err
}

// loadKnownHosts 读台账；调用方必须持有 knownHostsMu。文件不存在按空台账算。
func loadKnownHosts() (map[string]string, error) {
	path := SSHKnownHostsPath()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取 known-hosts 失败: %w", err)
	}
	entries, perr := parseKnownHosts(raw)
	if perr == nil {
		return entries, nil
	}
	// 不是平铺格式：认一认本包旧版的包裹格式，认出来就地迁移成平铺的。
	var legacy struct {
		Entries map[string]string `json:"entries"`
	}
	if lerr := json.Unmarshal(raw, &legacy); lerr != nil || legacy.Entries == nil {
		return nil, fmt.Errorf("known-hosts 文件 %s 无法解析: %w", path, perr)
	}
	if err := saveKnownHosts(legacy.Entries); err != nil {
		return nil, fmt.Errorf("迁移 known-hosts 失败: %w", err)
	}
	return legacy.Entries, nil
}

// parseKnownHosts 解析平铺台账；空文件按空台账算。
func parseKnownHosts(raw []byte) (map[string]string, error) {
	entries := map[string]string{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return entries, nil
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		entries = map[string]string{}
	}
	return entries, nil
}

// saveKnownHosts 整份写入后换名落位：写失败留下的是上一份完整台账，而不是半份新的。
func saveKnownHosts(entries map[string]string) error {
	path := SSHKnownHostsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sshHostPort(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// trustHostKey 是 TOFU 的唯一判定点：未记录就记下，已记录且一致放行，不一致且没
// 要求 overwrite 就拒绝。first 为真表示这次写入了记录（首次信任，或 overwrite
// 替换），调用方应把指纹回显给操作者核对。
func trustHostKey(hostPort, fingerprint string, overwrite bool) (first bool, err error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	entries, err := loadKnownHosts()
	if err != nil {
		return false, err
	}
	recorded, known := entries[hostPort]
	if known && recorded == fingerprint && !overwrite {
		return false, nil
	}
	if known && !overwrite {
		return false, fmt.Errorf("%w（%s）：已记录 %s，本次 %s。主机重装确认后用 overwrite 选项替换指纹",
			ErrHostKeyMismatch, hostPort, recorded, fingerprint)
	}
	entries[hostPort] = fingerprint
	if err := saveKnownHosts(entries); err != nil {
		return false, fmt.Errorf("写入 known-hosts 失败: %w", err)
	}
	return true, nil
}

// SSHHostKeyCallback 返回 TOFU 语义的 HostKeyCallback 与（首次记录时的）指纹。
// overwrite=true 时以本次握手指纹替换已存记录（主机重装后管理员显式确认）。
// 台账在读不进来时于拨号前就报错，而不是等握手里再失败。
func SSHHostKeyCallback(host string, port int, overwrite bool) (ssh.HostKeyCallback, string, error) {
	hostPort := sshHostPort(host, port)
	if err := PrepareSSHKnownHosts(); err != nil {
		return nil, "", err
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		_, err := trustHostKey(hostPort, ssh.FingerprintSHA256(key), overwrite)
		return err
	}, "", nil
}

// RecordSSHHostKey 在发出任何凭据之前探测 host:port 的主机密钥，按 TOFU 规则记入
// 台账，供 pier/deploy 随后按记录核对它的那条连接。first 为真表示这是新记录。
// 探测在核对主机密钥后由客户端主动中断，走不到认证。
func RecordSSHHostKey(ctx context.Context, host string, port int, overwrite bool) (fingerprint string, first bool, err error) {
	// 探测用不到用户名（走不到认证）；连接模型要求 SSH 连接必须有用户名，填固定值。
	conn, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindSSH, Host: host, Port: port, Username: "hostkey-probe", Auth: ops.AuthPassword,
		Source: ops.Source{Kind: ops.SourceManual, Operator: "4zreark"},
	})
	if err != nil {
		return "", false, fmt.Errorf("SSH 主机 %s:%d 的连接信息无效: %w", host, port, err)
	}
	fp, err := ops.Probe(ctx, &net.Dialer{Timeout: 15 * time.Second}, conn)
	if err != nil {
		if errors.Is(err, ops.ErrDial) {
			return "", false, fmt.Errorf("SSH 连接失败: %w", err)
		}
		return "", false, err
	}
	first, err = trustHostKey(sshHostPort(host, port), fp, overwrite)
	if err != nil {
		return "", false, err
	}
	return fp, first, nil
}

// GenerateTestHostKey 仅供测试：生成一次性 ed25519 主机密钥。
func GenerateTestHostKey() (ssh.PublicKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(priv.Public())
}
