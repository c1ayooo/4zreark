package creds

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/c1ayooo/4zrouter/pier/deploy"
	"golang.org/x/crypto/ssh"
)

// SSH 主机身份验证（审计 H3）：全平台只用一套主机指纹台账——4zpier 的
// deploy.HostKeys（TOFU，Trust On First Use）：
//   - 首次连接：记录 SHA256 指纹，供操作者核对；
//   - 后续连接：指纹必须匹配，不匹配即拒绝（防中间人窃取 SSH 凭据与节点 token）；
//   - 主机重装等合法换钥场景：overwrite（pier 侧为 Retrust）显式替换旧指纹。
//
// 台账文件 data/ssh_known_hosts.json（ZRE_DATA_DIR 覆盖根）。两条 SSH 出站
// 路径共用它：
//   - 节点一键部署经 pier/deploy.Deployer{Keys: OpenHostLedger()} 拨号；
//   - 凭据探测（sshprobe）与弱口令扫描（weakcred_ssh）经本包的
//     SSHHostKeyCallback 拨号，回调直接读写同一份台账。
//
// 历史：本包原先自带一份 {"entries":{...}} 包裹格式的记录，pier 接管部署后
// 该格式退役；OpenHostLedger 首次打开时把旧格式一次性摊平迁移，指纹不丢。
// 台账记录 JSON 是平铺的 map[host:port]指纹（pier 的原生格式）。

const knownHostsFile = "ssh_known_hosts.json"

// knownHostsMu 串行化本包对台账的读改写。pier 侧的 Deployer.Keys 是独立
// 实例（内部自带锁）；跨实例并发写同一文件最坏丢失一条新增记录，TOFU 会
// 在下次连接时重新记录，不构成安全回退。
var knownHostsMu sync.Mutex

func sshKnownHostsPath() string {
	root := os.Getenv("ZRE_DATA_DIR")
	if root == "" {
		root = "data"
	}
	return filepath.Join(root, knownHostsFile)
}

// OpenHostLedger 打开共享主机指纹台账。返回的 *deploy.HostKeys 同时供
// pier/deploy.Deployer.Keys 与本包回调使用，全平台只有这一份主机信任记录。
func OpenHostLedger() (*deploy.HostKeys, error) {
	path := sshKnownHostsPath()
	if err := migrateWrappedKnownHosts(path); err != nil {
		return nil, err
	}
	return deploy.OpenHostKeys(path)
}

// migrateWrappedKnownHosts 把本包旧版的包裹格式 {"entries":{...}} 一次性
// 摊平成 pier 的平铺格式。已是平铺格式（或空文件）时不动。真正的格式错误
// 不在这里吞掉——留给 deploy.OpenHostKeys 上报，避免静默替换掉一份读不了
// 的台账。
func migrateWrappedKnownHosts(path string) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取主机指纹台账 %s 失败: %w", path, err)
	}
	var flat map[string]string
	if err := json.Unmarshal(raw, &flat); err == nil && flat != nil {
		return nil // 已是 pier 平铺格式
	}
	var wrapped struct {
		Entries map[string]string `json:"entries"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil || wrapped.Entries == nil {
		return nil // 不是本包旧格式：交给 pier 报错
	}
	data, err := json.MarshalIndent(wrapped.Entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("迁移主机指纹台账 %s 失败: %w", path, err)
	}
	return os.Rename(tmp, path)
}

// SSHHostKeyCallback 返回 TOFU 语义的 HostKeyCallback 与（首次记录时的）指纹。
// overwrite=true 时以本次握手指纹替换已存记录（主机重装后管理员显式确认）。
// 台账与 pier/deploy 的部署拨号共用（见包注释）。
func SSHHostKeyCallback(host string, port int, overwrite bool) (ssh.HostKeyCallback, string, error) {
	hostPort := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	ledger, err := OpenHostLedger()
	if err != nil {
		return nil, "", err
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()
		if got := ledger.lookup(hostPort); got == fp {
			return nil
		} else if got != "" && !overwrite {
			return fmt.Errorf("SSH 主机指纹不匹配（%s）：已记录 %s，本次 %s。"+
				"主机重装确认后用 overwrite 选项替换指纹", hostPort, got, fp)
		}
		return ledger.record(hostPort, fp)
	}, "", nil
}

// GenerateTestHostKey 仅供测试：生成一次性 ed25519 主机密钥。
func GenerateTestHostKey() (ssh.PublicKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(priv.Public())
}
