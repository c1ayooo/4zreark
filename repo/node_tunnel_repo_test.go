package repo

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/secretbox"
)

// 隧道记录仓储（c 代理型节点）的凭据红线：明文在写路径被拒——这道闸在碰数据库之前
// 就生效，所以不连库也能验证；带库的往返用例照 proxy_node_repo_test.go 的风格，缺
// ZRE_PG_PASSWORD 时跳过。

func cipherFor(t *testing.T, plain string) []byte {
	t.Helper()
	enc, err := secretbox.EncryptText(plain)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	return []byte(enc)
}

func TestNodeTunnelRepoRejectsPlaintextBeforeDatabase(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	r := &nodeTunnelRepo{r: &Repo{}} // 没有连接池：闸门必须在碰到它之前拦下
	ctx := context.Background()
	key := cipherFor(t, "abcdefghijklmnopqrstuv")

	// 通道密钥明文
	_, err := r.Create(ctx, &NodeTunnel{NodeID: "n1", Mode: "egress", TargetHost: "203.0.113.9",
		RelayPort: 18421, LocalPort: 10800, KeyCipher: []byte("plaintext-key")})
	if err == nil || !strings.Contains(err.Error(), "拒绝入库") {
		t.Fatalf("明文通道密钥应被拒绝，实际 %v", err)
	}
	// 通道密钥为空
	if _, err := r.Create(ctx, &NodeTunnel{NodeID: "n1", Mode: "egress", TargetHost: "h", RelayPort: 1, LocalPort: 1}); err == nil {
		t.Fatal("空通道密钥应被拒绝")
	}
	// 可空敏感列（LINK / SOCKS 凭据）非空但不是信封串
	for label, mutate := range map[string]func(n *NodeTunnel){
		"隧道链接":      func(n *NodeTunnel) { n.LinkCipher = []byte("tcp://plain:@1.2.3.4:1?wrapper=x") },
		"SOCKS 用户名": func(n *NodeTunnel) { n.SocksUserCipher = []byte("user") },
		"SOCKS 口令":  func(n *NodeTunnel) { n.SocksPassCipher = []byte("pass") },
	} {
		n := &NodeTunnel{NodeID: "n1", Mode: "egress", TargetHost: "h", RelayPort: 1, LocalPort: 1, KeyCipher: key}
		mutate(n)
		if _, err := r.Create(ctx, n); err == nil || !strings.Contains(err.Error(), label) || !strings.Contains(err.Error(), "拒绝入库") {
			t.Fatalf("%s 明文应被拒绝并点名，实际 %v", label, err)
		}
	}
	// 模式不在 CHECK 内
	if _, err := r.Create(ctx, &NodeTunnel{NodeID: "n1", Mode: "relay", TargetHost: "h", RelayPort: 1, LocalPort: 1, KeyCipher: key}); err == nil {
		t.Fatal("非法模式应被拒绝")
	}
	// 更新链接：明文同样被拒
	if err := r.SetLink(ctx, 1, []byte("tcp://plain")); err == nil || !strings.Contains(err.Error(), "拒绝入库") {
		t.Fatalf("SetLink 的明文应被拒绝，实际 %v", err)
	}
	// 回填代理池行：id 必须为正
	if err := r.SetProxyNode(ctx, 1, 0); err == nil {
		t.Fatal("回填非法代理池行 id 应被拒绝")
	}
	// 空节点 ID / 非正 id 的查询不碰数据层
	if _, err := r.GetByNodeID(ctx, ""); err != ErrNotFound {
		t.Fatalf("空节点 ID 应判不存在，得到 %v", err)
	}
	if _, err := r.GetByProxyNodeID(ctx, 0); err != ErrNotFound {
		t.Fatalf("非正代理池行 id 应判不存在，得到 %v", err)
	}
	if rows, err := r.ListByNodeIDs(ctx, nil); err != nil || rows != nil {
		t.Fatalf("空 ids 应返回空切片，得到 %v %v", rows, err)
	}
	if err := r.DeleteByNodeID(ctx, ""); err != nil {
		t.Fatalf("空节点 ID 删除应静默成功，得到 %v", err)
	}
}

// 代理池行的来源闸门：隧道出口必须指向一条隧道记录；来源取值受 CHECK 约束。
func TestProxyNodeRepoGuardsTunnelSource(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	r := &proxyNodeRepo{r: &Repo{}}
	ctx := context.Background()
	// 来源写死为 tunnel 但没给 tunnel_id：拒绝
	_, err := r.Create(ctx, &ProxyNode{WorkspaceID: "000000000000000000000000", Name: "x", Type: "socks5",
		Host: "127.0.0.1", Port: 10800, Source: ProxyNodeSourceTunnel})
	if err == nil || !strings.Contains(err.Error(), "tunnel_id") {
		t.Fatalf("隧道出口缺 tunnel_id 应被拒绝，实际 %v", err)
	}
	// 非法来源
	_, err = r.Create(ctx, &ProxyNode{WorkspaceID: "000000000000000000000000", Name: "x", Type: "socks5",
		Host: "127.0.0.1", Port: 10800, Source: "magic", TunnelID: 1})
	if err == nil || !strings.Contains(err.Error(), "来源") {
		t.Fatalf("非法来源应被拒绝，实际 %v", err)
	}
}

// 带库往返（缺 ZRE_PG_PASSWORD 跳过）：隧道记录的密文以 bytea 原样往返、代理池行
// 带回 source / tunnel_id、任务带 egress_id 往返。
func TestNodeTunnelRepoRoundTrip(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	t.Setenv("ZRE_SECRET_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodeID := "egress-rt-" + time.Now().Format("150405.000000000")
	t.Cleanup(func() {
		_, _ = r.pool.Exec(ctx, `DELETE FROM node_tunnels WHERE node_id = $1`, nodeID)
	})
	tun := r.NodeTunnels()
	key := cipherFor(t, "abcdefghijklmnopqrstuv")
	link := cipherFor(t, "tcp://abcdefghijklmnopqrstuv:@203.0.113.9:18421?wrapper=dG9rZW4")

	// 先建代理池行再回填 tunnel_id（接入流程的顺序是反过来，两种都应可行）
	pn, err := r.ProxyNodes().Create(ctx, &ProxyNode{WorkspaceID: "000000000000000000000000",
		Name: nodeID + "-exit", Type: "socks5", Host: "127.0.0.1", Port: 10800,
		UsernameCipher: cipherFor(t, "eUser"), PasswordCipher: cipherFor(t, "ePass"), Enabled: true})
	if err != nil {
		t.Fatalf("建代理池行失败: %v", err)
	}
	t.Cleanup(func() {
		_, _ = r.pool.Exec(ctx, `DELETE FROM proxy_nodes WHERE id = $1`, pn.ID)
	})

	created, err := tun.Create(ctx, &NodeTunnel{NodeID: nodeID, WorkspaceID: "000000000000000000000000",
		Mode: "egress", TargetHost: "203.0.113.9", RelayPort: 18421, LocalPort: 10800,
		RemoteRem: "/usr/local/bin/rem", KeyCipher: key, LinkCipher: link,
		SocksUserCipher: cipherFor(t, "eUser"), SocksPassCipher: cipherFor(t, "ePass"), PID: 42})
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}
	if created.ID == 0 || created.ProxyNodeID != 0 {
		t.Fatalf("新建记录不应有代理池行: %+v", created)
	}
	if _, err := tun.Create(ctx, &NodeTunnel{NodeID: nodeID, Mode: "egress", TargetHost: "h", RelayPort: 1, LocalPort: 1, KeyCipher: key}); err != ErrDuplicate {
		t.Fatalf("同节点重复记录应 ErrDuplicate，得到 %v", err)
	}
	if err := tun.SetProxyNode(ctx, created.ID, pn.ID); err != nil {
		t.Fatalf("回填代理池行失败: %v", err)
	}
	got, err := tun.GetByProxyNodeID(ctx, pn.ID)
	if err != nil || got.ID != created.ID || got.ProxyNodeID != pn.ID {
		t.Fatalf("按代理池行取回: %+v %v", got, err)
	}
	if string(got.KeyCipher) != string(key) || string(got.LinkCipher) != string(link) {
		t.Fatal("密文应以 bytea 原样往返")
	}
	byNode, err := tun.ListByNodeIDs(ctx, []string{nodeID})
	if err != nil || len(byNode) != 1 || byNode[0].PID != 42 {
		t.Fatalf("按节点批量取: %+v %v", byNode, err)
	}
	// 运行状态与探测时间
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := tun.SetStatus(ctx, created.ID, 43, []byte(`{"running":true,"probe":{"ok":true}}`), &now); err != nil {
		t.Fatalf("SetStatus 失败: %v", err)
	}
	// status 列是 jsonb：PG 存储时会做规范化（冒号后加空格、对象键按长度重排），
	// 写入的紧凑串不会原样回来——断言必须走语义解析，不能比对原始子串。
	got, _ = tun.Get(ctx, created.ID)
	var st struct {
		Running bool `json:"running"`
		Probe   struct {
			OK bool `json:"ok"`
		} `json:"probe"`
	}
	if err := json.Unmarshal(got.Status, &st); err != nil {
		t.Fatalf("运行状态应是合法 JSON: %v（%s）", err, got.Status)
	}
	if got.PID != 43 || got.LastProbeAt == nil || !st.Running || !st.Probe.OK {
		t.Fatalf("运行状态没写回: pid=%d last=%v status=%+v（原文 %s）", got.PID, got.LastProbeAt, st, got.Status)
	}
	newLink := cipherFor(t, "tcp://newkey:@203.0.113.9:18421?wrapper=bmV3")
	if err := tun.SetLink(ctx, created.ID, newLink); err != nil {
		t.Fatalf("SetLink 失败: %v", err)
	}
	if got, _ = tun.Get(ctx, created.ID); string(got.LinkCipher) != string(newLink) {
		t.Fatal("新链接密文没写回")
	}
	// 代理池行带回来源与 tunnel_id
	if _, err := r.pool.Exec(ctx, `UPDATE proxy_nodes SET source = 'tunnel', tunnel_id = $2 WHERE id = $1`, pn.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if back, err := r.ProxyNodes().Get(ctx, "000000000000000000000000", pn.ID); err != nil ||
		back.Source != ProxyNodeSourceTunnel || back.TunnelID != created.ID {
		t.Fatalf("代理池行应带回来源与 tunnel_id: %+v %v", back, err)
	}
	// 删除：按节点删、幂等
	if err := tun.DeleteByNodeID(ctx, nodeID); err != nil {
		t.Fatalf("DeleteByNodeID 失败: %v", err)
	}
	if err := tun.DeleteByNodeID(ctx, nodeID); err != nil {
		t.Fatal("重复删除应静默成功")
	}
	if _, err := tun.Get(ctx, created.ID); err != ErrNotFound {
		t.Fatalf("删除后应 ErrNotFound，得到 %v", err)
	}
}
