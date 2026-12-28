package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zrouter/pier/tunnel"
)

// 安全审计 M4 验证：隧道记录文件路径不允许逃逸隧道目录；
// 恶意节点 ID（路径穿越/绝对路径/Windows 分隔符）全部拒绝。
func TestTunnelFilePathRejectsTraversal(t *testing.T) {
	// 分层说明：Windows 反斜杠与路径分隔符由注册白名单（validateNodeID）拒绝；
	// Join 会把绝对路径驯服为目录内相对路径（/etc/passwd → <dir>/etc/passwd.json，
	// 无逃逸）；本层管的是「拼出真实路径后是否逃逸目录」——只拦 .. 穿越。
	t.Setenv("ZRE_DATA_DIR", t.TempDir())
	bad := []string{
		"../../outside",
		"node/../../evil",
		"a/b/../../../x",
		"..//..//etc/passwd.json",
	}
	for _, id := range bad {
		if _, err := tunnelFilePath(id); err == nil {
			t.Fatalf("恶意节点 ID 应被拒绝: %q", id)
		}
	}
	// 合法 ID（UUID 形态与普通短横线形态）正常拼路径
	good, err := tunnelFilePath("a1b2c3d4-1234-5678-9abc-def012345678")
	if err != nil {
		t.Fatalf("合法 UUID 节点 ID 不应被拒绝: %v", err)
	}
	if !strings.Contains(good, "a1b2c3d4-1234-5678-9abc-def012345678.json") {
		t.Fatalf("路径应包含记录文件名: %s", good)
	}
}

// 注册入口白名单与路径校验同口径：空（服务层生成 UUID）放行，
// 非法字符与超长拒绝。
func TestValidateNodeID(t *testing.T) {
	if err := validateNodeID(""); err != nil {
		t.Fatalf("空 ID 由服务层生成 UUID，不应拒绝: %v", err)
	}
	for _, ok := range []string{"node-1", "Node_2", "a1b2c3d4-1234-5678-9abc-def012345678"} {
		if err := validateNodeID(ok); err != nil {
			t.Fatalf("合法 ID 不应拒绝: %q err=%v", ok, err)
		}
	}
	for _, bad := range []string{"../evil", "a/b", "a\\b", "a b", "node$id", strings.Repeat("x", 65)} {
		if err := validateNodeID(bad); err == nil {
			t.Fatalf("非法 ID 应拒绝: %q", bad)
		}
	}
}

// ---- 以下用例覆盖 pier/tunnel rem 引擎的宿主编排（api/node_tunnel.go）----
//
// rem 引擎是子进程驱动的：本机客户端用假 rem 脚本顶替（回显参数后常驻），目标机侧
// 经 pier 的注入点 TargetRunner 换成测试替身；只有「目标机 rem 服务端端口可达」
// 这一步是引擎自己真实拨号，所以用一个回环监听器充当。

// tunnelFixture 把每个用例隔离在一套临时目录、假 rem 与缩短的等待节奏里。
type tunnelFixture struct {
	dataDir string       // ZRE_DATA_DIR：记录落在它下面的 tunnels/
	legacy  string       // 旧版（pier 之前）记录目录
	rem     string       // 假 rem 脚本
	relayLn net.Listener // 充当目标机 rem 服务端端口
}

func newTunnelFixture(t *testing.T) *tunnelFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("进程探测与 /proc 只在 Linux 上有实现")
	}
	root := t.TempDir()
	f := &tunnelFixture{
		dataDir: filepath.Join(root, "data"),
		legacy:  filepath.Join(root, "legacy-tunnels"),
		rem:     writeFakeRem(t, root),
	}
	t.Setenv("ZRE_DATA_DIR", f.dataDir)
	oldLegacy := legacyTunnelDir
	legacyTunnelDir = func() string { return f.legacy }
	t.Cleanup(func() { legacyTunnelDir = oldLegacy })
	oldLoc := remBinaryLocator
	remBinaryLocator = func() (string, error) { return f.rem, nil }
	t.Cleanup(func() { remBinaryLocator = oldLoc })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.relayLn = ln
	t.Cleanup(func() { ln.Close() })
	t.Cleanup(resetTunnelEngines)
	shortenTunnelWaits(t)
	return f
}

// shortenTunnelWaits 把等待节奏缩到测试可接受：恢复稳定性窗口要长于假 rem 在
// STALE 场景下的寿命，才能稳定观察到「起来又退出」。
func shortenTunnelWaits(t *testing.T) {
	t.Helper()
	oldStart, oldRestore, oldStable := remStartWait, remRestoreWait, remStableFor
	remStartWait, remRestoreWait, remStableFor = 5*time.Second, 3*time.Second, 800*time.Millisecond
	t.Cleanup(func() { remStartWait, remRestoreWait, remStableFor = oldStart, oldRestore, oldStable })
}

// writeFakeRem 写一个假 rem 客户端：回显全部参数（真 rem 出错时也会把 LINK 打到
// 输出里），随后常驻；LINK 带 STALE 标记时活一小会儿再以「all control streams
// closed」退出——目标机服务端重启后旧 LINK 就是这个表现。常驻用循环而不是
// exec sleep：进程的命令行要保留 rem 的参数（恢复逻辑靠它辨认旧客户端）。
func writeFakeRem(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "rem")
	script := `#!/bin/sh
link=
prev=
for a in "$@"; do
  if [ "$prev" = "-c" ]; then link="$a"; fi
  prev="$a"
done
echo "rem: connecting $link"
case "$link" in
  *STALE*) sleep 0.4; echo "FATA[0000] all control streams closed" >&2; exit 1 ;;
esac
while :; do sleep 1; done
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeRunner 是 pier 的 TargetRunner 注入点的测试替身：把引擎发到目标机的每条命令
// 记下来，按命令形态给出目标机的回答。
type fakeRunner struct {
	mu   sync.Mutex
	link string // 目标机 rem 日志里带 wrapper 的那一行
	err  error  // 非 nil：目标机命令一律失败（SSH 会话已断一类）
	cmds []string
}

func (r *fakeRunner) Run(_ context.Context, cmd string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	if r.err != nil {
		return "", r.err
	}
	switch {
	case strings.Contains(cmd, "nohup "), strings.HasPrefix(cmd, "tail "), strings.Contains(cmd, "kill \"$(cat "):
		return "", nil
	case strings.HasPrefix(cmd, "cat "):
		return r.link + "\n", nil
	case strings.Contains(cmd, "probe-ok"):
		return "probe-ok\n", nil
	}
	return "", errors.New("测试替身不认识的命令")
}

func (r *fakeRunner) saw(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func tcpPort(ln net.Listener) int {
	return ln.Addr().(*net.TCPAddr).Port
}

// tunnelLink 按 rem 服务端打印的形态拼一条带 wrapper 的 LINK（密钥嵌在里面）。
func tunnelLink(key string, port int) string {
	return "tcp://" + key + ":@127.0.0.1:" + strconv.Itoa(port) + "?wrapper=dG9rZW4tZnJvbS1zZXJ2ZXI"
}

func (f *tunnelFixture) recordPath(nodeID string) string {
	return filepath.Join(f.dataDir, "tunnels", nodeID+".json")
}

func (f *tunnelFixture) logPath(nodeID string) string {
	return filepath.Join(f.dataDir, "tunnels", nodeID+".log")
}

func newTunnelInfo(nodeID string, port int) *remTunnelInfo {
	return &remTunnelInfo{NodeID: nodeID, PlatformPort: 9443, TunnelPort: 18080, RelayPort: port, RelayHost: "127.0.0.1"}
}

func readRecord(t *testing.T, path string) remTunnelInfo {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读隧道记录 %s: %v", path, err)
	}
	var info remTunnelInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("隧道记录不是合法 JSON: %v\n%s", err, raw)
	}
	return info
}

// waitFor 轮询直到 cond 为真，最多等 5 秒。
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if !time.Now().Before(deadline) {
			t.Fatalf("等待超时：%s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// 部署期启动：引擎经 TargetRunner 拉起目标机服务端（-i 公告地址、--no-sub 关掉
// subscribe 端口）、现场提取 LINK、起本机客户端（-r 回连 ＋ --no-sub）；记录落
// <数据目录>/tunnels（0600，目录 0700）；引擎日志里的 LINK 与通道密钥一律脱敏。
func TestStartNodeRemTunnelUsesPierEngine(t *testing.T) {
	f := newTunnelFixture(t)
	key, err := tunnel.RandomPassword(16)
	if err != nil {
		t.Fatal(err)
	}
	port := tcpPort(f.relayLn)
	runner := &fakeRunner{link: tunnelLink(key, port)}
	info := newTunnelInfo("node-1", port)
	info.Key = key

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := startNodeRemTunnel(ctx, runner, info, "/usr/local/bin/rem"); err != nil {
		t.Fatalf("启动隧道失败: %v", err)
	}

	// 本机客户端在跑，命令行就是 pier 组出来的参数（-r 回连、关 subscribe）
	if !processAlive(info.PID) || info.Link != runner.link {
		t.Fatalf("客户端应存活且记录现场提取的 LINK: pid=%d link=%q", info.PID, info.Link)
	}
	if !processMatches(info.PID, "-r port://127.0.0.1:18080/127.0.0.1:9443") || !processMatches(info.PID, "--no-sub") {
		t.Fatalf("客户端参数应含 -r 回连与 --no-sub")
	}

	// 目标机侧：拉起命令带 -i 公告地址、通道密钥、--no-sub，用的是指定的远端路径
	for _, want := range []string{
		"'/usr/local/bin/rem' -s 'tcp://0.0.0.0:" + fmt.Sprint(port) + "'",
		"-i '127.0.0.1'", "-k '" + key + "'", " --no-sub",
	} {
		if !runner.saw(want) {
			t.Fatalf("目标机启动命令应含 %q，实际: %q", want, runner.cmds)
		}
	}

	// 记录：数据目录下、0600、目录 0700，密钥与 LINK 都在里面（冷启动恢复要用）
	recPath := f.recordPath("node-1")
	fi, err := os.Stat(recPath)
	if err != nil {
		t.Fatalf("记录应落盘: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("记录权限应为 0600，得到 %o", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(recPath)); di == nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("隧道目录权限应为 0700，得到 %v", di)
	}
	if rec := readRecord(t, recPath); rec.Key != key || rec.Link != runner.link || rec.PID != info.PID || rec.NodeID != "node-1" {
		t.Fatalf("记录内容不对: %+v", rec)
	}

	// 引擎日志：假 rem 把 LINK 原样打到了输出里，落盘的必须已脱敏；其余内容照常保留
	logPath := f.logPath("node-1")
	waitFor(t, "引擎日志写入客户端输出", func() bool {
		raw, _ := os.ReadFile(logPath)
		return strings.Contains(string(raw), "connecting")
	})
	raw, _ := os.ReadFile(logPath)
	log := string(raw)
	if strings.Contains(log, key) || strings.Contains(log, "wrapper=") {
		t.Fatalf("引擎日志泄露了通道密钥或 LINK:\n%s", log)
	}
	if strings.Contains(log, runner.link) {
		t.Fatalf("引擎日志泄露了完整 LINK")
	}
	if lfi, _ := os.Stat(logPath); lfi.Mode().Perm() != 0o600 {
		t.Fatalf("隧道日志权限应为 0600，得到 %o", lfi.Mode().Perm())
	}

	// 注册表里是 pier 的 rem 引擎（Engine 接口，gost 中继引擎同一个位）
	if eng := tunnelEngines.engines["node-1"]; eng == nil {
		t.Fatalf("引擎应登记进注册表")
	} else if _, ok := eng.(*tunnel.Rem); !ok {
		t.Fatalf("登记的应是 rem 引擎，得到 %T", eng)
	}

	// 节点删除/吊销：引擎停掉、进程退出、记录与日志清掉
	stopLocalRemTunnel("node-1")
	waitFor(t, "客户端退出", func() bool { return !processAlive(info.PID) })
	if _, err := os.Stat(recPath); !os.IsNotExist(err) {
		t.Fatalf("停止后记录应删除: %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("停止后日志应删除: %v", err)
	}
	if _, there := tunnelEngines.engines["node-1"]; there {
		t.Fatalf("停止后引擎应出注册表")
	}
}

// 目标机命令跑不了（SSH 会话断、服务端起不来）：限时内没就绪就返回错误，不留记录、
// 不留引擎；错误信息里不带通道密钥。
func TestStartNodeRemTunnelNotReadyLeavesNothingBehind(t *testing.T) {
	f := newTunnelFixture(t)
	port := tcpPort(f.relayLn)
	runner := &fakeRunner{link: tunnelLink("abcdefghijklmnopqrstuv", port), err: errors.New("ssh: handshake failed")}
	info := newTunnelInfo("node-2", port)
	info.Key = "zyxwvutsrqponmlkjihgfe"

	// 等待受包内的部署期变量约束（生产 60 秒，这里缩到 5 秒）：到点就返回未就绪
	start := time.Now()
	err := startNodeRemTunnel(context.Background(), runner, info, "")
	if !errors.Is(err, errRemPending) {
		t.Fatalf("目标机起不来应报未就绪，得到: %v", err)
	}
	if elapsed := time.Since(start); elapsed < remStartWait-500*time.Millisecond || elapsed > remStartWait+2*time.Second {
		t.Fatalf("应等满部署期变量（%s）就返回，实际 %s", remStartWait, elapsed)
	}
	if strings.Contains(err.Error(), info.Key) {
		t.Fatalf("错误信息泄露了通道密钥: %v", err)
	}
	if _, stat := os.Stat(f.recordPath("node-2")); !os.IsNotExist(stat) {
		t.Fatalf("未就绪不应落记录")
	}
	if _, there := tunnelEngines.engines["node-2"]; there {
		t.Fatalf("未就绪不应留引擎")
	}

	// 请求先结束（客户端断开、超时）：等待随 ctx 提前终止，不再干等到部署期结束
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	info = newTunnelInfo("node-2", port)
	info.Key = "zyxwvutsrqponmlkjihgfe"
	start = time.Now()
	err = startNodeRemTunnel(ctx, runner, info, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx 结束应原样返回它的错误，得到: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("ctx 结束后应立即返回，实际 %s", time.Since(start))
	}
	if _, there := tunnelEngines.engines["node-2"]; there {
		t.Fatalf("ctx 结束后不应留引擎")
	}
}

// 客户端起来了又退出（LINK 对不上、目标机服务端重启过……）：部署期的观察窗里现形，
// 报未就绪并带引擎日志尾部供排查——假 rem 把 LINK 原样打在了输出里，进错误信息的
// 必须是脱敏后的文本；没活过观察窗的隧道不落记录、不留引擎。
func TestStartNodeRemTunnelErrorRedactsClientOutput(t *testing.T) {
	f := newTunnelFixture(t)
	key, err := tunnel.RandomPassword(16)
	if err != nil {
		t.Fatal(err)
	}
	port := tcpPort(f.relayLn)
	// 带 STALE 标记的 LINK：假 rem 活 0.4 秒后以「all control streams closed」退出，
	// 短于观察窗（0.8 秒）
	runner := &fakeRunner{link: strings.Replace(tunnelLink(key, port), "wrapper=", "wrapper=STALE", 1)}
	info := newTunnelInfo("node-dying", port)
	info.Key = key

	err = startNodeRemTunnel(context.Background(), runner, info, "")
	if !errors.Is(err, errRemNotReady) {
		t.Fatalf("客户端起来又退出应报未就绪，得到: %v", err)
	}
	if !strings.Contains(err.Error(), "connecting") {
		t.Fatalf("错误信息应带引擎日志尾部（排查用）: %v", err)
	}
	for _, leak := range []string{key, "wrapper=", runner.link} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("错误信息泄露了 %q: %v", leak, err)
		}
	}
	if raw, _ := os.ReadFile(f.logPath("node-dying")); strings.Contains(string(raw), key) || strings.Contains(string(raw), "wrapper=") {
		t.Fatalf("引擎日志泄露了通道密钥或 LINK:\n%s", raw)
	}
	if _, stat := os.Stat(f.recordPath("node-dying")); !os.IsNotExist(stat) {
		t.Fatalf("没就绪过的隧道不应落记录: %v", stat)
	}
	if _, there := tunnelEngines.engines["node-dying"]; there {
		t.Fatalf("没就绪过的隧道不应留引擎")
	}
}

// rem 二进制找不到：部署前的环境问题原样报出，不建目录、不建记录。
func TestStartNodeRemTunnelWithoutRemBinary(t *testing.T) {
	f := newTunnelFixture(t)
	remBinaryLocator = func() (string, error) { return "", errors.New("找不到 rem 二进制") }
	info := newTunnelInfo("node-3", tcpPort(f.relayLn))
	err := startNodeRemTunnel(context.Background(), &fakeRunner{}, info, "")
	if err == nil || !strings.Contains(err.Error(), "找不到 rem 二进制") {
		t.Fatalf("应报 rem 缺失，得到: %v", err)
	}
	if _, stat := os.Stat(filepath.Join(f.dataDir, "tunnels")); !os.IsNotExist(stat) {
		t.Fatalf("rem 缺失不应创建隧道目录")
	}
}

// 引擎规格校验（pier 的 validate）：通道密钥 8–31 字符、端口在范围内、回连端口不等于
// 平台端口；不合法的规格在构造期就拒绝，不会走到拉起服务端那一步。
func TestNewRemEngineValidatesSpec(t *testing.T) {
	port := tcpPort(mustListen(t))
	runner := &fakeRunner{}
	for name, mut := range map[string]func(*remTunnelInfo){
		"密钥过短":          func(i *remTunnelInfo) { i.Key = "short" },
		"密钥 32 字符":      func(i *remTunnelInfo) { i.Key = strings.Repeat("k", 32) },
		"密钥含 shell 元字符": func(i *remTunnelInfo) { i.Key = "key'with;quote" },
		"端口相同":          func(i *remTunnelInfo) { i.TunnelPort = i.PlatformPort },
	} {
		info := newTunnelInfo("node-x", port)
		info.Key = "kM3nYp4QrS8tUvWxZ0ab"
		mut(info)
		if _, err := newRemEngine(info, runner, remEngineOptions{remBin: "/bin/true", logPath: filepath.Join(t.TempDir(), "x.log")}); err == nil {
			t.Fatalf("%s：不合法的规格应被拒绝", name)
		} else if strings.Contains(err.Error(), info.Key) {
			t.Fatalf("%s：校验错误不应回显密钥: %v", name, err)
		}
	}
}

func mustListen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// 引擎日志的兜底脱敏：pier 只认「当前 LINK、通道密钥、SOCKS 凭据」，上一轮的旧 LINK
// 不在它的名单里；宿主这一层把任何带 wrapper 的 tcp:// 链接形态与通道密钥一并抹掉。
func TestRemTunnelLogRedactsKeyAndAnyLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.log")
	key := "Qk5xTlBSc1Q4dVZ4ejBi"
	w := &remTunnelLog{path: path, key: key}
	w.logf("rem: 当前 %s", tunnelLink(key, 18421))
	w.logf("rem: 旧链接 %s 与裸密钥 %s", tunnelLink("oldKeyInOldLink0", 18421), key)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for _, leak := range []string{key, "wrapper=", "oldKeyInOldLink0"} {
		if strings.Contains(log, leak) {
			t.Fatalf("日志泄露 %q:\n%s", leak, log)
		}
	}
	if !strings.Contains(log, "当前") || !strings.Contains(log, "旧链接") {
		t.Fatalf("脱敏不应吞掉其余内容:\n%s", log)
	}
}

// 冷启动恢复四种记录：
//   - 节点仍在：按记录交给引擎监督，记录里的进程号换成新客户端的；
//   - 旧版 tmp 目录里的记录：同样恢复，并把记录迁到数据目录；
//   - 节点已删除/吊销：停客户端、清记录；
//   - 记录里的 LINK 已失效（目标机服务端重启过）：客户端起来又退出，丢掉记录、
//     保留日志，提示重新部署。
func TestRestoreRemTunnels(t *testing.T) {
	f := newTunnelFixture(t)
	port := tcpPort(f.relayLn)
	active := newTunnelInfo("node-active", port)
	active.Key, active.Link = "aKeyForActiveNode01", tunnelLink("aKeyForActiveNode01", port)
	gone := newTunnelInfo("node-gone", port)
	gone.Key, gone.Link = "aKeyForGoneNode0001", tunnelLink("aKeyForGoneNode0001", port)
	stale := newTunnelInfo("node-stale", port)
	stale.Key, stale.Link = "aKeyForStaleNode001", strings.Replace(tunnelLink("aKeyForStaleNode001", port), "wrapper=", "wrapper=STALE", 1)
	legacyRec := newTunnelInfo("node-legacy", port)
	legacyRec.Key, legacyRec.Link = "aKeyForLegacyNode01", tunnelLink("aKeyForLegacyNode01", port)
	for _, info := range []*remTunnelInfo{active, gone, stale} {
		if err := persistTunnelRecord(info); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(f.legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if raw, err := json.Marshal(legacyRec); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(filepath.Join(f.legacy, "node-legacy.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// 旧目录里还有一条与隧道目录同名的过期副本（node-gone）：以隧道目录为准，恢复后旧副本一并清掉
	if raw, err := json.Marshal(gone); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(filepath.Join(f.legacy, "node-gone.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	restored := restoreRemTunnels(func(nodeID string) bool { return nodeID != "node-gone" }, logf)
	if restored != 2 {
		t.Fatalf("应恢复 2 条（node-active、node-legacy），实际 %d；日志:\n%s", restored, strings.Join(lines, "\n"))
	}

	// 恢复成功：引擎在册、记录里的进程号是新客户端的、客户端带着记录里的 LINK 在跑
	for _, id := range []string{"node-active", "node-legacy"} {
		if _, there := tunnelEngines.engines[id]; !there {
			t.Fatalf("%s 的引擎应在册", id)
		}
		rec := readRecord(t, f.recordPath(id))
		if rec.PID <= 0 || !processAlive(rec.PID) {
			t.Fatalf("%s 恢复后客户端应在跑: %+v", id, rec)
		}
		if rec.Link == "" || rec.Key == "" {
			t.Fatalf("%s 恢复后记录应保留密钥与 LINK（下次启动还要用）", id)
		}
	}
	if _, err := os.Stat(filepath.Join(f.legacy, "node-legacy.json")); !os.IsNotExist(err) {
		t.Fatalf("旧目录的记录迁走后应删除: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.legacy, "node-gone.json")); !os.IsNotExist(err) {
		t.Fatalf("旧目录的过期副本应清掉: %v", err)
	}

	// 节点已删除：记录清掉，没有引擎
	if _, err := os.Stat(f.recordPath("node-gone")); !os.IsNotExist(err) {
		t.Fatalf("已删除节点的记录应清掉: %v", err)
	}
	if _, there := tunnelEngines.engines["node-gone"]; there {
		t.Fatalf("已删除节点不应留引擎")
	}

	// LINK 失效：记录丢掉、日志保留、提示重新部署
	if _, err := os.Stat(f.recordPath("node-stale")); !os.IsNotExist(err) {
		t.Fatalf("LINK 失效的记录应丢弃（否则每次启动再等一遍）: %v", err)
	}
	if _, err := os.Stat(f.logPath("node-stale")); err != nil {
		t.Fatalf("LINK 失效时应保留日志供排查: %v", err)
	}
	if _, there := tunnelEngines.engines["node-stale"]; there {
		t.Fatalf("LINK 失效的引擎应已停止并出册")
	}
	if !containsLine(lines, "node-stale", "需重新部署") {
		t.Fatalf("应提示 node-stale 需重新部署，日志:\n%s", strings.Join(lines, "\n"))
	}
	joined := strings.Join(lines, "\n")
	for _, secret := range []string{active.Key, stale.Key, legacyRec.Key, "wrapper="} {
		if strings.Contains(joined, secret) {
			t.Fatalf("恢复日志泄露了 %q:\n%s", secret, joined)
		}
	}
}

func containsLine(lines []string, parts ...string) bool {
	for _, l := range lines {
		ok := true
		for _, p := range parts {
			if !strings.Contains(l, p) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// 恢复时目标机服务端端口不通：引擎探测不到就绪，记录保留、下次启动再试——网络抖动
// 不该把还能救的隧道判死。
func TestRestoreTunnelKeepsRecordWhenTargetUnreachable(t *testing.T) {
	f := newTunnelFixture(t)
	closed := mustListen(t)
	port := tcpPort(closed)
	closed.Close() // 端口没人听：引擎的可达性探测失败
	info := newTunnelInfo("node-pending", port)
	info.Key, info.Link = "aKeyForPendingNode1", tunnelLink("aKeyForPendingNode1", port)
	if err := persistTunnelRecord(info); err != nil {
		t.Fatal(err)
	}

	err := restoreTunnel(info, func(string, ...any) {})
	if !errors.Is(err, errRemPending) {
		t.Fatalf("目标机不通应报暂未跑起来，得到: %v", err)
	}
	if _, stat := os.Stat(f.recordPath("node-pending")); stat != nil {
		t.Fatalf("暂时起不来应保留记录: %v", stat)
	}
	if _, there := tunnelEngines.engines["node-pending"]; there {
		t.Fatalf("未恢复成功不应留引擎")
	}
}

// 部署后段失败的回滚：请求里的 SSH 会话还开着，目标机刚拉起的 rem 服务端一并停掉；
// 本机客户端停、记录与日志清掉。
func TestStopRemTunnelOnDeployFailureStopsTarget(t *testing.T) {
	f := newTunnelFixture(t)
	port := tcpPort(f.relayLn)
	key, _ := tunnel.RandomPassword(16)
	runner := &fakeRunner{link: tunnelLink(key, port)}
	info := newTunnelInfo("node-rb", port)
	info.Key = key
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := startNodeRemTunnel(ctx, runner, info, ""); err != nil {
		t.Fatal(err)
	}
	pid := info.PID

	stopRemTunnelOnDeployFailure(context.Background(), "node-rb")
	if !runner.saw("kill \"$(cat '/var/run/rem-relay-" + fmt.Sprint(port) + ".pid')\"") {
		t.Fatalf("回滚应停掉目标机的 rem 服务端，实际命令: %q", runner.cmds)
	}
	waitFor(t, "本机客户端退出", func() bool { return !processAlive(pid) })
	if _, err := os.Stat(f.recordPath("node-rb")); !os.IsNotExist(err) {
		t.Fatalf("回滚后记录应清掉: %v", err)
	}
	if _, err := os.Stat(f.logPath("node-rb")); !os.IsNotExist(err) {
		t.Fatalf("回滚后日志应清掉: %v", err)
	}
}

// 优雅停机：全部引擎停掉；停机后到达的新引擎直接停掉、不登记（免得停机后漏一个
// 无人监督的进程）。
func TestStopRemTunnelsStopsEverythingAndRefusesNew(t *testing.T) {
	f := newTunnelFixture(t)
	port := tcpPort(f.relayLn)
	key, _ := tunnel.RandomPassword(16)
	info := newTunnelInfo("node-stop", port)
	info.Key = key
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := startNodeRemTunnel(ctx, &fakeRunner{link: tunnelLink(key, port)}, info, ""); err != nil {
		t.Fatal(err)
	}
	pid := info.PID

	StopRemTunnels()
	waitFor(t, "客户端随平台停机退出", func() bool { return !processAlive(pid) })
	// 记录保留：下次启动按它重拉
	if _, err := os.Stat(f.recordPath("node-stop")); err != nil {
		t.Fatalf("停机应保留记录供下次恢复: %v", err)
	}

	late, err := tunnel.NewRem(tunnel.RemSpec{
		Bin: f.rem, TargetRunner: &fakeRunner{}, TargetHost: "127.0.0.1", TargetPort: port,
		Key: key, CallbackPort: 18080, PlatformPort: 9443,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if registerTunnelEngine("node-late", late) {
		t.Fatalf("停机后不应再登记引擎")
	}
	if _, there := tunnelEngines.engines["node-late"]; there {
		t.Fatalf("停机后到达的引擎不应入册")
	}
}

// 隧道记录默认在数据目录下（持久），不再放会被 48 小时清理扫掉的 tmp 目录。
func TestTunnelDirDefaultsToDataDir(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", root)
	if got := tunnelDir(); got != filepath.Join(root, "tunnels") {
		t.Fatalf("tunnelDir = %q, want %q", got, filepath.Join(root, "tunnels"))
	}
	if got := tunnelLogPath("n1"); got != filepath.Join(root, "tunnels", "n1.log") {
		t.Fatalf("tunnelLogPath = %q", got)
	}
}

// 没被引擎接管的旧客户端（上一进程崩溃留下的）：命令行就是这条隧道才停，防止进程号
// 被复用后误杀。
func TestKillTunnelProcessChecksCmdlineMarker(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("依赖 /proc")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("需要 bash（exec -a 设置进程命令行）")
	}
	// spawn 起一个命令行带 marker 的常驻进程。退出后要有人回收：没人 Wait 的子进程
	// 死了也留在进程表里（僵尸），processAlive 会把它当成还活着——生产上旧客户端是
	// 上个进程留下的孤儿，由 init 回收，不经过这里。
	spawn := func(t *testing.T, marker string) int {
		t.Helper()
		cmd := exec.Command(bash, "-c", "exec -a '"+marker+"' sleep 600")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// 刚 fork 出来的进程还没 exec，/proc 里的命令行是空的：等它真换了命令行再交给被测逻辑
		waitFor(t, "进程完成 exec、命令行可读", func() bool { return processMatches(cmd.Process.Pid, "port://127.0.0.1:") })
		done := make(chan struct{})
		go func() { _, _ = cmd.Process.Wait(); close(done) }()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-done
		})
		return cmd.Process.Pid
	}

	// 命令行对得上：停掉
	mine := spawn(t, "rem -c x -r port://127.0.0.1:18080/127.0.0.1:9443")
	info := &remTunnelInfo{PID: mine, TunnelPort: 18080}
	if !killTunnelProcess(info) {
		t.Fatalf("命令行匹配的进程应能停掉")
	}
	waitFor(t, "匹配的进程退出", func() bool { return !processAlive(mine) })

	// 命令行对不上（别的隧道端口）：不动它
	other := spawn(t, "rem -c x -r port://127.0.0.1:19090/127.0.0.1:9443")
	info = &remTunnelInfo{PID: other, TunnelPort: 18080}
	if !killTunnelProcess(info) || !processAlive(other) {
		t.Fatalf("命令行不匹配的进程不应被停掉")
	}
}
