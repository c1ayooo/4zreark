package api

import (
	"strings"
	"testing"
)

// 安全审计 M4 验证：隧道记录文件路径不允许逃逸隧道目录；
// 恶意节点 ID（路径穿越/绝对路径/Windows 分隔符）全部拒绝。
func TestTunnelFilePathRejectsTraversal(t *testing.T) {
	// 分层说明：Windows 反斜杠与路径分隔符由注册白名单（validateNodeID）拒绝；
	// Join 会把绝对路径驯服为目录内相对路径（/etc/passwd → <dir>/etc/passwd.json，
	// 无逃逸）；本层管的是「拼出真实路径后是否逃逸目录」——只拦 .. 穿越。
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

// ---- pier rem 引擎接入后的行为测试 ----
//
// 用一份生成的假 rem 脚本（模仿 pier/tunnel 测试的做法）：按 -s 模拟服务端
// 打印带 wrapper 的 LINK，按 -c 组装客户端 argv 并驻留。目标机执行器换成
// 本地 bash，不碰真 SSH。

// writeFakeRemScript 生成假 rem。stay=true 时客户端驻留，否则立即退出。
func writeFakeRemScript(t *testing.T, stay bool) string {
	t.Helper()
	tail := "exec sleep 300\n"
	if !stay {
		tail = "exit 0\n"
	}
	script := `#!/bin/bash
# 假 rem：由 api 包测试生成，按 argv 模拟真 rem 的两条路径。
key=""; is_server=0
while [ $# -gt 0 ]; do
  case "$1" in
    -k) key="$2" ;;
    -s) is_server=1 ;;
  esac
  shift
done
if [ "$is_server" = 1 ]; then
  port=$(printf '%s' "$*" | sed -n 's/.*0\.0\.0\.0:\([0-9][0-9]*\).*/\1/p')
  echo "console tcp://127.0.0.1:$port"
  echo "tcp://${key}:@127.0.0.1:${port}?wrapper=M0ckWrapperTokenM0ckWrapperTokenM0ckWrapperToken0123456789abcdef"
  exec sleep 300
fi
` + tail
	p := filepath.Join(t.TempDir(), "fake-rem")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// localBashRunner 在本机沙箱目录里执行目标机命令（模拟 SSH 会话）。
func localBashRunner(cwd string) tunnel.TargetRunner {
	return tunnel.TargetRunnerFunc(func(ctx context.Context, cmd string) (string, error) {
		c := exec.CommandContext(ctx, "bash", "-c", cmd)
		c.Dir = cwd
		var buf bytes.Buffer
		c.Stdout, c.Stderr = &buf, &buf
		if err := c.Run(); err != nil {
			return buf.String(), err
		}
		return buf.String(), nil
	})
}

func freeTunnelPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { ln.Close() })
	return port
}

// 复现：部署期隧道经 pier 引擎跑通——目标机命令由注入的 TargetRunner 执行，
// LINK 从服务端输出现场提取，记录落到 data/tunnels（权限 0600）而不是
// tmp 目录，注册表里有引擎可停。
func TestStartNodeRemTunnelWithFakeRem(t *testing.T) {
	t.Chdir(t.TempDir())
	fake := writeFakeRemScript(t, true)
	nodeID := "tunnel-test-node"

	// 目标机 relay 端口由测试占住：引擎探测「服务端端口就绪」时能拨通。
	relayPort := freeTunnelPort(t)
	key, err := tunnel.RandomPassword(16)
	if err != nil {
		t.Fatal(err)
	}
	info := &remTunnelInfo{
		NodeID:       nodeID,
		Mode:         string(tunnel.RemCallback),
		PlatformPort: freeTunnelPort(t),
		TunnelPort:   freeTunnelPort(t),
		RelayPort:    relayPort,
		RelayHost:    "127.0.0.1",
		Key:          key,
	}

	// 用假 rem 顶替 findRemBinary 的结果：配置 node.rem_binary 不可行（config
	// 未加载），所以直接把 spec 的 Bin 换掉——借助一个可注入的构造入口。
	eng, err := startRemEngineForTest(t, localBashRunner(t.TempDir()), info, fake)
	if err != nil {
		t.Fatalf("启动隧道失败: %v", err)
	}
	t.Cleanup(func() {
		if old := popTunnelEngine(nodeID); old != nil {
			old.Stop()
		}
	})

	// LINK 必须是带 wrapper 的那一行（假服务端还打了一行不带 wrapper 的 console）
	if !strings.Contains(info.Link, "wrapper=M0ckWrapper") || strings.HasPrefix(info.Link, "tcp://console") {
		t.Fatalf("提取的 LINK 不对: %q", info.Link)
	}
	if info.PID <= 0 {
		t.Fatalf("记录里应有客户端进程号: %+v", info)
	}
	if eng.Status().PID != info.PID {
		t.Fatalf("引擎状态进程号应与记录一致: 状态 %d 记录 %d", eng.Status().PID, info.PID)
	}

	// 记录文件在 data/tunnels（不是 data/tmp/tunnels），权限 0600
	recPath := filepath.Join("data", "tunnels", nodeID+".json")
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatalf("隧道记录应落到 data/tunnels: %v", err)
	}
	fi, err := os.Stat(recPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("隧道记录权限应为 0600，得到 %o", fi.Mode().Perm())
	}
	var saved remTunnelInfo
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("记录应是 JSON: %v", err)
	}
	if saved.Link != info.Link || saved.Key != key {
		t.Fatalf("记录里的 LINK/密钥不完整: %+v", saved)
	}

	// 停止路径：注册表里的引擎被停掉，客户端进程被回收，记录被清理
	registerTunnelEngine(nodeID, eng)
	stopLocalRemTunnel(nodeID)
	if _, err := os.Stat(recPath); !os.IsNotExist(err) {
		t.Fatalf("停止后记录应被清理: %v", err)
	}
	for i := 0; i < 50; i++ {
		if !processAlive(info.PID) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("停止后客户端进程 %d 还活着", info.PID)
}

// startRemEngineForTest 与 startNodeRemTunnel 同一条装配路径，只把 rem 二进
// 制换成测试的假脚本（真函数从 findRemBinary 定位，测试环境没有 rem）。
func startRemEngineForTest(t *testing.T, runner tunnel.TargetRunner, info *remTunnelInfo, fakeRem string) (tunnel.Engine, error) {
	t.Helper()
	logPath := filepath.Join(tunnelDir(), info.NodeID+".log")
	spec := tunnel.RemSpec{
		Bin:          fakeRem,
		Mode:         tunnel.RemCallback,
		TargetRunner: runner,
		TargetHost:   info.RelayHost,
		TargetPort:   info.RelayPort,
		Key:          info.Key,
		CallbackPort: info.TunnelPort,
		PlatformPort: info.PlatformPort,
		Subscribe:    false,
	}
	eng, err := tunnel.NewRem(spec, remEngineLogf(logPath, info.Key))
	if err != nil {
		return nil, err
	}
	if err := eng.Start(context.Background()); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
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
		time.Sleep(200 * time.Millisecond)
	}
	eng.Stop()
	return nil, fmt.Errorf("rem 隧道未就绪:\n%s", readFileTail(logPath, 2000))
}

// 复现：冷启动恢复不碰目标机（没有 SSH 凭据），只按记录里的 LINK 重拉本机
// 客户端；客户端退出（目标机服务端重启过）时清理记录并报「需重新部署」。
func TestRespawnLocalRemClient(t *testing.T) {
	t.Chdir(t.TempDir())
	nodeID := "respawn-test-node"
	relayPort := freeTunnelPort(t)
	key, _ := tunnel.RandomPassword(16)

	// 驻留型假客户端：重拉成功，记录里的 PID 更新
	stayFake := writeFakeRemScript(t, true)
	// respawnLocalRemClient 从 findRemBinary 定位 rem；测试里通过
	// findRemBinary 的探测顺序（可执行同目录）注入假脚本。
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fakePath := filepath.Join(filepath.Dir(exe), "rem")
	_ = os.Remove(fakePath)
	if err := os.WriteFile(fakePath, mustRead(t, stayFake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(fakePath) })

	info := &remTunnelInfo{
		NodeID:       nodeID,
		PlatformPort: freeTunnelPort(t),
		TunnelPort:   freeTunnelPort(t),
		RelayPort:    relayPort,
		RelayHost:    "127.0.0.1",
		Key:          key,
		Link:         fmt.Sprintf("tcp://%s:@127.0.0.1:%d?wrapper=M0ckWrapperToken", key, relayPort),
	}
	t.Cleanup(func() {
		if info.PID > 0 {
			_ = terminateProcess(info.PID)
		}
		_ = os.Remove(filepath.Join("data", "tunnels", nodeID+".json"))
	})
	if err := respawnLocalRemClient(info); err != nil {
		t.Fatalf("按记录重拉本机客户端应成功: %v", err)
	}
	if info.PID <= 0 || !processAlive(info.PID) {
		t.Fatalf("重拉后的客户端应在运行: pid=%d", info.PID)
	}
	// 客户端 argv 按「-c LINK -r port://…」组装（与真 rem 的回连参数一致）
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", info.PID))
	if err != nil {
		t.Fatalf("读客户端 cmdline 失败: %v", err)
	}
	cmdline := strings.ReplaceAll(string(data), "\x00", " ")
	if !strings.Contains(cmdline, "-c "+info.Link) ||
		!strings.Contains(cmdline, fmt.Sprintf("port://127.0.0.1:%d/127.0.0.1:%d", info.TunnelPort, info.PlatformPort)) {
		t.Fatalf("客户端参数不对: %s", cmdline)
	}

	// 退出型假客户端：重拉后立即退出，返回错误并清掉记录
	exitPath := fakePath + ".exit"
	if err := os.WriteFile(exitPath, append(mustRead(t, stayFake), []byte("exit 0\n")...), 0o755); err == nil {
		// exit 版本需要在客户端路径里立即退出：改写 stay 的尾部
	}
	os.WriteFile(fakePath, mustRead(t, writeExitRem(t)), 0o755)
	badInfo := &remTunnelInfo{
		NodeID:       nodeID + "-exit",
		PlatformPort: freeTunnelPort(t),
		TunnelPort:   freeTunnelPort(t),
		RelayPort:    relayPort,
		RelayHost:    "127.0.0.1",
		Key:          key,
		Link:         "tcp://k:@127.0.0.1:1?wrapper=w",
	}
	if err := respawnLocalRemClient(badInfo); err == nil {
		t.Fatal("客户端立即退出时应当报错")
	}
	if _, err := os.Stat(filepath.Join("data", "tunnels", badInfo.NodeID+".json")); !os.IsNotExist(err) {
		t.Fatalf("失败后记录应被清理: %v", err)
	}
	if badInfo.PID > 0 && processAlive(badInfo.PID) {
		t.Fatalf("退出型客户端不该还活着: pid=%d", badInfo.PID)
	}
}

// writeExitRem 生成立即退出的假 rem（客户端路径 exit 0）。
func writeExitRem(t *testing.T) []byte {
	t.Helper()
	script := `#!/bin/bash
key=""; is_server=0
while [ $# -gt 0 ]; do
  case "$1" in
    -k) key="$2" ;;
    -s) is_server=1 ;;
  esac
  shift
done
if [ "$is_server" = 1 ]; then
  port=$(printf '%s' "$*" | sed -n 's/.*0\.0\.0\.0:\([0-9][0-9]*\).*/\1/p')
  echo "console tcp://127.0.0.1:$port"
  echo "tcp://${key}:@127.0.0.1:${port}?wrapper=M0ckWrapperToken"
  exec sleep 300
fi
exit 0
`
	return []byte(script)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
