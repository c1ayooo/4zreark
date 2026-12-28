package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zrouter/pier/tunnel"

	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/testutil/socks5test"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 出口型隧道的宿主编排（api/node_egress_tunnel.go）用例。
//
// rem 引擎是子进程驱动的：本机客户端用「测试二进制自己」顶替（TestMain 认出
// ZRE_TEST_FAKE_REM=1 且首参是 -c 时，充当出口型 rem 客户端：在 -l 指定的端口起一个
// 带凭据的 SOCKS5，并像真 rem 一样把 LINK 与凭据打到输出里——用来验证日志脱敏）；
// 目标机侧经 pier 的注入点 TargetRunner 换成测试替身；「目标机 rem 服务端端口可达」
// 这一步是引擎自己真实拨号，用一个回环监听器充当。

const fakeRemEnv = "ZRE_TEST_FAKE_REM"

// TestMain 把测试二进制复用成假 rem 客户端：引擎以 `<测试二进制> -c LINK -l socks5://…`
// 拉起子进程时，不进测试框架、直接跑 fakeRemMain。
func TestMain(m *testing.M) {
	if os.Getenv(fakeRemEnv) == "1" && len(os.Args) > 2 && os.Args[1] == "-c" {
		os.Exit(fakeRemMain(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeRemMain 充当出口型 rem 客户端：解析 -c 与 -l，在 -l 的地址上起带凭据的 SOCKS5
// 并一直服务到被杀。LINK 带 STALE 标记时活一小会儿再以「all control streams closed」
// 退出——目标机服务端重启后旧 LINK 就是这个表现；退出时机以观察者
// （startFakeRemKiller）的定时击杀为准，这里的 400ms 睡眠只是观察者失效时的兜底。
// 输出里故意回显 LINK 与凭据（真 rem 出错时也会），供日志脱敏用例断言。
func fakeRemMain(args []string) int {
	link, listen := "", ""
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "-c":
			link = args[i+1]
		case "-l":
			listen = args[i+1]
		}
	}
	u, err := url.Parse(listen)
	if err != nil || u.Host == "" {
		fmt.Fprintln(os.Stderr, "rem: invalid -l")
		return 2
	}
	pass, _ := u.User.Password()
	fmt.Printf("rem: connecting %s\n", link)
	fmt.Fprintf(os.Stderr, "rem: serving %s for %s:%s\n", u.Host, u.User.Username(), pass)
	if strings.Contains(link, "STALE") {
		time.Sleep(400 * time.Millisecond)
		fmt.Fprintln(os.Stderr, "FATA[0000] all control streams closed")
		return 1
	}
	// 一直服务到被引擎杀掉（exec.CommandContext 的 ctx 结束即 SIGKILL）
	if _, err := socks5test.Listen(context.Background(), u.Host, u.User.Username(), pass); err != nil {
		fmt.Fprintf(os.Stderr, "rem: listen %s: %v\n", u.Host, err)
		return 3
	}
	select {}
}

// egressFixture 把每个用例隔离在一套临时目录、假 rem 与缩短的等待节奏里。
type egressFixture struct {
	dataDir string
	relayLn net.Listener // 充当目标机 rem 服务端端口
}

func newEgressFixture(t *testing.T) *egressFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("进程探测与 /proc 只在 Linux 上有实现")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeRemEnv, "1")
	f := &egressFixture{dataDir: filepath.Join(t.TempDir(), "data")}
	t.Setenv("ZRE_DATA_DIR", f.dataDir)
	oldLoc := remBinaryLocator
	remBinaryLocator = func() (string, error) { return exe, nil }
	t.Cleanup(func() { remBinaryLocator = oldLoc })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.relayLn = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // 目标机「rem 服务端」：应答一次就关（探测连一下就走）
				buf := make([]byte, 64)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Read(buf)
				c.Close()
			}()
		}
	}()
	t.Cleanup(resetTunnelEngines)
	t.Cleanup(func() {
		egressTunnels.mu.Lock()
		egressTunnels.entries = map[string]*egressEntry{}
		egressTunnels.mu.Unlock()
	})
	shortenTunnelWaits(t)
	oldWait, oldRestore := egressProbeWait, egressRestoreProbeWait
	egressProbeWait, egressRestoreProbeWait = 8*time.Second, 6*time.Second
	t.Cleanup(func() { egressProbeWait, egressRestoreProbeWait = oldWait, oldRestore })
	return f
}

// freePort 取一个此刻空闲的回环端口（取完即关，留给 rem 绑）。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func (f *egressFixture) logPath(nodeID string) string {
	return filepath.Join(f.dataDir, "tunnels", nodeID+".log")
}

func egressTestSpec(nodeID string, relayPort, socksPort int, key string) *service.TunnelSpec {
	return &service.TunnelSpec{
		NodeID: nodeID, Mode: service.TunnelModeEgress, TargetHost: "127.0.0.1",
		RelayPort: relayPort, LocalPort: socksPort, RemoteRem: "/usr/local/bin/rem",
		Key: key, SocksUser: "eAbCdEfGh", SocksPass: "XyZwVuTsRqPoNmLkJiHg",
	}
}

// 接入期启动：引擎经 TargetRunner 拉起目标机服务端（-i 公告地址、--no-sub）、现场
// 提取 LINK、起本机 SOCKS5 客户端（-l 出口 ＋ --no-sub）；数据面探测通过；登记后
// 环回端口成为可信本机出口；引擎日志里的 LINK、通道密钥与 SOCKS 凭据一律脱敏。
func TestStartEgressTunnelWithPierEngine(t *testing.T) {
	f := newEgressFixture(t)
	key, err := tunnel.RandomPassword(16)
	if err != nil {
		t.Fatal(err)
	}
	relayPort, socksPort := tcpPort(f.relayLn), freePort(t)
	runner := &fakeRunner{link: tunnelLink(key, relayPort)}
	spec := egressTestSpec("eg-1", relayPort, socksPort, key)
	bin, _ := remBinaryLocator()
	logPath := f.logPath("eg-1")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	eng, err := startEgressTunnel(ctx, runner, spec, bin, logPath)
	if err != nil {
		t.Fatalf("启动出口隧道失败: %v", err)
	}
	rec := eng.Record()
	if !eng.Status().Running || rec.Link != runner.link {
		t.Fatalf("客户端应存活且记录现场提取的 LINK: %+v", rec)
	}
	pid := eng.Status().PID
	if !processMatches(pid, "-l socks5://"+spec.SocksUser+":"+spec.SocksPass+"@127.0.0.1:"+strconv.Itoa(socksPort)) {
		t.Fatalf("客户端参数应含 -l 出口与随机凭据")
	}
	if !processMatches(pid, "--no-sub") {
		t.Fatal("客户端应带 --no-sub 关掉 subscribe 端口")
	}
	// 目标机侧：拉起命令带 -i 公告地址、通道密钥、--no-sub
	for _, want := range []string{
		"'/usr/local/bin/rem' -s 'tcp://0.0.0.0:" + strconv.Itoa(relayPort) + "'",
		"-i '127.0.0.1'", "-k '" + key + "'", " --no-sub",
	} {
		if !runner.saw(want) {
			t.Fatalf("目标机启动命令应含 %q，实际: %q", want, runner.cmds)
		}
	}
	// 登记前：环回端口不是可信本机出口（SSRF 守卫对回环照常拒绝）
	if safehttp.IsTrustedLocalProxy("127.0.0.1", socksPort) || egressTunnelLive(socksPort) {
		t.Fatal("登记前不应被当成可信本机出口")
	}
	entry := &egressEntry{tunnelID: 1, proxyNodeID: 2, nodeID: "eg-1", localPort: socksPort, eng: eng, link: rec.Link}
	if !registerEgressTunnel(entry) {
		t.Fatal("引擎应能登记")
	}
	t.Cleanup(func() { safehttp.UntrustLocalProxy("127.0.0.1", socksPort) })
	if !safehttp.IsTrustedLocalProxy("127.0.0.1", socksPort) || !egressTunnelLive(socksPort) {
		t.Fatal("登记后应成为可信本机出口且判定为在跑")
	}
	if egressTunnelLive(socksPort + 1) {
		t.Fatal("同 IP 其它端口不属于这条出口")
	}
	if _, ok := tunnelEngines.engines["eg-1"].(*tunnel.Rem); !ok {
		t.Fatalf("引擎应登记进与回连型共用的注册表，得到 %T", tunnelEngines.engines["eg-1"])
	}

	// 引擎日志：假 rem 把 LINK 与 SOCKS 凭据原样打到了输出里，落盘的必须已脱敏
	waitFor(t, "引擎日志写入客户端输出", func() bool {
		raw, _ := os.ReadFile(logPath)
		return strings.Contains(string(raw), "connecting")
	})
	raw, _ := os.ReadFile(logPath)
	log := string(raw)
	for _, secret := range []string{key, "wrapper=", spec.SocksUser, spec.SocksPass} {
		if strings.Contains(log, secret) {
			t.Fatalf("引擎日志泄露了 %q:\n%s", secret, log)
		}
	}
	// 假 rem 回显凭据的那一行确实落盘了（只是凭据被抹掉），不是整行被丢掉
	if !strings.Contains(log, "serving") || !strings.Contains(log, "[已脱敏]") {
		t.Fatalf("应保留脱敏后的那一行:\n%s", log)
	}
	if fi, _ := os.Stat(logPath); fi != nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("隧道日志权限应为 0600，得到 %o", fi.Mode().Perm())
	}

	// 停止：引擎退出、进程结束、可信登记撤销、注册表清空、日志清掉
	stopEgressTunnel("eg-1")
	waitFor(t, "客户端退出", func() bool { return !processAlive(pid) })
	if safehttp.IsTrustedLocalProxy("127.0.0.1", socksPort) || egressTunnelLive(socksPort) {
		t.Fatal("停止后可信登记应撤销")
	}
	if _, there := tunnelEngines.engines["eg-1"]; there {
		t.Fatal("停止后引擎应出注册表")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("停止后日志应删除: %v", err)
	}
	// 幂等：再停一次不 panic
	stopEgressTunnel("eg-1")
	stopEgressTunnel("../bad")
	// 平台停机后不再登记新引擎
	tunnelEngines.mu.Lock()
	tunnelEngines.closing = true
	tunnelEngines.mu.Unlock()
	eng2, err := startEgressTunnel(ctx, runner, egressTestSpec("eg-2", relayPort, freePort(t), key), bin, f.logPath("eg-2"))
	if err != nil {
		t.Fatal(err)
	}
	pid2 := eng2.Status().PID
	if registerEgressTunnel(&egressEntry{tunnelID: 2, nodeID: "eg-2", localPort: eng2.Record().SocksPort, eng: eng2}) {
		t.Fatal("平台停机后不应登记新引擎")
	}
	waitFor(t, "停机时被拒的引擎进程退出", func() bool { return !processAlive(pid2) })
}

// 数据面探测通不过（出口端口被占、客户端起不来）时：返回错误、不留引擎与进程，
// 错误信息里不带通道密钥与 SOCKS 口令。
func TestStartEgressTunnelNotReadyLeavesNothingBehind(t *testing.T) {
	f := newEgressFixture(t)
	key := "abcdefghijklmnopqrstuv"
	relayPort := tcpPort(f.relayLn)
	// 端口被别的进程占着：假 rem 起不了 SOCKS，客户端立刻退出
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	spec := egressTestSpec("eg-3", relayPort, busy.Addr().(*net.TCPAddr).Port, key)
	// 客户端起来又退出（bind 失败）须落在稳定窗内才被记成 NotReady；死亡时刻由
	// 观察者按出口端口锚定（-race 下假客户端初始化要 ~1s，自然死亡会漂出 800ms 窗）。
	startFakeRemKiller(t, "@"+egressLoopbackHost+":"+strconv.Itoa(spec.LocalPort))
	runner := &fakeRunner{link: tunnelLink(key, relayPort)}
	bin, _ := remBinaryLocator()
	logPath := f.logPath("eg-3")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = startEgressTunnel(ctx, runner, spec, bin, logPath)
	if err == nil {
		t.Fatal("出口起不来应返回错误")
	}
	if !errors.Is(err, errRemNotReady) {
		t.Fatalf("客户端起来又退出应是「救不回来」类错误，得到 %v", err)
	}
	msg := err.Error()
	if strings.Contains(msg, key) || strings.Contains(msg, spec.SocksPass) || strings.Contains(msg, "wrapper=") {
		t.Fatalf("错误信息泄露了密钥或口令:\n%s", msg)
	}
	if _, there := tunnelEngines.engines["eg-3"]; there {
		t.Fatal("未就绪的引擎不应登记")
	}
	if safehttp.IsTrustedLocalProxy("127.0.0.1", spec.LocalPort) {
		t.Fatal("未就绪的端口不应成为可信本机出口")
	}
}

// 冷启动恢复：按记录里的 LINK 重拉出口并登记（Restored 为真）；LINK 已失效（目标机
// 服务端重启过）时返回 errRemNotReady、不留引擎。
func TestRestoreEgressTunnel(t *testing.T) {
	f := newEgressFixture(t)
	t.Setenv("ZRE_SECRET_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	key, _ := tunnel.RandomPassword(16)
	relayPort, socksPort := tcpPort(f.relayLn), freePort(t)
	spec := egressTestSpec("eg-r", relayPort, socksPort, key)
	spec.Link = tunnelLink(key, relayPort)
	rec, err := sealTunnelForTest(spec)
	if err != nil {
		t.Fatal(err)
	}
	svc := service.NewNodeTunnelService()
	opened, err := svc.Open(rec)
	if err != nil || opened.Link != spec.Link {
		t.Fatalf("记录应能解开: %v", err)
	}
	var logged []string
	var mu sync.Mutex
	logf := func(format string, args ...any) {
		mu.Lock()
		logged = append(logged, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	if err := restoreEgressTunnel(rec, opened, nil, svc, logf); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}
	if !egressTunnelLive(socksPort) || !safehttp.IsTrustedLocalProxy("127.0.0.1", socksPort) {
		t.Fatal("恢复后应成为可信本机出口")
	}
	mu.Lock()
	gotLog := strings.Join(logged, "\n")
	mu.Unlock()
	if !strings.Contains(gotLog, "已恢复节点 eg-r 的出口") || strings.Contains(gotLog, key) {
		t.Fatalf("恢复日志应说明已恢复且不带密钥:\n%s", gotLog)
	}
	st := liveEgress("eg-r")
	if st == nil || !st.Running || !st.Restored {
		t.Fatalf("恢复出的状态应为在跑且 Restored: %+v", st)
	}
	stopEgressTunnel("eg-r")

	// LINK 已失效：客户端起来又退出（all control streams closed）。死亡时刻由
	// 观察者锚定（进程一出现就安排 fakeKillGrace 后杀掉），不依赖假客户端自己的
	// 400ms 睡眠——-race 下子进程初始化慢，内部定时会漂出稳定窗，把「起来又退出」
	// 误判成「暂未跑起来」。
	startFakeRemKiller(t, "wrapper=STALE")
	stale := egressTestSpec("eg-s", relayPort, freePort(t), key)
	stale.Link = "tcp://" + key + ":@127.0.0.1:" + strconv.Itoa(relayPort) + "?wrapper=STALE"
	rec2, err := sealTunnelForTest(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreEgressTunnel(rec2, stale, nil, svc, func(string, ...any) {}); !errors.Is(err, errRemNotReady) {
		t.Fatalf("LINK 失效应返回 errRemNotReady，得到 %v", err)
	}
	if _, there := tunnelEngines.engines["eg-s"]; there {
		t.Fatal("恢复失败的引擎不应登记")
	}
	// 没有 LINK 的记录恢复不了
	nolink := egressTestSpec("eg-n", relayPort, freePort(t), key)
	if err := restoreEgressTunnel(&repo.NodeTunnel{ID: 9, NodeID: "eg-n"}, nolink, nil, svc, func(string, ...any) {}); !errors.Is(err, errRemNotReady) {
		t.Fatalf("没有 LINK 应返回 errRemNotReady，得到 %v", err)
	}
}

// sealTunnelForTest 用 service 的封存逻辑造一条加密记录（测试不连库）。
func sealTunnelForTest(spec *service.TunnelSpec) (*repo.NodeTunnel, error) {
	sealed, err := service.SealTunnelSpec(spec, 0, service.TunnelStatus{})
	if err != nil {
		return nil, err
	}
	sealed.ID = 1
	return sealed, nil
}

func TestEgressStatusAndProbeResult(t *testing.T) {
	exe, _ := os.Executable()
	eng, err := tunnel.NewRem(tunnel.RemSpec{
		Bin: exe, Mode: tunnel.RemEgress, TargetRunner: tunnel.TargetRunnerFunc(func(context.Context, string) (string, error) { return "", nil }),
		TargetHost: "127.0.0.1", TargetPort: 1, Key: "abcdefghijklmnop", SocksPort: 1, SocksUser: "u", SocksPass: "p",
	}, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	st, probe := egressStatusOf(eng, false)
	if st.Running || st.Probe != nil || probe.At.IsZero() {
		t.Fatalf("未启动的引擎应为未运行且无探测结论: %+v %+v", st, probe)
	}
	res := egressProbeResult(probe)
	if res.OK || !strings.HasPrefix(res.Error, "隧道数据面不通") {
		t.Fatalf("没有探测结论应如实标不通: %+v", res)
	}
}

func TestPickEgressSocksPort(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	// 显式端口：空闲即可用；被占则拒绝；越界拒绝
	free := freePort(t)
	if got, err := pickEgressSocksPort(context.Background(), free); err != nil || got != free {
		t.Fatalf("空闲的显式端口应采用: %d %v", got, err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err := pickEgressSocksPort(context.Background(), busy.Addr().(*net.TCPAddr).Port); err == nil {
		t.Fatal("被占用的显式端口应拒绝")
	}
	if _, err := pickEgressSocksPort(context.Background(), 70000); err == nil {
		t.Fatal("越界端口应拒绝")
	}
	// 自动分配（数据层未初始化时只看端口是否空闲）：落在约定段内且确实空闲
	got, err := pickEgressSocksPort(context.Background(), 0)
	if err != nil {
		t.Fatalf("自动分配失败: %v", err)
	}
	if got < egressSocksPortBase || got >= egressSocksPortBase+egressSocksPortSpan || !loopbackPortFree("127.0.0.1", got) {
		t.Fatalf("自动分配的端口 %d 不在约定段内或不空闲", got)
	}
}

func TestNewEgressSpecRandomizesCredentials(t *testing.T) {
	a, err := newEgressSpec("n1", "203.0.113.9", 18421, 10800, "/usr/local/bin/rem")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newEgressSpec("n1", "203.0.113.9", 18421, 10800, "/usr/local/bin/rem")
	if a.Key == b.Key || a.SocksUser == b.SocksUser || a.SocksPass == b.SocksPass {
		t.Fatal("每次接入的密钥与凭据都应随机")
	}
	if len(a.Key) < 8 || len(a.Key) > 31 {
		t.Fatalf("通道密钥长度应落在 rem 的安全区（8–31）: %d", len(a.Key))
	}
	if !strings.HasPrefix(a.SocksUser, "e") || a.SocksPass == "" {
		t.Fatal("SOCKS 凭据必填：rem 不写凭据时用公开的默认口令")
	}
	if a.Mode != service.TunnelModeEgress || a.NodeID != "n1" || a.TargetHost != "203.0.113.9" {
		t.Fatalf("规格字段不对: %+v", a)
	}
}

// 派发前对任务出口的判断：数据层不可用 / 出口解析不到时拒绝派发，错误归类为
// 「出口不可用」，且不带任何凭据。
func TestEgressForDispatchRefusesWhenUnresolvable(t *testing.T) {
	raw, err := egressForDispatch(context.Background(), 7)
	if raw != "" || !errors.Is(err, service.ErrTaskEgressUnavailable) {
		t.Fatalf("解析不到出口应拒绝: raw=%q err=%v", raw, err)
	}
}

// egressLog 在 pier 脱敏之外兜底抹掉 SOCKS 用户名与口令。
func TestEgressLogRedactsSocksCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	lg := &egressLog{inner: &remTunnelLog{path: path, key: "kkkkkkkkkkkkkkkkkkkkkk"}, user: "eSomeUser", pass: "SomePass12345"}
	lg.logf("rem: serving 127.0.0.1:1080 for %s:%s link=%s", "eSomeUser", "SomePass12345", "tcp://kkkkkkkkkkkkkkkkkkkkkk:@1.2.3.4:1?wrapper=abc")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for _, secret := range []string{"eSomeUser", "SomePass12345", "kkkkkkkkkkkkkkkkkkkkkk", "wrapper="} {
		if strings.Contains(log, secret) {
			t.Fatalf("日志泄露了 %q:\n%s", secret, log)
		}
	}
	if !strings.Contains(log, "serving 127.0.0.1:1080") {
		t.Fatalf("非敏感内容应保留:\n%s", log)
	}
}
