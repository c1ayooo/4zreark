package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zrouter/pier/tunnel"

	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/scanegress"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
)

// 代理型出口节点（c 代理型节点）——引擎编排。
//
// 代理型节点 = 目标机只跑 rem 服务端、不装 worker；平台侧起一个带随机凭据的 SOCKS5
// 出口（pier/tunnel 的 rem 引擎，出口型），流量从目标机出去，在代理池里是一行
// type=socks5、host=127.0.0.1、source=tunnel。
//
// 与回连型隧道（node_tunnel.go）共用一套轮子：pier 的 rem 引擎、引擎注册表
// tunnelEngines（节点删除/吊销、平台停机都按它停）、等待节奏 waitRemStable、日志
// 脱敏器 remTunnelLog、rem 二进制定位 remBinaryLocator、冷启动替身 recordRunner。
// 不同的地方只有三处：
//
//   - 记录落库（node_tunnels，隧道密钥 / LINK / SOCKS 凭据经 secretbox 加密），
//     不是 0600 的 JSON 文件——接口与界面只给掩码；
//   - 引擎拉起后把 127.0.0.1:<端口> 登记成可信本机出口（internal/safehttp）：
//     三域策略的出口复判与连接级校验只对「已登记的环回 ip:port」放行，手工录入的
//     环回代理照常被拒；引擎停掉即撤销登记，出口随即从池里摘掉；
//   - 监督循环每 30 秒把引擎的探测结论写回 node_tunnels / 代理池行 / 扫描节点状态
//     （代理型节点没有 worker 心跳，节点页的状态就是隧道探测的结论）。
//
// 密钥纪律：隧道密钥、LINK、SOCKS 口令只在 service.TunnelSpec（内存）、加密的库表
// 与 rem 进程参数里；引擎日志先经 pier 脱敏、再由本文件的日志器兜底抹掉带 wrapper
// 的链接与 SOCKS 口令，才落日志文件（0600）。平台标准输出、API 响应与错误信息里
// 不出现明文。
//
// 已知限制（随 rem 引擎）：
//   - 端口扫描经 SOCKS 只能 connect 探测，不能 SYN；
//   - 目标机只能主动外连、平台当服务端的反向拓扑实测不通，本期不做；
//   - rem 缺省的 subscribe 端口（:29999，监听全部地址）由 --no-sub 关掉；
//   - 平台重启后按持久化的 LINK 尽力恢复：目标机 rem 服务端重启过（LINK 换了）就
//     恢复不了，记录标「需重新部署」；
//   - SOCKS 凭据在 rem 客户端的进程参数里（本机 ps 可见），这是 pier 引擎的既定形态。

const (
	// 节点接入向导的类型取值：worker 执行型（默认）｜proxy 代理型。
	deployKindWorker = "worker"
	deployKindProxy  = "proxy"

	// egressSocksPortBase 是本机 SOCKS5 出口的起始端口：接入时从它开始找第一个
	// 没被占用、也没被别的隧道记录用着的端口（每条隧道一个端口，只绑 127.0.0.1）。
	egressSocksPortBase = 10800
	egressSocksPortSpan = 200
	// egressDefaultRelayPort 是目标机 rem 服务端的默认监听端口（与回连型同默认值）。
	egressDefaultRelayPort = 18421
	// egressLoopbackHost 是本机出口的绑定地址（rem 客户端只绑回环）。
	egressLoopbackHost = "127.0.0.1"
)

// 接入 / 恢复 / 监督的等待节奏。变量便于测试缩短。
var (
	egressProbeWait        = 45 * time.Second // 接入时：等引擎的首次数据面探测通过
	egressRestoreProbeWait = 20 * time.Second // 冷启动恢复只多等这一段
	egressSuperviseEvery   = 30 * time.Second // 监督循环的探测落库周期
)

// errEgressAdopted 表示旧客户端进程停不掉、沿用不接管（既不算恢复成功也不算失败）。
var errEgressAdopted = errors.New("旧出口进程停不掉，沿用不接管")

// egressTunnels 是本进程的出口型隧道登记处：节点 ID → 运行中的引擎与落库后的主键。
// 引擎本体同时登记在 tunnelEngines 里（停机与节点删除/吊销走那条路）。
var egressTunnels = struct {
	mu      sync.Mutex
	entries map[string]*egressEntry
}{entries: map[string]*egressEntry{}}

type egressEntry struct {
	tunnelID  int64
	nodeID    string
	localPort int
	eng       *tunnel.Rem
	restored  bool
	// mu 守护下面两个字段：监督循环（30 秒一轮）与探测接口
	// （POST /api/nodes/egress/:id/probe）会并发调用 superviseEgressEntry，
	// 两条路径都只拿 egressTunnels.mu 取出指针，字段本身的读写要另外上锁。
	mu sync.Mutex
	// proxyNodeID 是这条出口在代理池里的行 ID（监督落库时从隧道记录同步）。
	proxyNodeID int64
	// link 是最近一次写回库的 LINK；引擎现场提取到新 LINK 时才重新加密落库。
	link string
}

// egressLog 在 remTunnelLog 之上再抹掉 SOCKS 凭据：pier 已在库内脱敏，这里是宿主
// 侧的兜底——口令与通道密钥一样，不该以任何形态落进日志文件。
type egressLog struct {
	inner *remTunnelLog
	user  string
	pass  string
}

func (w *egressLog) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	for _, sec := range []string{w.pass, w.user} {
		if sec != "" {
			line = strings.ReplaceAll(line, sec, "[已脱敏]")
		}
	}
	w.inner.logf("%s", line)
}

// newEgressEngine 按隧道规格装配 pier 的 rem 引擎（出口型），不启动。
func newEgressEngine(spec *service.TunnelSpec, runner tunnel.TargetRunner, remBin, logPath string) (*tunnel.Rem, error) {
	rs := tunnel.RemSpec{
		Bin:          remBin,
		Mode:         tunnel.RemEgress,
		TargetRunner: runner,
		TargetHost:   spec.TargetHost,
		TargetPort:   spec.RelayPort,
		Key:          spec.Key,
		RemoteRem:    spec.RemoteRem,
		SocksPort:    spec.LocalPort,
		SocksUser:    spec.SocksUser,
		SocksPass:    spec.SocksPass,
		// rem 缺省在全部地址上开 :29999 的 subscribe 端口，一律关掉
		Subscribe: false,
	}
	lg := &egressLog{inner: &remTunnelLog{path: logPath, key: spec.Key}, user: spec.SocksUser, pass: spec.SocksPass}
	return tunnel.NewRem(rs, lg.logf)
}

// waitEgressProbed 等引擎的首次数据面探测有结论：出口型的探测是「带凭据的 SOCKS5
// 握手 ＋ 经隧道连一次目标机」，通过即整条数据面是通的——这是接入成功的判据，
// 而不是「客户端进程活着」。超时返回 errRemPending，ctx 结束返回它的错误。
func waitEgressProbed(ctx context.Context, eng *tunnel.Rem, wait time.Duration) (tunnel.Probe, error) {
	deadline := time.Now().Add(wait)
	for {
		st := eng.Status()
		if st.Probe != nil && st.Probe.OK {
			return *st.Probe, nil
		}
		if err := ctx.Err(); err != nil {
			return tunnel.Probe{}, err
		}
		if !time.Now().Before(deadline) {
			p := tunnel.Probe{}
			if st.Probe != nil {
				p = *st.Probe
			}
			return p, errRemPending
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// startEgressTunnel 拉起一条出口型隧道并等它就绪：引擎经 runner 在目标机拉起（或
// 复用）rem 服务端、现场提取 LINK、起本机 SOCKS5 客户端；客户端活过观察窗且数据面
// 探测通过后返回引擎。调用方负责落库与登记（registerEgressTunnel）；没就绪的引擎
// 在这里就停掉，不留进程。
func startEgressTunnel(ctx context.Context, runner tunnel.TargetRunner, spec *service.TunnelSpec, remBin, logPath string) (*tunnel.Rem, error) {
	if err := os.MkdirAll(tunnelDir(), 0o700); err != nil {
		return nil, fmt.Errorf("创建隧道目录失败: %w", err)
	}
	eng, err := newEgressEngine(spec, runner, remBin, logPath)
	if err != nil {
		return nil, fmt.Errorf("构造 rem 引擎失败: %w", err)
	}
	// 引擎的监督要活过本次 HTTP 请求（请求一结束 SSH 连接就关了），用进程级 context；
	// 这里只拿请求的 ctx 限定「等多久」。
	if err := eng.Start(context.Background()); err != nil {
		return nil, fmt.Errorf("启动 rem 引擎失败: %w", err)
	}
	if _, err := waitRemStable(ctx, eng, remStartWait, remStableFor); err != nil {
		eng.Stop()
		// 起来又退出（本机端口被占、LINK 对不上）是「救不回来」；迟迟没起来是「暂未就绪」
		kind := errRemPending
		if errors.Is(err, errRemNotReady) {
			kind = errRemNotReady
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("%w（目标机 %s:%d，本机出口 %s:%d）:\n%s",
			kind, spec.TargetHost, spec.RelayPort, egressLoopbackHost, spec.LocalPort, readFileTail(logPath, 3000))
	}
	probe, err := waitEgressProbed(ctx, eng, egressProbeWait)
	if err != nil {
		eng.Stop()
		if errors.Is(err, errRemPending) {
			return nil, fmt.Errorf("%w（本机出口 %s:%d 的数据面探测未通过：%s）:\n%s",
				errRemPending, egressLoopbackHost, spec.LocalPort, probe.Detail, readFileTail(logPath, 3000))
		}
		return nil, err
	}
	return eng, nil
}

// registerEgressTunnel 把就绪的引擎登记进注册表：停掉同一节点的旧引擎，再把
// 127.0.0.1:<端口> 登记成可信本机出口、登记进 tunnelEngines、启动监督循环。
// 平台已在停机收尾时不再登记：停掉新引擎、不登记，返回 false。
func registerEgressTunnel(e *egressEntry) bool {
	if !registerTunnelEngine(e.nodeID, e.eng) {
		return false
	}
	if err := safehttp.TrustLocalProxy(egressLoopbackHost, e.localPort); err != nil {
		// 只可能是地址或端口越界（规格已校验过）；保守起见当没登记成功
		log.Printf("[egress] 出口 %s:%d 未能登记为可信本机出口: %v", egressLoopbackHost, e.localPort, err)
	}
	egressTunnels.mu.Lock()
	egressTunnels.entries[e.nodeID] = e
	egressTunnels.mu.Unlock()
	startEgressSupervisor()
	return true
}

// egressTunnelLive 报告某个本机出口端口此刻是否有在跑的引擎且已登记为可信端点：
// 派发任务出口前的最后一道判断。
func egressTunnelLive(port int) bool {
	if !safehttp.IsTrustedLocalProxy(egressLoopbackHost, port) {
		return false
	}
	egressTunnels.mu.Lock()
	defer egressTunnels.mu.Unlock()
	for _, e := range egressTunnels.entries {
		if e.localPort == port {
			return e.eng.Status().Running
		}
	}
	return false
}

// stopEgressTunnel 在节点删除/吊销/接入回滚时停掉一条出口型隧道并清掉它的记录：
// 停引擎（含没被引擎接管的旧客户端进程）、撤销可信登记、删 node_tunnels 行与代理池
// 里的出口行、清日志。目标机侧的 rem 服务端不动——此时没有目标机凭据，它上面可能
// 还挂着别的客户端。幂等。
func stopEgressTunnel(nodeID string) {
	if nodeID == "" {
		return
	}
	if _, err := tunnelFilePath(nodeID); err != nil {
		return // 非法节点 ID：不触碰任何文件
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	egressTunnels.mu.Lock()
	e := egressTunnels.entries[nodeID]
	delete(egressTunnels.entries, nodeID)
	egressTunnels.mu.Unlock()

	if eng := popTunnelEngine(nodeID); eng != nil {
		eng.Stop()
	}
	localPort, tunnelID, pid := 0, int64(0), 0
	if e != nil {
		localPort, tunnelID = e.localPort, e.tunnelID
	}
	if r := repo.Default(); r != nil {
		if tun, err := r.NodeTunnels().GetByNodeID(ctx, nodeID); err == nil {
			tunnelID, localPort, pid = tun.ID, tun.LocalPort, tun.PID
		}
	}
	// 没被引擎接管的旧客户端（上一进程留下的）：命令行就是这条隧道才停
	if localPort > 0 && pid > 0 {
		killEgressProcess(pid, localPort)
	}
	if localPort > 0 {
		safehttp.UntrustLocalProxy(egressLoopbackHost, localPort)
	}
	if tunnelID > 0 {
		if err := service.NewNodeTunnelService().Delete(ctx, tunnelID); err != nil && !errors.Is(err, service.ErrNodeTunnelNotFound) {
			log.Printf("[egress] 删除节点 %s 的隧道记录失败（代理池里可能残留一行出口）: %v", nodeID, err)
		}
	} else if r := repo.Default(); r != nil {
		_ = r.NodeTunnels().DeleteByNodeID(ctx, nodeID)
	}
	_ = os.Remove(tunnelLogPath(nodeID))
	setProxyNodeOffline(nodeID)
}

// setProxyNodeOffline 把代理型节点的状态写成离线（节点行还在时）。
func setProxyNodeOffline(nodeID string) {
	nodes := service.NewNodeService()
	node, err := nodes.GetNodeByID(nodeID)
	if err != nil || node == nil || node.Type != models.NodeTypeProxy {
		return
	}
	_ = nodes.UpdateNode(node.ID.Hex(), map[string]interface{}{
		"status": models.NodeStatusOffline, "last_heartbeat": time.Now(),
	})
}

// ---------------------------------------------------------------- 监督：探测结论定时落库

var egressSupervisor struct {
	mu      sync.Mutex
	running bool
}

func startEgressSupervisor() {
	egressSupervisor.mu.Lock()
	defer egressSupervisor.mu.Unlock()
	if egressSupervisor.running {
		return
	}
	egressSupervisor.running = true
	service.GoSafe("egress-tunnel-supervise", egressSuperviseLoop)
}

// egressSuperviseLoop 每 egressSuperviseEvery 把每个出口型引擎的探测结论写回
// node_tunnels / 代理池行 / 扫描节点状态；引擎现场提取到新 LINK 时重新加密落库。
// 平台停机（注册表关闭登记）时撤销全部可信登记并退出。
func egressSuperviseLoop() {
	defer func() {
		egressSupervisor.mu.Lock()
		egressSupervisor.running = false
		egressSupervisor.mu.Unlock()
	}()
	ticker := time.NewTicker(egressSuperviseEvery)
	defer ticker.Stop()
	for range ticker.C {
		tunnelEngines.mu.Lock()
		closing := tunnelEngines.closing
		tunnelEngines.mu.Unlock()
		if closing {
			untrustAllEgress()
			return
		}
		superviseEgressOnce(context.Background(), log.Printf)
	}
}

func untrustAllEgress() {
	egressTunnels.mu.Lock()
	defer egressTunnels.mu.Unlock()
	for _, e := range egressTunnels.entries {
		safehttp.UntrustLocalProxy(egressLoopbackHost, e.localPort)
	}
}

// superviseEgressOnce 是监督循环的一轮：对每个登记的引擎落一次探测结论。返回处理
// 的引擎数，便于测试。
func superviseEgressOnce(ctx context.Context, logf func(string, ...any)) int {
	egressTunnels.mu.Lock()
	entries := make([]*egressEntry, 0, len(egressTunnels.entries))
	for _, e := range egressTunnels.entries {
		entries = append(entries, e)
	}
	egressTunnels.mu.Unlock()
	done := 0
	for _, e := range entries {
		if superviseEgressEntry(ctx, e, logf) {
			done++
		}
	}
	return done
}

// superviseEgressEntry 把一个引擎的探测结论落库；记录已被别处删掉时停掉这条孤儿
// 引擎并返回 false。
func superviseEgressEntry(ctx context.Context, e *egressEntry, logf func(string, ...any)) bool {
	r := repo.Default()
	if r == nil {
		return false
	}
	tun, err := r.NodeTunnels().Get(ctx, e.tunnelID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			// 孤儿引擎的收尾含 repo 读写与进程操作：后台协程一律经 GoSafe 兜
			// recover（AGENTS §6.1），这条路径可从探测接口并发触达。
			service.GoSafe("egress-stop-orphan", func() { stopEgressTunnel(e.nodeID) })
		} else {
			logf("[egress] 读取隧道 %d 失败: %v", e.tunnelID, err)
		}
		return false
	}
	svc := service.NewNodeTunnelService()
	node, _ := service.NewNodeService().GetNodeByID(e.nodeID)
	st, probe := egressStatusOf(e.eng, e.restored)
	if err := svc.ReportStatus(ctx, tun, node, st, probe.At, egressProbeResult(probe)); err != nil {
		logf("[egress] 写隧道 %d 的运行状态失败: %v", e.tunnelID, err)
		return false
	}
	e.mu.Lock()
	e.proxyNodeID = tun.ProxyNodeID
	e.mu.Unlock()
	link := e.eng.Record().Link
	e.mu.Lock()
	unchanged := link == "" || link == e.link
	e.mu.Unlock()
	if !unchanged {
		if err := svc.UpdateLink(ctx, e.tunnelID, link); err != nil {
			logf("[egress] 隧道 %d 的新链接落库失败: %v", e.tunnelID, err)
		} else {
			e.mu.Lock()
			e.link = link
			e.mu.Unlock()
		}
	}
	return true
}

// egressStatusOf 把 pier 引擎的状态翻成落库形态。引擎还在跑但探测没通过时，给
// 操作者留一句原因（pier 已脱敏）。
func egressStatusOf(eng *tunnel.Rem, restored bool) (service.TunnelStatus, tunnel.Probe) {
	st := eng.Status()
	status := service.TunnelStatus{Running: st.Running, PID: st.PID, Restored: restored}
	var probe tunnel.Probe
	if st.Probe != nil {
		probe = *st.Probe
		status.Probe = &service.TunnelProbe{OK: probe.OK, At: probe.At, Detail: probe.Detail}
		if !probe.OK && st.Running {
			status.Note = "客户端在跑，但经出口连不到目标机：" + probe.Detail
		}
	} else {
		probe.At = time.Now()
	}
	return status, probe
}

// egressProbeResult 把探测结论翻成代理池行的探活结构（与手工节点同一形态，探活
// 芯片照常渲染）。
func egressProbeResult(p tunnel.Probe) *service.ProxyProbeResult {
	res := &service.ProxyProbeResult{OK: p.OK, ProbedAt: p.At}
	if !p.OK {
		res.Error = "隧道数据面不通：" + p.Detail
	}
	return res
}

// ---------------------------------------------------------------- 冷启动恢复

// restoreEgressTunnels 在平台启动时按 node_tunnels 恢复出口型隧道：
//   - 节点已删除 / 吊销：删掉记录与代理池行；
//   - 其余：按记录交给引擎监督（recordRunner 把持久化的 LINK 当目标机日志交还）；
//     LINK 已失效（目标机 rem 服务端重启过）的标「需重新部署」，记录保留。
//
// 返回恢复成功的条数，便于测试。
func restoreEgressTunnels(nodeActive func(nodeID string) bool, logf func(string, ...any)) (restored int) {
	r := repo.Default()
	if r == nil {
		return 0
	}
	svc := service.NewNodeTunnelService()
	nodes := service.NewNodeService()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rows, err := r.NodeTunnels().ListAll(ctx)
	if err != nil {
		logf("[egress] 读取隧道记录失败: %v", err)
		return 0
	}
	for _, tun := range rows {
		if tun.Mode != service.TunnelModeEgress {
			continue
		}
		if _, err := tunnelFilePath(tun.NodeID); err != nil {
			continue
		}
		if !nodeActive(tun.NodeID) {
			if err := svc.Delete(ctx, tun.ID); err != nil {
				logf("[egress] 清理已删除节点 %s 的隧道记录失败: %v", tun.NodeID, err)
			}
			_ = os.Remove(tunnelLogPath(tun.NodeID))
			continue
		}
		node, _ := nodes.GetNodeByID(tun.NodeID)
		spec, err := svc.Open(tun)
		if err != nil {
			logf("[egress] 隧道 %d 的记录解不开（密钥轮换过？）: %v", tun.ID, err)
			_ = svc.MarkStale(ctx, tun, node, "记录解不开：主密钥可能已轮换，需重新接入代理型节点")
			continue
		}
		if err := restoreEgressTunnel(tun, spec, node, svc, logf); err != nil {
			if errors.Is(err, errEgressAdopted) {
				continue
			}
			if errors.Is(err, errRemNotReady) {
				logf("[egress] 恢复节点 %s 的出口失败（目标机 rem 服务端可能已重启，需重新接入代理型节点）: %v", tun.NodeID, err)
				_ = svc.MarkStale(ctx, tun, node, "持久化的链接已失效（目标机 rem 服务端重启过），需重新接入代理型节点")
				continue
			}
			logf("[egress] 恢复节点 %s 的出口失败（记录保留，下次启动重试）: %v", tun.NodeID, err)
			continue
		}
		restored++
	}
	return restored
}

// restoreEgressTunnel 按一条记录恢复隧道并登记。errRemNotReady 表示记录里的 LINK
// 已失效；errRemPending 表示暂时起不来（rem 二进制缺失、目标机端口不通一类）；
// errEgressAdopted 表示旧客户端停不掉、沿用不接管。
func restoreEgressTunnel(tun *repo.NodeTunnel, spec *service.TunnelSpec, node *models.ScannerNode,
	svc *service.NodeTunnelService, logf func(string, ...any)) error {
	// 上一进程留下的客户端还活着（命令行就是这条隧道）：停掉再交给引擎，否则新
	// 客户端注册不上同一个本机端口；停不掉就沿用不接管。
	if tun.PID > 0 && processAlive(tun.PID) && egressProcessMatches(tun.PID, spec.LocalPort) {
		if !killEgressProcess(tun.PID, spec.LocalPort) {
			logf("[egress] 节点 %s 的旧出口进程 %d 停不掉，沿用不接管", tun.NodeID, tun.PID)
			return errEgressAdopted
		}
	}
	if spec.Link == "" {
		return errRemNotReady
	}
	remBin, err := remBinaryLocator()
	if err != nil {
		return err
	}
	// 日志一律落到当前隧道目录
	logPath := tunnelLogPath(tun.NodeID)
	eng, err := newEgressEngine(spec, recordRunner{link: spec.Link}, remBin, logPath)
	if err != nil {
		return err
	}
	if err := eng.Start(context.Background()); err != nil {
		return err
	}
	if _, err := waitRemStable(context.Background(), eng, remRestoreWait, remStableFor); err != nil {
		eng.Stop()
		// 起来又退出 = LINK 已失效（errRemNotReady，恢复不了）；暂未就绪只补一句原因
		return fmt.Errorf("%w（目标机 %s:%d，本机出口 %s:%d）:\n%s",
			err, spec.TargetHost, spec.RelayPort, egressLoopbackHost, spec.LocalPort, readFileTail(logPath, 2000))
	}
	if _, err := waitEgressProbed(context.Background(), eng, egressRestoreProbeWait); err != nil {
		eng.Stop()
		if errors.Is(err, errRemPending) {
			return fmt.Errorf("%w（本机出口 %s:%d 的数据面探测未通过）:\n%s", errRemPending, egressLoopbackHost, spec.LocalPort, readFileTail(logPath, 2000))
		}
		return err
	}
	entry := &egressEntry{
		tunnelID: tun.ID, proxyNodeID: tun.ProxyNodeID, nodeID: tun.NodeID,
		localPort: spec.LocalPort, eng: eng, restored: true, link: spec.Link,
	}
	if !registerEgressTunnel(entry) {
		return errors.New("平台正在停机，隧道未保留")
	}
	if link := eng.Record().Link; link != "" && link != spec.Link {
		if err := svc.UpdateLink(context.Background(), tun.ID, link); err == nil {
			entry.mu.Lock()
			entry.link = link
			entry.mu.Unlock()
		}
	}
	st, probe := egressStatusOf(eng, true)
	_ = svc.ReportStatus(context.Background(), tun, node, st, probe.At, egressProbeResult(probe))
	logf("[egress] 已恢复节点 %s 的出口（socks5://%s:%d -> %s:%d）",
		tun.NodeID, egressLoopbackHost, spec.LocalPort, spec.TargetHost, spec.RelayPort)
	return nil
}

// egressProcessMatches 判断进程命令行是不是这条出口型隧道（socks5 且本机端口一致）。
func egressProcessMatches(pid, port int) bool {
	return processMatches(pid, "socks5://") && processMatches(pid, "@"+egressLoopbackHost+":"+strconv.Itoa(port))
}

// killEgressProcess 按记录停掉一个没被引擎接管的客户端进程：活着且命令行就是这条
// 隧道才发 TERM，最多等 3 秒。
func killEgressProcess(pid, port int) bool {
	if pid <= 0 || !processAlive(pid) || !egressProcessMatches(pid, port) {
		return true
	}
	_ = terminateProcess(pid)
	for i := 0; i < 30; i++ {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// ---------------------------------------------------------------- 接入（代理型节点）

// proxyDeployInput 是代理型接入从部署请求里取的字段（DeployNode 按 kind 分流过来）。
type proxyDeployInput struct {
	Host                 string
	Port                 int
	Username             string
	Password             string
	PrivateKey           string
	KeyPassphrase        string
	OverwriteFingerprint bool
	Name                 string
	RelayPort            int
	SocksPort            int
	Tags                 []string
}

// deployProxyNode 接入一个代理型节点：建扫描节点（type=proxy，不接任务）→ SSH 到
// 目标机确认 rem 落位 → 拉起出口型隧道（目标机 rem 服务端 ＋ 本机 SOCKS5 客户端）
// → 数据面探测通过后加密落库、在代理池建出口行、登记可信端点。任何一步失败都回滚：
// 停引擎（顺带停目标机刚拉起的服务端）、删节点。SSH 凭据只在本请求内使用，不落库、
// 不写日志。
func (h *NodeHandler) deployProxyNode(c *gin.Context, in proxyDeployInput) {
	ctx := c.Request.Context()
	if runtime.GOOS != "linux" {
		utils.BadRequest(c, "代理型节点要求 Master 运行在 Linux 上")
		return
	}
	if !secretbox.HasKey() {
		utils.BadRequest(c, "未配置 ZRE_SECRET_KEY：代理型节点的隧道密钥与出口凭据必须加密落库，拒绝接入")
		return
	}
	host, err := normalizeSSHHost(in.Host)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	port := in.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		utils.BadRequest(c, "SSH 端口不合法")
		return
	}
	relayPort := in.RelayPort
	if relayPort <= 0 {
		relayPort = egressDefaultRelayPort
	}
	if relayPort > 65535 {
		utils.BadRequest(c, "relay 端口不合法")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = host
	}
	remBin, err := remBinaryLocator()
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	socksPort, err := pickEgressSocksPort(ctx, in.SocksPort)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}

	// 目标机指纹按 TOFU 记入台账（不发凭据的探测），放在建节点之前：连不上就在这里
	// 报参数错误，不留半截节点记录。
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	fp, firstTrust, perr := creds.RecordSSHHostKey(probeCtx, host, port, in.OverwriteFingerprint)
	cancel()
	if perr != nil {
		utils.BadRequest(c, hostTrustError(perr))
		return
	}
	if firstTrust {
		log.Printf("[Deploy] 首次信任 %s:%d 的 SSH 主机指纹 %s（请核对）", host, port, fp)
	}

	node := &models.ScannerNode{
		Name:              name,
		Description:       "代理型出口节点（目标机只跑 rem，不执行扫描）",
		Type:              models.NodeTypeProxy,
		IP:                host,
		Port:              relayPort,
		MaxTasks:          0,
		Capabilities:      []string{},
		Tags:              in.Tags,
		HeartbeatInterval: 30,
	}
	if _, err := h.nodeService.CreateNodeWithToken(node); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	cleanup := func() {
		_ = h.nodeService.DeleteNode(node.ID.Hex())
		if h.hub != nil {
			h.hub.CloseNode(node.NodeID)
		}
	}

	auth, err := sshAuthMethods(in.Password, in.PrivateKey, in.KeyPassphrase)
	if err != nil {
		cleanup()
		utils.BadRequest(c, err.Error())
		return
	}
	// 审计 H3：SSH 强制验证主机身份（TOFU known-hosts），与执行型部署同一套台账。
	hostKeyCB, _, hkErr := creds.SSHHostKeyCallback(host, port, in.OverwriteFingerprint)
	if hkErr != nil {
		cleanup()
		utils.BadRequest(c, hkErr.Error())
		return
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)), &ssh.ClientConfig{
		User: in.Username, Auth: auth, HostKeyCallback: hostKeyCB, Timeout: 15 * time.Second,
	})
	if err != nil {
		cleanup()
		utils.BadRequest(c, "SSH 连接失败: "+err.Error())
		return
	}
	defer client.Close()

	// 目标机 rem 二进制落位（引擎只拉起不分发）
	remPath, gerr := ensureTargetRem(client)
	if gerr != nil {
		cleanup()
		utils.Error(c, utils.ErrCodeInternalError, "准备 rem 失败: "+gerr.Error())
		return
	}

	// 通道密钥与 SOCKS 凭据都随机生成：rem 不写凭据时用公开的默认口令；通道密钥
	// 用 pier 的随机串（22 字符，rem 对 32 字符及以上的密钥会报 invalid key size）。
	spec, err := newEgressSpec(node.NodeID, host, relayPort, socksPort, remPath)
	if err != nil {
		cleanup()
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	logPath := tunnelLogPath(node.NodeID)
	eng, terr := startEgressTunnel(ctx, sshTargetRunner(client), spec, remBin, logPath)
	if terr != nil {
		// 目标机 rem 没拉起来时不留半截：引擎已停，日志与节点一并清掉
		_ = os.Remove(logPath)
		cleanup()
		utils.Error(c, utils.ErrCodeInternalError, "启动出口隧道失败: "+terr.Error())
		return
	}
	rec := eng.Record()
	spec.Link = rec.Link

	// 落库失败 / 平台正在停机：回滚——停本机客户端，顺手停掉目标机刚拉起的服务端
	// （请求里的 SSH 连接还开着），再删节点。
	rollback := func() {
		stopCtx, sc := context.WithTimeout(ctx, 20*time.Second)
		if err := eng.StopTarget(stopCtx); err != nil {
			log.Printf("[egress] 停止目标机 rem 服务端失败（目标机上可能残留一个空闲服务端）: %v", err)
		}
		sc()
		eng.Stop()
		_ = os.Remove(logPath)
		cleanup()
	}

	svc := service.NewNodeTunnelService()
	tun, derr := svc.Create(ctx, spec, rec.PID, service.TunnelStatus{Running: true})
	if derr == nil {
		var pn *repo.ProxyNode
		pn, derr = svc.CreateProxyNode(ctx, spec, tun.ID, name,
			"代理型节点 "+name+" 的隧道出口（目标机 "+host+"）")
		if derr == nil {
			derr = svc.BindProxyNode(ctx, tun.ID, pn.ID)
			tun.ProxyNodeID = pn.ID
		}
	}
	if derr != nil {
		rollback()
		utils.Error(c, utils.ErrCodeInternalError, "保存出口记录失败: "+derr.Error())
		return
	}

	entry := &egressEntry{
		tunnelID: tun.ID, proxyNodeID: tun.ProxyNodeID, nodeID: node.NodeID,
		localPort: socksPort, eng: eng, link: rec.Link,
	}
	if !registerEgressTunnel(entry) {
		rollback()
		utils.Error(c, utils.ErrCodeInternalError, "平台正在停机，出口未保留")
		return
	}
	_ = h.nodeService.UpdateNode(node.ID.Hex(), map[string]interface{}{
		"status": models.NodeStatusOnline, "last_heartbeat": time.Now(),
	})
	auditEgress(c, "node.deploy_proxy", name,
		fmt.Sprintf("代理型出口节点 %s -> socks5://%s:%d（目标机 %s:%d，出口 #%d）",
			name, egressLoopbackHost, socksPort, host, relayPort, tun.ProxyNodeID))

	data := gin.H{
		"node_id":     node.NodeID,
		"name":        name,
		"host":        host,
		"os":          "linux",
		"kind":        deployKindProxy,
		"install_dir": "",
		"output": fmt.Sprintf("EGRESS_STARTED（目标机 %s:%d -> 本机 socks5://%s:%d）\n"+
			"出口已加入代理池：#%d %s（socks5 · %s:%d，来源 隧道）\n"+
			"三域出口策略与任务出口可以直接选用它；隧道密钥与出口凭据已加密落库，界面只显示掩码。\n"+
			"端口扫描经 SOCKS 只能 connect 探测；目标机 rem 服务端重启后需重新接入。",
			host, relayPort, egressLoopbackHost, socksPort,
			tun.ProxyNodeID, name, egressLoopbackHost, socksPort),
		"tunnel": gin.H{
			"backend":        "rem",
			"mode":           "egress",
			"id":             tun.ID,
			"relay_host":     host,
			"relay_port":     relayPort,
			"socks_port":     socksPort,
			"socks_username": maskEgressUser(spec.SocksUser),
			"proxy_node": gin.H{
				"id": tun.ProxyNodeID, "type": "socks5", "host": egressLoopbackHost, "port": socksPort,
			},
		},
	}
	if firstTrust {
		data["host_fingerprint"] = fp
	}
	utils.SuccessWithMessage(c, "代理型节点已接入，出口已加入代理池", data)
}

// newEgressSpec 生成一条出口型隧道的规格：随机通道密钥与 SOCKS 凭据（用户名加
// 固定前缀 e，便于在目标机日志里辨认是出口型客户端）。
func newEgressSpec(nodeID, targetHost string, relayPort, socksPort int, remoteRem string) (*service.TunnelSpec, error) {
	key, err := tunnel.RandomPassword(16)
	if err != nil {
		return nil, fmt.Errorf("生成隧道密钥失败: %w", err)
	}
	user, err := tunnel.RandomPassword(8)
	if err != nil {
		return nil, fmt.Errorf("生成出口用户名失败: %w", err)
	}
	pass, err := tunnel.RandomPassword(16)
	if err != nil {
		return nil, fmt.Errorf("生成出口口令失败: %w", err)
	}
	return &service.TunnelSpec{
		NodeID: nodeID, Mode: service.TunnelModeEgress,
		TargetHost: targetHost, RelayPort: relayPort, LocalPort: socksPort,
		RemoteRem: remoteRem, Key: key, SocksUser: "e" + user, SocksPass: pass,
	}, nil
}

// pickEgressSocksPort 选本机 SOCKS5 出口端口：显式给了就核对它确实空闲；没给就从
// egressSocksPortBase 起找第一个空闲、且没被别的隧道记录占用的端口。
func pickEgressSocksPort(ctx context.Context, preferred int) (int, error) {
	if preferred > 0 {
		if preferred > 65535 {
			return 0, errors.New("本机 SOCKS 端口不合法")
		}
		if !loopbackPortFree(egressLoopbackHost, preferred) {
			return 0, fmt.Errorf("本机端口 %d 已被占用", preferred)
		}
		return preferred, nil
	}
	used := map[int]bool{}
	if r := repo.Default(); r != nil {
		rows, err := r.NodeTunnels().ListAll(ctx)
		if err != nil {
			return 0, fmt.Errorf("读取隧道记录失败: %w", err)
		}
		for _, t := range rows {
			used[t.LocalPort] = true
		}
	}
	for p := egressSocksPortBase; p < egressSocksPortBase+egressSocksPortSpan; p++ {
		if used[p] || !loopbackPortFree(egressLoopbackHost, p) {
			continue
		}
		return p, nil
	}
	return 0, fmt.Errorf("本机 %d–%d 段没有空闲端口可用作 SOCKS 出口", egressSocksPortBase, egressSocksPortBase+egressSocksPortSpan-1)
}

// loopbackPortFree 探测回环上某端口此刻能否监听（能监听即空闲）。
func loopbackPortFree(host string, port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func maskEgressUser(u string) string {
	if u == "" {
		return ""
	}
	r := []rune(u)
	return string(r[:1]) + "***"
}

func auditEgress(c *gin.Context, action, target, detail string) {
	if repo.Default() == nil {
		return
	}
	actor, _ := c.Get("username")
	name, _ := actor.(string)
	if strings.TrimSpace(name) == "" {
		name = "system"
	}
	if err := repo.Default().LogOperation(c.Request.Context(), repo.OperationLogInput{
		Username: name, Action: action, Module: "node", Target: target, Detail: detail,
	}); err != nil {
		log.Printf("[egress] 操作审计写入失败（%s）: %v", action, err)
	}
}

// ---------------------------------------------------------------- 接口：出口节点列表 / 探测 / 删除

// ListEgressTunnels 出口节点列表（掩码视图；运行状态取引擎的实时值）。
// GET /api/nodes/egress
func (h *NodeHandler) ListEgressTunnels(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	views, err := service.NewNodeTunnelService().ListActive(ctx)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	if views == nil {
		views = []*service.NodeTunnelView{}
	}
	for _, v := range views {
		if st := liveEgress(v.NodeID); st != nil {
			v.Status = *st
		}
	}
	utils.Success(c, gin.H{"list": views, "total": len(views)})
}

// liveEgress 取登记在内存里的引擎实时状态；没登记返回 nil。
func liveEgress(nodeID string) *service.TunnelStatus {
	egressTunnels.mu.Lock()
	e := egressTunnels.entries[nodeID]
	egressTunnels.mu.Unlock()
	if e == nil {
		return nil
	}
	st, _ := egressStatusOf(e.eng, e.restored)
	return &st
}

// ProbeEgressTunnel 立即探测一条出口并把结论落库（不等监督周期）。
// POST /api/nodes/egress/:id/probe
func (h *NodeHandler) ProbeEgressTunnel(c *gin.Context) {
	id, ok := egressIDParam(c)
	if !ok {
		return
	}
	egressTunnels.mu.Lock()
	var hit *egressEntry
	for _, e := range egressTunnels.entries {
		if e.tunnelID == id {
			hit = e
			break
		}
	}
	egressTunnels.mu.Unlock()
	if hit == nil {
		utils.NotFound(c, "这条出口此刻没有在跑的隧道（平台重启后未恢复，或已失效需重新接入）")
		return
	}
	superviseEgressEntry(c.Request.Context(), hit, log.Printf)
	st := liveEgress(hit.nodeID)
	if st == nil || st.Probe == nil {
		utils.Error(c, utils.ErrCodeInternalError, "隧道尚未产生探测结论，请稍后重试")
		return
	}
	utils.Success(c, gin.H{"id": id, "running": st.Running, "ok": st.Probe.OK,
		"detail": st.Probe.Detail, "at": st.Probe.At})
}

// DeleteEgressTunnel 删掉一条出口型隧道及其代理型节点：停隧道、删代理池行与
// 隧道记录、删扫描节点。
// DELETE /api/nodes/egress/:id
func (h *NodeHandler) DeleteEgressTunnel(c *gin.Context) {
	id, ok := egressIDParam(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	tun, _, err := service.NewNodeTunnelService().Load(ctx, id)
	if err != nil {
		if errors.Is(err, service.ErrNodeTunnelNotFound) {
			utils.NotFound(c, "出口不存在")
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	node, _ := h.nodeService.GetNodeByID(tun.NodeID)
	if node != nil && node.Type == models.NodeTypeProxy {
		if err := h.nodeService.DeleteNode(node.ID.Hex()); err != nil {
			utils.Error(c, utils.ErrCodeInternalError, err.Error())
			return
		}
	}
	stopEgressTunnel(tun.NodeID)
	if h.hub != nil {
		h.hub.CloseNode(tun.NodeID)
	}
	auditEgress(c, "node.egress.delete", tun.NodeID, "删除代理型出口节点及其隧道、代理池出口行")
	utils.SuccessWithMessage(c, "出口节点已删除，隧道已停止", nil)
}

func egressIDParam(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "无效的出口 id")
		return 0, false
	}
	return id, true
}

// egressForDispatch 是派单前对任务出口的最后一道判断：出口 URL 解析不到、不是
// socks5、或隧道出口此刻没有在跑的引擎，都不能派——派了流量就会从 worker 本地发出。
// 返回的 raw 含凭据，只放进派发指令。
func egressForDispatch(ctx context.Context, egressID int64) (raw string, err error) {
	raw, node, err := service.NewProxyPoolService().ExitInfo(ctx, egressID)
	if err != nil {
		return "", fmt.Errorf("%w：出口节点 #%d 已停用、已删除或凭据无法解密", service.ErrTaskEgressUnavailable, egressID)
	}
	if !scanegress.IsSOCKS5(raw) {
		return "", fmt.Errorf("%w：出口节点 #%d 不是 socks5", service.ErrTaskEgressUnavailable, egressID)
	}
	if node.Source == repo.ProxyNodeSourceTunnel && !egressTunnelLive(node.Port) {
		return "", fmt.Errorf("%w：隧道出口 #%d 此刻没有在跑", service.ErrTaskEgressUnavailable, egressID)
	}
	return raw, nil
}
