package pipeline

import (
	"context"
	"fmt"
	"log"
	"net"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	reconportscan "github.com/c1ayooo/4zreark/internal/recon/portscan"
	"github.com/c1ayooo/4zreark/scanner/core"
	"github.com/c1ayooo/4zreark/scanner/portscan"
	"github.com/c1ayooo/4zreark/scanner/scope"
)

// PortScanModule 端口扫描模块
// 接收预处理后的域名，执行端口扫描，输出存活端口
type PortScanModule struct {
	BaseModule
	gogoScanner *portscan.GoGoScanner
	// portBackend: "" / gogo（默认，服务识别与漏洞）| native（强制纯 Go）。
	// naabu 已移除，端口统一由 gogo 负责，缺失时纯 Go TCP 兜底。
	portBackend string
	resultChan  chan interface{}
	portRange   string
	scanMode    string
	// maxThreads 大端口集的线程封顶（0 = 不限制）。gogo 默认 1000 并发，
	// 扫描面一大就会触发目标侧封 IP；用户预期"可以慢"。
	maxThreads  int
	ratePerSec  int
	concurrency int
	// maxPortsPerHost 单站开放端口阈值；超过后做 TCP 二次复核。0 表示不复核。
	maxPortsPerHost int
	targetDelay     time.Duration
	// enableGogoPOC 控制是否把 gogo 内置 poc 命中写成漏洞结果。
	// 默认 false：信息收集任务不应通过端口模块旁路产出漏洞条目。
	enableGogoPOC bool
	// scope 任务授权边界（含全局禁扫黑名单）：CIDR 网段交给 gogo 前无法
	// 逐主机剔除，产出侧按 AllowsHost 逐主机拦截，禁扫网段内的主机不落库。
	scope *scope.Scope
}

// SetScope 设置任务授权边界；nil 表示不限制（仅测试场景）。
func (m *PortScanModule) SetScope(s *scope.Scope) { m.scope = s }

// SetGogoPOC 设置是否启用 gogo 内置 poc 命中转漏洞结果。
func (m *PortScanModule) SetGogoPOC(enabled bool) { m.enableGogoPOC = enabled }

// SetPortBackend 选择端口发现后端：gogo/空走 gogo，native 强制纯 Go TCP。
// naabu 已移除，无法识别的值按 gogo 处理。
func (m *PortScanModule) SetPortBackend(backend string) {
	m.portBackend = strings.ToLower(strings.TrimSpace(backend))
}

// SetMaxPortsPerHost 设置单站端口复核阈值。0 = 不复核。
func (m *PortScanModule) SetMaxPortsPerHost(n int) {
	if n > 0 {
		m.maxPortsPerHost = n
	}
}

// SetRate 设置端口扫描的速率、并发与单目标间隔。
// 默认值刻意保守：高频 SYN/connect 扫描最容易触发云厂商和目标的封禁策略。
func (m *PortScanModule) SetRate(ratePerSec, concurrency int, delay time.Duration) {
	if ratePerSec > 0 {
		m.ratePerSec = ratePerSec
	}
	if concurrency > 0 {
		m.concurrency = concurrency
		// 外挂 gogo 的 -t 线程数必须一起收紧：它不读上面的 RatePerSec，
		// 默认 1000 并发，不改的话纯 Go fallback 限了速也白限。
		// gogo 是进程级单例，线程数走锁更新，避免与并发任务的扫描竞争。
		if m.gogoScanner != nil {
			m.gogoScanner.SetThreads(concurrency)
			m.applyThreadCap()
		}
	}
	m.targetDelay = delay
}

// applyThreadCap 把 gogo 线程压回当前模式的封顶值（SetRate 抬高后在这里压回；
// gogo 是多任务共享单例，别的任务也可能抬高过线程）。
func (m *PortScanModule) applyThreadCap() {
	if m.maxThreads > 0 && m.gogoScanner != nil {
		m.gogoScanner.ClampThreads(m.maxThreads)
	}
}

// portThreadCap 各扫描模式的线程封顶：扫描面越大越容易被封 IP（可以慢）。
func portThreadCap(scanMode string) int {
	switch scanMode {
	case "top2000":
		return 200
	case "top5000":
		return 100
	case "full":
		return 80
	}
	return 0
}

// NewPortScanModule 创建端口扫描模块
func NewPortScanModule(ctx context.Context, nextModule ModuleRunner, portRange, scanMode string) *PortScanModule {
	if scanMode == "" {
		scanMode = "quick"
	}
	if portRange == "" {
		portRange = "1-1000"
	}

	m := &PortScanModule{
		BaseModule: BaseModule{
			name:       "PortScan",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		gogoScanner: portscan.NewGoGoScanner(),
		resultChan:  make(chan interface{}, 1000),
		portRange:   portRange,
		scanMode:    scanMode,
		maxThreads:  portThreadCap(scanMode),
	}
	m.applyThreadCap()
	return m
}

// ModuleRun 运行模块
func (m *PortScanModule) ModuleRun() error {
	var allWg sync.WaitGroup
	var resultWg sync.WaitGroup
	var nextModuleRun sync.WaitGroup
	// 同时在扫的主机数：聚合速率 = 并发数 × 单机令牌桶，必须收住；运行中可调。
	hostSem := m.workSemaphore(4)

	// GoGo 不可用时不再整体透传：改用纯 Go TCP connect 扫描（见 scanPorts）。
	if !m.gogoScanner.IsAvailable() {
		log.Printf("[%s] GoGo not available, fallback to pure-Go TCP connect scan", m.name)
	}

	// 报告模块开始
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	// 启动下一个模块
	if m.nextModule != nil {
		nextModuleRun.Add(1)
		go func() {
			defer nextModuleRun.Done()
			if err := m.nextModule.ModuleRun(); err != nil {
				m.reportNextFailure(err)
				log.Printf("[%s] Next module error: %v", m.name, err)
			}
		}()
	}

	// 结果处理协程 - 去重并发送到下一个模块
	resultWg.Add(1)
	go func() {
		defer resultWg.Done()
		for result := range m.resultChan {
			if portAlive, ok := result.(PortAlive); ok {
				// 去重检查
				if portAlive.Port != "" && m.dupChecker.IsPortDuplicate(portAlive.Host, portAlive.Port) {
					continue
				}
				// 报告输出
				m.ReportOutput(1)
			}

			// 发送到下一个模块
			if m.nextModule != nil {
				select {
				case <-m.ctx.Done():
					return
				case m.nextModule.GetInput() <- result:
				}
			}
		}
		// 关闭下一个模块的输入
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	// 处理输入
	var processedCount int
	for {
		select {
		case <-m.ctx.Done():
			allWg.Wait()
			close(m.resultChan)
			resultWg.Wait()
			nextModuleRun.Wait()
			return nil

		case data, ok := <-m.input:
			if !ok {
				// 输入通道关闭
				allWg.Wait()
				close(m.resultChan)
				resultWg.Wait()
				log.Printf("[%s] Input closed, waiting for next module", m.name)
				nextModuleRun.Wait()
				return nil
			}

			processedCount++
			// 报告进度
			m.ReportProgress(1, 0)

			// 处理不同类型的输入
			var domainSkip DomainSkip
			switch v := data.(type) {
			case DomainSkip:
				domainSkip = v
			case string:
				// 支持直接传入域名字符串
				domainSkip = DomainSkip{
					Domain: v,
					Skip:   false,
				}
			case DomainResolve:
				// 支持 DomainResolve 类型
				domainSkip = DomainSkip{
					Domain: v.Domain,
					IP:     v.IP,
					Skip:   false,
				}
			default:
				// 非预期类型，直接传递
				m.resultChan <- data
				continue
			}

			// 无论是否扫描，标记该域名已处理
			// 不再发送空端口记录，避免混淆

			// 如果需要跳过（如CDN），不进行端口扫描
			if domainSkip.Skip {
				log.Printf("[%s] Skipping %s (CDN: %s)", m.name, domainSkip.Domain, domainSkip.CDN)
				continue
			}

			allWg.Add(1)
			go func(ds DomainSkip) {
				defer allWg.Done()
				// 信号量限制同时扫描的主机数：无界 goroutine 下每主机各自持
				// 令牌桶，聚合速率 = N × 单机速率，会乘法放大打挂同网段目标。
				if !hostSem.Acquire(m.ctx) {
					return
				}
				defer hostSem.Release()
				if delay := m.currentDelay(m.targetDelay); delay > 0 {
					select {
					case <-m.ctx.Done():
						return
					case <-time.After(delay):
					}
				}
				m.scanPorts(ds)
			}(domainSkip)
		}
	}
}

// gogoTimeoutSec 按扫描档位给 gogo 的 -d（socket/HTTP 超时，秒）。
//
// 端口扫描段是整条流水线的节拍器：hostSem 台主机并发 × 单主机耗时。单主机耗时下限就是 -d——
// gogo 对每个开放端口先 conn.Read(超时) 等 banner，HTTP 服务不会主动发数据，这一读必等满
// （开发库任务实测：-d 10 时单主机 p50=12s、p90=16s，4 台并发 ≈ 0.33 主机/s，指纹阶段
// 到达率 0.6/s，被上游饿着）。常用端口档位降到 5 秒：纯 Go 兜底扫描的 connect 超时本来就是
// 2 秒、gogo 上游默认也是 2 秒，5 秒仍留了一倍余量；-d 不是节流，速率护栏仍是 -t 线程数
// 与 hostSem，降档不放大对目标的请求速率。全端口 / 自定义沿用扫描器默认 10 秒：扫描面大、
// 用户预期可以慢，先不动。
func gogoTimeoutSec(scanMode string) int {
	switch scanMode {
	case "full", "custom":
		return 10
	default: // quick / top1000 / top2000 / top5000（空档位在构造时已回落 quick）
		return 5
	}
}

// gogoScanSpec 返回当前档位给 gogo 的端口表达式与 -d 超时（秒）。
// 端口表达式与 scanner/portscan 的 QuickScan / Top1000Scan / FullScan 是同一套预设。
func (m *PortScanModule) gogoScanSpec() (ports string, timeoutSec int) {
	timeoutSec = gogoTimeoutSec(m.scanMode)
	switch m.scanMode {
	case "full":
		return portscan.PortsFull, timeoutSec
	case "top1000":
		return portscan.PortsTop1000, timeoutSec
	case "top2000", "top5000":
		// nmap 频率序真 Top-N 列表（config/dicts/ports/，go:embed 内置）
		if ports := topNPorts(m.scanMode); ports != "" {
			return ports, timeoutSec
		}
		log.Printf("[%s] 端口表 %s 缺失，回退 top1000", m.name, m.scanMode)
		return portscan.PortsTop1000, timeoutSec
	case "custom":
		return m.portRange, timeoutSec
	default: // quick
		return portscan.PortsTop100, timeoutSec
	}
}

// scanPorts 执行端口扫描
func (m *PortScanModule) scanPorts(ds DomainSkip) {
	ports, timeoutSec := m.gogoScanSpec()
	// timeout 进日志：下次量吞吐时能直接对上「单主机耗时 ≈ -d + 开销」。
	log.Printf("[%s] Starting port scan for %s (mode: %s ports: %s timeout: %ds) [debug: CIDR=%v IP=%v Skip=%v]",
		m.name, ds.Domain, m.scanMode, ports, timeoutSec, ds.CIDR, ds.IP, ds.Skip)

	ctx, cancel := context.WithTimeout(m.ctx, 10*time.Minute)
	defer cancel()

	// gogo 不做 DNS：无子域阶段的流水线入口是裸域名，这里补一次解析，
	// 否则端口结果的 IP 恒为空，端口页签按 ip 聚合会把多主机并成一行。
	ips := ds.IP
	if len(ips) == 0 && ds.Domain != "" && !strings.Contains(ds.Domain, "://") {
		ips = resolveHostIPs(ctx, ds.Domain)
	}

	// URL 形态目标自带端口语义：gogo 不认 URL（会当主机名扫出假端口），
	// 直接按 scheme/port 合成端口结果，旁路 gogo。
	if u, err := neturl.Parse(ds.Domain); err == nil && u.Host != "" && strings.Contains(ds.Domain, "://") {
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		host := u.Hostname()
		if len(ips) == 0 {
			ips = resolveHostIPs(ctx, host)
		}
		ip := ""
		if len(ips) > 0 {
			ip = ips[0]
		}
		m.Logf("info", "%s 端口来自 URL（%s），跳过扫描", host, port)
		log.Printf("[%s] URL target %s: emitting port %s without scan", m.name, host, port)
		select {
		case <-m.ctx.Done():
			return
		case m.resultChan <- PortAlive{Host: host, IP: ip, Port: port, Service: u.Scheme}:
		}
		return
	}

	// 主机名解析不出 IP 就不必进 gogo 了：gogo 对无法解析的目标直接
	// 「all targets format error」退出，只会留下解析噪音与伪 80% 警告。
	// CIDR/裸 IP 目标不走此过滤（它们不需要解析）。
	if len(ips) == 0 && !ds.CIDR && net.ParseIP(ds.Domain) == nil {
		m.Logf("warn", "%s DNS 解析失败，跳过端口扫描", ds.Domain)
		log.Printf("[%s] Skip port scan for %s: no DNS record", m.name, ds.Domain)
		return
	}

	// 端口统一走 gogo；gogo 不可用时纯 Go TCP 兜底，不再维护 naabu 分支。
	if !m.gogoScanner.IsAvailable() {
		m.Logf("warn", "%s gogo 不可用，端口扫描回退纯 Go TCP", ds.Domain)
		m.scanPortsFallback(ctx, ds)
		return
	}

	// CIDR 网段目标放宽 gogo 并发：网段内大部分 IP 不在线，每个探测都要
	// 等满 socket 超时，低并发会把 /24 拖到几十分钟（实测 -t5 卡 39 分钟）。
	// 显式 tool_threads 是上限，因此 CIDR 也不超过 50；大端口集另有 applyThreadCap。
	fallbackThreads := m.concurrency
	if ds.CIDR && fallbackThreads < 50 {
		fallbackThreads = 50
	}
	release, toolThreads, ok := m.acquireTool(fallbackThreads)
	if !ok {
		return
	}
	defer release()
	if ds.CIDR && toolThreads > 50 {
		toolThreads = 50
	}
	m.gogoScanner.SetThreads(toolThreads)
	m.applyThreadCap()

	// 端口表达式与 gogo 的 -d 超时按档位给（见 gogoScanSpec / gogoTimeoutSec），函数开头已取。
	scanResult, err := m.gogoScanner.ScanPortsTimeout(ctx, ds.Domain, ports, timeoutSec)

	if err != nil {
		m.Logf("error", "%s 端口扫描失败：%v", ds.Domain, err)
		log.Printf("[%s] GoGo error for %s: %v", m.name, ds.Domain, err)
		return
	}

	if scanResult == nil {
		return
	}
	openPorts := make([]string, 0, len(scanResult.Ports))
	for _, p := range scanResult.Ports {
		if p.State == "open" {
			openPorts = append(openPorts, strconv.Itoa(p.Port))
		}
	}
	m.Logf("info", "%s 端口扫描完成：发现 %d 个开放端口", ds.Domain, len(openPorts))

	// 发送扫描结果
	for _, port := range scanResult.Ports {
		if port.State != "open" {
			continue
		}

		ip := ""
		if len(ips) > 0 {
			ip = ips[0]
		}
		host := ds.Domain
		// CIDR 网段：gogo 产出的是每台在线主机的真实 IP——host/ip 都用
		// 真实 IP（每台主机独立产出），否则指纹拿到 CIDR 串拼不出可探测
		// URL，网段内的真实主机全部丢失。
		if ds.CIDR && port.IP != "" {
			host = port.IP
			ip = port.IP
		}

		// 扫描期逐主机拦截：CIDR 交给 gogo 前无法剔除子网段，产出侧按
		// AllowsHost（含全局禁扫黑名单）过滤，禁扫/越界主机不进流水线。
		// 部分重叠的 CIDR 已在任务创建时拒绝，这里是纵深兜底。
		if m.scope != nil && !m.scope.AllowsHost(host) {
			log.Printf("[%s] 主机 %s 越出授权边界（或命中禁扫名单），丢弃端口结果", m.name, host)
			continue
		}

		result := PortAlive{
			Host:    host,
			IP:      ip,
			Port:    intToString(port.Port),
			Service: port.Service,
		}

		log.Printf("[%s] Found open port: %s:%d (%s)", m.name, host, port.Port, port.Service)

		select {
		case <-m.ctx.Done():
			return
		case m.resultChan <- result:
		}
	}

	// gogo 内置 poc 命中：走统一漏洞结果通道（Source=gogo），severity 按
	// fingers 口径映射。默认不落漏洞清单——信息收集任务不应通过端口模块
	// 旁路产出漏洞条目；只有显式勾选 gogo_poc 的任务才启用。
	if m.enableGogoPOC {
		for _, v := range scanResult.Vulns {
			target := v.Target
			if target == "" {
				target = net.JoinHostPort(ds.Domain, "0")
			}
			select {
			case <-m.ctx.Done():
				return
			case m.resultChan <- VulnResult{
				Target:    target,
				Name:      v.Name,
				Severity:  gogoSeverity(v.SeverityLevel),
				Source:    "gogo",
				MatchedAt: target,
				Timestamp: time.Now(),
			}:
			}
		}
	}

	log.Printf("[%s] Port scan completed for %s, found %d ports", m.name, ds.Domain, len(scanResult.Ports))
}

// gogoSeverity 把 gogo/fingers 的数字严重度映射为平台口径。
func gogoSeverity(level int) string {
	switch level {
	case 1:
		return "info"
	case 2:
		return "medium"
	case 3:
		return "high"
	case 4:
		return "critical"
	default:
		return "info"
	}
}

// intToString 整数转字符串
func intToString(n int) string {
	return fmt.Sprintf("%d", n)
}

// verifyTCPPorts 用纯 Go TCP connect 复核端口，只保留真正可连接的。
// 并发 16、单端口超时由调用方指定，避免复核本身放大流量。
func verifyTCPPorts(host string, ports []core.PortResult, timeout time.Duration) []core.PortResult {
	if len(ports) == 0 || strings.TrimSpace(host) == "" {
		return nil
	}
	const workers = 16
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	kept := make([]core.PortResult, 0, len(ports))
	for _, p := range ports {
		p := p
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			addr := net.JoinHostPort(host, strconv.Itoa(p.Port))
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			kept = append(kept, p)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return kept
}

var commonPortSet = map[int]bool{
	21: true, 22: true, 25: true, 53: true, 80: true, 110: true, 139: true,
	143: true, 443: true, 445: true, 3306: true, 3389: true, 5432: true,
	6379: true, 8000: true, 8080: true, 8443: true, 8888: true, 9000: true,
	9200: true, 11211: true,
}

// filterCommonPorts 优先保留常见端口；若一个常见端口都没有，保留前 max 个，
// 避免把目标真实的非标准端口全部丢掉。
func filterCommonPorts(ports []core.PortResult, max int) []core.PortResult {
	kept := make([]core.PortResult, 0, len(ports))
	for _, p := range ports {
		if commonPortSet[p.Port] {
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 && max > 0 && len(ports) > max {
		kept = ports[:max]
	}
	return kept
}

// scanPortsFallback 在 gogo 不可用时用纯 Go TCP connect 扫描。
// 端口集按 scanMode 选：quick → Top100，top1000/2000/5000 → 内嵌字典，
// custom → 解析 portRange，full → 1-65535。
func (m *PortScanModule) scanPortsFallback(ctx context.Context, ds DomainSkip) {
	ips := ds.IP
	if len(ips) == 0 && ds.Domain != "" {
		resolved, err := net.LookupHost(ds.Domain)
		if err != nil || len(resolved) == 0 {
			log.Printf("[%s] Fallback resolve failed for %s: %v", m.name, ds.Domain, err)
			return
		}
		ips = resolved
	}
	if len(ips) == 0 {
		m.Logf("warn", "%s 端口扫描无可用 IP，已跳过", ds.Domain)
		return
	}

	ports := m.fallbackPorts()
	if len(ports) == 0 {
		m.Logf("warn", "%s 端口扫描无端口集，已跳过", ds.Domain)
		return
	}

	concurrency := m.currentToolThreads(m.concurrency)
	if concurrency <= 0 {
		concurrency = 8
	}
	ratePerSec := m.currentRate(m.ratePerSec)
	if ratePerSec <= 0 {
		ratePerSec = 20
	}
	results := reconportscan.Scan(ctx, ips, reconportscan.Options{
		Ports:       ports,
		Concurrency: concurrency,
		Timeout:     2 * time.Second,
		RatePerSec:  ratePerSec,
	})
	log.Printf("[%s] Fallback scan completed for %s: %d open ports", m.name, ds.Domain, len(results))

	for _, r := range results {
		service := r.Service
		if service == "" {
			service = reconportscan.GuessService(r.Port)
		}
		log.Printf("[%s] Found open port: %s:%d (%s)", m.name, ds.Domain, r.Port, service)
		select {
		case <-m.ctx.Done():
			return
		case m.resultChan <- PortAlive{
			Host:    ds.Domain,
			IP:      r.IP,
			Port:    intToString(r.Port),
			Service: service,
		}:
		}
	}
}

func (m *PortScanModule) fallbackPorts() []int {
	switch m.scanMode {
	case "full":
		ports := make([]int, 0, 65535)
		for p := 1; p <= 65535; p++ {
			ports = append(ports, p)
		}
		return ports
	case "custom":
		return reconportscan.ResolvePorts("", m.portRange)
	case "top1000", "top2000", "top5000":
		if ports := reconportscan.ResolvePorts("", topNPorts(m.scanMode)); len(ports) > 0 {
			return ports
		}
		return reconportscan.Top100
	default: // quick
		return reconportscan.Top100
	}
}
