// weakcred_module.go 弱口令验证模块（硬规则 4：危险能力默认关闭）。
//
// 链位置：端口扫描下游（与 Vhost 同层，吃 PortAlive）。只有 scan_types
// 显式勾选 weak_pwd / bruteforce 的任务才装配（pipeline.ModuleSetFromScanTypes）；
// 「信息收集」预设与 DefaultPipelineConfig 均不启用——弱口令是主动认证行为，
// 不允许随信息收集任务默认产生。
//
// 覆盖面与预算刻意保守：
//   - 只碰 service ∈ {ssh, mysql, redis} 的端口（含 -tls 后缀形态）；
//     FTP 扫描保留在手动 weakpwd 通道，不进流水线。
//   - 单任务目标封顶 weakCredMaxTargets，模块内并发 weakCredConns——
//     爆破规模不能随任务目标数放大。
//   - 凭据 = 任务物化词表（task.Config.UserWordlist/PassWordlist，master
//     派单前从字典库展开）优先，空则回落 WeakPasswordScanner 的全局默认
//     小字典；每目标尝试次数在 scanner 层封顶，命中即停。
//   - 只对任务授权边界内的主机探测（scope 守卫，硬规则 1）。
//
// 产出：命中走统一漏洞结果通道（VulnResult，Source=weakcred），severity 按
// 平台口径（§4.6）；口令在漏洞明细里只出掩码（硬规则 6）。网络层失败不产
// 出任何结果——连接失败与认证失败区分，网络失败不是弱口令证据。

package pipeline

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/scanner/scope"
	"github.com/c1ayooo/4zreark/scanner/vulnscan"
)

const (
	// weakCredMaxTargets 单任务弱口令探测目标上限。
	weakCredMaxTargets = 50
	// weakCredConns 模块内并发连接数。
	weakCredConns = 2
)

// weakCredTarget 一个待爆破的 host:port + 服务名。
type weakCredTarget struct {
	host    string // 展示与连接用（优先域名，无则 IP）
	port    int
	service string
}

// WeakCredModule 弱口令验证模块
type WeakCredModule struct {
	BaseModule
	resultChan chan interface{}
	scanner    *vulnscan.WeakPasswordScanner
	// scope 是任务授权边界（含全局黑名单）；越界主机直接不探测。
	scope *scope.Scope

	mu      sync.Mutex
	targets map[string]weakCredTarget
	probed  int
}

// NewWeakCredModule 创建弱口令验证模块。
func NewWeakCredModule(ctx context.Context, nextModule ModuleRunner, concurrency int) *WeakCredModule {
	if concurrency <= 0 {
		concurrency = 2
	}
	scanner := vulnscan.NewWeakPasswordScanner(concurrency)
	// 每次尝试的超时给到连接类协议的合理值（ShortHTTPTimeout 5s 偏紧，
	// SSH/MySQL 握手在跨地域链路上会抖）。单次尝试上限同时封顶总时长。
	scanner.Timeout = 8 * time.Second
	return &WeakCredModule{
		BaseModule: BaseModule{
			name:       "WeakCred",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		resultChan: make(chan interface{}, 200),
		scanner:    scanner,
		targets:    map[string]weakCredTarget{},
	}
}

// SetScope 设置任务授权边界（硬规则 1：项目种子就是授权边界）。
func (m *WeakCredModule) SetScope(s *scope.Scope) { m.scope = s }

// SetCredDicts 设置任务物化的凭据词表（为空时保持全局默认小字典）。
func (m *WeakCredModule) SetCredDicts(users, passwords []string) {
	if len(users) > 0 {
		m.scanner.Usernames = users
	}
	if len(passwords) > 0 {
		m.scanner.Passwords = passwords
	}
}

// weakCredService 把 PortAlive 的 service 字串映射为可爆破服务。
// 返回 "" 表示本模块不碰该端口。
func weakCredService(service string) string {
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSpace(service), "-tls")) {
	case "ssh":
		return "ssh"
	case "mysql":
		return "mysql"
	case "redis":
		return "redis"
	}
	return ""
}

// weakCredSeverity 弱口令命中的严重度（§4.6 口径）：root/admin 等管理账号
// 与 Redis 未授权访问按高危；其余账号中危。
func weakCredSeverity(service, username string) string {
	switch service {
	case "redis":
		return "high" // Redis 无用户概念，命中即未授权/弱口令，可直接读写数据
	case "ssh", "mysql":
		switch strings.ToLower(username) {
		case "root", "admin", "administrator", "sa":
			return "high"
		}
		return "medium"
	}
	return "medium"
}

// weakCredVulnID 漏洞编号（ScanResult.vuln_id 口径）。
func weakCredVulnID(service string) string {
	return "weakcred-" + service
}

// maskCredPassword 口令掩码（硬规则 6：明细不含明文口令）。
// 长度 ≤12 的口令整体打码：固定露出首尾各 4 位对 9–12 位口令只剩 1–4 位
// 未知，掩码强度形同虚设；只有更长（≥13 位，剩余未知 ≥5 位）才保留首尾。
func maskCredPassword(p string) string {
	if p == "" {
		return "(no password)"
	}
	if len(p) <= 12 {
		return "****"
	}
	return p[:4] + "****" + p[len(p)-4:]
}

// ModuleRun 先透传流量保持链路，输入关闭后做弱口令验证收尾。
func (m *WeakCredModule) ModuleRun() error {
	var nextModuleRun sync.WaitGroup
	resultWgDone := make(chan struct{})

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

	go func() {
		defer close(resultWgDone)
		for data := range m.resultChan {
			if m.nextModule != nil {
				select {
				case <-m.ctx.Done():
					return
				case m.nextModule.GetInput() <- data:
				}
			}
		}
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()
	for {
		select {
		case <-m.ctx.Done():
			close(m.resultChan)
			<-resultWgDone
			nextModuleRun.Wait()
			return nil

		case data, ok := <-m.input:
			if !ok {
				// 输入关闭：先跑验证收尾，再收尾链路。
				m.probeAll()
				close(m.resultChan)
				<-resultWgDone
				nextModuleRun.Wait()
				return nil
			}
			m.ReportProgress(1, 0)
			m.observe(data)
			// 透传原始数据。
			select {
			case <-m.ctx.Done():
			case m.resultChan <- data:
			}
		}
	}
}

// observe 从流里收集弱口令探测目标。
func (m *WeakCredModule) observe(data interface{}) {
	portAlive, ok := data.(PortAlive)
	if !ok {
		return
	}
	service := weakCredService(portAlive.Service)
	if service == "" {
		return
	}
	if m.scope != nil && !m.scope.AllowsHost(portAlive.Host) {
		return
	}
	port, err := strconv.Atoi(portAlive.Port)
	if err != nil || port <= 0 || port > 65535 {
		return
	}
	host := strings.TrimSpace(portAlive.Host)
	if host == "" {
		host = strings.TrimSpace(portAlive.IP)
	}
	if host == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.probed >= weakCredMaxTargets {
		return
	}
	key := host + "|" + strconv.Itoa(port)
	if _, dup := m.targets[key]; dup {
		return
	}
	m.targets[key] = weakCredTarget{host: host, port: port, service: service}
	m.probed++
}

// probeAll 输入关闭后对收集的目标逐个验证（小并发）。
func (m *WeakCredModule) probeAll() {
	m.mu.Lock()
	targets := make([]weakCredTarget, 0, len(m.targets))
	for _, t := range m.targets {
		targets = append(targets, t)
	}
	m.mu.Unlock()

	if len(targets) == 0 {
		return
	}
	m.Logf("info", "弱口令验证开始：%d 个目标（SSH/MySQL/Redis，凭据 %d 用户 × %d 口令，命中即停）",
		len(targets), len(m.scanner.Usernames), len(m.scanner.Passwords))

	sem := make(chan struct{}, weakCredConns)
	var wg sync.WaitGroup
	for _, t := range targets {
		if m.ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(t weakCredTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			m.probeOne(t)
		}(t)
	}
	wg.Wait()
}

// probeOne 单目标验证并把命中写成漏洞结果。网络层失败（Reachable=false）
// 不产出任何条目——网络失败不是弱口令证据。
func (m *WeakCredModule) probeOne(t weakCredTarget) {
	var result *vulnscan.BruteForceResult
	switch t.service {
	case "ssh":
		result = m.scanner.BruteForceSSH(m.ctx, t.host, t.port)
	case "mysql":
		result = m.scanner.BruteForceMySQL(m.ctx, t.host, t.port)
	case "redis":
		result = m.scanner.BruteForceRedis(m.ctx, t.host, t.port)
	default:
		return
	}
	if result == nil {
		return
	}
	if !result.Success {
		if result.Reachable {
			m.Logf("info", "%s %s 未命中弱口令（尝试 %d 组，目标可达）", t.service, t.host, result.Attempts)
		} else if result.Attempts > 0 {
			m.Logf("warn", "%s %s 网络层失败（尝试 %d 次），不构成弱口令证据", t.service, t.host, result.Attempts)
		}
		return
	}

	addr := net.JoinHostPort(t.host, strconv.Itoa(t.port))
	severity := weakCredSeverity(t.service, result.Username)
	vr := VulnResult{
		Target: addr,
		VulnID: weakCredVulnID(t.service),
		Name:   weakCredName(t.service),
		// severity 口径：root/admin 或 Redis 未授权 = 高危，其余 = 中危。
		Severity: severity,
		Type:     "weak_credential",
		Description: fmt.Sprintf("%s 服务存在弱口令（账号 %s），口令掩码 %s。命中方式：%s。",
			strings.ToUpper(t.service), result.Username, maskCredPassword(result.Password), result.Detail),
		Evidence:  fmt.Sprintf("%s 认证通过（尝试 %d 组，耗时 %s）", addr, result.Attempts, result.Duration),
		MatchedAt: addr,
		// 口令明文不出现在任何字段（硬规则 6）；凭据排查建议落 Remediation。
		Remediation: "立即修改该账号口令为强口令并检查登录审计；Redis 命中请设置 requirepass 并开启 protected-mode。",
		Source:      "weakcred",
		Timestamp:   time.Now(),
	}
	if result.Reachable == false {
		// 双保险：没有协议层应答的「命中」不可能成立，防御性拦截。
		return
	}
	log.Printf("[%s] 弱口令命中: %s %s (user=%s)", m.name, t.service, addr, result.Username)
	m.Logf("warn", "%s 弱口令命中：%s（账号 %s）", strings.ToUpper(t.service), addr, result.Username)
	select {
	case <-m.ctx.Done():
		return
	case m.resultChan <- vr:
	}
}

// weakCredName 漏洞展示名。
func weakCredName(service string) string {
	switch service {
	case "ssh":
		return "SSH 服务弱口令"
	case "mysql":
		return "MySQL 服务弱口令"
	case "redis":
		return "Redis 未授权访问/弱口令"
	}
	return "服务弱口令"
}
