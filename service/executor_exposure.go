package service

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/exposure"
	"github.com/c1ayooo/4zreark/internal/recon/svcid"
	"github.com/c1ayooo/4zreark/internal/recon/udpprobe"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// T5：两类新任务。
//
//	service_identify（含前端历史值 service_detect）：
//	    对目标端口做真实协议握手（fingerprintx），替代端口号猜服务名。
//	exposure_scan：
//	    先识别协议，再对支持的服务做无凭据暴露面探测（Redis/ES/FTP 等）。
//
// 两者都是独立任务类型：不和流水线的 fingerprint 阶段混在一起，
// 因为它们不需要爬虫/目录扫描，也不产出漏洞，结果分别落 service / exposure。

// defaultProbePorts 是暴露面探测的默认端口集合：
// 覆盖常见匿名暴露服务，不做全端口扫描（成本不可控）。
var defaultProbePorts = []int{
	21, 22, 23, 25, 80, 110, 139, 143, 389, 443,
	445, 636, 873, 1433, 1521, 2181, 2375, 3306, 3389, 5432,
	5601, 5672, 5900, 6379, 6443, 7001, 8080, 8443, 8848, 9000,
	9092, 9200, 9300, 10250, 11211, 27017,
	// 管理面/调试端口：Grafana/Prometheus/pprof/Kong/APISIX/ActiveMQ 控制台/
	// Solr/Hadoop/XXL-Job(RabbitMQ 管理口 15672)。
	3000, 6060, 8001, 8070, 8161, 8983, 9090, 9180, 9870, 15672,
	// 开发协作/CI-CD/注册中心管理面：YApi(8000)/YARN(8088)/Eureka(8761)。
	8000, 8088, 8761,
}

// managementPortServices 端口先验：svcid 识别为通用 http/https/unknown 时，
// 按端口补充管理面探测目标。是否真的暴露由 exposure 的响应特征判定。
var managementPortServices = map[int][]string{
	3000: {"grafana"},
	6060: {"pprof"},
	8001: {"kong-admin"},
	8080: {"spring-boot-admin", "spring-actuator", "gitlab", "jenkins", "yapi", "eureka", "yarn-rest", "xxl-job"},
	9090: {"prometheus"},
	9180: {"apisix-admin"},
	80:   {"gitlab", "jenkins", "yapi", "eureka", "xxl-job", "nacos-service"},
	443:  {"gitlab", "jenkins", "yapi", "eureka", "xxl-job", "nacos-service"},
	8000: {"yapi"},
	8088: {"yarn-rest"},
	8443: {"gitlab", "jenkins", "yapi", "eureka"},
	8761: {"eureka"},
	8848: {"nacos-service"},
}

// parsePortSpec 解析任务里的 port_range：
// 空值/quick/top100 取默认暴露面端口；支持 "80,443,8000-8010"。
// 非法段落直接跳过，不因为一个笔误让整个任务失败。
func parsePortSpec(spec string) []int {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" || spec == "quick" || spec == "top100" || spec == "default" {
		out := make([]int, len(defaultProbePorts))
		copy(out, defaultProbePorts)
		return out
	}
	seen := map[int]bool{}
	out := make([]int, 0, 32)
	add := func(p int) {
		if p < 1 || p > 65535 || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || a > b {
				continue
			}
			for p := a; p <= b && len(out) < 4096; p++ {
				add(p)
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil {
			add(p)
		}
	}
	sort.Ints(out)
	return out
}

// udpPortsForTask 决定暴露面任务里的 UDP 探测端口：
//   - 任务显式给了端口（host:161）：只探测该端口，且必须是支持的 UDP 服务；
//   - 空/quick/top100/default 以及常见档位（top1000/2000/5000/full）：
//     使用内置 UDP 只读探测端口集合（TFTP/NTP/NBNS/SNMP/mDNS）；
//   - 自定义端口列表：只保留其中受支持的 UDP 端口。
func udpPortsForTask(spec string, portHint int) []int {
	if portHint > 0 {
		if _, ok := udpprobe.PortServices[portHint]; ok {
			return []int{portHint}
		}
		return nil
	}
	s := strings.ToLower(strings.TrimSpace(spec))
	switch s {
	case "", "quick", "top100", "default", "top1000", "top2000", "top5000", "full":
		out := make([]int, len(udpprobe.DefaultPorts))
		copy(out, udpprobe.DefaultPorts)
		return out
	}
	return udpprobe.ServicesForPorts(parsePortSpec(spec))
}

// splitTarget 把任务目标拆成 host + 可选端口。
// 支持 "https://example.com:8443/path"、"example.com:8080"、"10.0.0.1"。
func splitTarget(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			port := 0
			if p, err := strconv.Atoi(u.Port()); err == nil {
				port = p
			}
			return u.Hostname(), port
		}
	}
	// 去掉没有 scheme 时的路径部分
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			return host, p
		}
		return host, 0
	}
	return raw, 0
}

// exposureTargetsFromServices 只保留有暴露面探测实现的服务。
// 未知协议（unknown/http/ssh 等）不进入暴露面阶段。
func exposureTargetsFromServices(host string, svcs []svcid.Service) []exposure.Target {
	out := make([]exposure.Target, 0, len(svcs))
	seen := map[string]bool{}
	for _, s := range svcs {
		if s.Port <= 0 {
			continue
		}
		if exposure.Supported(s.Protocol) {
			key := fmt.Sprintf("%d|%s", s.Port, strings.ToLower(s.Protocol))
			if !seen[key] {
				seen[key] = true
				out = append(out, exposure.Target{Host: host, Port: s.Port, Service: s.Protocol})
			}
			continue
		}
		// 非协议级识别（http/https/unknown）时按端口先验补充管理面目标。
		proto := strings.ToLower(strings.TrimSpace(s.Protocol))
		if proto != "http" && proto != "https" && proto != "unknown" && proto != "" {
			continue
		}
		for _, svc := range managementPortServices[s.Port] {
			key := fmt.Sprintf("%d|%s", s.Port, svc)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, exposure.Target{Host: host, Port: s.Port, Service: svc})
		}
	}
	return out
}

func (e *TaskExecutor) probeOptions(task *models.Task) (time.Duration, int) {
	timeout := time.Duration(task.Config.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	concurrency := task.Config.Threads
	if concurrency <= 0 {
		concurrency = 32
	}
	return timeout, concurrency
}

// svcFinding 是一次服务识别结论的落库形态：除 scan_results 结果页外，
// 还要并进资产域的 site_endpoints（服务/产品/版本三列，repo.AssetDimensionsRepo）。
type svcFinding struct {
	Host     string
	Port     int
	Protocol string
	TLS      bool
	Version  string
}

// svcFindingsFromServices 从 svcid 识别结论提取可落库的条目。
func svcFindingsFromServices(host string, svcs []svcid.Service) []svcFinding {
	out := make([]svcFinding, 0, len(svcs))
	for _, s := range svcs {
		if s.Port <= 0 || s.Protocol == "" || strings.EqualFold(s.Protocol, "unknown") {
			continue
		}
		out = append(out, svcFinding{
			Host: host, Port: s.Port, Protocol: s.Protocol, TLS: s.TLS, Version: s.Version,
		})
	}
	return out
}

// saveEndpointServices 把服务识别结论并进 site_endpoints 的 service/product/version。
// 用独立超时 ctx：与资产刷盘同一理由，收尾阶段任务 ctx 可能已被取消，
// 不能让「结果页有了、资产维度没落」。站点不存在的结论静默跳过
// （服务识别不建站点，repo 层有说明）。
func (e *TaskExecutor) saveEndpointServices(task *models.Task, findings []svcFinding) {
	if task.ProjectID <= 0 || len(findings) == 0 {
		return
	}
	defRepo := repo.Default()
	if defRepo == nil {
		return
	}
	dims := defRepo.AssetDimensions()
	writeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ok, skipped := 0, 0
	for _, f := range findings {
		attached, err := dims.UpsertEndpointService(writeCtx, task.ProjectID, repo.EndpointServiceInput{
			Host: f.Host, Port: f.Port, Protocol: f.Protocol, TLS: f.TLS, Version: f.Version,
		})
		if err != nil {
			log.Printf("[TaskExecutor] 服务识别并入资产失败: task=%s host=%s port=%d err=%v",
				task.ID.Hex(), f.Host, f.Port, err)
			continue
		}
		if attached {
			ok++
		} else {
			skipped++
		}
	}
	if ok > 0 || skipped > 0 {
		log.Printf("[TaskExecutor] 服务识别并入资产: task=%s 端点 %d 条、无站点跳过 %d 条",
			task.ID.Hex(), ok, skipped)
	}
}

// runServiceIdentify 对每个目标做协议识别，返回可直接落库的结果。
func (e *TaskExecutor) runServiceIdentify(ctx context.Context, task *models.Task) ([]models.ScanResult, []svcFinding) {
	timeout, concurrency := e.probeOptions(task)
	basePorts := parsePortSpec(task.Config.PortRange)
	results := make([]models.ScanResult, 0)
	findings := make([]svcFinding, 0)
	total := len(task.Targets)

	for i, raw := range task.Targets {
		select {
		case <-ctx.Done():
			return results, findings
		default:
		}
		host, portHint := splitTarget(raw)
		if host == "" {
			continue
		}
		ports := basePorts
		if portHint > 0 {
			ports = []int{portHint}
		}

		scanCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		svcs := svcid.Scan(scanCtx, host, ports, svcid.Options{Timeout: timeout, Concurrency: concurrency})
		cancel()

		findings = append(findings, svcFindingsFromServices(host, svcs)...)
		for _, svc := range svcs {
			if svc.Protocol == "" || strings.EqualFold(svc.Protocol, "unknown") {
				continue
			}
			results = append(results, models.ScanResult{
				TaskID:      task.ID,
				WorkspaceID: task.WorkspaceID,
				Type:        models.ResultTypeService,
				Tags:        []string{svc.Protocol},
				Project:     task.Name,
				Source:      "主动扫描",
				Data: map[string]interface{}{
					"target":   raw,
					"host":     host,
					"port":     svc.Port,
					"protocol": svc.Protocol,
					"tls":      svc.TLS,
					"version":  svc.Version,
					"banner":   svc.Banner,
				},
				CreatedAt: time.Now(),
			})
		}
		if total > 0 {
			e.updateProgress(task, int(float64(i+1)/float64(total)*100))
		}
	}
	return results, findings
}

// runExposureScan 先识别服务，再做无凭据暴露面探测。
// 识别出的服务同样并入资产域（与 service_identify 同一落点）。
func (e *TaskExecutor) runExposureScan(ctx context.Context, task *models.Task) ([]models.ScanResult, []svcFinding) {
	timeout, concurrency := e.probeOptions(task)
	basePorts := parsePortSpec(task.Config.PortRange)
	results := make([]models.ScanResult, 0)
	svcFindings := make([]svcFinding, 0)
	total := len(task.Targets)

	for i, raw := range task.Targets {
		select {
		case <-ctx.Done():
			return results, svcFindings
		default:
		}
		host, portHint := splitTarget(raw)
		if host == "" {
			continue
		}
		ports := basePorts
		if portHint > 0 {
			ports = []int{portHint}
		}

		scanCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		svcs := svcid.Scan(scanCtx, host, ports, svcid.Options{Timeout: timeout, Concurrency: concurrency})
		targets := exposureTargetsFromServices(host, svcs)
		findings := exposure.Scan(scanCtx, targets, exposure.Options{Timeout: timeout, Concurrency: concurrency})
		udpFindings := udpprobe.Scan(scanCtx, host, udpPortsForTask(task.Config.PortRange, portHint), udpprobe.Options{Timeout: timeout, Concurrency: concurrency})
		cancel()

		svcFindings = append(svcFindings, svcFindingsFromServices(host, svcs)...)
		for _, u := range udpFindings {
			svcFindings = append(svcFindings, svcFinding{Host: host, Port: u.Port, Protocol: u.Service})
		}
		for _, f := range findings {
			results = append(results, models.ScanResult{
				TaskID:      task.ID,
				WorkspaceID: task.WorkspaceID,
				Type:        models.ResultTypeExposure,
				Tags:        []string{"exposure", f.Service},
				Project:     task.Name,
				Source:      "主动扫描",
				Data: map[string]interface{}{
					"target":  raw,
					"host":    f.Host,
					"port":    f.Port,
					"service": f.Service,
					"finding": f.Finding,
					"detail":  f.Detail,
				},
				CreatedAt: time.Now(),
			})
		}
		for _, u := range udpFindings {
			results = append(results, models.ScanResult{
				TaskID:      task.ID,
				WorkspaceID: task.WorkspaceID,
				Type:        models.ResultTypeExposure,
				Tags:        []string{"exposure", u.Service},
				Project:     task.Name,
				Source:      "主动扫描",
				Data: map[string]interface{}{
					"target":  raw,
					"host":    u.Host,
					"port":    u.Port,
					"service": u.Service,
					"finding": u.Finding,
					"detail":  u.Detail,
				},
				CreatedAt: time.Now(),
			})
		}
		if total > 0 {
			e.updateProgress(task, int(float64(i+1)/float64(total)*100))
		}
	}
	return results, svcFindings
}

func (e *TaskExecutor) executeServiceIdentify(parent context.Context, task *models.Task, jobID int64) {
	log.Printf("[TaskExecutor] Executing service identify for task: %s", task.ID.Hex())
	if len(task.Targets) == 0 {
		e.failTask(task, jobID, "没有目标")
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	e.registerRunningTask(task.ID.Hex(), cancel, nil)
	defer e.unregisterRunningTask(task.ID.Hex())

	results, findings := e.runServiceIdentify(ctx, task)
	e.saveResults(task, results)
	if ctx.Err() != nil {
		return
	}
	if err := e.flushResults(ctx, task.ID.Hex()); err != nil {
		e.failTask(task, jobID, "扫描结果上传失败: "+err.Error())
		return
	}
	// 服务识别的第二落点：结论并进资产域（site_endpoints 服务/产品/版本）。
	e.saveEndpointServices(task, findings)
	e.completeTask(task, jobID, len(results))
}

func (e *TaskExecutor) executeExposureScan(parent context.Context, task *models.Task, jobID int64) {
	log.Printf("[TaskExecutor] Executing exposure scan for task: %s", task.ID.Hex())
	if len(task.Targets) == 0 {
		e.failTask(task, jobID, "没有目标")
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	e.registerRunningTask(task.ID.Hex(), cancel, nil)
	defer e.unregisterRunningTask(task.ID.Hex())

	results, svcFindings := e.runExposureScan(ctx, task)
	e.saveResults(task, results)
	if ctx.Err() != nil {
		return
	}
	if err := e.flushResults(ctx, task.ID.Hex()); err != nil {
		e.failTask(task, jobID, "扫描结果上传失败: "+err.Error())
		return
	}
	// 与 service_identify 一致：识别出的服务并进资产域。
	e.saveEndpointServices(task, svcFindings)
	e.completeTask(task, jobID, len(results))
	if len(results) == 0 {
		log.Printf("[TaskExecutor] Exposure scan %s finished without findings on %v", task.ID.Hex(), task.Targets)
	}
}
