package pipeline

import (
	"context"
	"fmt"
	"log"
	neturl "net/url"
	"sync"

	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/scanner/webscan"
)

// HttpProbeModule 是信息收集 S2 的独立探活模块。
//
// 输入：子域结果 / 端口结果 / 上一阶段落库的 URL；
// 输出：AssetHttp（存活 URL + 标题/状态码/Server/技术栈），供爬虫/目录/敏感等下游消费。
// 后端优先 httpx（统一工具目录），缺失时回退纯 Go HttpxScanner。
type HttpProbeModule struct {
	BaseModule
	resultChan  chan interface{}
	concurrency int
	seed        string
	cliScanner  *webscan.HTTPXScanner
	goScanner   *webscan.HttpxScanner
	out         chan interface{}
}

// NewHttpProbeModule 创建探活模块。
func NewHttpProbeModule(ctx context.Context, nextModule ModuleRunner, concurrency int, seed string) *HttpProbeModule {
	if concurrency <= 0 {
		concurrency = 4
	}
	return &HttpProbeModule{
		BaseModule: BaseModule{
			name:       "HttpProbe",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		resultChan:  make(chan interface{}, 500),
		concurrency: concurrency,
		seed:        seed,
		cliScanner:  webscan.NewHTTPXScanner(),
		goScanner:   webscan.NewHttpxScanner(concurrency),
		out:         nextModule.GetInput(),
	}
}

// ModuleRun 运行模块：读目标 → 探活 → 输出 AssetHttp。
func (m *HttpProbeModule) ModuleRun() error {
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	var nextWg sync.WaitGroup
	if m.nextModule != nil {
		nextWg.Add(1)
		go func() {
			defer nextWg.Done()
			if err := m.nextModule.ModuleRun(); err != nil {
				m.reportNextFailure(err)
				log.Printf("[%s] Next module error: %v", m.name, err)
			}
		}()
	}

	sem := m.workSemaphore(m.concurrency)
	var wg sync.WaitGroup
	var fwdWg sync.WaitGroup
	fwdWg.Add(1)
	go func() {
		defer fwdWg.Done()
		for result := range m.resultChan {
			if m.nextModule == nil {
				continue
			}
			select {
			case <-m.ctx.Done():
				return
			case m.nextModule.GetInput() <- result:
			}
		}
	}()

	for {
		select {
		case <-m.ctx.Done():
			wg.Wait()
			close(m.resultChan)
			fwdWg.Wait()
			if m.nextModule != nil {
				m.nextModule.CloseInput()
			}
			nextWg.Wait()
			return nil
		case data, ok := <-m.input:
			if !ok {
				wg.Wait()
				close(m.resultChan)
				fwdWg.Wait()
				if m.nextModule != nil {
					m.nextModule.CloseInput()
				}
				nextWg.Wait()
				return nil
			}
			target := probeTarget(data)
			if target == "" {
				continue
			}
			wg.Add(1)
			if !sem.Acquire(m.ctx) {
				wg.Done()
				continue
			}
			go func(t string) {
				defer func() { sem.Release(); wg.Done() }()
				m.probe(t)
			}(target)
		}
	}
}

func (m *HttpProbeModule) probe(target string) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()

	host := probeHost(target)
	var asset *AssetHttp

	if m.cliScanner != nil && m.cliScanner.IsAvailable() {
		// 同站一致：httpx 进程按目标 host 派生 UA；每目标副本避免并发改共享配置。
		cli := *m.cliScanner
		release, threads, ok := m.acquireTool(cli.Threads)
		if !ok {
			return
		}
		defer release()
		cli.Threads = threads
		cli.RateLimit = m.currentRate(cli.RateLimit)
		cli.UserAgent = useragent.ForSite(m.seed, host).UserAgent
		results, err := cli.Probe(ctx, []string{target})
		if err != nil {
			// 不在这里放弃：工具目录里的 httpx 可能是同名异物（比如 Python 的
			// httpx CLI，用法报错退出），曾经直接 return 让 S2 恒为 0 产出。
			// CLI 失败一律回退纯 Go 探活。
			m.Logf("warn", "%s httpx 探活失败，回退纯 Go：%v", target, err)
		} else if len(results) > 0 {
			r := &results[0]
			// 准入判定（判定口径与 webscan.HttpxScanner.Probe 一致）：
			// 网关拒收（418/421）且空体 → 丢弃不入库；带正文放行。
			// 网关端口根路径 ≥400 → 按固定路径列表回退探测一次。
			if !r.Failed && r.StatusCode != 0 {
				if isGatewayReject(r) {
					return
				}
				if r.StatusCode >= 400 {
					m.cliGatewayFallback(ctx, target, r)
				}
				asset = &AssetHttp{
					Host:         firstNonEmpty(r.Host, host),
					IP:           r.IP,
					Port:         r.Port,
					URL:          firstNonEmpty(r.URL, target),
					Title:        r.Title,
					StatusCode:   r.StatusCode,
					Server:       r.WebServer,
					Technologies: r.Tech,
					BodyLength:   r.ContentLength,
				}
			}
		}
	}
	if asset == nil {
		// 纯 Go 探活器只接受裸主机名（内部自己拼 https/http 两种 scheme 尝试）；
		// 阶段目标来自 raw_records.value，多为完整 URL，原样传入会拼出
		// https://https://... 非法地址，S2 恒为 0 产出。先剥出 host:port。
		// 空体丢弃与网关回退在 HttpxScanner.Probe 内部完成（网关拒收空体
		// 返回 nil）。
		r := m.goScanner.Probe(ctx, probeHost(target))
		if r != nil && r.StatusCode != 0 {
			asset = &AssetHttp{
				Host:         firstNonEmpty(r.Host, host),
				IP:           r.IP,
				Port:         r.Port,
				URL:          firstNonEmpty(r.URL, target),
				Title:        r.Title,
				StatusCode:   r.StatusCode,
				Server:       r.WebServer,
				Technologies: r.Technologies,
				ContentType:  r.ContentType,
				BodyLength:   int64(r.ContentLength),
			}
		}
	}
	if asset == nil || asset.URL == "" {
		return
	}
	tagInfraOnly(asset)
	if m.dupChecker.IsURLDuplicate(asset.URL) {
		return
	}
	select {
	case <-m.ctx.Done():
	case m.resultChan <- *asset:
	}
}

// isGatewayReject 判定 httpx CLI 结果是否为「网关拒收（418/421）+ 空体」的
// 丢弃形态：CDN 边缘节点/网关对未绑定 Host 的请求常回这类空体错误，入库
// 只会产出无标题无内容的僵尸站点；带正文的 418/421 照常放行。
func isGatewayReject(r *webscan.HTTPXResult) bool {
	return (r.StatusCode == 418 || r.StatusCode == 421) && r.ContentLength <= 0
}

// pickGatewayFallback 从一批回退探测结果里挑首个可代表站点的响应
// （未失败且 <400 或 401/403 认证墙）；全部未命中返回 nil。
func pickGatewayFallback(results []webscan.HTTPXResult) *webscan.HTTPXResult {
	for i := range results {
		fb := &results[i]
		if fb.Failed || !webscan.FallbackAcceptStatus(fb.StatusCode) {
			continue
		}
		return fb
	}
	return nil
}

// cliGatewayFallback httpx CLI 分支的网关回退：网关特征端口根路径 ≥400 时，
// 按固定路径列表（6 条）对 CLI 批量探测一次，首个可代表站点的响应
// （<400 或 401/403 认证墙）替换资产里的页面字段；站点 URL 保持原样。
// 全部未命中时保留根路径原响应，不引入新的丢弃。
func (m *HttpProbeModule) cliGatewayFallback(ctx context.Context, target string, r *webscan.HTTPXResult) {
	origin, port := webscan.SplitGatewayTarget(target)
	if origin == "" || !webscan.IsGatewayPort(port) {
		return
	}
	fallbackTargets := make([]string, 0, len(webscan.GatewayFallbackPaths))
	for _, p := range webscan.GatewayFallbackPaths {
		fallbackTargets = append(fallbackTargets, origin+p)
	}
	results, err := m.cliScanner.Probe(ctx, fallbackTargets)
	if err != nil && len(results) == 0 {
		return
	}
	if fb := pickGatewayFallback(results); fb != nil {
		r.StatusCode = fb.StatusCode
		r.Title = fb.Title
		r.WebServer = fb.WebServer
		r.ContentLength = fb.ContentLength
	}
}

// probeTarget 从各类上游结果中提取可探活的目标。
func probeTarget(data interface{}) string {
	switch v := data.(type) {
	case AssetHttp:
		if v.URL != "" {
			return v.URL
		}
		if v.Host != "" {
			return hostPortURL(v.Host, v.Port, false)
		}
	case SubdomainResult:
		return hostPortURL(v.Host, "", false)
	case DomainResolve:
		return hostPortURL(v.Domain, "", false)
	case DomainSkip:
		return hostPortURL(v.Domain, "", false)
	case PortAlive:
		return hostPortURL(firstNonEmpty(v.Host, v.IP), v.Port, true)
	case string:
		return v
	}
	return ""
}

func probeHost(target string) string {
	if u, err := neturl.Parse(target); err == nil && u.Host != "" {
		return u.Host
	}
	return target
}

func hostPortURL(host, port string, knownPort bool) string {
	if host == "" {
		return ""
	}
	if u, err := neturl.Parse(host); err == nil && u.Scheme != "" {
		return host
	}
	_ = knownPort
	if port != "" {
		switch port {
		case "80":
			return "http://" + host
		case "443":
			return "https://" + host
		default:
			return fmt.Sprintf("http://%s:%s", host, port)
		}
	}
	return "http://" + host
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
