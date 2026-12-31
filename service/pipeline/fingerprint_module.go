package pipeline

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/infrafp"
	"github.com/c1ayooo/4zreark/internal/recon/devfinger"
	"github.com/c1ayooo/4zreark/scanner/fingerprint"
	"github.com/c1ayooo/4zreark/scanner/scope"
)

// FingerprintModule 指纹识别模块
// 接收端口存活结果，执行HTTP指纹识别，输出资产信息
type FingerprintModule struct {
	BaseModule
	fingerprintScanner *fingerprint.FingerprintScanner
	resultChan         chan interface{}
	concurrency        int
	scope              *scope.Scope
	targetDelay        time.Duration
	// sanFeed 证书 SAN 回灌出口（§3.3）：指纹阶段每拿到一份证书，把清洗后
	// 的 SAN 交给子域模块做授权过滤与一轮解析（CollectCertSANs），产物由本
	// 模块经自己的结果通道下发——scanFingerprint 挂在本模块 allWg 下，通道
	// 必活（子域模块的通道在枚举收尾即关闭，从那边发会撞 send-on-closed）。
	// 流水线装配接线；nil = 不回灌。
	sanFeed func([]string) []SubdomainResult
}

// SetCertSANFeed 接线证书 SAN 回灌出口（传子域模块的 CollectCertSANs）。
func (m *FingerprintModule) SetCertSANFeed(fn func([]string) []SubdomainResult) { m.sanFeed = fn }

// SetScope 设置任务授权边界。
func (m *FingerprintModule) SetScope(s *scope.Scope) { m.scope = s }

// SetTargetDelay 设置单目标之间的间隔，用于控制请求节奏、避免被封 IP。
func (m *FingerprintModule) SetTargetDelay(d time.Duration) { m.targetDelay = d }

// NewFingerprintModule 创建指纹识别模块
func NewFingerprintModule(ctx context.Context, nextModule ModuleRunner, concurrency int) *FingerprintModule {
	if concurrency <= 0 {
		concurrency = 20
	}

	m := &FingerprintModule{
		BaseModule: BaseModule{
			name:       "Fingerprint",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		fingerprintScanner: fingerprint.NewFingerprintScanner(concurrency),
		resultChan:         make(chan interface{}, 500),
		concurrency:        concurrency,
	}
	return m
}

// ModuleRun 运行模块
func (m *FingerprintModule) ModuleRun() error {
	var allWg sync.WaitGroup
	var resultWg sync.WaitGroup
	var nextModuleRun sync.WaitGroup

	// 报告模块开始
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	// 并发控制：运行中可调；无运行旋钮时退回任务初始并发。
	sem := m.workSemaphore(m.concurrency)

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

	// 结果处理协程
	resultWg.Add(1)
	go func() {
		defer resultWg.Done()
		forwarded := 0
		for result := range m.resultChan {
			forwarded++
			// 报告输出
			m.ReportOutput(1)
			if forwarded%25 == 0 {
				m.Logf("info", "指纹识别：累计 %d 个站点", forwarded)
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
		// 指纹识别完成：站点数就是下游爬虫/漏洞扫描/目录/敏感信息的分母
		if m.progressTracker != nil && forwarded > 0 {
			m.progressTracker.UpdateModuleTotal("Crawler", forwarded)
			m.progressTracker.UpdateModuleTotal("VulnScan", forwarded)
			m.progressTracker.UpdateModuleTotal("DirScan", forwarded)
			m.progressTracker.UpdateModuleTotal("Sensitive", forwarded)
		}
		if m.nextModule != nil {
			m.nextModule.CloseInput()
		}
	}()

	// 处理输入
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
				allWg.Wait()
				close(m.resultChan)
				resultWg.Wait()
				log.Printf("[%s] Input closed, waiting for next module", m.name)
				nextModuleRun.Wait()
				return nil
			}

			// 报告进度
			m.ReportProgress(1, 0)

			// 处理 PortAlive 类型
			portAlive, ok := data.(PortAlive)
			if !ok {
				// 非预期类型，直接传递
				m.resultChan <- data
				continue
			}

			// 先传递端口结果（确保端口数据被收集）
			m.resultChan <- portAlive

			// 跳过空端口（仅域名记录）
			if portAlive.Port == "" {
				continue
			}

			allWg.Add(1)
			go func(pa PortAlive) {
				defer allWg.Done()
				if !sem.Acquire(m.ctx) {
					return
				}
				defer sem.Release()
				if delay := m.currentFingerprintDelay(m.targetDelay); delay > 0 {
					select {
					case <-m.ctx.Done():
						return
					case <-time.After(delay):
					}
				}
				m.scanFingerprint(pa)
			}(portAlive)
		}
	}
}

// scanFingerprint 执行指纹识别
func (m *FingerprintModule) scanFingerprint(pa PortAlive) {
	if m.scope != nil && !m.scope.AllowsHost(pa.Host) {
		return
	}
	// 构建目标URL
	target := m.buildTarget(pa)

	log.Printf("[%s] Scanning fingerprint for %s", m.name, target)

	ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
	defer cancel()

	// 执行指纹扫描
	result := m.fingerprintScanner.ScanFingerprint(ctx, target)

	// 判断是否是有效的HTTP响应（StatusCode > 0 表示成功获取响应）
	if result == nil || result.StatusCode == 0 {
		// 非HTTP服务，尝试端口指纹识别
		m.scanPortFingerprint(pa)
		return
	}

	// 证书 SAN 回灌（§3.3）：站点证书里的兄弟域名交子域模块回灌解析
	//（scope 校验、防环、source=ssl_cert 都在回灌侧），产物经本模块通道下发。
	if len(result.CertSANs) > 0 && m.sanFeed != nil {
		for _, r := range m.sanFeed(result.CertSANs) {
			select {
			case <-m.ctx.Done():
				return
			case m.resultChan <- r:
			}
		}
	}

	// 构建 AssetHttp 结果
	asset := AssetHttp{
		Host:            pa.Host,
		IP:              pa.IP,
		Port:            pa.Port,
		URL:             result.URL,
		Title:           result.Title,
		StatusCode:      result.StatusCode,
		Server:          result.Server,
		BodyHash:        result.BodyHash,
		CertOrg:         result.CertOrg,
		CertNotAfter:    result.CertNotAfter,
		CookieNames:     result.CookieNames,
		JSFrameworks:    result.JSFrameworks,
		APIHosts:        result.APIHosts,
		IconSHA256:      result.IconSHA256,
		IconMMH3:        result.IconMMH3,
		IconContentType: result.IconType,
		IconData:        result.IconData,
		BodyLength:      int64(result.BodyLength),
	}

	// 提取技术栈
	if len(result.Technologies) > 0 {
		asset.Technologies = result.Technologies
	}

	// 提取指纹
	for _, fp := range result.Fingerprints {
		asset.Fingerprints = append(asset.Fingerprints, fp.Name)
	}

	// 二开特征提取（纯静态，不发额外请求）：自研/非标 X-* 头、报错栈里的
	// 组织包名、调试错误页、API 错误信封字段、微前端与 generator 标记。
	// token 并入技术栈画像（sites.tech 可检索），findings 随结果落库展示。
	if da := devfinger.Analyze(result.URL, result.StatusCode, result.Headers, result.BodySample); len(da.Findings) > 0 || len(da.Tokens) > 0 {
		if len(da.Findings) > 0 {
			asset.DevFindings = da.Findings
		}
		for _, tok := range da.Tokens {
			asset.Technologies = appendUniqueToken(asset.Technologies, tok)
		}
	}

	// 基础设施指纹判定（ARL-Next v1.5.4 autoTag 的思路，词表自建）：
	// 只命中 CDN/WAF/网关类指纹的站点打 infra_only 标，供 catch-all 去噪
	// 决定业务特赦与后续误杀防护使用。
	tagInfraOnly(&asset)

	log.Printf("[%s] Found HTTP asset: %s (Title: %s, Status: %d, Tech: %v)",
		m.name, target, asset.Title, asset.StatusCode, asset.Technologies)

	select {
	case <-m.ctx.Done():
		return
	case m.resultChan <- asset:
	}
}

// scanPortFingerprint 端口指纹识别（非HTTP服务）
func (m *FingerprintModule) scanPortFingerprint(pa PortAlive) {
	ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
	defer cancel()

	port := stringToInt(pa.Port)
	if port <= 0 {
		return
	}

	result := m.fingerprintScanner.ScanPortFingerprint(ctx, pa.Host, port)
	if result == nil {
		return
	}

	// 构建 AssetOther 结果
	asset := AssetOther{
		Host:    pa.Host,
		IP:      pa.IP,
		Port:    pa.Port,
		Service: result.Service,
		Type:    "other",
		Banner:  result.Banner,
		Version: result.Version,
	}

	log.Printf("[%s] Found non-HTTP asset: %s:%s (%s %s)",
		m.name, pa.Host, pa.Port, result.Service, result.Version)

	select {
	case <-m.ctx.Done():
		return
	case m.resultChan <- asset:
	}
}

// buildTarget 构建扫描目标
func (m *FingerprintModule) buildTarget(pa PortAlive) string {
	port := pa.Port
	host := pa.Host

	// 根据端口判断协议
	switch port {
	case "443", "8443", "9443":
		return fmt.Sprintf("https://%s:%s", host, port)
	case "80":
		return fmt.Sprintf("http://%s", host)
	default:
		// 默认尝试 HTTP
		return fmt.Sprintf("http://%s:%s", host, port)
	}
}

// tagInfraOnly 基础设施指纹特赦判定（供指纹与探活两个生产端共用）：
// 指纹与技术栈里没有任何业务指纹、且至少命中一条时置 InfraOnly。判定词表
// 在 internal/infrafp（CDN/WAF/网关，自建）；tag 方向只增信息不改资产身份，
// 下游 catch-all 去噪据此决定业务特赦。
func tagInfraOnly(a *AssetHttp) {
	if len(a.Fingerprints) == 0 && len(a.Technologies) == 0 {
		return
	}
	names := make([]string, 0, len(a.Fingerprints)+len(a.Technologies))
	names = append(names, a.Fingerprints...)
	names = append(names, a.Technologies...)
	a.InfraOnly = infrafp.OnlyInfra(names)
}

// stringToInt 字符串转整数
func stringToInt(s string) int {
	var n int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		}
	}
	return n
}

// appendUniqueToken 追加去重后的画像 token。
func appendUniqueToken(tokens []string, tok string) []string {
	for _, t := range tokens {
		if t == tok {
			return tokens
		}
	}
	return append(tokens, tok)
}
