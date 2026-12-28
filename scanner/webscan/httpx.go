// httpx.go - HTTP 探测器
// 用于获取子域名的 HTTP 信息：IP、Title、StatusCode、CDN、指纹等

package webscan

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"github.com/c1ayooo/4zreark/internal/recon/cdnmatch"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/scanner/fingerprint"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twmb/murmur3"
)

// HttpxScanner HTTP 探测器
type HttpxScanner struct {
	client             *http.Client
	fingerprintScanner *fingerprint.FingerprintScanner
	timeout            time.Duration
	threads            int
	followRedirect     bool
}

// HttpxResult HTTP 探测结果
type HttpxResult struct {
	URL           string        `json:"url"`
	Host          string        `json:"host"`
	IP            string        `json:"ip"`
	IPs           []string      `json:"ips"`
	Port          string        `json:"port"`
	StatusCode    int           `json:"status_code"`
	Title         string        `json:"title"`
	ContentLength int           `json:"content_length"`
	ContentType   string        `json:"content_type"`
	WebServer     string        `json:"web_server"`
	Technologies  []string      `json:"technologies"`
	CDN           bool          `json:"cdn"`
	CDNName       string        `json:"cdn_name"`
	Favicon       string        `json:"favicon"` // favicon hash (mmh3)
	FaviconData   []byte        `json:"favicon_data"`
	RawHeaders    string        `json:"raw_headers"`
	Body          string        `json:"body"`
	Scheme        string        `json:"scheme"`
	Error         string        `json:"error,omitempty"`
	ResponseTime  time.Duration `json:"response_time"`
}

// NewHttpxScanner 创建 HTTP 探测器
func NewHttpxScanner(threads int) *HttpxScanner {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		// 连接级 SSRF 校验（safehttp ModeScan）：重定向每一跳都会重新拨号，
		// 跟随 10 跳也不会把请求带进回环/云元数据。
		DialContext:         safehttp.NewDialer(safehttp.ModeScan, 10*time.Second).DialContext,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	return &HttpxScanner{
		client:             client,
		fingerprintScanner: fingerprint.NewFingerprintScanner(threads),
		timeout:            15 * time.Second,
		threads:            threads,
		followRedirect:     true,
	}
}

// Probe 探测单个目标
func (h *HttpxScanner) Probe(ctx context.Context, target string) *HttpxResult {
	result := &HttpxResult{
		Host: target,
	}

	// 1. DNS 解析获取 IP
	ips, err := net.LookupIP(target)
	if err == nil {
		for _, ip := range ips {
			if ipv4 := ip.To4(); ipv4 != nil {
				result.IPs = append(result.IPs, ipv4.String())
			}
		}
		if len(result.IPs) > 0 {
			result.IP = result.IPs[0]
		}
	}

	// 2. 检测 CDN
	result.CDN, result.CDNName = h.detectCDN(target, result.IPs)

	// 3. HTTP/HTTPS 探测
	schemes := []string{"https", "http"}
	for _, scheme := range schemes {
		url := fmt.Sprintf("%s://%s", scheme, target)

		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			continue
		}

		// 按请求 host 派生站点会话：同一站在探活/指纹/爬虫等链路保持同一个 UA。
		useragent.Apply(req)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
		req.Header.Set("Connection", "close")

		startTime := time.Now()
		resp, err := h.client.Do(req)
		if err != nil {
			continue
		}

		result.ResponseTime = time.Since(startTime)
		result.URL = url
		result.Scheme = scheme
		result.StatusCode = resp.StatusCode
		result.ContentType = resp.Header.Get("Content-Type")
		result.WebServer = resp.Header.Get("Server")

		// 读取响应头
		var headerBuilder strings.Builder
		for key, values := range resp.Header {
			for _, value := range values {
				headerBuilder.WriteString(fmt.Sprintf("%s: %s\n", key, value))
			}
		}
		result.RawHeaders = headerBuilder.String()

		// 读取响应体
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024)) // 限制 1MB
		resp.Body.Close()
		if err == nil {
			result.Body = string(bodyBytes)
			result.ContentLength = len(bodyBytes)

			// 提取 Title
			result.Title = h.extractTitle(result.Body)
		}

		// 4. 指纹识别
		result.Technologies = h.detectFingerprint(ctx, url, result.Body, result.RawHeaders, result.Title, result.WebServer)

		// 5. 获取 favicon
		faviconURL := fmt.Sprintf("%s://%s/favicon.ico", scheme, target)
		result.Favicon, result.FaviconData = h.getFavicon(ctx, faviconURL)

		break // 成功则不再尝试另一个协议
	}

	// 准入判定（ARL-Next v1.5.4 checkHTTP 的判定思路，词表与阈值自定）：
	//   1) 网关拒收（418/421）且响应体为空 → 丢弃不入库。CDN 边缘节点/
	//      网关对未绑定 Host 的请求常回这类空体错误，入库只会产出无标题
	//      无内容的僵尸站点；带正文的 418/421 照常放行。
	//   2) 网关端口根路径 ≥400 → 按固定路径列表回退探测一次，命中可代表
	//      站点的页面（<400 或 401/403 认证墙）后用其响应替换站点画像。
	if isGatewayRejectEmpty(result) {
		return nil
	}
	if result.StatusCode >= 400 {
		h.gatewayFallback(ctx, target, result)
	}
	return result
}

// gatewayRejectStatuses 网关拒收状态码：418 I'm a Teapot / 421 Misdirected
// Request 是 CDN 边缘与 HTTPS 网关对未绑定 Host/SNI 的标志性回应。
var gatewayRejectStatuses = map[int]bool{418: true, 421: true}

// isGatewayRejectEmpty 判定是否为「网关拒收 + 空响应体」的丢弃形态。
func isGatewayRejectEmpty(r *HttpxResult) bool {
	return r != nil && gatewayRejectStatuses[r.StatusCode] && r.ContentLength == 0
}

// gatewayPorts 网关特征端口（自建词表）：常挂网关/管理台/反代的端口。这些
// 端口根路径报错多半是网关默认页或空服务，值得按固定路径回退摸一次真页面。
var gatewayPorts = map[int]bool{
	80: true, 443: true,
	8000: true, 8001: true, 8008: true, 8080: true, 8081: true, 8088: true, 8090: true,
	8443: true, 8444: true, 8848: true, 8888: true, 4443: true, 9443: true,
	7001: true, 7002: true, 9090: true, 9000: true, 9001: true, 9043: true,
	9060: true, 9200: true, 5601: true, 6443: true, 10000: true, 10443: true,
	4848: true, 8161: true, 9999: true, 5000: true, 5001: true, 2375: true, 2376: true,
}

// IsGatewayPort 判定端口是否网关特征端口（自建词表，导出给流水线复用）。
func IsGatewayPort(port int) bool { return gatewayPorts[port] }

// GatewayFallbackPaths 网关端口根路径报错时的回退探测路径（6 条固定列表，
// 自建）：登录页/管理入口/脚本首页/状态页/API 前缀/健康检查。
var GatewayFallbackPaths = []string{"/login", "/admin", "/index.php", "/status", "/api", "/health"}

// FallbackAcceptStatus 判定回退探测结果是否可代表站点：<400 是真页面，
// 401/403 是认证墙（同样说明后面有真实应用），其余错误不算。
func FallbackAcceptStatus(code int) bool {
	return code < 400 || code == 401 || code == 403
}

// SplitGatewayTarget 拆探活目标的 origin 与端口，供网关回退判定使用。
// target 是探活目标（完整 URL 或裸 host[:port]）；无法解析时 origin 为空。
// 端口按显式端口 → scheme 默认 → 0（未知）的顺序取。
func SplitGatewayTarget(target string) (origin string, port int) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", 0
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", 0
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Port() != "" {
		if p, perr := strconv.Atoi(u.Port()); perr == nil {
			return scheme + "://" + u.Host, p
		}
		return "", 0
	}
	if scheme == "https" {
		return scheme + "://" + u.Host, 443
	}
	if scheme == "http" {
		return scheme + "://" + u.Host, 80
	}
	return "", 0
}

// gatewayFallback 网关端口根路径 ≥400 时的回退探测：按 GatewayFallbackPaths
// 各探测一次，首个可代表站点的响应（<400 或 401/403）替换站点画像中的页面
// 字段（状态码/标题/类型/Server/长度/正文）；站点 URL 保持原样。全部未命中
// 时保留根路径原响应。非网关端口不做回退。
func (h *HttpxScanner) gatewayFallback(ctx context.Context, target string, result *HttpxResult) {
	origin, port := SplitGatewayTarget(target)
	if origin == "" || !IsGatewayPort(port) {
		return
	}
	h.probeGatewayPaths(ctx, origin, result)
}

// probeGatewayPaths 对 origin 按固定路径列表各探测一次（单轮），命中即替换
// result 的页面字段并返回。与端口判定解耦，便于对动态端口直接单测。
func (h *HttpxScanner) probeGatewayPaths(ctx context.Context, origin string, result *HttpxResult) {
	for _, p := range GatewayFallbackPaths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+p, nil)
		if err != nil {
			continue
		}
		useragent.Apply(req)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		resp, err := h.client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		resp.Body.Close()
		if !FallbackAcceptStatus(resp.StatusCode) {
			continue
		}
		// 命中：用回退页替换站点画像。URL/IP/CDN/favicon 等站点身份字段
		// 不动——回退探测只是替根路径取一张可读的页面。
		result.StatusCode = resp.StatusCode
		result.ContentType = resp.Header.Get("Content-Type")
		result.WebServer = resp.Header.Get("Server")
		result.Body = string(body)
		result.ContentLength = len(body)
		result.Title = h.extractTitle(result.Body)
		return
	}
}

// ProbeMultiple 批量探测多个目标
func (h *HttpxScanner) ProbeMultiple(ctx context.Context, targets []string) []*HttpxResult {
	results := make([]*HttpxResult, 0, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 使用信号量控制并发
	semaphore := make(chan struct{}, h.threads)

	for _, target := range targets {
		select {
		case <-ctx.Done():
			// 取消后停止投递新目标（break 只能跳出 select，必须用标签跳出 for）
			wg.Wait()
			return results
		default:
		}

		wg.Add(1)
		semaphore <- struct{}{}

		go func(t string) {
			defer func() {
				<-semaphore
				wg.Done()
			}()

			result := h.Probe(ctx, t)

			mu.Lock()
			// Probe 会丢弃「网关拒收 + 空体」形态（返回 nil）：批量路径同样
			// 不入库，不能把 nil 塞进结果集害下游解引用。
			if result != nil {
				results = append(results, result)
			}
			mu.Unlock()
		}(target)
	}

	wg.Wait()
	return results
}

// extractTitle 提取网页标题
func (h *HttpxScanner) extractTitle(body string) string {
	// 使用正则表达式提取 title
	re := regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	matches := re.FindStringSubmatch(body)
	if len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		// 限制长度
		if len(title) > 200 {
			title = title[:200] + "..."
		}
		return title
	}
	return ""
}

// detectCDN 检测 CDN（T12：CNAME/IP 统一走 reconkit cdnmatch）。
// 只有 CDN/WAF 置 CDN 位（BlocksScan 口径）：该位会拦端口扫描，云段 IP
// 是直连，不能拦。多 IP 兜底见函数尾（原行为保留）。
func (h *HttpxScanner) detectCDN(host string, ips []string) (bool, string) {
	if cname, err := net.LookupCNAME(host); err == nil && cname != "" {
		if r := cdnmatch.Classify(cname, nil); cdnmatch.BlocksScan(r) {
			return true, r.EdgeName
		}
	}
	if r := cdnmatch.Classify("", ips); cdnmatch.BlocksScan(r) {
		return true, r.EdgeName
	}
	// 多 IP 不是 CDN 的充分条件，只作为最后兜底标注（原行为保留）。
	if len(ips) > 3 {
		return true, "Unknown CDN"
	}
	return false, ""
}

// detectFingerprint 检测指纹
func (h *HttpxScanner) detectFingerprint(ctx context.Context, url, body, headers, title, server string) []string {
	// 使用指纹扫描器
	fpResult := h.fingerprintScanner.ScanFingerprint(ctx, url)

	technologies := make([]string, 0)
	for _, fp := range fpResult.Fingerprints {
		technologies = append(technologies, fp.Name)
	}

	return technologies
}

// getFavicon 获取 favicon 并计算 hash
func (h *HttpxScanner) getFavicon(ctx context.Context, faviconURL string) (string, []byte) {
	req, err := http.NewRequestWithContext(ctx, "GET", faviconURL, nil)
	if err != nil {
		return "", nil
	}

	useragent.Apply(req)

	resp, err := h.client.Do(req)
	if err != nil {
		return "", nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", nil
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 100*1024)) // 限制 100KB
	if err != nil {
		return "", nil
	}

	// 计算 mmh3 hash (和 shodan/fofa 兼容)
	hash := h.calculateFaviconHash(data)

	return hash, data
}

// calculateFaviconHash 计算 favicon 的 mmh3 hash
func (h *HttpxScanner) calculateFaviconHash(data []byte) string {
	// 先 base64 编码
	b64 := base64.StdEncoding.EncodeToString(data)

	// 计算 mmh3 hash
	hasher := murmur3.New32()
	hasher.Write([]byte(b64))
	hash := int32(hasher.Sum32())

	return fmt.Sprintf("%d", hash)
}

// EnrichSubdomain 丰富子域名信息
// 这是主要入口，用于在子域名扫描后获取完整信息
func (h *HttpxScanner) EnrichSubdomain(ctx context.Context, subdomain string) *HttpxResult {
	return h.Probe(ctx, subdomain)
}

// EnrichSubdomains 批量丰富子域名信息
func (h *HttpxScanner) EnrichSubdomains(ctx context.Context, subdomains []string) []*HttpxResult {
	return h.ProbeMultiple(ctx, subdomains)
}
