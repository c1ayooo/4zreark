package pipeline

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/sourcemap"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/wih"
	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/scanner/scope"
)

// 单个 JS 产物的体积上限。前端 bundle 常见 1-5MB，再大的基本是打包进
// 来的第三方库，密钥密度极低，下载只白占带宽；总量同样封顶，防止大站
// 把磁盘写满。
const (
	jsAuditMaxFileBytes = 5 << 20
	jsAuditMaxFiles     = 300
	jsAuditFetchTimeout = 20 * time.Second
)

// JSAuditModule 把爬虫发现的 JS 产物落盘，再用进程内规则检测器
// （githubleak 检测器，见 js_secret_scan.go）做密钥审计。
// 这一层补的是纯 URL 扫描的盲区：密钥写在 JS 里，不需要发请求就能看。
type JSAuditModule struct {
	BaseModule
	analyzer    *jsSecretAnalyzer
	concurrency int
	client      *http.Client
	scope       *scope.Scope

	mu       sync.Mutex
	files    map[string]string // 本地文件名 -> 源 URL（还原源文件带 [source: 路径] 后缀）
	failures int
	// restoredTotal 全局还原源文件计数（跨任务内所有 map），配合
	// sourcemapMaxRestoredTotal 防大站把磁盘与审计时间拖爆。
	restoredTotal int
	// emitEndpoints 下游接了 WIH 时为真：JS 正文词法提取的接口候选以
	// JSEndpoints 事件发给 WIH 探测，WIH 关掉自己的瀑布展开，避免同一批
	// JS 抓两遍。由流水线装配时设置。
	emitEndpoints bool
}

// NewJSAuditModule 创建 JS 产物审计模块。
func NewJSAuditModule(ctx context.Context, nextModule ModuleRunner, concurrency int) *JSAuditModule {
	if concurrency <= 0 {
		concurrency = 4
	}
	return &JSAuditModule{
		BaseModule: BaseModule{
			name:       "JSAudit",
			ctx:        ctx,
			nextModule: nextModule,
			dupChecker: NewDuplicateChecker(),
		},
		analyzer:    newJSSecretAnalyzer(),
		concurrency: concurrency,
		// 审计 M3：抓取扫描目标的 JS，连接级校验（scan 档）
		client: &http.Client{
			Timeout: jsAuditFetchTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     60 * time.Second,
				DialContext:         safehttp.NewDialer(safehttp.ModeScan, 10*time.Second).DialContext,
			},
		},
		files: make(map[string]string),
	}
}

// SetScope 设置任务授权边界；越界 URL 一律不下载。
func (m *JSAuditModule) SetScope(s *scope.Scope) { m.scope = s }

// SetEmitEndpointCandidates 开关接口候选事件（下游有 WIH 时打开）。
func (m *JSAuditModule) SetEmitEndpointCandidates(v bool) { m.emitEndpoints = v }

func (m *JSAuditModule) allowsURL(raw string) bool {
	return m.scope == nil || m.scope.AllowsURL(raw)
}

// ModuleRun 消费上游 URL，下载 JS 产物落盘，收完后做进程内密钥检测。
func (m *JSAuditModule) ModuleRun() error {
	if m.analyzer == nil || m.analyzer.detector == nil {
		// 指纹密钥派生自 JWT 签名密钥；密钥缺失时没有可用检测器。
		// 降级透传而不是报错失败——JS 审计是加分项，不该拖垮采集任务。
		log.Printf("[%s] 密钥检测器不可用（签名密钥未配置），透传", m.name)
		return m.RunPassThrough()
	}

	workDir, err := os.MkdirTemp(datadir.TmpDir(), "js-audit-*")
	if err != nil {
		log.Printf("[%s] 创建临时目录失败: %v，透传", m.name, err)
		return m.RunPassThrough()
	}
	defer os.RemoveAll(workDir)

	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	// 先拉起下游，保证结果通道有人消费
	var nextWg sync.WaitGroup
	if m.nextModule != nil {
		nextWg.Add(1)
		go func() {
			defer nextWg.Done()
			if err := m.nextModule.ModuleRun(); err != nil {
				log.Printf("[%s] 下游模块错误: %v", m.name, err)
			}
		}()
	}

	sem := m.workSemaphore(m.concurrency)
	var wg sync.WaitGroup
	queued := 0

	for {
		select {
		case <-m.ctx.Done():
			wg.Wait()
			m.runScan(workDir)
			if m.nextModule != nil {
				m.nextModule.CloseInput()
			}
			nextWg.Wait()
			return m.ctx.Err()

		case data, ok := <-m.input:
			if !ok {
				wg.Wait()
				m.runScan(workDir)
				if m.nextModule != nil {
					m.nextModule.CloseInput()
				}
				nextWg.Wait()
				return nil
			}

			rawURL, contentType := extractJSURL(data)
			if rawURL == "" {
				continue
			}
			if !looksLikeJS(rawURL, contentType) {
				// 非 JS 直接透传，别让上游的资产信息断流
				m.forward(data)
				continue
			}
			if !m.allowsURL(rawURL) {
				continue
			}

			m.mu.Lock()
			tooMany := len(m.files) >= jsAuditMaxFiles
			m.mu.Unlock()
			if tooMany {
				continue
			}

			queued++
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				if !sem.Acquire(m.ctx) {
					return
				}
				defer sem.Release()
				name, body, err := m.fetch(workDir, u)
				if err != nil {
					m.mu.Lock()
					m.failures++
					m.mu.Unlock()
					return
				}
				m.mu.Lock()
				m.files[name] = u
				m.mu.Unlock()
				// restoreSourceMap 内部自己持 m.mu——绝不能在持锁状态下调用
				//（Mutex 不可重入，否则 fetch goroutine 死锁、任务永久卡 running）。
				restored, restoredSrc := m.restoreSourceMapWithContents(workDir, u, filepath.Join(workDir, name))
				if restored > 0 {
					m.Logf("info", "%s source map 还原 %d 个源文件进审计", u, restored)
				}
				// 接口候选随事件发给下游 WIH（只发提取结果，不转发 JS 本体，
				// 与密钥检测共用这一次下载）。还原出的源文件同样要送提取：
				// 业务源码里的 fetch/axios 调用往往不在压缩后的 bundle 字面量里，
				// 只扫 bundle 会漏掉大量接口。
				if m.emitEndpoints {
					m.emitEndpointCandidates(u, body)
				}
				// C 端→B 端权限线索：不依赖 WIH 是否开启，纯词法提取后独立发事件，
				// 由执行器落结果并把 admin_host 回流候选池（人工确认，不自动探测）。
				m.emitAuthHints(u, body)
				for _, src := range restoredSrc {
					if m.emitEndpoints {
						m.emitEndpointCandidates(u, src.content)
					}
					m.emitAuthHints(u, src.content)
				}
			}(rawURL)
		}
	}
}

// runScan 对已落盘的 JS 产物逐个做进程内密钥检测，命中转 VulnResult。
// 检测是 CPU 密集的正则扫描，无外部请求；仍挂在 m.ctx 上随任务取消。
func (m *JSAuditModule) runScan(workDir string) {
	m.mu.Lock()
	files := make(map[string]string, len(m.files))
	for name, src := range m.files {
		files[name] = src
	}
	failures := m.failures
	m.mu.Unlock()

	if len(files) == 0 {
		log.Printf("[%s] 无 JS 产物可审计（下载失败 %d 个）", m.name, failures)
		return
	}

	log.Printf("[%s] 开始审计 %d 个 JS 产物（下载失败 %d 个）", m.name, len(files), failures)
	started := time.Now()
	hits := 0
	for name, src := range files {
		data, err := os.ReadFile(filepath.Join(workDir, name))
		if err != nil || len(data) == 0 {
			continue
		}
		for _, h := range m.analyzer.Analyze(src, data) {
			vr := m.toVulnResult(h, src)
			if vr == nil {
				continue
			}
			m.forward(*vr)
			hits++
		}
	}
	log.Printf("[%s] 审计完成，命中 %d 条，耗时 %s", m.name, hits, time.Since(started).Round(time.Second))
}

// toVulnResult 把脱敏命中转成 VulnResult。证据只含类型 / 变量名 / 行号 /
// 指纹前缀，不含明文——漏洞表会被前端逐字展示，明文入库即凭据回显
// （AGENTS 硬规则 6；旧 nuclei 路径的 ExtractedResults 正是踩了这条）。
func (m *JSAuditModule) toVulnResult(h jsSecretHit, srcURL string) *VulnResult {
	fingerprint := h.Fingerprint
	if len(fingerprint) > 16 {
		fingerprint = fingerprint[:16]
	}
	evidence := "type=" + h.Kind
	if h.Key != "" {
		evidence += " key=" + h.Key
	}
	if h.Line > 0 {
		evidence += fmt.Sprintf(" line=%d", h.Line)
	}
	evidence += fmt.Sprintf(" fingerprint=%s confidence=%s", fingerprint, h.Confidence)

	return &VulnResult{
		Target:   srcURL,
		VulnID:   "jssecret/" + h.Kind,
		Name:     h.Kind,
		Severity: jsSecretSeverity(h.Severity),
		Type:     "js_secret",
		Description: fmt.Sprintf(
			"在 JS 产物中检测到疑似泄露的密钥（%s，置信度 %s）。已按凭据纪律脱敏：证据只保留类型、变量名与指纹，不回显明文；可在源文件中定位复核。",
			h.Kind, h.Confidence),
		Evidence:  evidence,
		MatchedAt: srcURL,
		Source:    "js-audit",
		Timestamp: time.Now(),
	}
}

// jsSecretSeverity 映射检测器等级到漏洞等级；未知值归中危。
func jsSecretSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(s)
	default:
		return "medium"
	}
}

func (m *JSAuditModule) forward(v interface{}) {
	if m.nextModule == nil {
		return
	}
	select {
	case <-m.ctx.Done():
	case m.nextModule.GetInput() <- v:
	}
}

// emitEndpointCandidates 把 JS 正文里词法提取的接口候选发给下游（WIH）。
// 候选已按 JS 来源归一化为同源绝对路径；WIH 收到后只做受控探测，
// 不再重新抓取这批 JS（此前瀑布展开与 JS 审计各抓一遍同一文件）。
func (m *JSAuditModule) emitEndpointCandidates(jsURL string, body []byte) {
	if len(body) == 0 {
		return
	}
	cands := wih.ExtractEndpoints(jsURL, string(body))
	// 前端路由表（path/to/redirect 配置）与 API 路径同属"读出来的目录"：
	// 与词法候选合并后统一交给 WIH 受控探测。
	cands = append(cands, wih.ExtractSPARoutes(jsURL, string(body))...)
	envHosts := wih.ExtractEnvHosts(jsURL, string(body))
	if len(cands) == 0 && len(envHosts) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(cands))
	paths := make([]string, 0, len(cands))
	for _, c := range cands {
		if _, dup := seen[c.Path]; dup {
			continue
		}
		seen[c.Path] = struct{}{}
		paths = append(paths, c.Path)
	}
	m.forward(JSEndpoints{Target: jsURL, Endpoints: paths, EnvHosts: envHosts})
}

// emitAuthHints 把 JS/HTML 中的角色/权限字段、管理端路径与推导出的同根
// B 端子域候选作为线索事件发给下游。纯词法提取：不执行 JS、不探测、
// 不自动把候选加入授权范围；执行器只登记 scan_results 并回流候选池。
func (m *JSAuditModule) emitAuthHints(jsURL string, body []byte) {
	if len(body) == 0 {
		return
	}
	hints := wih.ExtractBEndHints(jsURL, string(body))
	if len(hints) == 0 {
		return
	}
	out := make([]JSAuthHint, 0, len(hints))
	for _, h := range hints {
		out = append(out, JSAuthHint{Kind: h.Kind, Value: h.Value, Evidence: h.Evidence})
	}
	m.forward(JSAuthHintResult{Target: jsURL, Hints: out})
}

// sourcemap 还原的限额：单个 map 的还原源文件数、全局还原文件总数。
// map 里可能有上百个 source（node_modules 全量），全部落盘会把 nuclei
// 审计拖慢且磁盘翻倍；源码密钥集中在业务代码，优先级按 map 顺序即可。
const (
	sourcemapMaxRestoredPerMap = 50
	sourcemapMaxRestoredTotal  = 1000
	sourcemapMaxSourcePathLogs = 10
)

// restoredSource 是一条从 source map 还原出来的原始源码（内存副本用于
// 接口候选提取，落盘副本供密钥审计使用）。
type restoredSource struct {
	path    string
	content []byte
}

// restoreSourceMap 尝试还原 JS 产物对应的 source map 原始源码并落盘进
// workDir，与 JS 一起被 nuclei 审计。返回还原的源文件数。
// 两条发现路径：JS 尾部 sourceMappingURL 注释（含 data URI 内联）；
// 注释缺席时探测同路径 .map（部分构建产物不写注释但 map 一起部署了）。
func (m *JSAuditModule) restoreSourceMap(workDir, jsURL, localPath string) int {
	n, _ := m.restoreSourceMapWithContents(workDir, jsURL, localPath)
	return n
}

// restoreSourceMapWithContents 与 restoreSourceMap 相同，并返回本次新还原
// 源文件的内容副本（供调用方在释放锁之后送接口候选提取）。
func (m *JSAuditModule) restoreSourceMapWithContents(workDir, jsURL, localPath string) (int, []restoredSource) {
	data, err := os.ReadFile(localPath)
	if err != nil || len(data) == 0 {
		return 0, nil
	}

	ref := sourcemap.ExtractSourceMappingURL(string(data))
	mapData := m.fetchInlineOrRemoteMap(jsURL, ref)
	if mapData == nil {
		mapData = m.probeAdjacentMap(jsURL)
	}
	if mapData == nil {
		return 0, nil
	}

	sm, err := sourcemap.Parse(mapData)
	if err != nil {
		log.Printf("[%s] %s source map 解析失败: %v", m.name, jsURL, err)
		return 0, nil
	}

	restored := sm.Restore()
	if len(restored) == 0 {
		// 无 sourcesContent：sources 路径清单本身是目录结构泄露。
		paths := sm.SourcePaths()
		if len(paths) > 0 {
			preview := paths
			if len(preview) > sourcemapMaxSourcePathLogs {
				preview = preview[:sourcemapMaxSourcePathLogs]
			}
			log.Printf("[%s] %s source map 无源码内容，但泄露 %d 个源路径: %s...",
				m.name, jsURL, len(paths), strings.Join(preview, ", "))
		}
		return 0, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.restoredTotal >= sourcemapMaxRestoredTotal {
		return 0, nil
	}

	h := sha1.Sum([]byte(jsURL))
	prefix := hex.EncodeToString(h[:8])
	count := 0
	contents := make([]restoredSource, 0, len(restored))
	for _, r := range restored {
		if count >= sourcemapMaxRestoredPerMap || m.restoredTotal >= sourcemapMaxRestoredTotal {
			break
		}
		if len(r.Content) > jsAuditMaxFileBytes {
			continue
		}
		name := prefix + "-map-" + r.Name
		if _, dup := m.files[name]; dup {
			continue
		}
		if err := os.WriteFile(filepath.Join(workDir, name), []byte(r.Content), 0o600); err != nil {
			continue
		}
		// 命中线索带源路径：JS URL + 还原文件在源码树里的位置。
		m.files[name] = jsURL + " [source: " + r.Path + "]"
		contents = append(contents, restoredSource{path: r.Path, content: []byte(r.Content)})
		count++
		m.restoredTotal++
	}
	return count, contents
}

// fetchInlineOrRemoteMap 处理 sourceMappingURL 引用：data URI 直接解码，
// 远程引用按相对 URL 解析、scope 校验后下载。ref 为空返回 nil。
func (m *JSAuditModule) fetchInlineOrRemoteMap(jsURL, ref string) []byte {
	if ref == "" {
		return nil
	}
	if sourcemap.IsDataURI(ref) {
		idx := strings.Index(ref, "base64,")
		if idx < 0 {
			// URL-encoded 形态
			if payload := strings.TrimPrefix(ref, "data:application/json,"); payload != ref {
				if dec, err := neturl.QueryUnescape(payload); err == nil {
					return []byte(dec)
				}
			}
			return nil
		}
		dec, err := base64.StdEncoding.DecodeString(ref[idx+len("base64,"):])
		if err != nil {
			return nil
		}
		return dec
	}
	base, err := neturl.Parse(jsURL)
	if err != nil {
		return nil
	}
	refURL, err := base.Parse(ref)
	if err != nil {
		return nil
	}
	if !m.allowsURL(refURL.String()) {
		return nil
	}
	return m.fetchBytes(refURL.String())
}

// probeAdjacentMap 探测与 JS 同路径的 .map 文件（app.js → app.js.map）。
// 404/403 等一切失败静默：探测本就是尽力而为。
func (m *JSAuditModule) probeAdjacentMap(jsURL string) []byte {
	if !strings.HasSuffix(strings.ToLower(neturl.PathEscape(jsURL)), ".js") &&
		!strings.HasSuffix(strings.ToLower(jsURL), ".js") {
		return nil
	}
	candidate := jsURL + ".map"
	if !m.allowsURL(candidate) {
		return nil
	}
	return m.fetchBytes(candidate)
}

// fetchBytes 下载 URL 内容，受单文件体积上限约束；非 2xx/HTML 一律 nil。
func (m *JSAuditModule) fetchBytes(rawURL string) []byte {
	req, err := http.NewRequestWithContext(m.ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	useragent.Apply(req)
	req.Header.Set("Accept", "*/*")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, jsAuditMaxFileBytes+1))
	if err != nil || len(data) > jsAuditMaxFileBytes || len(data) == 0 || looksLikeHTML(data) {
		return nil
	}
	return data
}

// fetch 下载单个 JS 产物并落盘，返回本地文件名与正文（正文供接口候选
// 提取复用，避免读盘）。
func (m *JSAuditModule) fetch(workDir, rawURL string) (string, []byte, error) {
	req, err := http.NewRequestWithContext(m.ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", nil, err
	}
	useragent.Apply(req)
	req.Header.Set("Accept", "*/*")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, jsAuditMaxFileBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(data) > jsAuditMaxFileBytes {
		return "", nil, fmt.Errorf("超过 %d 字节上限", jsAuditMaxFileBytes)
	}
	if len(data) == 0 || looksLikeHTML(data) {
		return "", nil, fmt.Errorf("内容为空或实为 HTML")
	}

	h := sha1.Sum([]byte(rawURL))
	name := hex.EncodeToString(h[:8]) + ".js"
	if err := os.WriteFile(filepath.Join(workDir, name), data, 0o600); err != nil {
		return "", nil, err
	}
	return name, data, nil
}

// extractJSURL 从上游数据里取出 URL 与 ContentType。
func extractJSURL(data interface{}) (string, string) {
	switch v := data.(type) {
	case UrlResult:
		return v.Output, v.ContentType
	case *UrlResult:
		if v != nil {
			return v.Output, v.ContentType
		}
	case AssetHttp:
		return v.URL, v.ContentType
	case *AssetHttp:
		if v != nil {
			return v.URL, v.ContentType
		}
	case string:
		return v, ""
	}
	return "", ""
}

// looksLikeJS 按扩展名与响应类型判断是否 JS 产物。
func looksLikeJS(rawURL, contentType string) bool {
	if strings.Contains(strings.ToLower(contentType), "javascript") {
		return true
	}
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".cjs")
}

// looksLikeHTML 用来挡掉「.js 路径返回首页」这类错误页，
// 否则一堆 HTML 会被当成 JS 送进正则引擎。
func looksLikeHTML(data []byte) bool {
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	s := strings.ToLower(strings.TrimSpace(string(head)))
	return strings.HasPrefix(s, "<!doctype") || strings.HasPrefix(s, "<html")
}
