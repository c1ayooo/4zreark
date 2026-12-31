// Package devfinger 实现「二开特征」的纯静态提取：不发起任何网络请求，
// 只基于已抓取的 HTTP 响应（响应头与正文样本）识别自研/非标响应头、报错栈
// 里的组织包名、典型调试错误页、API 错误信封字段与微前端/元信息标记，
// 输出可检索的技术栈 token 与脱敏证据。
//
// 设计约束：
//   - 纯函数、零网络、零全局状态，便于单测与在指纹模块内复用；
//   - 证据必须脱敏：敏感头（token/key/secret/auth/password/session/cookie 等）
//     只留头名，不留值；证据单行折叠并截断；
//   - token 只由头名/标识符生成，绝不编码任何响应值或密钥。
package devfinger

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	KindHeader    = "header"          // 自定义/非标响应头
	KindStack     = "stack_package"   // 报错栈中的组织/业务包名
	KindOrg       = "org_domain"      // 由包名反推的组织域名
	KindErrorPage = "error_page"      // 二开/调试错误页标记
	KindEnvelope  = "api_envelope"    // API 错误信封字段
	KindFrontend  = "frontend_marker" // 微前端/自研前端标记
	KindMeta      = "frontend_meta"   // 页面 generator 元信息
)

const (
	maxBodyBytes        = 256 << 10
	maxHeaderFindings   = 20
	maxStackFindings    = 12
	maxOrgFindings      = 8
	maxEnvelopeFindings = 8
	maxEvidenceRunes    = 160
)

// Finding 一条二开特征证据。Evidence 已做单行折叠、截断与敏感值脱敏。
type Finding struct {
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	Evidence string `json:"evidence,omitempty"`
}

// Analysis 分析结果：Tokens 可直接并入站点技术栈画像（sites.tech），
// Findings 供结果页/资产详情展示。
type Analysis struct {
	Tokens   []string  `json:"tokens,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// analyzer 一次分析过程的状态。
type analyzer struct {
	findings []Finding
	tokens   map[string]struct{}
	seen     map[string]struct{}
}

func newAnalyzer() *analyzer {
	return &analyzer{tokens: map[string]struct{}{}, seen: map[string]struct{}{}}
}

func (a *analyzer) addToken(tok string) {
	if tok != "" {
		a.tokens[tok] = struct{}{}
	}
}

func (a *analyzer) add(kind, value, evidence string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	key := kind + "\x00" + value
	if _, ok := a.seen[key]; ok {
		return
	}
	a.seen[key] = struct{}{}
	a.findings = append(a.findings, Finding{Kind: kind, Value: value, Evidence: truncateRunes(singleLine(evidence), maxEvidenceRunes)})
}

// Analyze 对一次 HTTP 响应做二开特征提取。pageURL 仅用于必要时展示，不发起请求。
func Analyze(pageURL string, status int, headers map[string]string, body string) Analysis {
	a := newAnalyzer()
	analyzeHeaders(a, headers)
	if len(body) > maxBodyBytes {
		body = body[:maxBodyBytes]
	}
	analyzeStacks(a, body)
	analyzeErrorPages(a, body)
	analyzeEnvelopeKeys(a, body)
	analyzeFrontend(a, body)

	tokens := make([]string, 0, len(a.tokens))
	for t := range a.tokens {
		tokens = append(tokens, t)
	}
	sort.Strings(tokens)
	return Analysis{Tokens: tokens, Findings: a.findings}
}

// ---------- 响应头 ----------

// 常见标准/网关/CDN 头不当作自研证据，避免所有站点都命中。
var skipHeaders = map[string]struct{}{
	"content-type": {}, "content-length": {}, "content-encoding": {}, "content-language": {},
	"content-disposition": {}, "content-security-policy": {}, "content-security-policy-report-only": {},
	"transfer-encoding": {}, "connection": {}, "keep-alive": {}, "date": {}, "server": {},
	"set-cookie": {}, "cache-control": {}, "expires": {}, "etag": {}, "last-modified": {},
	"vary": {}, "location": {}, "accept-ranges": {}, "age": {}, "pragma": {}, "allow": {},
	"www-authenticate": {}, "link": {}, "upgrade": {}, "trailer": {}, "via": {}, "warning": {},
	"proxy-authenticate": {}, "proxy-authorization": {}, "te": {}, "referrer-policy": {},
	"strict-transport-security": {}, "x-powered-by": {}, "x-content-type-options": {},
	"x-frame-options": {}, "x-xss-protection": {}, "x-ua-compatible": {}, "x-request-id": {},
	"x-correlation-id": {}, "x-real-ip": {}, "x-forwarded-for": {}, "x-forwarded-proto": {},
	"x-forwarded-host": {}, "x-forwarded-port": {}, "x-forwarded-server": {}, "x-forwarded-ssl": {},
	"x-origin-server": {}, "x-response-time": {}, "x-runtime": {}, "x-served-by": {},
	"x-varnish": {}, "x-timer": {}, "x-fastcgi": {}, "x-proxy-server": {}, "x-original-url": {},
	"x-rewrite-url": {}, "x-robots-tag": {}, "x-dns-prefetch-control": {}, "x-permitted-cross-domain-policies": {},
	"cross-origin-opener-policy": {}, "cross-origin-resource-policy": {}, "cross-origin-embedder-policy": {},
	"origin-agent-cluster": {}, "alt-svc": {}, "nel": {}, "report-to": {}, "priority": {},
	"x-download-options": {}, "x-appengine-*": {},
}

var skipHeaderPrefixes = []string{
	"x-forwarded-", "x-ratelimit", "x-amz-", "x-azure-", "x-goog-", "x-ms-", "x-fastly-",
	"x-cache", "x-b3-", "x-cloud-", "x-envoy-", "x-vercel-", "x-nextjs-", "x-nf-",
	"x-appengine-", "x-apple-", "x-gitlab-", "x-github-", "x-twitter-", "x-litespeed-",
	"cf-", "x-akamai-", "x-qiniu-", "x-oss-", "x-cos-", "x-tos-", "x-alicdn-",
}

// 头名含以下词的，值视为敏感信息，只保留头名与 <redacted>。
var sensitiveHeaderWords = []string{
	"token", "secret", "key", "auth", "password", "passwd", "pwd", "cookie", "session",
	"credential", "signature", "sign", "bearer", "access", "refresh", "jwt", "csrf", "ticket",
}

func analyzeHeaders(a *analyzer, headers map[string]string) {
	count := 0
	// 排序保证输出稳定。
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	for _, raw := range names {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			continue
		}
		// 只把 X- 前缀的头当作自研/非标候选；其余标准头噪声大。
		if !strings.HasPrefix(lower, "x-") {
			continue
		}
		if _, skip := skipHeaders[lower]; skip {
			continue
		}
		if hasAnyPrefix(lower, skipHeaderPrefixes) {
			continue
		}
		val := strings.TrimSpace(headers[raw])
		evidence := lower + ": " + val
		if containsSensitiveWord(lower) {
			evidence = lower + ": <redacted>"
		} else if val == "" {
			evidence = lower + ":"
		}
		a.add(KindHeader, lower, evidence)
		a.addToken("dev:header:" + lower)
		count++
		if count >= maxHeaderFindings {
			break
		}
	}
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func containsSensitiveWord(name string) bool {
	for _, w := range sensitiveHeaderWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// ---------- 报错栈与组织包名 ----------

var (
	reJavaStack  = regexp.MustCompile(`\bat\s+([A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)+)\.[A-Za-z_$][\w$]*\(`)
	reDotNetLine = regexp.MustCompile(`^at\s+([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+)\(`)
	rePyFile     = regexp.MustCompile(`File\s+"([^"]+\.py)"`)
	reNodePath   = regexp.MustCompile(`^\s*at\s+.*?\(([^()\s]+)\)`)
	reGoModule   = regexp.MustCompile(`\b((?:github\.com|gitlab\.com|gitee\.com|bitbucket\.org)/[\w.\-]+/[\w.\-]+)`)
	rePHPStack   = regexp.MustCompile(`#\d+\s+(/[^\s:()]+\.php)`)
)

var javaIgnorePrefixes = []string{
	"java.", "javax.", "jakarta.", "sun.", "com.sun.", "jdk.", "org.springframework.",
	"org.apache.", "org.hibernate.", "org.mybatis.", "org.slf4j.", "ch.qos.logback.",
	"com.fasterxml.", "com.google.", "org.junit.", "io.netty.", "reactor.", "kotlin.",
	"kotlinx.", "scala.", "org.yaml.", "io.micrometer.", "okhttp3.", "retrofit2.",
	"org.eclipse.", "org.jboss.", "io.undertow.", "org.glassfish.", "groovy.", "org.codehaus.",
	"org.jetbrains.", "org.h2.", "com.zaxxer.", "org.postgresql.", "com.mysql.", "oracle.jdbc.",
	"org.mariadb.", "com.microsoft.", "com.amazon.", "software.amazon.", "io.grpc.",
	"io.opentelemetry.", "io.prometheus.", "org.thymeleaf.", "org.freemarker.",
	"org.apache.velocity.", "ognl.", "javassist.", "net.sf.", "com.ctc.", "org.aspectj.",
	"org.antlr.", "org.bouncycastle.", "org.xnio.", "org.redisson.", "io.lettuce.",
	"redis.clients.", "io.quarkus.", "io.micronaut.", "com.netflix.", "org.mockito.",
	"org.assertj.", "org.testng.", "org.hamcrest.", "org.awaitility.", "ch.qos.",
	"org.openjdk.", "com.sun.", "org.ow2.", "org.codehaus.groovy.", "com.esotericsoftware.",
	"org.lz4.", "org.xerial.", "com.github.benmanes.", "org.checkerframework.", "org.jetbrains.kotlin.",
}

var dotNetIgnorePrefixes = []string{
	"System.", "Microsoft.", "Newtonsoft.", "Serilog.", "NLog.", "log4net.", "Amazon.",
	"Google.", "Grpc.", "Polly.", "AutoMapper.", "Dapper.", "EntityFramework", "StackExchange.",
	"Swashbuckle.", "NUnit.", "Xunit.", "Moq.", "FluentValidation.", "Castle.", "Autofac.",
	"Hangfire.", "Quartz.", "MS.", "Windows.", "WebKit.", "Newtonsoft", "Grpc.",
}

var genericPathRoots = map[string]struct{}{
	"usr": {}, "var": {}, "opt": {}, "home": {}, "app": {}, "apps": {}, "src": {}, "srv": {},
	"www": {}, "wwwroot": {}, "data": {}, "mnt": {}, "root": {}, "tmp": {}, "workspace": {},
	"code": {}, "project": {}, "projects": {}, "web": {}, "api": {}, "backend": {}, "server": {},
	"dist": {}, "build": {}, "lib": {}, "libs": {}, "pkg": {}, "packages": {}, "internal": {},
	"cmd": {}, "bin": {}, "static": {}, "assets": {}, "public": {}, "html": {}, "htdocs": {},
	"node_modules": {}, "vendor": {}, "site-packages": {}, "dist-packages": {}, "python": {},
	"python3": {}, "local": {}, "share": {}, "docker": {}, "service": {}, "services": {},
	"modules": {}, "module": {}, "handlers": {}, "handler": {}, "controllers": {}, "views": {},
	"models": {}, "routes": {}, "router": {}, "utils": {}, "common": {}, "core": {},
}

func analyzeStacks(a *analyzer, body string) {
	stackCount := 0
	seenRoot := map[string]struct{}{}
	addStack := func(root, evidence string) {
		if root == "" || stackCount >= maxStackFindings {
			return
		}
		if _, ok := seenRoot[root]; ok {
			return
		}
		seenRoot[root] = struct{}{}
		a.add(KindStack, root, evidence)
		if seg := stackTokenSegment(root); seg != "" {
			a.addToken("dev:stack:" + seg)
		}
		stackCount++
	}

	// 1) Java：at com.acme.order.PayService.create(PayService.java:42)
	for _, m := range reJavaStack.FindAllStringSubmatchIndex(body, -1) {
		if len(m) < 4 || stackCount >= maxStackFindings {
			break
		}
		cls := body[m[2]:m[3]]
		if hasAnyPrefixFold(cls, javaIgnorePrefixes) {
			continue
		}
		line := lineAt(body, m[0])
		addStack(cls, line)
		if org := orgDomainFromJava(cls); org != "" && countFindings(a, KindOrg) < maxOrgFindings {
			a.add(KindOrg, org, "报错栈包名 "+cls)
			a.addToken("dev:org:" + org)
		}
	}

	// 2) .NET：at Acme.Order.Service.CreateOrder(...)
	for _, line := range strings.Split(body, "\n") {
		if stackCount >= maxStackFindings {
			break
		}
		trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if !strings.HasPrefix(trimmed, "at ") || strings.Contains(trimmed, ".java:") {
			continue
		}
		m := reDotNetLine.FindStringSubmatch(trimmed)
		if len(m) < 2 {
			continue
		}
		full := m[1]
		// 去掉方法名段（最后一段通常首字母大写且以 '(' 结尾前被捕获）。
		parts := strings.Split(full, ".")
		if len(parts) < 2 {
			continue
		}
		// .NET 栈行以方法名结尾（无 .java: 后缀）；若最后一段是全小写则可能是 Java 风格包，跳过。
		cls := strings.Join(parts[:len(parts)-1], ".")
		if hasAnyPrefixFold(cls, dotNetIgnorePrefixes) {
			continue
		}
		addStack(cls, trimmed)
	}

	// 3) Python：File "/app/acme/order/views.py"
	for _, m := range rePyFile.FindAllStringSubmatch(body, -1) {
		if stackCount >= maxStackFindings || len(m) < 2 {
			break
		}
		p := m[1]
		lp := strings.ToLower(p)
		if strings.Contains(lp, "site-packages") || strings.Contains(lp, "dist-packages") ||
			strings.Contains(lp, "/lib/python") || strings.Contains(lp, "/venv/") ||
			strings.Contains(lp, "/.venv/") || strings.Contains(lp, "/conda/") || strings.Contains(lp, "frozen importlib") {
			continue
		}
		if root := pathRoot(p); root != "" {
			addStack(root, p)
		}
	}

	// 4) Node.js：at fn (/app/acme/order/index.js:10:5)
	for _, line := range strings.Split(body, "\n") {
		if stackCount >= maxStackFindings {
			break
		}
		l := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if !strings.HasPrefix(l, "at ") || !strings.Contains(l, ".js") {
			continue
		}
		m := reNodePath.FindStringSubmatch(l)
		if len(m) < 2 {
			continue
		}
		p := m[1]
		lp := strings.ToLower(p)
		if strings.Contains(lp, "node_modules") || strings.HasPrefix(lp, "node:") || strings.Contains(lp, "/node:internal") || strings.Contains(lp, "node:internal") {
			continue
		}
		// 去掉 :line:col 尾巴
		if idx := strings.LastIndex(p, ":"); idx > 0 {
			p = p[:idx]
			if idx2 := strings.LastIndex(p, ":"); idx2 > 0 {
				p = p[:idx2]
			}
		}
		if root := pathRoot(p); root != "" {
			addStack(root, strings.TrimSpace(l))
		}
	}

	// 5) PHP：#0 /var/www/acme/app/Http/Controller.php
	for _, m := range rePHPStack.FindAllStringSubmatch(body, -1) {
		if stackCount >= maxStackFindings || len(m) < 2 {
			break
		}
		p := m[1]
		lp := strings.ToLower(p)
		if strings.Contains(lp, "/vendor/") {
			continue
		}
		if root := pathRoot(p); root != "" {
			addStack(root, p)
		}
	}

	// 6) Go：github.com/acme/portal/internal/...
	for _, m := range reGoModule.FindAllStringSubmatch(body, -1) {
		if stackCount >= maxStackFindings || len(m) < 2 {
			break
		}
		mod := strings.ToLower(m[1])
		if mod == "" {
			continue
		}
		addStack(mod, m[1])
		a.addToken("dev:stack:" + mod)
	}
}

func countFindings(a *analyzer, kind string) int {
	n := 0
	for _, f := range a.findings {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func hasAnyPrefixFold(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// orgDomainFromJava 从 Java 包名反推组织域名：com.acme.order → acme.com，
// cn.com.acme → acme.com.cn。无法判断时返回空。
func orgDomainFromJava(cls string) string {
	parts := strings.Split(cls, ".")
	if len(parts) < 2 {
		return ""
	}
	tld0 := strings.ToLower(parts[0])
	switch tld0 {
	case "com", "org", "net", "io", "gov", "edu", "co", "me", "dev", "app", "ai", "tech", "info", "biz", "cc", "tv", "xyz", "top", "vip", "club":
		if len(parts) < 2 || parts[1] == "" {
			return ""
		}
		return strings.ToLower(parts[1]) + "." + tld0
	case "cn":
		if len(parts) >= 3 {
			seg := strings.ToLower(parts[1])
			if seg == "com" || seg == "net" || seg == "org" || seg == "gov" || seg == "edu" || seg == "ac" || seg == "co" {
				return strings.ToLower(parts[2]) + "." + seg + ".cn"
			}
		}
	}
	return ""
}

// stackTokenSegment 取包名里代表组织/业务的第一段（小写），如 com.acme.order → acme，
// github.com/acme/portal → github.com/acme/portal 整体用于 Go。
func stackTokenSegment(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return ""
	}
	if strings.HasPrefix(root, "github.com/") || strings.HasPrefix(root, "gitlab.com/") || strings.HasPrefix(root, "gitee.com/") || strings.HasPrefix(root, "bitbucket.org/") {
		return strings.ToLower(root)
	}
	parts := strings.Split(root, ".")
	idx := 0
	if len(parts) > 1 {
		first := strings.ToLower(parts[0])
		if first == "com" || first == "org" || first == "net" || first == "cn" || first == "io" || first == "gov" || first == "edu" || first == "co" || first == "me" {
			if first == "cn" && len(parts) >= 3 {
				idx = 2
			} else {
				idx = 1
			}
		}
	}
	if idx >= len(parts) {
		return ""
	}
	seg := strings.ToLower(parts[idx])
	seg = strings.TrimSpace(seg)
	if seg == "" || len(seg) < 2 {
		return ""
	}
	return seg
}

// pathRoot 从源码路径里取业务包目录名：/app/acme/order/views.py → acme。
func pathRoot(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || strings.HasPrefix(seg, ":") {
			continue
		}
		lower := strings.ToLower(seg)
		if _, generic := genericPathRoots[lower]; generic {
			continue
		}
		if strings.Contains(seg, ".") {
			// 文件名（xxx.py/js/php）不是目录名
			continue
		}
		if len(lower) < 2 {
			continue
		}
		// 常见盘符/单字母目录跳过
		if len(lower) == 1 {
			continue
		}
		return lower
	}
	return ""
}

// ---------- 错误页标记 ----------

type pageMarker struct {
	Token  string
	Name   string
	Groups [][]string // 任一组内的 needle 全部出现（小写子串匹配）即命中
}

var pageMarkers = []pageMarker{
	{"spring-whitelabel", "Whitelabel Error Page", [][]string{{"whitelabel error page"}}},
	{"django-debug", "Django DEBUG 调试页", [][]string{{"debug = true", "you're seeing this error"}, {"django version:", "traceback (most recent call last)"}}},
	{"django-debug", "Django DisallowedHost 调试页", [][]string{{"disallowedhost at /", "django"}}},
	{"werkzeug-debugger", "Werkzeug 调试器", [][]string{{"werkzeug debugger"}}},
	{"flask-debug", "Flask/Jinja 调试页", [][]string{{"jinja2.exceptions", "traceback (most recent call last)"}}},
	{"tomcat-error", "Tomcat 错误报告", [][]string{{"apache tomcat/", "error report"}, {"http status 500", "exception report"}}},
	{"aspnet-ysod", "ASP.NET 黄页", [][]string{{"server error in '/' application"}, {"unhandled exception occurred", "stack trace:"}}},
	{"laravel-whoops", "Laravel Whoops/Ignition", [][]string{{"whoops, looks like something went wrong"}, {"whoops", "ignition"}, {"laravel", "whoops"}}},
	{"thinkphp-error", "ThinkPHP 错误页", [][]string{{"系统发生错误", "thinkphp"}, {"页面错误！请稍后再试"}}},
	{"rails-error", "Rails 错误页", [][]string{{"activerecord::recordnotfound"}, {"activerecord::statementinvalid"}, {"actioncontroller::routingerror"}, {"actionview::template::error"}}},
}

func analyzeErrorPages(a *analyzer, body string) {
	lower := strings.ToLower(body)
	for _, m := range pageMarkers {
		matched := false
		for _, group := range m.Groups {
			if containsAll(lower, group) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		a.add(KindErrorPage, m.Token, m.Name)
		a.addToken("dev:page:" + m.Token)
	}
}

func containsAll(haystack string, needles []string) bool {
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			return false
		}
	}
	return true
}

// ---------- API 错误信封字段 ----------

var reEnvelopeKey = regexp.MustCompile(`(?i)"(trace_?id|trace_?no|error_?code|err_?code|err_?no|biz_?code|biz_?no|tenant_?id|app_?id|log_?id|session_?id)"\s*:`)

func analyzeEnvelopeKeys(a *analyzer, body string) {
	seen := map[string]struct{}{}
	n := 0
	for _, m := range reEnvelopeKey.FindAllStringSubmatch(body, -1) {
		if len(m) < 2 {
			continue
		}
		key := strings.ToLower(m[1])
		key = strings.ReplaceAll(key, "_", "")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		a.add(KindEnvelope, key, strings.TrimSpace(m[0]))
		a.addToken("dev:apienvelope:" + key)
		n++
		if n >= maxEnvelopeFindings {
			break
		}
	}
}

// ---------- 微前端 / 前端元信息 ----------

var frontendMarkers = []struct {
	Needle string
	Token  string
	Name   string
}{
	{"__POWERED_BY_QIANKUN__", "qiankun", "qiankun 微前端"},
	{"__MICRO_APP_ENVIRONMENT__", "micro-app", "micro-app 微前端"},
	{"__WUJIE_", "wujie", "wujie 微前端"},
	{"__GARFISH__", "garfish", "garfish 微前端"},
	{"__SINGLE_SPA__", "single-spa", "single-spa 微前端"},
	{"__INITIAL_STATE__", "initial-state", "SSR 初始状态注入"},
}

var (
	reMetaGenerator = regexp.MustCompile(`(?is)<meta\s+[^>]*name\s*=\s*["']generator["'][^>]*>`)
	reMetaContent   = regexp.MustCompile(`(?is)content\s*=\s*["']([^"']+)["']`)
	reSlug          = regexp.MustCompile(`[^a-z0-9]+`)
)

func analyzeFrontend(a *analyzer, body string) {
	for _, m := range frontendMarkers {
		if strings.Contains(body, m.Needle) {
			a.add(KindFrontend, m.Token, m.Name)
			a.addToken("dev:frontend:" + m.Token)
		}
	}
	seen := map[string]struct{}{}
	for _, tag := range reMetaGenerator.FindAllString(body, -1) {
		cm := reMetaContent.FindStringSubmatch(tag)
		if len(cm) < 2 {
			continue
		}
		val := truncateRunes(singleLine(cm[1]), 80)
		if val == "" {
			continue
		}
		slug := slugifyMeta(val)
		if slug == "" {
			continue
		}
		if _, ok := seen[slug]; ok {
			continue
		}
		seen[slug] = struct{}{}
		a.add(KindMeta, val, truncateRunes(singleLine(tag), maxEvidenceRunes))
		a.addToken("dev:meta:generator:" + slug)
	}
}

func slugifyMeta(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = reSlug.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 40 {
		s = strings.TrimRight(s[:40], "-")
	}
	return s
}

// ---------- 工具函数 ----------

func singleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func lineAt(body string, idx int) string {
	if idx < 0 || idx >= len(body) {
		return ""
	}
	start := strings.LastIndex(body[:idx], "\n")
	if start < 0 {
		start = 0
	} else {
		start++
	}
	end := strings.IndexByte(body[idx:], '\n')
	if end < 0 {
		end = len(body)
	} else {
		end += idx
	}
	return strings.TrimSpace(body[start:end])
}

// keep unicode imported for rune-aware helpers in future extensions.
var _ = unicode.IsLetter
