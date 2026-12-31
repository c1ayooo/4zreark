package wih

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// APIDocProbePaths 常见 API 文档/契约端点。WIH 只做受控 GET/HEAD 探测，
// 发现 OpenAPI/Swagger JSON 后解析 paths 继续走同一预算与同源约束。
var APIDocProbePaths = []string{
	"/v2/api-docs",
	"/v3/api-docs",
	"/v3/api-docs/swagger-config",
	"/openapi.json",
	"/swagger-ui.html",
	"/swagger-ui/index.html",
	"/swagger-resources",
	"/api-docs",
}

// APIDocProbeCandidates 返回 API 文档探测候选，供 WihProbe 与 JS 候选一起探测。
func APIDocProbeCandidates() []EndpointCandidate {
	out := make([]EndpointCandidate, 0, len(APIDocProbePaths))
	for _, p := range APIDocProbePaths {
		out = append(out, EndpointCandidate{Path: p, Source: "apidoc_probe", Raw: p})
	}
	return out
}

const maxAPIDocPaths = 120

// ParseOpenAPIDoc 从 Swagger 2.0 / OpenAPI 3 文档中解析出接口路径。
// 只接受带 swagger/openapi 版本标记且 paths 非空的 JSON；路径按字典序输出，
// 拼上 basePath（Swagger 2.0），丢弃根路径与静态资源。
func ParseOpenAPIDoc(body []byte) []EndpointCandidate {
	if len(body) == 0 {
		return nil
	}
	var doc struct {
		Swagger  string                     `json:"swagger"`
		OpenAPI  string                     `json:"openapi"`
		BasePath string                     `json:"basePath"`
		Paths    map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if doc.Swagger == "" && doc.OpenAPI == "" {
		return nil
	}
	if len(doc.Paths) == 0 {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(doc.BasePath), "/")
	keys := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	seen := make(map[string]struct{}, len(keys))
	out := make([]EndpointCandidate, 0, 32)
	for _, raw := range keys {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimRight(p, "/")
		if p == "" {
			// 文档根路径 "/" 不是可探测接口，跳过（basePath 拼接前判断）
			continue
		}
		full := p
		if base != "" {
			full = base + "/" + strings.TrimLeft(p, "/")
		}
		if !strings.HasPrefix(full, "/") {
			full = "/" + full
		}
		if full == "/" || isStaticPath(full) {
			continue
		}
		if _, dup := seen[full]; dup {
			continue
		}
		seen[full] = struct{}{}
		// OpenAPI 路径模板 {id} 保留原样：探测时按路径发送，由目标返回 400/404/401
		// 等真实状态参与可验证性判断，不擅自替换参数。
		out = append(out, EndpointCandidate{Path: full, Source: "swagger", Raw: raw})
		if len(out) >= maxAPIDocPaths {
			break
		}
	}
	return out
}

var spaRoutePatterns = []*regexp.Regexp{
	// { path: "/order/list" } / router 配置里的 path
	regexp.MustCompile(`\bpath\s*:\s*["'](/[^"'\s]{1,180})["']`),
	// { to: "/login" } / <Route to>
	regexp.MustCompile(`\bto\s*:\s*["'](/[^"'\s]{1,180})["']`),
	// { redirect: "/dashboard" }
	regexp.MustCompile(`\bredirect\s*:\s*["'](/[^"'\s]{1,180})["']`),
}

// ExtractSPARoutes 从 JS/HTML 文本中提取 SPA 前端路由表（path/to/redirect 配置中的
// 同源绝对路径）。只做词法匹配，不执行 JS；归一去 query 与静态资源，按路径去重。
func ExtractSPARoutes(baseURL, body string) []EndpointCandidate {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || base.Host == "" || body == "" {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]EndpointCandidate, 0, 16)
	for _, re := range spaRoutePatterns {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			raw := strings.TrimSpace(m[1])
			path, ok := normalizeCandidate(base, raw)
			if !ok {
				continue
			}
			if _, dup := seen[path]; dup {
				continue
			}
			seen[path] = struct{}{}
			out = append(out, EndpointCandidate{Path: path, Source: "spa_route", Raw: raw})
			if len(out) >= maxCandidatesPerInput {
				return out
			}
		}
	}
	return out
}

var envHostPattern = regexp.MustCompile(`https?://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,250})\.[A-Za-z]{2,}(?::\d{1,5})?`)

// envHostMarkers 环境前缀/后缀标记：test、dev、staging、uat、pre、gray、sit、
// beta、qa、demo、internal、sandbox、mock 等。按 host 标签分词精确匹配，
// 避免 "attest"、"contest" 之类误报。
var envHostMarkers = map[string]struct{}{
	"test": {}, "dev": {}, "staging": {}, "stage": {}, "uat": {}, "pre": {},
	"preprod": {}, "gray": {}, "grey": {}, "sit": {}, "beta": {}, "qa": {},
	"demo": {}, "internal": {}, "sandbox": {}, "mock": {},
}

func hostTokenHasEnvMarker(token string) bool {
	t := strings.ToLower(token)
	if _, ok := envHostMarkers[t]; ok {
		return true
	}
	// test2 / dev01 这类带数字后缀的环境标签
	for marker := range envHostMarkers {
		if strings.HasPrefix(t, marker) && len(t) > len(marker) {
			rest := t[len(marker):]
			allDigit := true
			for _, r := range rest {
				if r < '0' || r > '9' {
					allDigit = false
					break
				}
			}
			if allDigit {
				return true
			}
		}
	}
	return false
}

// ExtractEnvHosts 从 JS/HTML 文本中提取带环境标记的外部主机（测试/预发/灰度/内网
// 等），返回归一化 origin（scheme://host[:port]）列表。只提取不探测，避免把扫描
// 流量误打到未授权域名；结果供人工/后续任务确认后使用。
func ExtractEnvHosts(baseURL, body string) []string {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || base.Host == "" || body == "" {
		return nil
	}
	baseHost := strings.ToLower(base.Hostname())
	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	for _, raw := range envHostPattern.FindAllString(body, -1) {
		u, perr := url.Parse(raw)
		if perr != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == baseHost || host == "localhost" {
			continue
		}
		matched := false
		for _, label := range strings.Split(host, ".") {
			for _, token := range strings.FieldsFunc(label, func(r rune) bool { return r == '-' || r == '_' }) {
				if hostTokenHasEnvMarker(token) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			continue
		}
		origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		if _, dup := seen[origin]; dup {
			continue
		}
		seen[origin] = struct{}{}
		out = append(out, origin)
		if len(out) >= 20 {
			break
		}
	}
	return out
}
