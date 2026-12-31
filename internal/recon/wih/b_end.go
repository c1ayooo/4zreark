package wih

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

// C 端 → B 端串联线索（文章 §11）：只做 JS/HTML 文本的词法提取，
// 不执行 JS、不发起任何探测请求、不自动扫描派生出的 B 端域名。
//
// 提取三类线索：
//   - role_field：C 端 JS 中出现的角色/权限字段（isAdmin、userType、userRole、
//     role/permission 比较或配置），暗示后端权限模型存在 B 端角色；
//   - admin_path：JS/前端路由里残留的 admin/manage/console/backend 等路径；
//   - admin_host：由上述痕迹推导出的同根 B 端子域候选（admin./manage./console. 等），
//     只登记结果 + 候选池（人工确认），由结果回流逻辑决定是否进入授权范围。

const (
	// AuthHintRoleField 角色/权限字段线索。
	AuthHintRoleField = "role_field"
	// AuthHintAdminPath 管理端路径残留线索。
	AuthHintAdminPath = "admin_path"
	// AuthHintAdminHost 推导出的 B 端子域候选。
	AuthHintAdminHost = "admin_host"

	maxRoleHintsPerInput  = 10
	maxAdminPathsPerInput = 10
	maxAuthHintsPerInput  = 30
)

// AuthHint 一条 C 端→B 端权限线索。
type AuthHint struct {
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	Evidence string `json:"evidence,omitempty"`
}

var roleFieldRes = []*regexp.Regexp{
	// 命名独特的权限字段：任意位置出现即视为线索（minified 变量名不影响）。
	regexp.MustCompile(`(?i)\b(isAdmin|is_admin|isSuperAdmin|is_super_admin|userType|user_type|userRole|user_role|accountType|account_type|userLevel|user_level|permissionList|permissions|perms)\b`),
	// user.role / user.permissions 这类成员访问。
	regexp.MustCompile(`(?i)\.\s*(roles?|permissions?|perms?)\b`),
	// { "roles": [...] } / { role: ... } 字段定义。
	regexp.MustCompile(`(?i)["']\s*(roles?|permissions?|perms?)\s*["']\s*:`),
	// role: 'admin' / roles = ['ADMIN'] 这类取值。
	regexp.MustCompile(`(?i)\b(roles?)\s*[:=]\s*\[?\s*["']`),
}

var adminPathLiteralRe = regexp.MustCompile(`["'\x60](/[A-Za-z0-9_./%{}\-]{0,119})["'\x60]`)

// bEndPathTokens 管理端/权限语义路径片段（按 - _ 分词后精确匹配）。
var bEndPathTokens = map[string]struct{}{
	"admin": {}, "manage": {}, "manager": {}, "console": {}, "backend": {},
	"backoffice": {}, "backstage": {}, "ops": {}, "permission": {}, "permissions": {},
	"role": {}, "roles": {}, "system": {}, "internal": {}, "dashboard": {},
}

var bEndHostPrefixes = []string{"admin", "manage", "manager", "console", "backend", "backoffice", "ops"}

// snippetAround 截取命中位置前后的上下文（40 字节窗口），压成单行并限制长度，
// 作为证据保存；不包含命中位置之后过远的无关内容。
func snippetAround(s string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	lo := start - 40
	if lo < 0 {
		lo = 0
	}
	hi := end + 40
	if hi > len(s) {
		hi = len(s)
	}
	for lo > 0 && !utf8.RuneStart(s[lo]) {
		lo--
	}
	for hi < len(s) && !utf8.RuneStart(s[hi]) {
		hi++
	}
	ctx := strings.Join(strings.Fields(s[lo:hi]), " ")
	rs := []rune(ctx)
	if len(rs) > 120 {
		ctx = string(rs[:120])
	}
	return ctx
}

// ExtractRoleFields 从 JS/HTML 文本提取角色/权限字段线索（按字段名去重，保序）。
func ExtractRoleFields(baseURL, body string) []AuthHint {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]AuthHint, 0, maxRoleHintsPerInput)
	add := func(raw string, start, end int) bool {
		v := strings.TrimSpace(raw)
		if v == "" {
			return false
		}
		canon := strings.ToLower(v)
		if _, dup := seen[canon]; dup {
			return false
		}
		seen[canon] = struct{}{}
		out = append(out, AuthHint{Kind: AuthHintRoleField, Value: v, Evidence: snippetAround(body, start, end)})
		return len(out) >= maxRoleHintsPerInput
	}
	for _, re := range roleFieldRes {
		for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
			// 取最后一个参与捕获组的子串；无捕获组时取整段匹配。
			start, end := m[0], m[1]
			val := body[start:end]
			for gi := 2; gi+1 < len(m); gi += 2 {
				if m[gi] >= 0 && m[gi+1] > m[gi] {
					val = body[m[gi]:m[gi+1]]
					start, end = m[gi], m[gi+1]
				}
			}
			if add(val, start, end) {
				return out
			}
		}
	}
	return out
}

// isBEndPath 判断路径是否带管理端/权限语义。
func isBEndPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" || p == "/" || len(p) > 120 {
		return false
	}
	if isStaticPath(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		// 段内再按 - _ 分词：admin-api → admin, api；user_admin → user, admin
		for _, piece := range strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if _, ok := bEndPathTokens[piece]; ok {
				return true
			}
		}
	}
	return false
}

// ExtractAdminPaths 从 JS/HTML 文本的字面量路径里提取管理端/权限路径线索。
// 只提取同源绝对路径（以 / 开头），去 query，去静态资源，按路径去重。
func ExtractAdminPaths(baseURL, body string) []AuthHint {
	if _, err := url.Parse(strings.TrimSpace(baseURL)); err != nil || strings.TrimSpace(body) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]AuthHint, 0, maxAdminPathsPerInput)
	for _, m := range adminPathLiteralRe.FindAllStringSubmatchIndex(body, -1) {
		if len(m) < 4 {
			continue
		}
		path := body[m[2]:m[3]]
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		path = strings.TrimRight(path, "/")
		if !isBEndPath(path) {
			continue
		}
		if _, dup := seen[path]; dup {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, AuthHint{Kind: AuthHintAdminPath, Value: path, Evidence: snippetAround(body, m[0], m[1])})
		if len(out) >= maxAdminPathsPerInput {
			break
		}
	}
	return out
}

// registrableDomain 提取可注册根域（eTLD+1）；IP、localhost、解析失败返回空串。
func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || host == "localhost" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return root
}

// DeriveBEndHosts 由目标主机推导同根 B 端子域候选。仅在 JS 里已经出现角色/权限
// 或管理端路径痕迹时才值得调用——没有痕迹时凭空猜 admin 子域只会制造噪音。
func DeriveBEndHosts(baseURL string) []string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Hostname() == "" {
		return nil
	}
	root := registrableDomain(u.Hostname())
	if root == "" {
		return nil
	}
	current := strings.ToLower(u.Hostname())
	seen := make(map[string]struct{}, len(bEndHostPrefixes))
	out := make([]string, 0, len(bEndHostPrefixes))
	for _, prefix := range bEndHostPrefixes {
		host := prefix + "." + root
		if host == current {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// ExtractBEndHints 汇总一次 JS/HTML 文本的 C 端→B 端权限线索：
// 角色字段 + 管理端路径；只要出现任一痕迹，就追加同根 B 端子域候选。
// 结果为纯词法提取，调用方只应把它登记为结果/候选，不自动探测。
func ExtractBEndHints(baseURL, body string) []AuthHint {
	body = strings.TrimSpace(body)
	if strings.TrimSpace(baseURL) == "" || body == "" {
		return nil
	}
	roleHints := ExtractRoleFields(baseURL, body)
	pathHints := ExtractAdminPaths(baseURL, body)
	if len(roleHints) == 0 && len(pathHints) == 0 {
		return nil
	}
	out := make([]AuthHint, 0, len(roleHints)+len(pathHints)+len(bEndHostPrefixes))
	out = append(out, roleHints...)
	out = append(out, pathHints...)
	if len(out) > maxAuthHintsPerInput {
		out = out[:maxAuthHintsPerInput]
	}
	for _, host := range DeriveBEndHosts(baseURL) {
		if len(out) >= maxAuthHintsPerInput {
			break
		}
		out = append(out, AuthHint{
			Kind:     AuthHintAdminHost,
			Value:    host,
			Evidence: "由 C 端 JS 权限/管理端痕迹推导的同根 B 端子域候选",
		})
	}
	return out
}
