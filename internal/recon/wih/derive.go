package wih

import (
	"net/url"
	"strconv"
	"strings"
)

// 报错 sibling 与业务语义推导（文章 §3.4/§3.5）：
//   - 业务语义：/api/v1/order 这类实体路径 → 追加 list/detail/create/update/delete/
//     export/import/cancel 动作词；
//   - ID sibling：/api/v1/user/order/123 → /api/v1/user/order/124（±1），以及
//     /api/v1/user/order/list、/api/v1/user/order/detail；
//   - 报错回显：一次 4xx/5xx 响应正文回显了被测路径时，才按上述规则展开 sibling
//     候选（不盲扫：没有回显就不推导）。
// 全部是纯词法静态推导，不发起任何请求；是否探测由上游 WIH 模块的受控预算决定。

const (
	// MaxSemanticDerivedPerSite 单次从基础候选推导出的语义候选上限。
	MaxSemanticDerivedPerSite = 60
	// MaxErrorEchoChecks 单站点最多检查多少个错误响应正文是否回显路径。
	MaxErrorEchoChecks = 6
	// MaxErrorEchoSiblings 单站点从报错回显最多推导出的 sibling 候选数。
	MaxErrorEchoSiblings = 12
)

// semanticActionVerbs 业务实体路径的动作词扩展顺序（与文章顺序一致，再补充常见 CRUD）。
var semanticActionVerbs = []string{
	"list", "detail", "create", "update", "delete", "export", "import", "cancel",
	"add", "edit", "remove", "query", "search", "save", "info", "get", "status",
}

// semanticSkipLastSegments 本身就是动作/页面/静态资源名的最后一段，不再追加动作词。
var semanticSkipLastSegments = map[string]struct{}{
	"list": {}, "detail": {}, "create": {}, "update": {}, "delete": {}, "export": {},
	"import": {}, "cancel": {}, "add": {}, "edit": {}, "remove": {}, "query": {},
	"search": {}, "save": {}, "info": {}, "get": {}, "status": {}, "index": {},
	"login": {}, "logout": {}, "register": {}, "static": {}, "assets": {},
}

// splitPathLast 把路径拆成「前缀（不含最后一段）」与「最后一段」，并去掉 query/fragment
// 与尾部斜杠。解析失败或只剩根路径时 ok=false。
func splitPathLast(raw string) (prefix, last, clean string, ok bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", "", "", false
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if u, err := url.Parse(p); err == nil && u.IsAbs() {
		p = u.Path
	}
	p = strings.TrimRight(p, "/")
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", "", "", false
	}
	idx := strings.LastIndex(p, "/")
	if idx <= 0 || idx == len(p)-1 {
		return "", "", "", false
	}
	return p[:idx], p[idx+1:], p, true
}

// numericSegment 纯数字段（长度 ≤ 9，避免把年份/长编码当自增 ID）。
func numericSegment(seg string) (int, bool) {
	if seg == "" || len(seg) > 9 {
		return 0, false
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(seg)
	return n, err == nil
}

// looksLikeEntitySegment 可作为业务实体的最后一段：纯字母数字/下划线/连字符，非文件、
// 非模板参数、非纯数字。
func looksLikeEntitySegment(seg string) bool {
	if len(seg) < 2 || len(seg) > 40 {
		return false
	}
	if _, ok := semanticSkipLastSegments[strings.ToLower(seg)]; ok {
		return false
	}
	if strings.ContainsAny(seg, ".{}*:") {
		return false
	}
	if _, isNum := numericSegment(seg); isNum {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// DeriveSemanticCandidates 从已提取的基础候选按业务语义推导动作路径与 ID 邻居。
// 返回值只包含基础候选里没有的新路径，按输入顺序确定性输出，并受
// MaxSemanticDerivedPerSite 封顶；静态资源与模板参数不参与推导。
func DeriveSemanticCandidates(base []EndpointCandidate) []EndpointCandidate {
	if len(base) == 0 {
		return nil
	}
	known := make(map[string]struct{}, len(base))
	for _, c := range base {
		if p := strings.TrimSpace(c.Path); p != "" {
			known[strings.TrimRight(p, "/")] = struct{}{}
		}
		if _, _, clean, ok := splitPathLast(c.Path); ok {
			known[clean] = struct{}{}
		}
	}
	out := make([]EndpointCandidate, 0, 16)
	seen := make(map[string]struct{}, 64)
	add := func(p, src, raw string) bool {
		if len(out) >= MaxSemanticDerivedPerSite {
			return false
		}
		if p == "" || p == "/" || isStaticPath(p) {
			return true
		}
		if _, dup := known[p]; dup {
			return true
		}
		if _, dup := seen[p]; dup {
			return true
		}
		seen[p] = struct{}{}
		out = append(out, EndpointCandidate{Path: p, Source: src, Raw: raw})
		return len(out) < MaxSemanticDerivedPerSite
	}
	for _, c := range base {
		prefix, last, clean, ok := splitPathLast(c.Path)
		if !ok {
			continue
		}
		if n, isNum := numericSegment(last); isNum {
			// /order/123 → /order/124、/order/122、/order/list、/order/detail
			if !add(prefix+"/"+strconv.Itoa(n+1), "semantic_sibling", clean) {
				return out
			}
			if n > 1 {
				if !add(prefix+"/"+strconv.Itoa(n-1), "semantic_sibling", clean) {
					return out
				}
			}
			if !add(prefix+"/list", "semantic_verb", clean) {
				return out
			}
			if !add(prefix+"/detail", "semantic_verb", clean) {
				return out
			}
			continue
		}
		if !looksLikeEntitySegment(last) {
			continue
		}
		// 去掉单复数差异的重复动作词已由去重表保证不重复。
		for _, verb := range semanticActionVerbs {
			if !add(clean+"/"+verb, "semantic_verb", clean) {
				return out
			}
		}
	}
	return out
}

// ErrorEchoSiblings 检查一次错误响应正文是否回显了被测路径；只有回显时才按最后
// 一段推导 sibling 候选：
//   - 纯数字尾段：±1 的 ID 邻居；
//   - 动作基准路径（数字尾段取前缀，实体尾段取完整路径）+ /list、/detail。
//
// 仅对 4xx/5xx 生效；正文为空或不回显返回 nil；受 MaxErrorEchoSiblings 封顶。
func ErrorEchoSiblings(requestURL string, statusCode int, body string) []EndpointCandidate {
	if statusCode < 400 || statusCode > 599 || strings.TrimSpace(body) == "" {
		return nil
	}
	prefix, last, clean, ok := splitPathLast(requestURL)
	if !ok {
		return nil
	}
	// 路径回显识别：原样、JSON 转义斜杠（\/）、URL 转义、去掉前导斜杠。
	needles := []string{clean, strings.ReplaceAll(clean, "/", `\/`)}
	if esc := url.PathEscape(clean); esc != "" {
		needles = append(needles, esc)
	}
	echoed := false
	for _, n := range needles {
		if n != "" && strings.Contains(body, n) {
			echoed = true
			break
		}
	}
	if !echoed {
		return nil
	}

	out := make([]EndpointCandidate, 0, 4)
	seen := make(map[string]struct{}, 8)
	add := func(p string) bool {
		if p == "" || p == "/" || isStaticPath(p) {
			return true
		}
		if _, dup := seen[p]; dup {
			return true
		}
		seen[p] = struct{}{}
		out = append(out, EndpointCandidate{Path: p, Source: "error_sibling", Raw: clean})
		return len(out) < MaxErrorEchoSiblings
	}
	if n, isNum := numericSegment(last); isNum {
		if !add(prefix + "/" + strconv.Itoa(n+1)) {
			return out
		}
		if n > 1 {
			if !add(prefix + "/" + strconv.Itoa(n-1)) {
				return out
			}
		}
		if !add(prefix + "/list") {
			return out
		}
		if !add(prefix + "/detail") {
			return out
		}
		return out
	}
	if looksLikeEntitySegment(last) {
		if !add(clean + "/list") {
			return out
		}
		if !add(clean + "/detail") {
			return out
		}
	}
	return out
}
