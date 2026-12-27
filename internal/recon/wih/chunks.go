package wih

// chunks.go chunk 瀑布展开（§3.3「WIH chunk 瀑布展开」）：
//
//	入口 HTML → 引用的 chunk JS → chunk 里再引用的 chunk → ……（最多 4 层）
//
// 现代前端（Webpack/Vite/Next.js）把业务代码拆进按需加载的 chunk，接口候选
// 大多藏在深层 chunk 里，入口 HTML 的词法提取只能捞到一小撮。这里把每一层
// 抓到的正文（HTML 或 JS 都一样）喂给既有提取器 ExtractEndpoints，提取结果
// 与入口页合并去重，走既有 WIH 探测落点。
//
// 预算纪律：每站最多抓 maxChunksPerSite 个 chunk、每个 chunk 限长
// maxChunkBytes、深度最多 maxChunkDepth 层、候选总量封顶 maxWaterfallCandidates，
// 随时响应 ctx 取消。

import (
	"context"
	"net/url"
	"regexp"
	"strings"
)

const (
	// maxChunkDepth 瀑布层数：入口页算第 1 层，chunk 再展开 3 层，共 4 级。
	maxChunkDepth = 4
	// maxChunksPerSite 每站最多抓取的 chunk 数（含入口页之后的全部层级）。
	maxChunksPerSite = 50
	// maxChunkBytes 单个 chunk 的下载上限。业务 chunk 通常 <1MiB，更大的
	// 是打包进来的第三方库，接口密度极低。
	maxChunkBytes = 1 << 20
	// maxWaterfallCandidates 瀑布产出候选总量上限，防大站把下游探测预算
	// 之前的内存撑爆（下游 ProbeSite 自身还有 MaxCandidatesPerSite 闸）。
	maxWaterfallCandidates = 300
)

// ChunkFetcher 抓取一个 URL 的正文；ok=false 表示请求失败。
// 生产实现是 Prober.FetchPage（同源重定向约束 + safehttp 连接级守卫），
// 测试注入内存 map。
type ChunkFetcher func(ctx context.Context, rawURL string, maxBytes int64) (body string, contentType string, ok bool)

// chunkURLPattern 从正文（HTML 的 script src、JS 的字符串字面量）里抓
// 以 .js 结尾的引号内字符串。引号用字符类（RE2 无反向引用，不认模板字符串）。
var chunkURLPattern = regexp.MustCompile(`["']([^"']{1,300}\.js)["']`)

// ExtractChunkURLs 从正文提取同源 chunk 脚本候选，归一化为绝对 URL、
// 同 host 过滤、按首次出现顺序去重。query 保留（部分 CDN 要求签名参数），
// fragment 丢弃。
func ExtractChunkURLs(baseURL, body string) []string {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || base.Host == "" || body == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, m := range chunkURLPattern.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" {
			continue
		}
		// 纯文件名（无路径分隔符）也算 chunk 引用（如 "chunk.abc.js"），
		// 按 base 所在目录解析；其余按 URL 规则解析。
		target := raw
		if strings.HasPrefix(target, "//") {
			target = base.Scheme + ":" + target // 协议相对：补基准协议
		}
		ref, err := url.Parse(target)
		if err != nil {
			continue
		}
		if strings.Contains(target, "://") {
			switch ref.Scheme {
			case "http", "https":
			default:
				continue // data:/javascript: 等非 http(s) 直接排除
			}
		}
		resolved := base.ResolveReference(ref)
		if resolved.Host != base.Host {
			continue // 跨域 CDN/第三方脚本不在同源瀑布范围内
		}
		ref.Fragment = ""
		u := resolved.String()
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// Waterfall chunk 瀑布：以 firstBody（入口页正文，已由调用方抓好）为第 1 层，
// 逐层提取 chunk URL 并抓取展开，把每层正文喂给 ExtractEndpoints。
// 返回瀑布发现的候选（不含 entryCandidates——合并去重由调用方做，入口页候选
// 优先级更高）。
func Waterfall(ctx context.Context, entryURL, firstBody string, fetch ChunkFetcher) []EndpointCandidate {
	if ctx.Err() != nil || fetch == nil {
		return nil
	}
	base, err := url.Parse(strings.TrimSpace(entryURL))
	if err != nil || base.Host == "" {
		return nil
	}

	seenPath := make(map[string]struct{}, 64)
	seenURL := map[string]bool{normalizeKey(entryURL): true}
	fetched := 0
	queue := ExtractChunkURLs(entryURL, firstBody)

	var out []EndpointCandidate
	// 第 depth 层：抓 queue 里的 URL，提取候选 + 展开下一层。
	// 入口正文是第 1 层（由调用方抓好，不占 fetched 预算），chunk 从第 2 层起。
	for depth := 1; depth < maxChunkDepth && len(queue) > 0; depth++ {
		var next []string
		for _, u := range queue {
			if ctx.Err() != nil || fetched >= maxChunksPerSite || len(out) >= maxWaterfallCandidates {
				return out
			}
			body, _, ok := fetch(ctx, u, maxChunkBytes)
			if !ok {
				continue
			}
			fetched++
			for _, c := range ExtractEndpoints(u, body) {
				if _, dup := seenPath[c.Path]; dup {
					continue
				}
				seenPath[c.Path] = struct{}{}
				out = append(out, c)
				if len(out) >= maxWaterfallCandidates {
					return out
				}
			}
			for _, cu := range ExtractChunkURLs(u, body) {
				key := normalizeKey(cu)
				if !seenURL[key] {
					seenURL[key] = true
					next = append(next, cu)
				}
			}
		}
		queue = next
	}
	return out
}

// normalizeKey URL 去重键：小写 host、去尾斜杠差异。query 保留参与去重。
func normalizeKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.ToLower(raw)
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	key := u.String()
	return strings.TrimSuffix(key, "?")
}
