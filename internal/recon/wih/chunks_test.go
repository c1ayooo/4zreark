package wih

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// memFetcher 内存 chunk 站：url -> 正文。记录每次抓取的 URL 与 maxBytes。
type memFetcher struct {
	pages     map[string]string
	fetched   []string
	maxBytes  []int64
	missingOK bool // 未命中 URL 返回 ok=true 空正文（默认 false）
}

func (m *memFetcher) fetch(_ context.Context, u string, max int64) (string, string, bool) {
	m.fetched = append(m.fetched, u)
	m.maxBytes = append(m.maxBytes, max)
	body, ok := m.pages[u]
	if !ok {
		return "", "", m.missingOK
	}
	return body, "application/javascript", true
}

func hasStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// 用例 1：ExtractChunkURLs 同 host 保留、跨域/非 http 协议丢弃、去重保序。
func TestExtractChunkURLs(t *testing.T) {
	base := "https://example.com/"
	body := `<script src="/_next/static/chunks/main-app-abc.js"></script>` +
		`var m={"./c1":"static/js/c1.9f8a.chunk.js"};import("./chunk2.js");` +
		`x("https://cdn.other.com/lib.js");y("//example.com/proto.js");z("data:text/js,a.js");` +
		`dup("/_next/static/chunks/main-app-abc.js")`
	got := ExtractChunkURLs(base, body)
	want := []string{
		"https://example.com/_next/static/chunks/main-app-abc.js",
		"https://example.com/static/js/c1.9f8a.chunk.js",
		"https://example.com/chunk2.js",
		"https://example.com/proto.js",
	}
	if len(got) != len(want) {
		t.Fatalf("应提取 %d 个同源 chunk（got %v）", len(want), got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("第 %d 个应为 %s，got %s", i, w, got[i])
		}
	}
}

// 用例 2：瀑布逐层抓取并喂提取器——chunk 深处的接口候选被捞出。
func TestWaterfallExtractsDeepCandidates(t *testing.T) {
	m := &memFetcher{pages: map[string]string{
		"https://example.com/static/js/c1.js": `fetch("/api/from-c1");import("./c2.js")`,
		"https://example.com/static/js/c2.js": `axios.get("/api/from-c2");import("./c3.js")`,
		"https://example.com/static/js/c3.js": `var p="/api/from-c3"`,
	}}
	entryBody := `<script src="/static/js/c1.js"></script>`
	got := Waterfall(context.Background(), "https://example.com/", entryBody, m.fetch)

	for _, want := range []string{"/api/from-c1", "/api/from-c2", "/api/from-c3"} {
		found := false
		for _, c := range got {
			if c.Path == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("深层候选 %s 应被提取，got %+v", want, got)
		}
	}
	if len(m.fetched) != 3 {
		t.Fatalf("应按瀑布抓 3 个 chunk，got %v", m.fetched)
	}
}

// 用例 3：深度上限——链条第 4 层以后的 chunk 不再抓取。
func TestWaterfallDepthCap(t *testing.T) {
	pages := map[string]string{}
	for i := 1; i <= 6; i++ {
		body := fmt.Sprintf(`var p="/api/deep-%d";`, i)
		if i < 6 {
			body += fmt.Sprintf(`import("./deep-%d.js")`, i+1)
		}
		pages[fmt.Sprintf("https://example.com/static/js/deep-%d.js", i)] = body
	}
	m := &memFetcher{pages: pages}
	entryBody := `<script src="/static/js/deep-1.js"></script>`
	got := Waterfall(context.Background(), "https://example.com/", entryBody, m.fetch)

	if len(m.fetched) != 3 {
		t.Fatalf("4 级瀑布最多再抓 3 层 chunk，got %d: %v", len(m.fetched), m.fetched)
	}
	// 第 4 层内容（deep-3.js）的候选在，第 5 层（deep-4.js）的候选不在
	if !hasStr(candPaths(got), "/api/deep-3") || hasStr(candPaths(got), "/api/deep-4") {
		t.Fatalf("深度截断不对，got %v", candPaths(got))
	}
}

// 用例 4：每站 chunk 抓取上限 50。
func TestWaterfallSiteCap(t *testing.T) {
	pages := map[string]string{}
	var sb strings.Builder
	for i := 0; i < 60; i++ {
		u := fmt.Sprintf("https://example.com/static/js/c%02d.js", i)
		pages[u] = fmt.Sprintf(`var p="/api/c%02d"`, i)
		fmt.Fprintf(&sb, `<script src="/static/js/c%02d.js"></script>`, i)
	}
	m := &memFetcher{pages: pages}
	got := Waterfall(context.Background(), "https://example.com/", sb.String(), m.fetch)
	if len(m.fetched) != maxChunksPerSite {
		t.Fatalf("抓取应封顶 %d，got %d", maxChunksPerSite, len(m.fetched))
	}
	if len(got) != maxChunksPerSite {
		t.Fatalf("候选应与抓取数一致，got %d", len(got))
	}
}

// 用例 5：单文件大小上限透传给 fetcher。
func TestWaterfallByteCapPassed(t *testing.T) {
	m := &memFetcher{pages: map[string]string{
		"https://example.com/static/js/c1.js": `var p="/api/c1"`,
	}}
	entryBody := `<script src="/static/js/c1.js"></script>`
	_ = Waterfall(context.Background(), "https://example.com/", entryBody, m.fetch)
	if len(m.maxBytes) != 1 || m.maxBytes[0] != maxChunkBytes {
		t.Fatalf("fetcher 应收到单文件上限 %d，got %v", maxChunkBytes, m.maxBytes)
	}
}

// 用例 6：跨域 chunk 不抓取；失败 chunk 不计入预算并跳过。
func TestWaterfallSkipsOffsiteAndFailures(t *testing.T) {
	m := &memFetcher{pages: map[string]string{
		"https://example.com/static/js/good.js": `var p="/api/good"`,
	}}
	entryBody := `<script src="https://evil.example.net/steal.js"></script>` +
		`<script src="/static/js/missing.js"></script>` +
		`<script src="/static/js/good.js"></script>`
	got := Waterfall(context.Background(), "https://example.com/", entryBody, m.fetch)
	if len(m.fetched) != 2 || !hasStr(m.fetched, "https://example.com/static/js/missing.js") {
		t.Fatalf("跨域 chunk 不应抓取，缺失 chunk 应尝试一次，got %v", m.fetched)
	}
	if len(got) != 1 || got[0].Path != "/api/good" {
		t.Fatalf("应只产出 good chunk 的候选，got %+v", got)
	}
}

// 用例 7：候选总量封顶。
func TestWaterfallCandidateCap(t *testing.T) {
	pages := map[string]string{}
	var sb strings.Builder
	for i := 0; i < 60; i++ {
		u := fmt.Sprintf("https://example.com/static/js/c%02d.js", i)
		// 每个 chunk 产出 6 条候选
		var b strings.Builder
		for j := 0; j < 6; j++ {
			fmt.Fprintf(&b, `var p%d="/api/c%02d-%d";`, j, i, j)
		}
		pages[u] = b.String()
		fmt.Fprintf(&sb, `<script src="/static/js/c%02d.js"></script>`, i)
	}
	m := &memFetcher{pages: pages}
	got := Waterfall(context.Background(), "https://example.com/", sb.String(), m.fetch)
	if len(got) != maxWaterfallCandidates {
		t.Fatalf("候选应封顶 %d，got %d", maxWaterfallCandidates, len(got))
	}
}

// 用例 8：非法入口与 nil fetcher。
func TestWaterfallInvalidInput(t *testing.T) {
	if got := Waterfall(context.Background(), "nohost", "", func(context.Context, string, int64) (string, string, bool) { return "", "", true }); got != nil {
		t.Fatalf("无 host 入口应返回 nil，got %+v", got)
	}
	if got := Waterfall(context.Background(), "https://example.com/", "", nil); got != nil {
		t.Fatalf("nil fetcher 应返回 nil，got %+v", got)
	}
}

func candPaths(cands []EndpointCandidate) []string {
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.Path)
	}
	return out
}
