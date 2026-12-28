// Package subdomain 被动子域枚举：证书透明日志（crt.sh）+ 公开被动 DNS
// （HackerTarget / AlienVault OTX / RapidDNS）+ 可选 SecurityTrails API。
// 对应 srcradar 的 subfinder 被动面，纯 Go 实现，只做信息收集类的公开数据查询。
package subdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/outbound"
)

// Hit 单条被动发现结果。
type Hit struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// HistoryRecord 一条历史解析记录（被动 DNS 源附带：某主机曾经解析到某 IP，
// 以及该解析被观测到的首见/末见时间）。挂 CDN 之前的 A 记录是源站发现的
// 首选证据；此前 OTX 已在返回这份数据，解析时只取了 hostname。
// FirstSeen/LastSeen 为零值表示源未提供。
type HistoryRecord struct {
	Host      string    `json:"host"`
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"first_seen"` // 零值 = 源未提供
	LastSeen  time.Time `json:"last_seen"`  // 零值 = 源未提供
	Source    string    `json:"source"`
}

// otxSource 是 AlienVault OTX 在 Result.PerSrc / HistoryRecord.Source 里的源名。
const otxSource = "alienvault_otx"

// Options 枚举开关与凭据。
type Options struct {
	// Client 可选注入 HTTP 客户端（出站代理等）；nil 时用内置默认。
	Client             *http.Client
	EnableCT           bool   // crt.sh / CertSpotter 证书透明（免 key）
	EnablePassiveDNS   bool   // HackerTarget / AlienVault OTX / RapidDNS（免 key）
	EnableCNPassiveDNS bool   // 国内被动源：千讯 / ip138 / chinaz Alexa（免 key）
	SecurityTrailsKey  string // 可选；非空时启用 SecurityTrails 子域 API
	Timeout            time.Duration
	Limit              int // 单源结果上限（防 API 失控），0 = 不限
}

// SourceEnabled 返回至少启用了源。
func (o Options) SourceEnabled() bool {
	return o.EnableCT || o.EnablePassiveDNS || o.EnableCNPassiveDNS || strings.TrimSpace(o.SecurityTrailsKey) != ""
}

// Result 聚合去重后的发现结果。
type Result struct {
	Hits   []Hit             `json:"hits"`
	PerSrc map[string]int    `json:"per_source"`
	Errors map[string]string `json:"errors,omitempty"`
	// History 被动源附带的历史解析记录（按 host+ip 合并：首见取最早、
	// 末见取最晚）。不是每个源都有；没有即为空切片。
	History []HistoryRecord `json:"history,omitempty"`
}

// Enumerate 并发查询全部启用源，聚合去重。单源失败不影响其他源。
func Enumerate(ctx context.Context, domain string, opts Options) (*Result, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, fmt.Errorf("主域无效: %q", domain)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 45 * time.Second
	}
	client := opts.Client
	if client == nil {
		// 被动收集源走代理设置页的 recon 配置（每次枚举时取，热生效）。
		client = outbound.HTTPClient("recon", opts.Timeout)
	}

	// srcOut 单源的产出：子域命中 + 可选的历史解析记录。
	type srcOut struct {
		hits    []Hit
		history []HistoryRecord
	}
	type srcResult struct {
		name    string
		hits    []Hit
		history []HistoryRecord
		err     error
	}
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []srcResult
	)
	// hitsOnly 把只产出子域的源函数适配成 srcOut 形态（多数源没有历史记录）。
	hitsOnly := func(fn func() ([]Hit, error)) func() (srcOut, error) {
		return func() (srcOut, error) {
			hits, err := fn()
			return srcOut{hits: hits}, err
		}
	}
	run := func(name string, fn func() (srcOut, error)) {
		defer wg.Done()
		out, err := fn()
		mu.Lock()
		defer mu.Unlock()
		results = append(results, srcResult{name: name, hits: out.hits, history: out.history, err: err})
	}

	if opts.EnableCT {
		wg.Add(1)
		go run("ct_logs", hitsOnly(func() ([]Hit, error) { return queryCrtSh(ctx, client, domain, opts.Limit) }))
		wg.Add(1)
		go run("certspotter", hitsOnly(func() ([]Hit, error) { return queryCertSpotter(ctx, client, domain, opts.Limit) }))
	}
	if opts.EnablePassiveDNS {
		wg.Add(1)
		go run("passive_dns", hitsOnly(func() ([]Hit, error) { return queryHackerTarget(ctx, client, domain, opts.Limit) }))
		wg.Add(1)
		go run("alienvault_otx", func() (srcOut, error) {
			hits, history, err := queryAlienVaultOTX(ctx, client, domain, opts.Limit)
			return srcOut{hits: hits, history: history}, err
		})
		wg.Add(1)
		go run("rapiddns", hitsOnly(func() ([]Hit, error) { return queryRapidDNS(ctx, client, domain, opts.Limit) }))
	}
	if opts.EnableCNPassiveDNS {
		wg.Add(1)
		go run("qianxun", hitsOnly(func() ([]Hit, error) { return queryQianxun(ctx, client, domain, opts.Limit) }))
		wg.Add(1)
		go run("ip138", hitsOnly(func() ([]Hit, error) { return queryIP138(ctx, client, domain, opts.Limit) }))
		wg.Add(1)
		go run("chinaz_alexa", hitsOnly(func() ([]Hit, error) { return queryChinazAlexa(ctx, client, domain, opts.Limit) }))
	}
	if key := strings.TrimSpace(opts.SecurityTrailsKey); key != "" {
		wg.Add(1)
		go run("securitytrails", hitsOnly(func() ([]Hit, error) { return querySecurityTrails(ctx, client, domain, key, opts.Limit) }))
	}
	wg.Wait()

	out := &Result{PerSrc: map[string]int{}, Errors: map[string]string{}}
	seen := map[string]bool{}
	for _, r := range results {
		if r.err != nil {
			out.Errors[r.name] = r.err.Error()
			continue
		}
		count := 0
		for _, h := range r.hits {
			name := normalizeName(h.Name, domain)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out.Hits = append(out.Hits, Hit{Name: name, Source: r.name})
			count++
			if opts.Limit > 0 && count >= opts.Limit {
				break
			}
		}
		out.PerSrc[r.name] = count
	}
	var history []HistoryRecord
	for _, r := range results {
		if r.err != nil {
			continue
		}
		history = mergeHistoryRecords(history, r.history, domain)
	}
	out.History = history
	return out, nil
}

// historyRecordCap 单次枚举保留的历史记录上限（防大站把结果与下游入库撑爆）。
const historyRecordCap = 2000

// mergeHistoryRecords 把一批历史记录并入累计结果：host 归一到主域之下并
// 小写，按 (host, ip, source) 合并（首见取最早、末见取最晚），整体封顶
// historyRecordCap。纯函数，供离线单测。
func mergeHistoryRecords(acc, add []HistoryRecord, domain string) []HistoryRecord {
	if len(add) == 0 {
		return acc
	}
	idx := make(map[string]int, len(acc)+len(add))
	for i, h := range acc {
		idx[h.Source+"\x00"+h.Host+"\x00"+h.IP] = i
	}
	for _, h := range add {
		host := normalizeName(h.Host, domain)
		ip := net.ParseIP(strings.TrimSpace(h.IP))
		if host == "" || ip == nil {
			continue
		}
		h.Host, h.IP = host, ip.String()
		key := h.Source + "\x00" + h.Host + "\x00" + h.IP
		if i, ok := idx[key]; ok {
			cur := &acc[i]
			if !h.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || h.FirstSeen.Before(cur.FirstSeen)) {
				cur.FirstSeen = h.FirstSeen
			}
			if h.LastSeen.After(cur.LastSeen) {
				cur.LastSeen = h.LastSeen
			}
			continue
		}
		if len(acc) >= historyRecordCap {
			return acc
		}
		idx[key] = len(acc)
		acc = append(acc, h)
	}
	return acc
}

// normalizeName 清洗为合法子域名；不属于该主域（含通配符条目）的丢弃。
func normalizeName(raw, domain string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return ""
	}
	// crt.sh 常返回多行/通配条目
	raw = strings.ReplaceAll(raw, "\n", " ")
	for _, part := range strings.Fields(raw) {
		part = strings.TrimPrefix(strings.TrimSpace(part), "*.")
		part = strings.TrimSuffix(part, ".")
		if part == "" {
			continue
		}
		if part == domain || strings.HasSuffix(part, "."+domain) {
			return part
		}
	}
	return ""
}

func queryCrtSh(ctx context.Context, client *http.Client, domain string, limit int) ([]Hit, error) {
	// %25 = SQL 通配 %，拉全部子域条目
	u := "https://crt.sh/?q=%25." + url.PathEscape(domain) + "&output=json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("crt.sh: 限流(429)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh: HTTP %d", resp.StatusCode)
	}
	// crt.sh 偶发返回非法 JSON/空体，按解析失败处理而不是中断
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("crt.sh: 响应解析失败")
	}
	hits := make([]Hit, 0, len(entries))
	for _, e := range entries {
		name := normalizeName(e.NameValue, domain)
		if name == "" {
			continue
		}
		hits = append(hits, Hit{Name: name})
		if limit > 0 && len(hits) >= limit*2 {
			break
		}
	}
	return hits, nil
}

func queryHackerTarget(ctx context.Context, client *http.Client, domain string, limit int) ([]Hit, error) {
	u := "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hackertarget: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("hackertarget: %w", err)
	}
	text := string(body)
	// 免费额度耗尽时返回错误文案而非列表
	if strings.Contains(text, "API count exceeded") || strings.Contains(strings.ToLower(text), "error") && !strings.Contains(text, ",") {
		return nil, fmt.Errorf("hackertarget: %s", strings.TrimSpace(text))
	}
	hits := []Hit{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, ",") {
			continue
		}
		name := normalizeName(strings.SplitN(line, ",", 2)[0], domain)
		if name == "" {
			continue
		}
		hits = append(hits, Hit{Name: name})
		if limit > 0 && len(hits) >= limit*2 {
			break
		}
	}
	return hits, nil
}

func querySecurityTrails(ctx context.Context, client *http.Client, domain, apiKey string, limit int) ([]Hit, error) {
	u := "https://api.securitytrails.com/v1/domain/" + url.PathEscape(domain) + "/subdomains"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("securitytrails: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("securitytrails: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("securitytrails: 响应解析失败")
	}
	hits := make([]Hit, 0, len(payload.Subdomains))
	for _, sub := range payload.Subdomains {
		name := normalizeName(sub+"."+domain, domain)
		if name == "" {
			continue
		}
		hits = append(hits, Hit{Name: name})
		if limit > 0 && len(hits) >= limit*2 {
			break
		}
	}
	return hits, nil
}

// queryAlienVaultOTX AlienVault OTX 被动 DNS（免 key，公开数据）。
// 同一份响应同时产出子域命中与历史解析记录（挂 CDN 之前的 A 记录是
// 源站发现的首选证据，此前只取了 hostname）。
func queryAlienVaultOTX(ctx context.Context, client *http.Client, domain string, limit int) ([]Hit, []HistoryRecord, error) {
	u := "https://otx.alienvault.com/api/v1/indicators/domain/" + url.PathEscape(domain) + "/passive_dns"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("alienvault_otx: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, nil, fmt.Errorf("alienvault_otx: 限流(429)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("alienvault_otx: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("alienvault_otx: %w", err)
	}
	return parseOtxResponse(body, domain, limit)
}

// otxTimeLayouts OTX 的时间字段形态：实测为无时区的 UTC 秒级时间戳，
// 兼容 RFC3339 与仅日期两种变体。
var otxTimeLayouts = []string{"2006-01-02T15:04:05", time.RFC3339, "2006-01-02"}

// parseOTXTime 解析 OTX 时间字段；空串或不识别的形态返回零值（不猜）。
func parseOTXTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range otxTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// otxRecord OTX passive_dns 单条记录（只取用得到的字段）。
type otxRecord struct {
	Hostname   string `json:"hostname"`
	Address    string `json:"address"`
	RecordType string `json:"record_type"`
	First      string `json:"first"`
	Last       string `json:"last"`
}

// parseOtxResponse 解析 OTX passive_dns 响应：子域命中 + 地址类记录
// （A/AAAA）的历史解析。纯函数，供离线单测。
func parseOtxResponse(body []byte, domain string, limit int) ([]Hit, []HistoryRecord, error) {
	var payload struct {
		PassiveDNS []otxRecord `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, nil, fmt.Errorf("alienvault_otx: 响应解析失败")
	}
	hits := make([]Hit, 0, len(payload.PassiveDNS))
	var history []HistoryRecord
	for _, rec := range payload.PassiveDNS {
		name := normalizeName(rec.Hostname, domain)
		if name == "" {
			continue
		}
		hits = append(hits, Hit{Name: name})
		// 地址类记录才有「曾经解析到哪个 IP」的含义；CNAME/MX 等记录的
		// address 字段是主机名或优先级前缀，不是 IP。
		if ip := net.ParseIP(strings.TrimSpace(rec.Address)); ip != nil && isOTXAddressRecord(rec.RecordType) {
			history = append(history, HistoryRecord{
				Host: name, IP: ip.String(), Source: otxSource,
				FirstSeen: parseOTXTime(rec.First),
				LastSeen:  parseOTXTime(rec.Last),
			})
		}
		if limit > 0 && len(hits) >= limit*2 {
			break
		}
	}
	return hits, history, nil
}

// isOTXAddressRecord 判定记录类型是否为地址记录；类型缺失时以 address
// 可解析为 IP 为准（已在调用方校验）。
func isOTXAddressRecord(recordType string) bool {
	switch strings.ToUpper(strings.TrimSpace(recordType)) {
	case "A", "AAAA", "":
		return true
	}
	return false
}

// queryRapidDNS RapidDNS 被动 DNS 聚合（免 key）。HTML 表格解析，定位为加分源：
// 上游改版/限流只影响本源，进 Result.Errors 不拖累整体。
func queryRapidDNS(ctx context.Context, client *http.Client, domain string, limit int) ([]Hit, error) {
	u := "https://rapiddns.io/subdomain/" + url.PathEscape(domain) + "?full=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rapiddns: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("rapiddns: 限流(429)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rapiddns: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, fmt.Errorf("rapiddns: %w", err)
	}
	return parseRapidDNSBody(body, domain, limit)
}

// parseRapidDNSBody 从 HTML 里提取本域子域（纯函数，供离线单测）。
func parseRapidDNSBody(body []byte, domain string, limit int) ([]Hit, error) {
	return parseDomainRegex(string(body), domain, limit)
}

// parseDomainRegex 文本/HTML 子域提取的共用实现（RapidDNS / 国内源 / 页面回灌
// 共用）：匹配「若干 label + 主域」形态，normalizeName 再做后缀边界过滤。
func parseDomainRegex(text, domain string, limit int) ([]Hit, error) {
	re, err := regexp.Compile(`(?i)(?:[a-z0-9_-]+\.)+` + regexp.QuoteMeta(domain))
	if err != nil {
		return nil, err
	}
	seenInBody := map[string]bool{}
	hits := []Hit{}
	for _, m := range re.FindAllString(text, -1) {
		if seenInBody[m] {
			continue
		}
		seenInBody[m] = true
		name := normalizeName(m, domain)
		if name == "" {
			continue
		}
		hits = append(hits, Hit{Name: name})
		if limit > 0 && len(hits) >= limit*2 {
			break
		}
	}
	return hits, nil
}
