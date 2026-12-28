// 本文件是出口分域能力（P4）：在既有「模块级单出口配置」（network.proxy）之上，
// 增加按业务域（scan / osint / intel）取出口的三层策略——直连｜指定节点｜轮转，
// 节点来自代理节点池（proxy_nodes 表 + app_settings KV network.proxy.policies）。
//
// 与存量配置的关系（平滑替换，不破坏既有单出口出口）：
//   - 域策略 KV 不存在、或某域 mode 为空 ⇒ 该域回落到存量语义：
//     osint/intel 域的存量模块（recon / intel / tool_download / fingerprint_sync /
//     nuclei）继续按 network.proxy 的全局＋模块覆盖生效；scan 域在 outbound 里
//     从来没有存量代理（见包注释：面向扫描目标的请求不走这里），存量行为就是
//     直连，故 mode 为空的 scan 域恒为直连——这就是「存量配置迁移为直连策略」
//     的落点，代码里不写数据迁移，默认值即存量行为。
//   - 域配置了显式策略（mode != ""）时策略出口覆盖存量模块配置；
//     notify 模块带凭据出站且语义特殊，不参与域策略。
//
// 旁路：目标命中内网段（RFC1918/环回/链路本地/CGNAT 等字面 IP）或自定义
// NO_PROXY 条目（域名后缀 / CIDR）时绕过代理直连。字面 IP 才做内网段预判，
// 未解析域名不做（每请求预解析代价高）——内网域名用自定义 NO_PROXY 登记后缀。
//
// 凭据红线：节点出口 URL 含解密后的凭据，只在本包与出网客户端之间传递，
// 不进日志、不进 API 响应（service 层负责掩码）。
package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zreark/internal/safehttp"
)

// PolicySettingsKey 三域策略在 app_settings 里的键（与 SettingsKey 同库不同键）。
const PolicySettingsKey = "network.proxy.policies"

// 业务域。scan = 面向扫描目标的出网（探测/验证/爬虫）；osint = 被动收集与测绘
// （outbound 模块 recon）；intel = 情报同步与上游资源下载（intel / tool_download /
// fingerprint_sync / nuclei）。
const (
	DomainScan  = "scan"
	DomainOSINT = "osint"
	DomainIntel = "intel"
)

// 域策略模式（DomainPolicy.Mode）。
const (
	PolicyModeDirect = "direct" // 直连（覆盖存量全局代理）
	PolicyModeNode   = "node"   // 指定节点：按 NodeIDs 顺序取第一个可用节点
	PolicyModeRotate = "rotate" // 轮转：每次出口解析在可用节点间取下一个
)

var domainNames = []string{DomainScan, DomainOSINT, DomainIntel}

// ValidDomain 报告业务域名是否合法。
func ValidDomain(d string) bool {
	for _, name := range domainNames {
		if name == d {
			return true
		}
	}
	return false
}

// Domains 返回全部业务域（前端按此渲染）。
func Domains() []string { return append([]string(nil), domainNames...) }

// domainOf 出网模块 → 所属业务域。未列入的模块（notify 及未来新模块）不参与
// 域策略，恒走存量模块配置。
func domainOf(module string) string {
	switch module {
	case "recon":
		return DomainOSINT
	case "intel", "tool_download", "fingerprint_sync", "nuclei":
		return DomainIntel
	default:
		return ""
	}
}

// DomainPolicy 单域出口策略。
type DomainPolicy struct {
	Mode    string  `json:"mode"`     // ""（未配置，回落存量）/ direct / node / rotate
	NodeIDs []int64 `json:"node_ids"` // node / rotate 引用的节点 id（proxy_nodes.id）
}

// MarshalJSON 让未配置 / 直连的域也输出 "node_ids": []。接口契约里它是数组
// （前端 ProxyNodePolicy.node_ids 与 agent 客户端都按数组取值），而 Go 的 nil
// 切片默认序列化成 null——全新安装时三个域都是零值，设置页曾因对 null 取
// join 而整页崩溃。只影响输出，反序列化仍按默认规则。
func (p DomainPolicy) MarshalJSON() ([]byte, error) {
	type plain DomainPolicy
	out := plain(p)
	if out.NodeIDs == nil {
		out.NodeIDs = []int64{}
	}
	return json.Marshal(out)
}

// PolicyConfig network.proxy.policies 的存储结构。键名即域名的平铺结构
// （{scan:{mode,node_ids[]}, osint:{...}, intel:{...}, bypass_no_proxy[]}）。
type PolicyConfig struct {
	Scan          DomainPolicy `json:"scan"`
	OSINT         DomainPolicy `json:"osint"`
	Intel         DomainPolicy `json:"intel"`
	BypassNoProxy []string     `json:"bypass_no_proxy"`
}

func (c *PolicyConfig) domain(name string) DomainPolicy {
	switch name {
	case DomainScan:
		return c.Scan
	case DomainOSINT:
		return c.OSINT
	case DomainIntel:
		return c.Intel
	}
	return DomainPolicy{}
}

func (c *PolicyConfig) setDomain(name string, p DomainPolicy) {
	switch name {
	case DomainScan:
		c.Scan = p
	case DomainOSINT:
		c.OSINT = p
	case DomainIntel:
		c.Intel = p
	}
}

// DomainOf 取某域的策略（导出访问器：service 层遍历域校验节点引用用）。
func (c *PolicyConfig) DomainOf(name string) DomainPolicy { return c.domain(name) }

// ValidatePolicies 校验并规范化三域策略：mode 白名单、node/rotate 必须给节点、
// 节点 id 去重去零、旁路条目归一（后缀去点/小写，CIDR 校验）。节点 id 是否存在
// 且启用由 service 层落库前校验（本包不依赖数据层）。
func ValidatePolicies(cfg PolicyConfig) (PolicyConfig, error) {
	out := PolicyConfig{BypassNoProxy: []string{}}
	for _, d := range domainNames {
		pol := cfg.domain(d)
		mode := strings.TrimSpace(pol.Mode)
		if mode == "" {
			out.setDomain(d, DomainPolicy{})
			continue
		}
		switch mode {
		case PolicyModeDirect:
			out.setDomain(d, DomainPolicy{Mode: PolicyModeDirect})
		case PolicyModeNode, PolicyModeRotate:
			ids := make([]int64, 0, len(pol.NodeIDs))
			seen := make(map[int64]bool, len(pol.NodeIDs))
			for _, id := range pol.NodeIDs {
				if id <= 0 || seen[id] {
					continue
				}
				seen[id] = true
				ids = append(ids, id)
			}
			if len(ids) == 0 {
				return out, fmt.Errorf("域 %s 的模式 %q 需要至少一个代理节点", d, mode)
			}
			out.setDomain(d, DomainPolicy{Mode: mode, NodeIDs: ids})
		default:
			return out, fmt.Errorf("域 %s 的出口模式 %q 无效（可选 direct/node/rotate）", d, pol.Mode)
		}
	}
	for _, e := range cfg.BypassNoProxy {
		norm, err := normalizeBypassEntry(e)
		if err != nil {
			return out, fmt.Errorf("旁路条目 %q: %w", e, err)
		}
		out.BypassNoProxy = append(out.BypassNoProxy, norm)
	}
	return out, nil
}

// normalizeBypassEntry 归一一条旁路：去空白/首点/通配前缀、小写；带 "/" 的按
// CIDR 校验。条目只用于匹配、不进任何 SQL，这里仍做严格校验防手滑。
func normalizeBypassEntry(raw string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(raw))
	if e == "" {
		return "", errors.New("旁路条目为空")
	}
	if strings.ContainsAny(e, " \t\r\n") || strings.Contains(e, "://") {
		return "", errors.New("旁路条目只能是域名后缀或 CIDR，不能带 scheme 或空白")
	}
	e = strings.TrimPrefix(e, "*.")
	e = strings.TrimSuffix(e, ".")
	e = strings.TrimPrefix(e, ".")
	if len(e) > 253 {
		return "", errors.New("旁路条目过长")
	}
	if strings.Contains(e, "/") {
		if _, ipnet, err := net.ParseCIDR(e); err != nil || ipnet == nil {
			return "", errors.New("不是合法的 CIDR 段")
		}
		return e, nil
	}
	if e == "." || strings.Contains(e, "..") {
		return "", errors.New("不是合法的域名后缀")
	}
	return e, nil
}

// NodeProvider 按 id 批量取代理节点出口。URL 形如 socks5://user:pass@host:port
// （含解密后的凭据）；与 ids 等长且同序，禁用/缺失/被 SSRF 判定拒绝的节点返回
// 空串。由 main 在数据层就绪后注入（service 层实现，负责解密）；nil = 代理池
// 未接入，node/rotate 策略报错回落。
type NodeProvider interface {
	ExitURLs(ctx context.Context, ids []int64) ([]string, error)
}

// bypassEntry 编译后的旁路条目。
type bypassEntry struct {
	suffix string // 域名后缀（无 "/" 的条目）
	cidr   *net.IPNet
}

func compileBypass(raw string) (bypassEntry, error) {
	if strings.Contains(raw, "/") {
		_, ipnet, err := net.ParseCIDR(raw)
		if err != nil || ipnet == nil {
			return bypassEntry{}, fmt.Errorf("旁路 CIDR %q 无效", raw)
		}
		return bypassEntry{cidr: ipnet}, nil
	}
	return bypassEntry{suffix: raw}, nil
}

func (e bypassEntry) matches(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	if e.cidr != nil {
		if ip := net.ParseIP(h); ip != nil {
			return e.cidr.Contains(ip)
		}
		return false
	}
	return h == e.suffix || strings.HasSuffix(h, "."+e.suffix)
}

// isInternalTarget 内网段判定（字面 IP）：RFC1918 私网或 safehttp ModeScan 一律
// 禁止的段（环回/链路本地含云元数据/CGNAT/组播/未指定）。命中即绕过代理直连
// ——内网资产不该经外部代理节点出网。
func isInternalTarget(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	return safehttp.Forbidden(safehttp.ModeScan, ip)
}

// bypassHost 出口旁路判定。
func bypassHost(entries []bypassEntry, host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	h := strings.Trim(host, "[]")
	if isInternalTarget(h) {
		return true
	}
	for _, e := range entries {
		if e.matches(h) {
			return true
		}
	}
	return false
}

// trustedLocalExit 是隧道出口的受控豁免：代理型节点（source=tunnel）的出口是平台
// 自己监督的本机 rem 客户端，host 是 127.0.0.1，上面的 SSRF 复判会把它当回环目标
// 摘掉。豁免只认 internal/safehttp 的可信本机出口登记处——隧道监督进程在引擎拉起
// 后登记、停掉时撤销——并且要求 host 就是环回地址的字面 IP：手工录入的环回代理
// 没有登记，照常被拒；已登记端口的其它主机名形态、链路本地与云元数据地址也一律
// 不在豁免内。连接级校验（safehttp.NewProxyAwareDialer）认的是同一份登记。
func trustedLocalExit(u *url.URL) bool {
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return false
	}
	return safehttp.IsTrustedLocalProxy(ip.String(), port)
}

// domainExit 某域在缓存周期内解析好的出口快照（node/rotate 用）。
type domainExit struct {
	urls []string // 可用出口（按 NodeIDs 序，已过 safehttp 目标判定）
	err  error    // 解析失败原因（nil = 成功）
}

// compiledPolicy 一次策略缓存：规范化配置 ＋ 编译旁路 ＋ 各域出口快照。
type compiledPolicy struct {
	cfg     PolicyConfig
	entries []bypassEntry
	exits   map[string]*domainExit
}

// ---------------------------------------------------------------- 策略缓存

// SetNodeProvider 注入进程级节点提供者（main 在数据层就绪后调用）。
func SetNodeProvider(p NodeProvider) {
	defaultResolver.SetNodeProvider(p)
}

// SetNodeProvider 注入节点提供者并使策略缓存失效。
func (r *Resolver) SetNodeProvider(p NodeProvider) {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	r.nodes = p
	r.pcached = nil
	r.pat = time.Time{}
}

// ReloadPolicies 让进程级策略缓存立即失效（保存策略后调用）。Reload() 也会
// 连带失效本缓存。
func ReloadPolicies() { defaultResolver.InvalidatePolicies() }

// InvalidatePolicies 标记策略缓存过期。
func (r *Resolver) InvalidatePolicies() {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	r.pcached = nil
	r.pat = time.Time{}
}

// nextRotate 轮转游标：每次出口解析 +1（并发下原子递增，节点顺序不保证公平
// 调度，但长期均匀）。
func (r *Resolver) nextRotate() int {
	return int(atomic.AddUint64(&r.rotate, 1))
}

// policyCompiled 取策略快照；无任何策略配置时第二个返回值为 false。
// TTL 与 Config 缓存一致；存储/提供者读取失败时沿用上次快照（不因抖动全量改道）。
func (r *Resolver) policyCompiled(ctx context.Context) (*compiledPolicy, bool) {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	if r.pcached != nil && time.Since(r.pat) < r.ttl {
		return r.pcached, true
	}
	cp := r.loadPolicies(ctx)
	if cp == nil {
		// 未配置策略：不缓存空值（保存后立即生效依赖 Invalidate，但保存方会调
		// Reload；这里留 nil 让 TTL 空转也无碍），直接报「未配置」。
		r.pcached = nil
		r.pat = time.Now()
		return nil, false
	}
	r.pcached = cp
	r.pat = time.Now()
	return cp, true
}

// loadPolicies 从存储读策略并编译出口快照（store/提供者 IO，调用方持锁）。
func (r *Resolver) loadPolicies(ctx context.Context) *compiledPolicy {
	if r.store == nil {
		return nil
	}
	var cfg PolicyConfig
	ok, err := r.store.Get(ctx, PolicySettingsKey, &cfg)
	if err != nil || !ok {
		if err != nil {
			// 存储抖动：沿用上次快照（pcached 未清时不覆盖）。
			log.Printf("[outbound] 读取出口策略失败，沿用上次快照: %v", err)
		}
		return r.pcached
	}
	cp := &compiledPolicy{cfg: cfg, exits: make(map[string]*domainExit, len(domainNames))}
	for _, e := range cfg.BypassNoProxy {
		be, cerr := compileBypass(e)
		if cerr != nil {
			log.Printf("[outbound] 旁路条目 %q 编译失败，忽略: %v", e, cerr)
			continue
		}
		cp.entries = append(cp.entries, be)
	}
	for _, d := range domainNames {
		pol := cfg.domain(d)
		if pol.Mode != PolicyModeNode && pol.Mode != PolicyModeRotate {
			continue
		}
		if r.nodes == nil {
			cp.exits[d] = &domainExit{err: errors.New("代理池未接入（节点提供者为空）")}
			continue
		}
		urls, perr := r.nodes.ExitURLs(ctx, pol.NodeIDs)
		if perr != nil {
			cp.exits[d] = &domainExit{err: fmt.Errorf("读取代理节点失败: %w", perr)}
			continue
		}
		avail := make([]string, 0, len(urls))
		for i, raw := range urls {
			if raw == "" {
				if i < len(pol.NodeIDs) {
					log.Printf("[outbound] 代理节点 #%d 当前不可用，已跳过", pol.NodeIDs[i])
				}
				continue
			}
			// 出口侧 SSRF 复判：节点 host 现在必须仍解析到允许的地址（保存与
			// 探活时已各判一次；DNS 换指到受限段时把该节点摘出池）。
			u, perr := ParseProxyURL(raw)
			if perr != nil {
				log.Printf("[outbound] 代理节点 #%d 出口无效，已跳过: %v", pol.NodeIDs[i], perr)
				continue
			}
			if herr := safehttp.CheckHost(safehttp.ModeScan, u.Hostname()); herr != nil && !trustedLocalExit(u) {
				log.Printf("[outbound] 代理节点 #%d 出口被安全策略拒绝，已跳过: %v", pol.NodeIDs[i], herr)
				continue
			}
			avail = append(avail, raw)
		}
		cp.exits[d] = &domainExit{urls: avail}
	}
	return cp
}

// resolveDomainExit 按域解析显式策略出口。hit=false 表示该域未配置策略（mode
// 为空），调用方回落存量语义。u=nil + hit=true 表示策略直连。
func (r *Resolver) resolveDomainExit(ctx context.Context, domain string) (u *url.URL, hit bool, err error) {
	if !ValidDomain(domain) {
		return nil, false, fmt.Errorf("未知业务域 %q", domain)
	}
	cp, ok := r.policyCompiled(ctx)
	if !ok {
		return nil, false, nil
	}
	pol := cp.cfg.domain(domain)
	switch strings.TrimSpace(pol.Mode) {
	case "":
		return nil, false, nil // 未配置：回落存量
	case PolicyModeDirect:
		return nil, true, nil
	case PolicyModeNode, PolicyModeRotate:
		de := cp.exits[domain]
		if de == nil {
			return nil, true, errors.New("域策略指向节点但出口未解析")
		}
		if de.err != nil {
			return nil, true, de.err
		}
		if len(de.urls) == 0 {
			return nil, true, fmt.Errorf("域 %s 没有可用的代理节点", domain)
		}
		raw := de.urls[0] // node：按 NodeIDs 序取第一个可用
		if pol.Mode == PolicyModeRotate {
			raw = de.urls[r.nextRotate()%len(de.urls)]
		}
		u, perr := ParseProxyURL(raw)
		if perr != nil {
			return nil, true, perr
		}
		return u, true, nil
	default:
		return nil, true, fmt.Errorf("域 %s 的出口模式 %q 无效", domain, pol.Mode)
	}
}

// bypassEntries 取当前旁路条目（无锁快照；entries 在快照生成后只读）。
func (r *Resolver) bypassEntries() []bypassEntry {
	cp, _ := r.policyCompiled(context.Background())
	if cp == nil {
		return nil
	}
	return cp.entries
}

// ---------------------------------------------------------------- 域出口 API

// ExitKind 是域出口判定的三态。ExitURL / ExitURLForHost 把「未配置」与「直连」都
// 压成空串，依赖环境变量代理的调用方（httpprobe）没法区分——显式 direct 与旁路命中
// 必须是真直连（覆盖环境变量代理），未配置才回落存量语义。
type ExitKind int

const (
	// ExitUnconfigured 域未配置策略（mode 为空）：调用方回落各自的存量语义。
	ExitUnconfigured ExitKind = iota
	// ExitDirect 域配置了策略，本次不走代理——显式 direct，或目标命中旁路（内网段 /
	// 自定义 NO_PROXY）：不走任何代理，环境变量代理也不走。
	ExitDirect
	// ExitProxy 走节点出口，URL 为出口代理串（含凭据，只传给出网客户端，不进日志）。
	ExitProxy
)

// ExitDecision 是一次域出口判定。
type ExitDecision struct {
	Kind ExitKind
	URL  string // 仅 ExitProxy 非空
}

// ResolveExit 按域取出口的三态判定。解析失败返回错误（调用方决定回落方式）。
//
// 先看域是否配置了策略，再看旁路：旁路（内网段 / 自定义 NO_PROXY）是相对「配置了的
// 出口」而言的——域未配置（mode 为空）就是 ExitUnconfigured，由调用方回落各自的存量
// 语义，不替它决定直连。域配置了策略时，host 命中旁路即 ExitDirect（真直连）。
func (r *Resolver) ResolveExit(ctx context.Context, domain, host string) (ExitDecision, error) {
	if !ValidDomain(domain) {
		return ExitDecision{}, fmt.Errorf("未知业务域 %q", domain)
	}
	u, hit, err := r.resolveDomainExit(ctx, domain)
	if err != nil {
		return ExitDecision{}, err
	}
	if !hit {
		return ExitDecision{Kind: ExitUnconfigured}, nil
	}
	if u == nil || bypassHost(r.bypassEntries(), host) {
		return ExitDecision{Kind: ExitDirect}, nil
	}
	return ExitDecision{Kind: ExitProxy, URL: u.String()}, nil
}

// ExitURL 按域取出口代理 URL；空串 = 直连（含凭据，只传给出网客户端，不进日志）。
// 域未配置策略时返回空串（scan 存量即直连；osint/intel 的存量单出口请走
// 模块级 ProxyURLFor(module)）。解析失败返回错误（调用方决定回落方式）。
func (r *Resolver) ExitURL(ctx context.Context, domain string) (string, error) {
	return r.ExitURLForHost(ctx, domain, "")
}

// ExitURLForHost 按域取出口；host 命中旁路（内网段/自定义 NO_PROXY）时直连。
func (r *Resolver) ExitURLForHost(ctx context.Context, domain, host string) (string, error) {
	d, err := r.ResolveExit(ctx, domain, host)
	if err != nil {
		return "", err
	}
	return d.URL, nil
}

// ProxyFuncForDomain 返回可直接放进 http.Transport.Proxy 的函数：逐请求判定
// 旁路并取域出口（rotate 模式下每个请求轮换节点），空代理 = 直连。
func (r *Resolver) ProxyFuncForDomain(ctx context.Context, domain string) (func(*http.Request) (*url.URL, error), error) {
	if !ValidDomain(domain) {
		return nil, fmt.Errorf("未知业务域 %q", domain)
	}
	return func(req *http.Request) (*url.URL, error) {
		if req.URL == nil {
			return nil, errors.New("请求缺少 URL")
		}
		host := req.URL.Hostname()
		if bypassHost(r.bypassEntries(), host) {
			return nil, nil
		}
		raw, err := r.ExitURL(ctx, domain)
		if err != nil {
			return nil, err
		}
		if raw == "" {
			return nil, nil
		}
		return ParseProxyURL(raw)
	}, nil
}

// HTTPClientForDomain 按域构造带超时的客户端（scan 域 HTTP 接缝用）。
// 与 HTTPClient 同款双层校验：目标 CheckHost 前置到 Proxy 函数（走代理时连接级
// Control 只看得到代理地址），连接级 Control 校验实际拨号地址。
func (r *Resolver) HTTPClientForDomain(ctx context.Context, domain string, timeout time.Duration) *http.Client {
	proxyFn, err := r.ProxyFuncForDomain(ctx, domain)
	if err != nil {
		log.Printf("[outbound] 域 %s 出口构造失败，按直连处理: %v", domain, err)
		proxyFn = nil
	}
	tr := &http.Transport{}
	if proxyFn != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			u, perr := proxyFn(req)
			if perr != nil {
				return nil, perr
			}
			if herr := safehttp.CheckHost(safehttp.ModeScan, req.URL.Hostname()); herr != nil {
				return nil, herr
			}
			return u, nil
		}
	}
	tr.DialContext = safehttp.NewProxyAwareDialer(safehttp.ModeScan, timeout).DialContext
	c := &http.Client{Transport: tr}
	if timeout > 0 {
		c.Timeout = timeout
	}
	return c
}

// ---------------------------------------------------------------- 进程级快捷入口

// ExitURLFor 按域取出口代理 URL（进程级）。空串 = 直连；策略解析失败时记日志
// 并返回空串（回落直连——坏配置不断网；scan 域回落直连即存量行为）。
func ExitURLFor(domain string) string {
	raw, err := defaultResolver.ExitURL(context.Background(), domain)
	if err != nil {
		log.Printf("[outbound] 域 %s 出口解析失败，暂按直连: %v", domain, err)
		return ""
	}
	return raw
}

// ExitURLForHost 按域取出口；host 命中旁路时直连。错误语义同 ExitURLFor。
func ExitURLForHost(domain, host string) string {
	raw, err := defaultResolver.ExitURLForHost(context.Background(), domain, host)
	if err != nil {
		log.Printf("[outbound] 域 %s 目标 %s 出口解析失败，暂按直连: %v", domain, host, err)
		return ""
	}
	return raw
}

// ResolveExitFor 按域取出口的三态判定（进程级）。策略解析失败时记日志并返回
// ExitUnconfigured——调用方回落各自的存量语义（坏配置不断网，与 ExitURLFor 同哲学）。
func ResolveExitFor(domain, host string) ExitDecision {
	d, err := defaultResolver.ResolveExit(context.Background(), domain, host)
	if err != nil {
		log.Printf("[outbound] 域 %s 目标 %s 出口解析失败，按未配置处理: %v", domain, host, err)
		return ExitDecision{Kind: ExitUnconfigured}
	}
	return d
}
