// Package brute 子域名爆破:字典 × 高并发 DNS 解析 + 泛解析基线过滤。
//
// 设计参照社区成熟实现(2026-10-16 T5 新增,非 4zreco 移植):
//   - massdns 的并发解析模型——解析池多服务器轮转 + 全局并发上限;
//   - puredns / shuffledns 的泛解析基线过滤——先随机探针探测,命中则把
//     解析到基线 IP 集的爆破命中视为泛解析噪音剔除(已知代价:与泛解析
//     同 IP 的真实子域会被一并滤掉,这与两个参照实现的行为一致);
//   - SecLists 风格的内置常用字典,偏中文 SRC 业务语境(见 builtinWords)。
//
// 限速用简单令牌桶(每秒 N 个解析请求),对权威 NS 友好;并发由 dnsres.Pool
// 的全局信号量兜底。
package brute

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/dnsres"
)

// Options 爆破配置。
type Options struct {
	// Words 追加字典(与内置字典合并去重)。
	Words []string
	// Resolvers 自定义解析器列表(host[:port]);空 = dnsres 内置公共解析器。
	Resolvers []string
	// Concurrency 并发解析上限(0 = 32)。
	Concurrency int
	// QPS 每秒解析请求上限(令牌桶;0 = 不限速)。默认建议 200~500,
	// 对公共解析器友好;内网自建解析器可调高。
	QPS int
	// Pool 直接注入解析池(测试打桩);注入时 Resolvers/Concurrency 被忽略。
	Pool *dnsres.Pool
	// DisableWildcardFilter 关闭泛解析过滤(默认开启)。不建议:泛解析域会
	// 把整个字典判活。留着这个开关是为了疑难场景下人工对比。
	DisableWildcardFilter bool
}

// Hit 一条爆破命中。
type Hit struct {
	Name  string   `json:"name"`
	IPs   []string `json:"ips"`
	CNAME string   `json:"cname,omitempty"`
}

// Stats 爆破统计。
type Stats struct {
	Domain           string `json:"domain"`
	Probed           int    `json:"probed"`            // 发起解析的候选数
	Resolved         int    `json:"resolved"`          // 解析成功数(过滤前)
	Wildcard         bool   `json:"wildcard"`          // 检出泛解析
	WildcardFiltered int    `json:"wildcard_filtered"` // 因泛解析基线被剔除的命中数
	ParentProbed     int    `json:"parent_probed"`     // 父域复测发起的随机探针数
	ParentFiltered   int    `json:"parent_filtered"`   // 因父域级泛解析被剔除的命中数
	Hits             int    `json:"hits"`              // 最终命中
}

// builtinWords 内置字典:通用前缀 + 中文 SRC 业务高频词。覆盖面优先于体积
// (≈400 词,单域一次爆破约 400 次解析,公共解析器 QPS 300 下约 1.5s)。
const builtinWords = `
www api mail ftp smtp pop imap web web1 web2 app app1 app2 m mobile mip wap
h5 ios android admin administrator manager backend console dashboard portal
sso auth login passport id account acc user users member members vip customer
crm erp oa hr it dev test testing qa uat sit pre preprod prod production beta
demo gray inner intranet external public private open alpha staging sandbox
bbs forum community blog wiki docs doc help support faq knowledge kb search
shop store mall goods product cart order pay payment cashir billing trade
upload file files download uploads assets static cdn img images image pic
photo video media stream live news info news2 notice announce msg message
chat im talk push notify notification mail2 email webmail exmail vpn proxy
gate gateway outer entrance monitor zabbix grafana prometheus kibana elastic
es redis mysql mongo pgsql db database data warehouse bi report reports
stat stats analysis log logs trace skywalking sentry nacos consul apollo
config conf zookeeper zk kafka rabbitmq rocketmq mq mq2 nameserver ns dns
jenkins git gitlab github gitee svn nexus harbor registry docker k8s kube
rancher jumpserver bastion jms cobaltstrike cs msf metasploit awvs burp
wiki2 share pan disk nas backup bak old new tmp temp cache redis2 session
token jwt cert pki ca sso2 oauth2 cas keycloak shiro spring boot admin2
swagger openapi api2 graphql ws websocket grpc tcp udp game games pay2
funds finance settle clearing loan credit risk audit legal compliance
secure security waf ips ids honeypot scan scanner pentest redteam blue
ai llm gpt chatgpt ollama translate tts asr ocr nlp ml algorithm recommend
rec engine scheduler xxl job task flow workflow bpm oa2 approve signing
seal contract invoice tax salary attend meeting room reservation car park
visitor guard door access camera video2 surveillance monitor2 alert
third open2 partner channel agent dealer franchise supplier vendor
erp2 mes wms tms scm srm fico hr2 ehr payroll recruit training exam
study edu class course lesson live2 homework parent student teacher
hospital clinic doctor patient drug pharmacy registration appointment
estate property building house rent lease property2 parking2
energy power water gas environment weather iot sensor device edge
box tv watch band car2 vehicle charging pile station grid
`

// BuiltinWords 返回内置字典(去空去重,小写)。
func BuiltinWords() []string {
	seen := map[string]bool{}
	out := make([]string, 0, 420)
	for _, w := range strings.Fields(builtinWords) {
		w = strings.ToLower(w)
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// limiter 简单令牌桶:每 interval 补一个令牌,取不到就等。
type limiter struct {
	tokens chan struct{}
	stop   chan struct{}
}

func newLimiter(qps int) *limiter {
	if qps <= 0 {
		return nil
	}
	l := &limiter{tokens: make(chan struct{}, qps), stop: make(chan struct{})}
	interval := time.Second / time.Duration(qps)
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-l.stop:
				return
			case <-t.C:
				select {
				case l.tokens <- struct{}{}:
				default:
				}
			}
		}
	}()
	return l
}

func (l *limiter) wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.tokens:
		return nil
	}
}

func (l *limiter) close() {
	if l != nil {
		close(l.stop)
	}
}

// Brute 对单个主域执行爆破。返回命中(已过滤泛解析)与统计。
// 域名有效性/泛解析探测失败不阻断爆破——探测失败按无泛解析处理并继续
// (fail-open 指漏掉过滤,不漏掉爆破)。
func Brute(ctx context.Context, domain string, opts Options) ([]Hit, *Stats, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil, fmt.Errorf("主域无效: %q", domain)
	}
	pool := opts.Pool
	if pool == nil {
		pool = dnsres.NewPool(opts.Resolvers, opts.Concurrency, 0, 0)
	}
	stats := &Stats{Domain: domain}

	// 1) 泛解析探测(基线 IP 集)。
	var baseline map[string]bool
	if !opts.DisableWildcardFilter {
		if wr, err := pool.DetectWildcard(ctx, domain, 3); err == nil && wr.IsWildcard {
			stats.Wildcard = true
			baseline = wr.IPs
		}
	}

	// 2) 候选合并(内置 + 追加,去重)。
	seenW := map[string]bool{}
	words := make([]string, 0, 512)
	for _, w := range append(BuiltinWords(), opts.Words...) {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || seenW[w] {
			continue
		}
		seenW[w] = true
		words = append(words, w)
	}

	// 3) 并发解析(限速 + 池信号量)。
	lm := newLimiter(opts.QPS)
	defer lm.close()
	type resolved struct {
		name string
		ans  *dnsres.Answer
	}
	var (
		mu      sync.Mutex
		results []resolved
		wg      sync.WaitGroup
	)
	for _, w := range words {
		if ctx.Err() != nil {
			break
		}
		if err := lm.wait(ctx); err != nil {
			break
		}
		stats.Probed++
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			ans, err := pool.Resolve(ctx, name)
			if err != nil || ans == nil || len(ans.IPs) == 0 {
				return
			}
			mu.Lock()
			results = append(results, resolved{name: name, ans: ans})
			mu.Unlock()
		}(w + "." + domain)
	}
	wg.Wait()

	// 4) 泛解析基线过滤:命中 IP 全部落在基线集内 → 视为泛解析噪音。
	var hits []Hit
	for _, r := range results {
		stats.Resolved++
		if baseline != nil {
			allBaseline := true
			for _, ip := range r.ans.IPs {
				if !baseline[ip] {
					allBaseline = false
					break
				}
			}
			if allBaseline {
				stats.WildcardFiltered++
				continue
			}
		}
		hits = append(hits, Hit{Name: r.name, IPs: r.ans.IPs, CNAME: r.ans.CNAME})
	}
	stats.Hits = len(hits)
	hits = filterParentWildcards(ctx, pool, lm, hits, domain, stats)
	stats.Hits = len(hits)
	return hits, stats, nil
}

// 父域级泛解析复测参数（§3.3「泛解析父域级探测」）：
//   - 只对命中 ≥ parentWildcardMinHits 个子域的中间父域复测——命中太少的
//     父域不值得花探针；
//   - 每个父域发 parentWildcardProbesPer 个随机探针，整任务探针预算
//     parentWildcardProbeBudget 封顶（对齐 ARL 的 200 上限与预算纪律）；
//   - 判定规则：探针解析出的 CNAME/IP 与该父域下命中记录值池的交集比例
//     ≥ 0.5 才判父域泛解析——泛解析应答必须能「解释」命中的存在，父域
//     指向别处（停放页/独立泛解析）时不误杀真实子域。
const (
	parentWildcardMinHits      = 3
	parentWildcardProbesPer    = 3
	parentWildcardProbeBudget  = 200
	parentWildcardIntersectNum = 1 // 交集比例阈值 1/2
	parentWildcardIntersectDen = 2
)

// parentOf 去掉最左一个 label 得到中间父域；没有中间层返回空串。
// mail.example.com → example.com；a.b.example.com → b.example.com。
func parentOf(name string) string {
	i := strings.IndexByte(name, '.')
	if i < 0 {
		return ""
	}
	return name[i+1:]
}

// clusterParents 按父域聚簇命中，返回子域命中数 ≥ minHits 的父域，
// 按命中数降序（同数按字典序，保证复测顺序确定、可复现）。
// 父域本身等于爆破主域的跳过——base 域已在第 1 步探测过。
func clusterParents(hits []Hit, base string, minHits int) []string {
	count := make(map[string]int)
	for _, h := range hits {
		p := parentOf(h.Name)
		if p == "" || p == base {
			continue
		}
		count[p]++
	}
	type pc struct {
		name  string
		count int
	}
	var cand []pc
	for p, n := range count {
		if n >= minHits {
			cand = append(cand, pc{p, n})
		}
	}
	sort.Slice(cand, func(i, j int) bool {
		if cand[i].count != cand[j].count {
			return cand[i].count > cand[j].count
		}
		return cand[i].name < cand[j].name
	})
	out := make([]string, 0, len(cand))
	for _, c := range cand {
		out = append(out, c.name)
	}
	return out
}

// hitValueSet 单条命中的可比较值集：全部 IP + CNAME 链目标。
func hitValueSet(h Hit) map[string]bool {
	set := make(map[string]bool, len(h.IPs)+1)
	for _, ip := range h.IPs {
		set[ip] = true
	}
	if h.CNAME != "" {
		set[h.CNAME] = true
	}
	return set
}

// probeParentWildcard 对父域发 n 个随机探针，返回探针值基线（IP∪CNAME）
// 与解析成功数。探针走与字典解析相同的限速通道。
func probeParentWildcard(ctx context.Context, pool *dnsres.Pool, parent string, n int, lm *limiter) (map[string]bool, int) {
	values := make(map[string]bool)
	resolved := 0
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		if err := lm.wait(ctx); err != nil {
			break
		}
		ans, err := pool.Resolve(ctx, randomProbeLabel()+"."+parent)
		if err != nil || ans == nil {
			continue
		}
		if len(ans.IPs) == 0 && ans.CNAME == "" {
			continue // NXDOMAIN 等无值应答不计探针命中
		}
		resolved++
		for _, ip := range ans.IPs {
			values[ip] = true
		}
		if ans.CNAME != "" {
			values[ans.CNAME] = true
		}
	}
	return values, resolved
}

// filterParentWildcards 对命中 ≥parentWildcardMinHits 的中间父域做泛解析
// 复测：随机探针值与命中值池交集 ≥1/2 判该父域为泛解析区，把值全部落在
// 探针基线内的命中剔除。探针总预算封顶，随时响应 ctx 取消。
// 深层泛解析区（如 *.dev.example.com）在 base 域探测里不可见——随机探针落
// 在 base 上不解析，而字典命中恰好在深层全指向同一台服务器。
func filterParentWildcards(ctx context.Context, pool *dnsres.Pool, lm *limiter, hits []Hit, base string, stats *Stats) []Hit {
	if len(hits) == 0 {
		return hits
	}
	parents := clusterParents(hits, base, parentWildcardMinHits)
	if len(parents) == 0 {
		return hits
	}
	// 每个父域的命中值池
	valuePools := make(map[string]map[string]bool, len(parents))
	for _, h := range hits {
		p := parentOf(h.Name)
		if _, ok := valuePools[p]; !ok {
			valuePools[p] = make(map[string]bool)
		}
		for v := range hitValueSet(h) {
			valuePools[p][v] = true
		}
	}
	// 复测：判定为泛解析的父域记录其探针基线
	baselines := make(map[string]map[string]bool, len(parents))
	budget := parentWildcardProbeBudget
	for _, parent := range parents {
		if budget <= 0 || ctx.Err() != nil {
			break
		}
		n := parentWildcardProbesPer
		if n > budget {
			n = budget
		}
		budget -= n
		stats.ParentProbed += n
		values, _ := probeParentWildcard(ctx, pool, parent, n, lm)
		if len(values) == 0 {
			continue // 父域非泛解析区：命中保留
		}
		intersect, total := 0, 0
		for v := range values {
			total++
			if valuePools[parent][v] {
				intersect++
			}
		}
		if intersect*parentWildcardIntersectDen < total*parentWildcardIntersectNum {
			continue // 交集不足 1/2：泛解析应答解释不了这些命中，保留
		}
		baselines[parent] = values
	}
	if len(baselines) == 0 {
		return hits
	}
	out := hits[:0:0]
	for _, h := range hits {
		bl, judged := baselines[parentOf(h.Name)]
		if judged && allValuesIn(hitValueSet(h), bl) {
			stats.ParentFiltered++
			continue
		}
		out = append(out, h)
	}
	return out
}

// allValuesIn a 的全部值都在 b 里。
func allValuesIn(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for v := range a {
		if !b[v] {
			return false
		}
	}
	return true
}

const probeLabelAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// randomProbeLabel 父域复测的随机 label（与字典词几乎不可能撞名）。
func randomProbeLabel() string {
	b := make([]byte, 12)
	for i := range b {
		b[i] = probeLabelAlphabet[rand.Intn(len(probeLabelAlphabet))]
	}
	return string(b)
}
