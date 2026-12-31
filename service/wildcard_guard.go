package service

// WildcardGuard 泛解析一票否决（2026-12-29）：泛解析根域的子域枚举只会产出
// 无主垃圾（美团项目实测单根 1.1 万条、总量 2.4 万条），在四个入口统一拦截——
// 候选转正、记录入库（站点唯一生成点）、根域枚举（发现轮/存量线索）、种子转正。
// 判定结果按根域缓存；解析失败按「未知」放行并短缓存，绝不让 DNS 抖动阻断
// 正常采集。产品口径（用户 2026-12-28 拍板）：泛解析直接丢掉。

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/dnsres"
)

// 判定缓存 TTL：泛解析一旦成立基本不会自己消失，正判长缓存；非泛解析的
// 域名主随时可能补上通配记录，负判短缓存；解析失败的「未知」最短。
const (
	wildcardPositiveTTL = 6 * time.Hour
	wildcardNegativeTTL = 30 * time.Minute
	wildcardUnknownTTL  = 5 * time.Minute
)

type wildcardEntry struct {
	wildcard bool
	unknown  bool // 解析失败，放行但短缓存
	at       time.Time
}

// WildcardGuard 按根域缓存泛解析判定。resolve 可注入（测试用）；为 nil 时
// 懒初始化自带解析池（系统解析器，3s 超时）。now 同理为测试注入口。
type WildcardGuard struct {
	mu      sync.Mutex
	cache   map[string]wildcardEntry
	pool    *dnsres.Pool
	resolve dnsres.ResolveFound
	now     func() time.Time
}

// NewWildcardGuard 建守卫；pool 为 nil 时用系统解析器懒初始化。
func NewWildcardGuard(pool *dnsres.Pool) *WildcardGuard {
	return &WildcardGuard{
		cache: map[string]wildcardEntry{},
		pool:  pool,
		now:   time.Now,
	}
}

// defaultWildcardGuard 进程级单例：四个入口共用一份缓存，避免同一根域被反复探测。
var defaultWildcardGuard = NewWildcardGuard(nil)

// IsWildcardRoot 对 host（或已是根域的值）做泛解析判定，结果缓存。
func IsWildcardRoot(ctx context.Context, host string) bool {
	return defaultWildcardGuard.IsWildcardRoot(ctx, host)
}

// isWildcardCandidateValue 候选原值本身就是通配符形态（证书/被动源里常见
// "*.foo.example.com"）。这种值不能把 "*.", 去掉后当普通主机转正，否则等于
// 把整段泛解析范围当成一个真实域名放行；在候选转正前直接拒绝。
func isWildcardCandidateValue(value string) bool {
	return strings.Contains(strings.TrimSpace(value), "*")
}

// IsWildcardRoot 同上（实例方法，测试可注入 resolve / now）。
func (g *WildcardGuard) IsWildcardRoot(ctx context.Context, host string) bool {
	root := WildcardRootOf(host)
	if root == "" {
		return false
	}
	now := g.now()
	g.mu.Lock()
	e, ok := g.cache[root]
	g.mu.Unlock()
	if ok && now.Sub(e.at) < g.ttl(e) {
		return e.wildcard
	}
	wildcard, unknown := g.probe(ctx, root)
	g.mu.Lock()
	g.cache[root] = wildcardEntry{wildcard: wildcard, unknown: unknown, at: now}
	// 缓存只增不减：根域数量级 = 项目授权边界内的根域数，不值得做淘汰。
	g.mu.Unlock()
	return wildcard
}

func (g *WildcardGuard) ttl(e wildcardEntry) time.Duration {
	switch {
	case e.unknown:
		return wildcardUnknownTTL
	case e.wildcard:
		return wildcardPositiveTTL
	default:
		return wildcardNegativeTTL
	}
}

// probe 判定一次。解析失败按「未知」处理：放行（fail-open）并走最短缓存，
// DNS 抖动绝不能把正常根域的采集卡死。
func (g *WildcardGuard) probe(ctx context.Context, root string) (wildcard, unknown bool) {
	resolve := g.resolve
	if resolve == nil {
		if g.pool == nil {
			g.mu.Lock()
			if g.pool == nil {
				g.pool = dnsres.NewPool(nil, 8, 3*time.Second, 2)
			}
			g.mu.Unlock()
		}
		resolve = func(ctx context.Context, name string) (bool, error) {
			answer, err := g.pool.Resolve(ctx, name)
			if err != nil {
				return false, err
			}
			return answer != nil && !answer.NXDomain && len(answer.IPs) > 0, nil
		}
	}
	w, err := dnsres.IsWildcardWith(ctx, root, 3, 2, resolve)
	if err != nil {
		return false, true
	}
	return w, false
}

// WildcardRootOf 取末两段作为根域。多段公共后缀（.com.cn 等）会偏成三段里
// 取两段，但否决场景下宁可把同根整组一起判，也不会误伤单独的域；协议、
// 端口与路径的剥除由调用方的 normalize 负责，这里只做最后的根域归并。
func WildcardRootOf(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	host = strings.TrimPrefix(host, "*.")
	if i := strings.IndexAny(host, "/:"); i >= 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// SetWildcardResolveForTest 注入假解析函数（仅测试用）：替换进程级守卫的解析
// 函数并清空缓存，返回恢复函数。生产代码不得调用。
func SetWildcardResolveForTest(resolve dnsres.ResolveFound) (restore func()) {
	defaultWildcardGuard.mu.Lock()
	defer defaultWildcardGuard.mu.Unlock()
	oldResolve, oldCache := defaultWildcardGuard.resolve, defaultWildcardGuard.cache
	defaultWildcardGuard.resolve = resolve
	defaultWildcardGuard.cache = map[string]wildcardEntry{}
	return func() {
		defaultWildcardGuard.mu.Lock()
		defer defaultWildcardGuard.mu.Unlock()
		defaultWildcardGuard.resolve, defaultWildcardGuard.cache = oldResolve, oldCache
	}
}
