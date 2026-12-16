package service

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/githubleak"
	"github.com/c1ayooo/4zreark/internal/githubtokens"
	"github.com/c1ayooo/4zreark/internal/lz"
	"github.com/c1ayooo/4zreark/internal/recon/githubsearch"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"

	"github.com/jackc/pgx/v5/stdlib"
)

// defaultExtraRulesPath gitleaks 社区规则导入产物的缺省位置（相对 master 工作目录）。
// 项目设置里显式配置 extra_rules_path 时覆盖此值。
const defaultExtraRulesPath = "configs/gitleaks_extra_rules.json"

// GitHubMonitorService 全局 GitHub 泄露监控编排：
//   - 规则来自全部项目的启用规则（规则名带项目名前缀），每轮周期从 DB 重拉热更；
//   - token 优先从 Token 池按剩余配额轮换（Pool.Pick），池空回退项目级单 token；
//   - search 桶 30 次/分钟限速器三方共享（监控轮询 / dork 扫描 / 其它消费方）。

type GitHubMonitorService struct {
	mu    sync.Mutex
	svc   *githubleak.Service
	store *githubleak.Store
	repo  repo.GitHubMonitorRepo
	// lastRulesKey 上轮规则指纹（项目:名:关键词 串接哈希的替身——直接拼串比较）
	lastRules string
}

var (
	githubMonitorOnce sync.Once
	githubMonitorSvc  *GitHubMonitorService
	githubMonitorErr  error
)

// GetGitHubMonitor 构造全局监控服务；DB 不可用时不阻塞启动，返回错误供调用方记日志。
func GetGitHubMonitor() (*GitHubMonitorService, error) {
	githubMonitorOnce.Do(func() {
		r := repo.Default()
		if r == nil {
			githubMonitorErr = fmt.Errorf("数据层未初始化")
			return
		}
		sqldb := stdlib.OpenDBFromPool(r.Pool())
		store, err := githubleak.NewStore(context.Background(), sqldb)
		if err != nil {
			githubMonitorErr = err
			return
		}
		githubMonitorSvc = &GitHubMonitorService{
			store: store,
			repo:  r.GitHubMonitor(),
		}
		// 首次以空设置建 Service（启用规则同步后再热更）；token 未配置时
		// GitHub 匿名搜索配额极低，客户端仍可构造，跑起来只会拿不到结果。
		settings := githubleak.Settings{Enabled: false}
		svc, err := githubleak.NewService(store, settings, lz.New("GitHubLeak"))
		if err != nil {
			githubMonitorErr = err
			githubMonitorSvc = nil
			return
		}
		// Token 池：平台统一池（github_token_pool 表，github_tokens.go 单例装配）。
		// 池为空时 Pick 返回 ""，监控自动回退项目级单 token，向后兼容。
		if pool := GitHubTokenPool(); pool != nil {
			svc.SetTokenPool(pool)
			svc.SetSearchLimiter(githubtokens.NewSearchLimiter(0))
		} else {
			log.Printf("[GitHubLeak] 统一 Token 池未就绪（监控将退回单 token 模式）")
		}
		// 通知出口：接 4zreark 通知设施（飞书/钉钉/企业微信/Telegram/邮件/自定义 webhook，
		// 渠道与级别门槛由 notify 配置决定；未配置任何渠道时 Manager 静默跳过）。
		// 事件本身已按「仓库×密钥值」聚合（githubleak/service_notify.go），这里只做映射。
		svc.SetNotify(func(e githubleak.Event) {
			msg := &notify.NotifyMessage{
				Level:     notifyLevelOf(e.Level),
				Title:     e.Title,
				Content:   renderLeakEvent(e),
				Timestamp: time.Now(),
				Source:    "github-leak",
				Extra: map[string]interface{}{
					"kind":       e.Kind,
					"dedup_key":  e.DedupKey,
					"item_count": len(e.Items),
					// 站内通知（铃铛 / 通知管理）点击后进入敏感信息监控页处置命中。
					"link": "/github-leaks",
				},
			}
			notify.GetGlobalManager().SendAsync(msg)
		})
		githubMonitorSvc.svc = svc
	})
	return githubMonitorSvc, githubMonitorErr
}

// GitHubMonitorStore findings 存储访问（handler 列表/处置用）；未就绪返回 nil。
func GitHubMonitorStore() *githubleak.Store {
	if githubMonitorSvc == nil {
		return nil
	}
	return githubMonitorSvc.store
}

// GitHubTokenStore / GitHubTokenPool 已上移到 github_tokens.go（平台统一池单例），
// 监控与其它消费方共用同一实例。

// GitHubLeakService 泄露监控内核访问（管理端点 Run/Backfill/Suppressions 等）；
// 未就绪返回 nil。
func GitHubLeakService() *githubleak.Service {
	if githubMonitorSvc == nil {
		return nil
	}
	return githubMonitorSvc.svc
}

// builtinLLMPseudoRules 把 LLM 厂商词包编译为全局伪规则（不随项目，ProjectID=0，
// findings 落 project_id=0 由全局命中视图承载）。每厂商一条：
//
//	Name      = builtin/llm-key/<slug>
//	Keywords  = 厂商主 env 变量（词包 env_vars 首位，即官方 SDK/文档的主变量名）
//	ProjectID = 0
//
// 为什么一条规则只放一个 env 变量：GitHub Code Search 的关键词是 AND 语义
// （命中文件必须同时包含全部词——见 githubleak.newKeywordRule），把厂商整个
// env 数组塞进一条规则等于要求同一文件同时出现 DEEPSEEK_API_KEY+DEEPSEEK_KEY
// +DEEPSEEK_TOKEN+…，现实中几乎不存在，规则会永远空转。非主 env 变量由
// githubsearch.LLMTemplates 的 dork（交互检索）逐个覆盖；连续监控盯主变量
// 已覆盖绝大多数真实配置，同时守住 30rpm 共享 search 桶与 MaxRules 预算。
//
// 防御性设计（合并绝不破坏整轮规则同步——同步失败会冻结全部项目规则的更新）：
//   - existing 的 canonical 查询/规则名先登记，伪规则撞车（项目规则已用同一
//     关键词）时跳过该厂商，避免 Normalize 报 duplicate 报错；
//   - maxTotal 钉住 githubleak.MaxRules 预算，项目规则吃紧时按词包顺序截断并
//     记日志。
func builtinLLMPseudoRules(providers []githubsearch.LLMProvider, existing []githubleak.Rule, maxTotal int) []githubleak.Rule {
	seen := make(map[string]struct{}, len(existing)+len(providers))
	names := make(map[string]struct{}, len(existing))
	for _, r := range existing {
		if query, err := githubleak.CanonicalQuery(r.Keywords); err == nil {
			seen[query] = struct{}{}
		}
		names[strings.ToLower(strings.TrimSpace(r.Name))] = struct{}{}
	}
	out := make([]githubleak.Rule, 0, len(providers))
	budgetExhausted := false
	for _, p := range providers {
		primary := ""
		for _, env := range p.EnvVars {
			if v := strings.TrimSpace(env); v != "" {
				primary = v
				break
			}
		}
		if primary == "" {
			continue
		}
		query, err := githubleak.CanonicalQuery([]string{primary})
		if err != nil {
			log.Printf("[GitHubLeak] 内置 LLM 伪规则编译失败（跳过 %s）: %v", p.Slug, err)
			continue
		}
		if _, dup := seen[query]; dup {
			continue
		}
		name := "builtin/llm-key/" + p.Slug
		if _, dup := names[strings.ToLower(name)]; dup {
			continue
		}
		if len(existing)+len(out) >= maxTotal {
			if !budgetExhausted {
				budgetExhausted = true
				log.Printf("[GitHubLeak] 规则预算已满（%d 条），内置 LLM 伪规则按词包顺序截断", maxTotal)
			}
			continue
		}
		seen[query] = struct{}{}
		names[strings.ToLower(name)] = struct{}{}
		out = append(out, githubleak.Rule{
			Enabled:   true,
			Name:      name,
			Keywords:  []string{primary},
			ProjectID: 0,
		})
	}
	return out
}

// notifyLevelOf 把 githubleak 事件级别映射为通知级别；未知值保守取 medium。
func notifyLevelOf(level string) notify.NotifyLevel {
	switch level {
	case "critical", "high", "medium", "low", "info":
		return notify.NotifyLevel(level)
	default:
		return notify.NotifyLevelMedium
	}
}

// renderLeakEvent 把聚合事件渲染成纯文本正文：摘要 + 命中条目（仓库 · 类型 · 明文键值）+ 脚注。
// 明文键值直接进正文——通知即告警，值守不需要再跳平台才能看到泄露值。
func renderLeakEvent(e githubleak.Event) string {
	var b strings.Builder
	if e.Summary != "" {
		b.WriteString(e.Summary)
	}
	for _, it := range e.Items {
		b.WriteString("\n")
		switch {
		case it.Tag != "":
			fmt.Fprintf(&b, "• %s", it.Tag)
			if it.Text != "" {
				fmt.Fprintf(&b, "：%s", it.Text)
			}
		case it.Text != "":
			fmt.Fprintf(&b, "• %s", it.Text)
		}
		if it.Sub != "" {
			fmt.Fprintf(&b, "\n  %s", it.Sub)
		}
		if it.Link != "" {
			fmt.Fprintf(&b, "\n  %s", it.Link)
		}
	}
	if e.Footer != "" {
		fmt.Fprintf(&b, "\n%s", e.Footer)
	}
	return b.String()
}

// Start 启动规则同步循环与监控循环（master 进程入口调用一次）。
func (g *GitHubMonitorService) Start(ctx context.Context) {
	g.svc.Start(ctx)
	go g.syncRulesLoop(ctx)
}

// syncRulesLoop 每 2 分钟从 DB 重拉启用规则，拼装 Settings 热更监控。
func (g *GitHubMonitorService) syncRulesLoop(ctx context.Context) {
	// 起手先同步一次，成功即启动监控
	for {
		changed, err := g.syncOnce(ctx)
		if err != nil {
			log.Printf("[GitHubLeak] 规则同步失败: %v", err)
		} else if changed {
			log.Printf("[GitHubLeak] 规则已更新并热更监控")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Minute):
		}
	}
}

// syncOnce 拉规则拼 Settings；返回是否发生了热更。
func (g *GitHubMonitorService) syncOnce(ctx context.Context) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	rules, err := g.repo.ListAllEnabledRules(ctx)
	if err != nil {
		return false, err
	}
	// 出网设置：token（已解密）+ 项目配置的轮询间隔。
	active, err := g.repo.FirstActiveSettings(ctx)
	if err != nil {
		return false, err
	}
	// Token 池优先：按剩余配额轮换多账号；池空/未初始化回退项目级单 token。
	// 顺带刷新全池配额（rate_limit 端点不计配额；同步周期 2 分钟，调用方节流足够）。
	token := active.Token
	if pool := GitHubTokenPool(); pool != nil {
		if errs := pool.RefreshRates(ctx); len(errs) > 0 {
			for _, e := range errs {
				log.Printf("[GitHubLeak] Token 配额刷新失败: %v", e)
			}
		}
		if picked := pool.Pick(ctx); picked != "" {
			token = picked
		}
	}

	// 规则指纹：名字+关键词串接（项目名已带前缀）
	key := make([]string, 0, len(rules))
	keywords := make([]string, 0, 64)
	glRules := make([]githubleak.Rule, 0, len(rules))
	for _, r := range rules {
		key = append(key, fmt.Sprintf("%d:%s:%s", r.ID, r.Name, strings.Join(r.Keywords, ",")))
		keywords = append(keywords, r.Keywords...)
		glRules = append(glRules, githubleak.Rule{
			Enabled:   true,
			Name:      r.Name,
			Keywords:  r.Keywords,
			ProjectID: r.ProjectID,
		})
	}
	newKey := strings.Join(key, "|")
	if newKey == g.lastRules {
		// 规则没变，但 token 可能变了：交给 UpdateSettings 幂等处理
		if token == "" {
			return false, nil
		}
	}

	// 内置大模型厂商密钥扫描（全局规则集，不随项目）：BuiltinLLMScan 由
	// Settings.Normalize 兜底为 true（本仓库自有部署期望），同步循环每轮都按
	// 当前词包重编译伪规则，词包文件热改后两分钟内生效。伪规则不参与规则
	// 指纹（内容静态，不触发「规则已更新」日志）。findings 落 project_id=0，
	// 全局命中视图可见；水线按规则查询串天然复用 github_leak_keyword_state。
	glRules = append(glRules, builtinLLMPseudoRules(githubsearch.LLMProviders(), glRules, githubleak.MaxRules)...)

	settings := githubleak.Settings{
		// 监控启用 = 有任何规则（项目规则或内置 LLM 伪规则）且出网 token 可用。
		// 全局内置扫描不随项目：项目规则为零也要能跑。
		Enabled:         len(glRules) > 0 && token != "",
		Token:           token,
		Keywords:        keywords,
		Rules:           glRules,
		IntervalSeconds: githubleak.DefaultIntervalSeconds,
		BuiltinLLMScan:  true,
	}
	// 项目里配的 interval_seconds 语义是「多久搜一轮」，映射到 poll 间隔；
	// 请求间隔仍固定 60s，由 githubleak 的 31s 下限兜底，避免打爆 search 配额。
	if active.IntervalSeconds > 0 {
		settings.PollIntervalSeconds = active.IntervalSeconds
	}
	// 高级误报治理与动态规则（gitleaks 社区规则导入产物）。
	// ExtraRulesPath 缺省指向仓库内规则文件，存在才生效，缺失只记日志不报错。
	settings.RepoMaxAgeDays = active.RepoMaxAgeDays
	settings.LookbackDays = active.LookbackDays
	settings.BoilerplateRepos = active.BoilerplateRepos
	settings.MaxBlobRescansPerRule = active.MaxBlobRescansPerRule
	settings.BlobRescan = &active.BlobRescan
	settings.NotifyEnabled = &active.NotifyEnabled
	settings.ExtraRulesPath = active.ExtraRulesPath
	if settings.ExtraRulesPath == "" {
		settings.ExtraRulesPath = defaultExtraRulesPath
	}
	if _, statErr := os.Stat(settings.ExtraRulesPath); statErr != nil {
		log.Printf("[GitHubLeak] 动态规则文件不可用（跳过加载）: %s", settings.ExtraRulesPath)
		settings.ExtraRulesPath = ""
	}
	if err := g.svc.UpdateSettings(settings); err != nil {
		return false, fmt.Errorf("热更设置失败: %w", err)
	}
	// Start 幂等（内部 running/queued 标记，重复调用直接返回）
	g.svc.Start(ctx)
	g.lastRules = newKey
	return true, nil
}
