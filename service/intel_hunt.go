package service

// 高危待捕的后台检索（AGENTS §4.6、契约 §C.1-7）：critical/high 且成熟度 <T2 的
// 统一实体，按 hunted_at 轮转，持续为它们检索新的 PoC 载体。
//
// 一轮做两件事：
//
//	定向检索  取「该查了」的一批实体，把 CVE 交给 kernel.HuntPoCs 查 GitHub PoC
//	          仓库（写内核 vuln_pocs），再对查过的实体跑载体管道把线索落进索引
//	          （实体到 T1），然后标记 hunted_at——队列靠这个标记往后轮转。
//	补索引    内核每轮同步自带的 PoC 聚合写的线索不经过归并器；只要有线索还没进
//	          载体索引，就对那个实体跑一遍载体管道（纯本地）。
//
// 出网的只有定向检索里的 GitHub 搜索接口调用，受 intel.kernel.poc_enabled 总闸
// 控制（默认关，硬规则 4）。关着的时候整个检索不运行：vuln_pocs 不会有人写，
// 每轮去读它只是空转。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/repo"
)

const (
	// huntingRoundSize 一轮定向检索的实体数。定时器 5 分钟一轮 → 最多 240 次/小时，
	// 折合每分钟 4 次搜索，在搜索接口匿名 10 次/分钟的额度之内。
	huntingRoundSize = 20
	// huntingMinInterval 两轮检索的最短间隔：归并作业与手动触发也会调用，限频保证
	// 实际节奏不超过上面的额度测算。
	huntingMinInterval = 4 * time.Minute
	// huntingRecheckInterval 同一实体两轮检索的最短间隔：PoC 仓库不会几小时内冒
	// 出来，查得太勤只是白烧搜索额度；到期后重新排队。
	huntingRecheckInterval = 7 * 24 * time.Hour
	// huntingLeadBackfillLimit 一轮补索引最多处理的实体数（纯本地，便宜）。
	huntingLeadBackfillLimit = 100
)

// huntingRound 是一轮检索的计数，日志与手动触发接口回显用。
type huntingRound struct {
	Due      int    // 到期队列里取到的实体数
	Looked   int    // 实际查了的 CVE 数
	Found    int    // 写入内核的线索条数
	Entities int    // 跑过载体管道的实体数（定向 ＋ 补索引）
	Backfill int    // 其中补索引的实体数
	Stopped  string // kernel 提前收工的原因（rate_limited / failing / budget）
	Skipped  string // 这一轮没跑的原因（disabled / busy / throttled）；空 = 跑了
}

var (
	// huntingMu 让同一时刻只跑一轮（定时器、归并作业、手动触发可能撞车）。
	huntingMu sync.Mutex
	// huntingLastAt 上一轮开始的时间，配合 huntingMinInterval 限频。
	huntingLastAt time.Time
	// huntPoCs 是检索动作的缝：生产 = kernel.HuntPoCs，包内 PG 测试注入假实现
	//（不打 GitHub，自己往 vuln_pocs 写夹具）。
	huntPoCs = kernel.HuntPoCs
	// huntListDue / huntListBackfill 是取队列的缝：包内 PG 测试注入夹具名单，测试
	// 就不会去检索共享开发库里的真实实体。nil = 走仓储。
	huntListDue      func(ctx context.Context, r *repo.Repo, limit int, notHuntedSince time.Time) ([]*repo.IntelRow, error)
	huntListBackfill func(ctx context.Context, r *repo.Repo, limit int, notHuntedSince time.Time) ([]*repo.IntelRow, error)
	// kernelConfigFn 产出内核出网参数（token / 代理）。main 装配时用
	// SetKernelConfigFn 注入主同步调度器的 Config，定向检索与主同步用同一份；
	// 没注入时按环境变量兜底。只在启动装配阶段写。
	kernelConfigFn func() kernel.KernelSyncConfig
)

// SetKernelConfigFn 注入内核出网参数的求值函数（main.go 装配时调用一次）。
func SetKernelConfigFn(fn func() kernel.KernelSyncConfig) {
	if fn != nil {
		kernelConfigFn = fn
	}
}

func kernelConfig() kernel.KernelSyncConfig {
	if kernelConfigFn != nil {
		return kernelConfigFn()
	}
	return kernel.KernelSyncConfig{
		ProxyURL: outbound.ProxyURLFor("intel"),
		// 兜底链（main 未注入 SetKernelConfigFn 时）：高危待捕属仓库访问令牌档。
		GitHubToken: ResolveGitHubToken(context.Background(), GitHubTokenRepoAccess),
	}
}

// PoCLookupEnabled 是 GitHub PoC 检索的总闸：设置键 intel.kernel.poc_enabled
// （缺键 = 关，硬规则 4：管理员显式开启）或环境变量 ZRE_INTEL_POC=1。内核每轮
// 同步自带的 PoC 聚合与高危待捕的定向检索共用这一个开关。读设置失败按关。
func PoCLookupEnabled(ctx context.Context) bool {
	on, err := pocLookupEnabled(ctx)
	return err == nil && on
}

func pocLookupEnabled(ctx context.Context) (bool, error) {
	if os.Getenv("ZRE_INTEL_POC") == "1" {
		return true, nil
	}
	r := repo.Default()
	if r == nil {
		return false, errors.New("数据库未就绪")
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return false, err
	}
	return kv["intel.kernel.poc_enabled"] == "true", nil
}

// RunHunting 跑一轮高危待捕检索，返回跑过载体管道的实体数。功能关闭、上一轮
// 还没结束、离上一轮太近，都返回 (0, nil)——调用方不必区分这些「没跑」。
func (s *IntelPocService) RunHunting(ctx context.Context, limit int) (int, error) {
	res, err := s.Hunt(ctx, limit)
	return res.Entities, err
}

// Hunt 是 RunHunting 的带计数版本（手动触发接口回显用）。
func (s *IntelPocService) Hunt(ctx context.Context, limit int) (huntingRound, error) {
	res := huntingRound{}
	if limit <= 0 {
		limit = huntingRoundSize
	}
	on, err := pocLookupEnabled(ctx)
	if err != nil {
		return res, fmt.Errorf("读取 PoC 检索开关失败: %w", err)
	}
	if !on {
		res.Skipped = "disabled"
		return res, nil
	}
	if !huntingMu.TryLock() {
		res.Skipped = "busy"
		return res, nil
	}
	defer huntingMu.Unlock()
	if time.Since(huntingLastAt) < huntingMinInterval {
		res.Skipped = "throttled"
		return res, nil
	}
	huntingLastAt = time.Now()

	r, err := s.store()
	if err != nil {
		return res, err
	}
	now := time.Now()
	dueBefore := now.Add(-huntingRecheckInterval)

	// ---- 1. 定向检索。
	listDue := huntListDue
	if listDue == nil {
		st := r.Intels()
		listDue = func(ctx context.Context, _ *repo.Repo, limit int, since time.Time) ([]*repo.IntelRow, error) {
			return st.ListHuntingDue(ctx, limit, since)
		}
	}
	due, err := listDue(ctx, r, limit, dueBefore)
	if err != nil {
		return res, fmt.Errorf("读高危待捕检索队列失败: %w", err)
	}
	res.Due = len(due)
	hunted := make([]int64, 0, len(due))
	if len(due) > 0 {
		done, err := s.lookupDue(ctx, r, due, &res)
		if err != nil {
			return res, err
		}
		for _, row := range due {
			if cve := normalizeHuntCVE(row.CVE); cve != "" && !done[cve] {
				continue // 没轮到查（限速 / 预算用完）：不标记，下一轮优先回到它
			}
			if s.runHuntingPipeline(ctx, row.VPID) {
				hunted = append(hunted, row.ID)
				res.Entities++
			}
		}
	}

	// ---- 2. 补索引。
	listBackfill := huntListBackfill
	if listBackfill == nil {
		st := r.Intels()
		listBackfill = func(ctx context.Context, _ *repo.Repo, limit int, since time.Time) ([]*repo.IntelRow, error) {
			return st.ListWithUnindexedPocLeads(ctx, limit, since)
		}
	}
	backfill, err := listBackfill(ctx, r, huntingLeadBackfillLimit, dueBefore)
	if err != nil {
		return res, fmt.Errorf("读未入索引的内核线索失败: %w", err)
	}
	for _, row := range backfill {
		if s.runHuntingPipeline(ctx, row.VPID) {
			hunted = append(hunted, row.ID)
			res.Entities++
			res.Backfill++
		}
	}
	if err := r.Intels().MarkHunted(ctx, hunted, now); err != nil {
		return res, fmt.Errorf("标记检索时间失败: %w", err)
	}

	if res.Due > 0 || res.Backfill > 0 {
		msg := fmt.Sprintf("[IntelHunt] 检索一轮：到期队列 %d 个实体，查询 %d 个 CVE，线索 %d 条，补索引 %d 个实体",
			res.Due, res.Looked, res.Found, res.Backfill)
		if res.Stopped != "" {
			msg += "（提前收工：" + res.Stopped + "，其余下一轮继续）"
		}
		log.Print(msg)
	}
	return res, nil
}

// lookupDue 把到期实体的 CVE 去重后交给内核检索：查询数、线索数、提前收工原因
// 记进 res，返回内核「实际查过」的 CVE 集合。名单为空时不发请求。
func (s *IntelPocService) lookupDue(ctx context.Context, r *repo.Repo, due []*repo.IntelRow, res *huntingRound) (map[string]bool, error) {
	cves := make([]string, 0, len(due))
	seen := map[string]bool{}
	for _, row := range due {
		cve := normalizeHuntCVE(row.CVE)
		if cve == "" || seen[cve] {
			continue
		}
		seen[cve] = true
		cves = append(cves, cve)
	}
	if len(cves) == 0 {
		return map[string]bool{}, nil
	}
	hr, err := huntPoCs(ctx, r.Pool(), kernelConfig(), cves)
	if err != nil {
		return nil, fmt.Errorf("GitHub PoC 检索失败: %w", err)
	}
	res.Looked, res.Found, res.Stopped = hr.Looked, hr.Found, hr.Stopped
	done := map[string]bool{}
	for _, cve := range hr.Done {
		done[cve] = true
	}
	return done, nil
}

// runHuntingPipeline 对一个实体跑载体管道；失败只记日志，返回是否成功。
func (s *IntelPocService) runHuntingPipeline(ctx context.Context, vpID string) bool {
	if _, err := s.RunPipeline(ctx, vpID); err != nil {
		if ctx.Err() != nil {
			return false
		}
		log.Printf("[IntelHunt] 载体管道失败 vp=%s: %v", vpID, err)
		return false
	}
	return true
}

var reHuntCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// normalizeHuntCVE 归一 CVE 编号；不合法返回空串。
func normalizeHuntCVE(raw string) string {
	cve := strings.ToUpper(strings.TrimSpace(raw))
	if !reHuntCVE.MatchString(cve) {
		return ""
	}
	return cve
}
