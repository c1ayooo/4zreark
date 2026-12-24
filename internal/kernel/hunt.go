package kernel

// 高危待捕的检索动作（AGENTS §4.6、契约 §C.1-7）：按调用方给的 CVE 名单定向
// 检索 GitHub PoC 仓库，写进 4zrecon 的 vuln_pocs。
//
// 为什么不直接用内核每轮同步自带的 PoC 聚合：intel.Run 的 PoC 段只查一个固定
// 的高优先池（KEV 与近 30 天记录按 CVSS 取前 400）。KEV 一多，池外的实体永远
// 轮不到；而追踪队列是「严重/高危且成熟度 <T2」的全量。所以名单由平台侧
//（service.RunHunting）按 hunted_at 轮转给出，这里只负责查与写，节流与收工
// 条件和内核 syncPoCs 保持一致。

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/c1ayooo/4zrecon/intel"
)

// HuntResult 是一轮定向检索的计数。
type HuntResult struct {
	Looked  int      // 查询成功的 CVE 数
	Found   int      // 写入 vuln_pocs 的线索条数
	Failed  int      // 查询失败的 CVE 数（网络 / GitHub 报错）
	Stopped string   // 提前收工的原因：rate_limited / failing / budget；空 = 名单查完
	Done    []string // 实际查过的 CVE（成功或已判定失败），调用方据此标记 hunted_at
}

const (
	// huntPace 与内核 syncPoCs 的间隔一致：搜索接口带 token 30 次/分钟，2 秒一次
	// 留足余量；匿名 10 次/分钟靠 RateLimited 收工兜底。
	huntPace = 2 * time.Second
	// huntMaxFailures 失败累计到这个数就收工（内核 syncPoCs 同值）：
	// 源站故障或凭据失效时没必要把整份名单撞一遍。
	huntMaxFailures = 5
)

var reHuntCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// pocSearcher 是检索动作的缝：生产用 *intel.GitHubClient，测试注入假实现。
type pocSearcher interface {
	SearchPoCs(ctx context.Context, cveID string) ([]intel.PoC, error)
}

// pocStore 是线索落库的缝：*intel.Store 满足它。
type pocStore interface {
	UpsertPoC(ctx context.Context, p intel.PoC) error
}

// HuntPoCs 为 cves 逐个检索 GitHub PoC 仓库并写 vuln_pocs。编号先归一（大写、
// 去空白），不合法的与重复的跳过。节流被 GitHub 限速、失败累计超限、ctx 到期
// 都会提前收工并在 Stopped 里说明——没查到的不算失败，调用方不标记，下一轮
// 优先回到它们。只有线索落库失败才是硬错误。
func HuntPoCs(ctx context.Context, pool PgxPool, cfg KernelSyncConfig, cves []string) (HuntResult, error) {
	client, err := intel.NewGitHubClient(cfg.GitHubToken, cfg.ProxyURL)
	if err != nil {
		return HuntResult{}, fmt.Errorf("初始化 GitHub 客户端失败: %w", err)
	}
	return huntPoCs(ctx, IntelStore(pool), client, cves, sleepCtx)
}

// huntPoCs 是 HuntPoCs 的可测内核：检索器、落库与等待都由参数注入。
func huntPoCs(ctx context.Context, st pocStore, searcher pocSearcher, cves []string, wait func(context.Context, time.Duration) error) (HuntResult, error) {
	res := HuntResult{Done: []string{}}
	seen := map[string]bool{}
	failures := 0
	for _, raw := range cves {
		cve := strings.ToUpper(strings.TrimSpace(raw))
		if !reHuntCVE.MatchString(cve) || seen[cve] {
			continue
		}
		if err := ctx.Err(); err != nil {
			res.Stopped = "budget"
			break
		}
		if res.Looked+res.Failed > 0 {
			if err := wait(ctx, huntPace); err != nil {
				res.Stopped = "budget"
				break
			}
		}
		seen[cve] = true
		pocs, err := searcher.SearchPoCs(ctx, cve)
		if err != nil {
			var rl *intel.RateLimited
			if errors.As(err, &rl) {
				// 不在作业里干等：剩下的留给下一轮，队列靠 hunted_at 自然续上。
				res.Stopped = "rate_limited"
				break
			}
			if ctx.Err() != nil {
				res.Stopped = "budget"
				break
			}
			failures++
			res.Failed++
			res.Done = append(res.Done, cve)
			if failures > huntMaxFailures {
				res.Stopped = "failing"
				break
			}
			continue
		}
		for _, p := range pocs {
			if err := st.UpsertPoC(ctx, p); err != nil {
				return res, fmt.Errorf("写入 PoC 线索失败（cve=%s）: %w", cve, err)
			}
		}
		res.Looked++
		res.Found += len(pocs)
		res.Done = append(res.Done, cve)
	}
	return res, nil
}
