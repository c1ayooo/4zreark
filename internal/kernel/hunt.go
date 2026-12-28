package kernel

// 高危待捕的检索动作（AGENTS §4.6、契约 §C.1-7）：按调用方给的 CVE 名单定向
// 检索 GitHub PoC 仓库，写进 4zrecon 的 vuln_pocs。
//
// 检索本体自 4zrecon v0.2.0 起下沉为内核导出 API（intel.HuntPoCs /
// intel.HuntPoCsWith，见内核 intel/hunt.go；节流、限速收工与失败熔断的语义
// 与内核每轮同步的 syncPoCs 一致，由内核测试覆盖）。本文件只剩数据库接线壳：
// 把宿主的 pgx 连接池包成 intel.Store（IntelStore，kernel.go），把 KernelSyncConfig
// 里的出网参数搬进 intel.HuntConfig——宿主业务口径（hunted_at 轮转、4 分钟限频、
// intel.kernel.poc_enabled 总闸、补索引编排）仍在 service/intel_hunt.go。

import (
	"context"

	"github.com/c1ayooo/4zrecon/intel"
)

// HuntResult 是一轮定向检索的计数（内核 intel.HuntResult 的别名：Looked /
// Found / Failed / Stopped / Done，语义见内核 intel/hunt.go）。
type HuntResult = intel.HuntResult

// HuntPoCs 为 cves 逐个检索 GitHub PoC 仓库并写 vuln_pocs。编号先归一（大写、
// 去空白），不合法的与重复的跳过。节流被 GitHub 限速、失败累计超限、ctx 到期
// 都会提前收工并在 Stopped 里说明——没查到的不算失败，调用方不标记，下一轮
// 优先回到它们。只有线索落库失败才是硬错误。
// 错误语义与内核一致：客户端初始化失败由 intel.HuntPoCs 自带中文包装
// （「初始化 GitHub 客户端失败」），线索落库失败包装「写入 PoC 线索失败」。
func HuntPoCs(ctx context.Context, pool PgxPool, cfg KernelSyncConfig, cves []string) (HuntResult, error) {
	return intel.HuntPoCs(ctx, IntelStore(pool), intel.HuntConfig{
		GitHubToken: cfg.GitHubToken,
		ProxyURL:    cfg.ProxyURL,
	}, cves)
}
