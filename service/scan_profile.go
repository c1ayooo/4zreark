package service

import (
	"fmt"
	"runtime"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
)

// 扫描力度档位。tier 只是推导结果，真正生效的数值全部落在 ScanProfile 上。
const (
	scanProfileSmall  = "small"
	scanProfileMedium = "medium"
	scanProfileLarge  = "large"
)

// AutoProfileEnabled 表示是否启用「按执行节点硬件/负载推导扫描力度」。
// scanner.auto_profile 默认开启；显式 false 时回退到任务/配置默认力度。
func AutoProfileEnabled() bool {
	cfg := config.GetConfig()
	if cfg == nil {
		return true
	}
	return cfg.Scanner.AutoProfileEnabled()
}

// localMaxTasks 返回本机配置的最大并发任务槽位（0 表示不限）。
func localMaxTasks() int {
	cfg := config.GetConfig()
	if cfg == nil {
		return 0
	}
	return cfg.Node.MaxTasks
}

func scanProfilePreset(tier string) models.ScanProfile {
	switch tier {
	case scanProfileSmall:
		return models.ScanProfile{Tier: tier, RatePerSec: 4, TargetDelayMs: 500, ModuleConcurrency: 1, HostConcurrency: 2, ToolProcessLimit: 1, FingerprintDelayMs: 600, PortMode: "quick"}
	case scanProfileLarge:
		return models.ScanProfile{Tier: tier, RatePerSec: 20, TargetDelayMs: 200, ModuleConcurrency: 5, HostConcurrency: 8, ToolProcessLimit: 3, FingerprintDelayMs: 300, PortMode: "top1000"}
	default:
		return models.ScanProfile{Tier: scanProfileMedium, RatePerSec: 10, TargetDelayMs: 300, ModuleConcurrency: 2, HostConcurrency: 4, ToolProcessLimit: 2, FingerprintDelayMs: 400, PortMode: "top1000"}
	}
}

func lowerScanTier(tier string) string {
	switch tier {
	case scanProfileLarge:
		return scanProfileMedium
	case scanProfileMedium:
		return scanProfileSmall
	default:
		return scanProfileSmall
	}
}

// DeriveScanProfile 按执行节点的 CPU 核数、内存、1 分钟负载、当前任务槽位占用，
// 推导出一组保守的扫描力度基线（纯函数，便于单测）：
//   - 小节点（≤2 核 / <4GiB）：small，端口档 quick；
//   - 大节点（≥8 核且 ≥16GiB）：large；
//   - 其余：medium。
//
// 内存使用率≥85%、load1≥核数 或槽位即将占满（maxTasks>1）时降一档。
// explicit 中的非零字段可覆盖推导结果（仍受 maxTasks 硬上限约束）。
// 注意：用户任务级显式参数与运行期 Throttle 优先级始终高于本画像。
func DeriveScanProfile(info models.NodeSystemInfo, active, maxTasks int, explicit *models.ScanProfile) models.ScanProfile {
	cores := info.CPUCores
	if cores <= 0 {
		cores = runtime.NumCPU()
	}
	if cores < 1 {
		cores = 1
	}
	total := info.MemoryTotal
	memUsage := info.MemoryUsage
	if info.MemoryAvailable > 0 && total > 0 {
		memUsage = float64(total-info.MemoryAvailable) / float64(total) * 100
		if memUsage < 0 {
			memUsage = 0
		}
		if memUsage > 100 {
			memUsage = 100
		}
	}
	load1 := info.Load1
	if load1 < 0 {
		load1 = 0
	}

	const gib = int64(1) << 30
	tier := scanProfileMedium
	switch {
	case cores <= 2 || (total > 0 && total < 4*gib):
		tier = scanProfileSmall
	case cores >= 8 && (total == 0 || total >= 16*gib):
		tier = scanProfileLarge
	}

	profile := scanProfilePreset(tier)
	profile.CPUCores = cores
	profile.MemoryTotal = total
	profile.Load1 = load1
	profile.ActiveTasks = active
	profile.MaxTasks = maxTasks

	var downgrades []string
	if memUsage >= 85 {
		downgrades = append(downgrades, fmt.Sprintf("内存使用 %.0f%%≥85%%", memUsage))
	}
	if load1 > 0 && load1 >= float64(cores) {
		downgrades = append(downgrades, fmt.Sprintf("负载 %.2f≥核数 %d", load1, cores))
	}
	if maxTasks > 1 && active+1 >= maxTasks {
		downgrades = append(downgrades, fmt.Sprintf("任务槽位即将占满 %d/%d", active+1, maxTasks))
	}
	if len(downgrades) > 0 {
		next := lowerScanTier(profile.Tier)
		if next != profile.Tier {
			profile = scanProfilePreset(next)
			profile.CPUCores = cores
			profile.MemoryTotal = total
			profile.Load1 = load1
			profile.ActiveTasks = active
			profile.MaxTasks = maxTasks
		}
	}

	// 工具线程/指纹力度随核数与基线速率缩放。
	profile.ToolThreads = cores * 8
	switch profile.Tier {
	case scanProfileSmall:
		profile.ToolThreads = cores * 4
	case scanProfileLarge:
		profile.ToolThreads = cores * 16
	}
	if profile.ToolThreads < 4 {
		profile.ToolThreads = 4
	}
	if profile.ToolThreads > 128 {
		profile.ToolThreads = 128
	}
	profile.FingerprintConcurrency = profile.RatePerSec / 2
	if profile.FingerprintConcurrency > cores {
		profile.FingerprintConcurrency = cores
	}
	if profile.FingerprintConcurrency < 1 {
		profile.FingerprintConcurrency = 1
	}

	if explicit != nil {
		if explicit.RatePerSec > 0 {
			profile.RatePerSec = explicit.RatePerSec
		}
		if explicit.TargetDelayMs > 0 {
			profile.TargetDelayMs = explicit.TargetDelayMs
		}
		if explicit.ModuleConcurrency > 0 {
			profile.ModuleConcurrency = explicit.ModuleConcurrency
		}
		if explicit.HostConcurrency > 0 {
			profile.HostConcurrency = explicit.HostConcurrency
		}
		if explicit.ToolProcessLimit > 0 {
			profile.ToolProcessLimit = explicit.ToolProcessLimit
		}
		if explicit.ToolThreads > 0 {
			profile.ToolThreads = explicit.ToolThreads
		}
		if explicit.FingerprintConcurrency > 0 {
			profile.FingerprintConcurrency = explicit.FingerprintConcurrency
		}
		if explicit.FingerprintDelayMs > 0 {
			profile.FingerprintDelayMs = explicit.FingerprintDelayMs
		}
		if explicit.PortMode != "" {
			profile.PortMode = explicit.PortMode
		}
		if explicit.Tier != "" {
			profile.Tier = explicit.Tier
		}
		if explicit.NodeID != "" {
			profile.NodeID = explicit.NodeID
		}
	}

	// 并发绝不超过节点任务槽位上限。
	if maxTasks > 0 {
		if profile.ModuleConcurrency > maxTasks {
			profile.ModuleConcurrency = maxTasks
		}
		if profile.ToolProcessLimit > maxTasks {
			profile.ToolProcessLimit = maxTasks
		}
		hostCap := maxTasks * 2
		if hostCap < 2 {
			hostCap = 2
		}
		if profile.HostConcurrency > hostCap {
			profile.HostConcurrency = hostCap
		}
	}
	if profile.ModuleConcurrency < 1 {
		profile.ModuleConcurrency = 1
	}
	if profile.ToolProcessLimit < 1 {
		profile.ToolProcessLimit = 1
	}

	reason := fmt.Sprintf("tier=%s cores=%d mem=%s load1=%.2f mem_usage=%.0f%% active=%d/%d",
		profile.Tier, cores, formatBytes(total), load1, memUsage, active, maxTasks)
	if len(downgrades) > 0 {
		reason += " 降档原因: " + joinStrings(downgrades, "；")
	}
	if explicit != nil {
		reason += " 含显式覆盖"
	}
	profile.Reason = reason
	return profile
}

func formatBytes(n int64) string {
	if n <= 0 {
		return "unknown"
	}
	if n >= int64(1)<<30 {
		return fmt.Sprintf("%.1fGiB", float64(n)/float64(int64(1)<<30))
	}
	return fmt.Sprintf("%.0fMiB", float64(n)/float64(int64(1)<<20))
}

func joinStrings(items []string, sep string) string {
	out := ""
	for i, s := range items {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}
