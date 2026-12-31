package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/models"
)

func TestDeriveScanProfileTiers(t *testing.T) {
	const gib = int64(1) << 30
	cases := []struct {
		name       string
		info       models.NodeSystemInfo
		active     int
		maxTasks   int
		wantTier   string
		wantRate   int
		wantDelay  int
		wantModule int
		wantHost   int
		wantTools  int
		wantThread int
		wantFPConc int
		wantFPDel  int
		wantPort   string
	}{
		{
			name:       "small 2c4g",
			info:       models.NodeSystemInfo{CPUCores: 2, MemoryTotal: 4 * gib, Load1: 0.5},
			wantTier:   "small",
			wantRate:   4,
			wantDelay:  500,
			wantModule: 1,
			wantHost:   2,
			wantTools:  1,
			wantThread: 8,
			wantFPConc: 2,
			wantFPDel:  600,
			wantPort:   "quick",
		},
		{
			name:       "medium 4c8g",
			info:       models.NodeSystemInfo{CPUCores: 4, MemoryTotal: 8 * gib, Load1: 0.5},
			wantTier:   "medium",
			wantRate:   10,
			wantDelay:  300,
			wantModule: 2,
			wantHost:   4,
			wantTools:  2,
			wantThread: 32,
			wantFPConc: 4,
			wantFPDel:  400,
			wantPort:   "top1000",
		},
		{
			name:       "large 16c64g",
			info:       models.NodeSystemInfo{CPUCores: 16, MemoryTotal: 64 * gib, Load1: 1.0},
			wantTier:   "large",
			wantRate:   20,
			wantDelay:  200,
			wantModule: 5,
			wantHost:   8,
			wantTools:  3,
			wantThread: 128,
			wantFPConc: 10,
			wantFPDel:  300,
			wantPort:   "top1000",
		},
		{
			name:       "load high downgrades large to medium",
			info:       models.NodeSystemInfo{CPUCores: 8, MemoryTotal: 32 * gib, Load1: 12},
			wantTier:   "medium",
			wantRate:   10,
			wantDelay:  300,
			wantModule: 2,
			wantHost:   4,
			wantTools:  2,
			wantThread: 64,
			wantFPConc: 5,
			wantFPDel:  400,
			wantPort:   "top1000",
		},
		{
			name:       "memory pressure downgrades medium to small",
			info:       models.NodeSystemInfo{CPUCores: 4, MemoryTotal: 8 * gib, MemoryAvailable: 512 << 20},
			wantTier:   "small",
			wantRate:   4,
			wantDelay:  500,
			wantModule: 1,
			wantHost:   2,
			wantTools:  1,
			wantThread: 16,
			wantFPConc: 2,
			wantFPDel:  600,
			wantPort:   "quick",
		},
		{
			name:       "slots nearly full downgrades medium to small",
			info:       models.NodeSystemInfo{CPUCores: 4, MemoryTotal: 8 * gib, Load1: 0.5},
			active:     1,
			maxTasks:   2,
			wantTier:   "small",
			wantRate:   4,
			wantDelay:  500,
			wantModule: 1,
			wantHost:   2,
			wantTools:  1,
			wantThread: 16,
			wantFPConc: 2,
			wantFPDel:  600,
			wantPort:   "quick",
		},
		{
			name:       "maxTasks caps concurrency on large node",
			info:       models.NodeSystemInfo{CPUCores: 16, MemoryTotal: 64 * gib, Load1: 1.0},
			maxTasks:   2,
			wantTier:   "large",
			wantRate:   20,
			wantDelay:  200,
			wantModule: 2,
			wantHost:   4,
			wantTools:  2,
			wantThread: 128,
			wantFPConc: 10,
			wantFPDel:  300,
			wantPort:   "top1000",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DeriveScanProfile(tc.info, tc.active, tc.maxTasks, nil)
			if p.Tier != tc.wantTier {
				t.Fatalf("tier = %q, want %q (%s)", p.Tier, tc.wantTier, p.Reason)
			}
			if p.RatePerSec != tc.wantRate || p.TargetDelayMs != tc.wantDelay {
				t.Fatalf("rate/delay = %d/%d, want %d/%d", p.RatePerSec, p.TargetDelayMs, tc.wantRate, tc.wantDelay)
			}
			if p.ModuleConcurrency != tc.wantModule || p.HostConcurrency != tc.wantHost || p.ToolProcessLimit != tc.wantTools {
				t.Fatalf("concurrency = module %d host %d tools %d, want %d/%d/%d", p.ModuleConcurrency, p.HostConcurrency, p.ToolProcessLimit, tc.wantModule, tc.wantHost, tc.wantTools)
			}
			if p.ToolThreads != tc.wantThread || p.FingerprintConcurrency != tc.wantFPConc || p.FingerprintDelayMs != tc.wantFPDel {
				t.Fatalf("threads/fp = %d/%d/%d, want %d/%d/%d", p.ToolThreads, p.FingerprintConcurrency, p.FingerprintDelayMs, tc.wantThread, tc.wantFPConc, tc.wantFPDel)
			}
			if p.PortMode != tc.wantPort {
				t.Fatalf("port mode = %q, want %q", p.PortMode, tc.wantPort)
			}
			if p.Reason == "" {
				t.Fatal("reason should describe the derivation")
			}
		})
	}
}

func TestDeriveScanProfileExplicitOverride(t *testing.T) {
	const gib = int64(1) << 30
	info := models.NodeSystemInfo{CPUCores: 16, MemoryTotal: 64 * gib}
	explicit := &models.ScanProfile{RatePerSec: 30, ModuleConcurrency: 9, HostConcurrency: 12, ToolProcessLimit: 7}
	p := DeriveScanProfile(info, 0, 4, explicit)
	if p.RatePerSec != 30 || p.ModuleConcurrency != 4 || p.HostConcurrency != 8 || p.ToolProcessLimit != 4 {
		t.Fatalf("explicit override not applied/capped: %+v", p)
	}
	if p.Tier != "large" {
		t.Fatalf("tier = %q, want large", p.Tier)
	}
}

func TestBaseTaskThrottleUsesProfile(t *testing.T) {
	profile := models.ScanProfile{
		Tier: "medium", RatePerSec: 10, TargetDelayMs: 300, ModuleConcurrency: 2,
		HostConcurrency: 4, ToolProcessLimit: 2, ToolThreads: 32,
		FingerprintConcurrency: 4, FingerprintDelayMs: 400,
	}
	values := baseTaskThrottleWithProfile(models.TaskConfig{}, &profile)
	if values.RatePerSec != 10 || values.TargetDelayMs != 300 || values.ModuleConcurrency != 2 ||
		values.HostConcurrency != 4 || values.ToolProcessLimit != 2 || values.ToolThreads != 32 ||
		values.FingerprintConcurrency != 4 || values.FingerprintDelayMs != 400 {
		t.Fatalf("profile not applied: %+v", values)
	}

	explicit := models.TaskConfig{RatePerSec: 25, TargetDelayMs: 120, Threads: 7}
	values = baseTaskThrottleWithProfile(explicit, &profile)
	if values.RatePerSec != 25 || values.TargetDelayMs != 120 || values.ModuleConcurrency != 7 {
		t.Fatalf("task explicit values should win over profile: %+v", values)
	}
	throttleOverride := 33
	rateOverride := 50
	explicit.Throttle = &models.TaskThrottle{RatePerSec: &rateOverride, ModuleConcurrency: &throttleOverride}
	values = applyTaskThrottle(baseTaskThrottleWithProfile(explicit, &profile), explicit.Throttle)
	if values.RatePerSec != 50 || values.ModuleConcurrency != 33 {
		t.Fatalf("runtime throttle should win over everything: %+v", values)
	}
}

func TestNoProfileKeepsLegacyBaseThrottle(t *testing.T) {
	values := baseTaskThrottle(models.TaskConfig{})
	if values.RatePerSec != 10 || values.TargetDelayMs != 300 || values.ModuleConcurrency != 0 ||
		values.HostConcurrency != 4 || values.ToolProcessLimit != 2 {
		t.Fatalf("legacy base throttle changed: %+v", values)
	}
}
