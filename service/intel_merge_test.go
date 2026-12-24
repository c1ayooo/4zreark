package service

// 归并器纯函数的口径测试（契约 §C.1）：紧迫度公式、中文严重度映射、成熟度序、
// 内核标题回退。落库路径的端到端在 test/intel_merge_pipeline_test.go（需要数据库）。

import (
	"testing"

	"github.com/c1ayooo/4zreark/internal/recon/vulnmonitor/grab"
	"github.com/c1ayooo/4zreark/repo"
)

func TestComputeUrgency(t *testing.T) {
	cases := []struct {
		name string
		in   UrgencyInput
		want int
	}{
		{"全空 = 0", UrgencyInput{}, 0},
		{"仅 KEV", UrgencyInput{Kev: true}, 30},
		{"KEV + CVSS10 + EPSS百分位1 + T4 = 30+20+25+25 封顶 100", UrgencyInput{Kev: true, EpssPercentile: 1, Cvss: 10, Maturity: "T4"}, 100},
		{"CVSS 7.5 → 15", UrgencyInput{Cvss: 7.5}, 15},
		{"EPSS 百分位 0.5 → 12.5 四舍五入 13", UrgencyInput{EpssPercentile: 0.5}, 13},
		{"成熟度加分 T3=15", UrgencyInput{Maturity: "T3"}, 15},
		{"成熟度加分 T2=8", UrgencyInput{Maturity: "T2"}, 8},
		{"成熟度加分 T1=3", UrgencyInput{Maturity: "T1"}, 3},
		{"成熟度加分 T0=0", UrgencyInput{Maturity: "T0"}, 0},
		{"命中我方资产 +10", UrgencyInput{MineHit: true}, 10},
		{"小写成熟度也认", UrgencyInput{Maturity: "t4"}, 25},
		{"超过 100 封顶", UrgencyInput{Kev: true, EpssPercentile: 1, Cvss: 10, Maturity: "T4", MineHit: true}, 100},
	}
	for _, c := range cases {
		if got := ComputeUrgency(c.in); got != c.want {
			t.Errorf("%s: ComputeUrgency = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestMapSeverityZh(t *testing.T) {
	cases := map[string]string{
		"严重": "critical", "高危": "high", "中危": "medium", "低危": "low",
		"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "NONE": "low",
		"critical": "critical",
		"info":     "unknown", "UNKNOWN": "unknown", "": "unknown", "乱码": "unknown",
	}
	for in, want := range cases {
		if got := MapSeverityZh(grab.SeverityLevel(in)); got != want {
			t.Errorf("MapSeverityZh(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaturityRankOrder(t *testing.T) {
	prev := -1
	for _, m := range []string{"T0", "T1", "T2", "T3", "T4"} {
		if r := maturityRank(m); r <= prev {
			t.Fatalf("成熟度序应严格递增: %s rank=%d prev=%d", m, r, prev)
		} else {
			prev = r
		}
	}
	if maturityRank("") != -1 || maturityRank("T9") != -1 {
		t.Fatal("未知成熟度应为 -1（低于 T0，允许归并器补 T0）")
	}
}

func TestKernelEntityTitle(t *testing.T) {
	cases := []struct {
		title, want string
	}{
		{"", "CVE-2026-0001"},
		{"KEV: 2026-12-23", "CVE-2026-0001"},
		{"kev: 2026-12-23", "CVE-2026-0001"},
		{"Apache HTTP Server 路径穿越", "Apache HTTP Server 路径穿越"},
	}
	for _, c := range cases {
		kc := &repo.KernelCVERow{CVEID: "CVE-2026-0001", Title: c.title}
		if got := kernelEntityTitle(kc); got != c.want {
			t.Errorf("kernelEntityTitle(%q) = %q, want %q", c.title, got, c.want)
		}
	}
}

func TestKernelSourceName(t *testing.T) {
	cases := map[string]string{
		"kev": "CISA KEV", "KEV": "CISA KEV", "nvd": "NVD", "": "NVD",
		"ghsa": "GitHub Advisory", "osv": "osv",
	}
	for in, want := range cases {
		if got := kernelSourceName(in); got != want {
			t.Errorf("kernelSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUrgencyOfRow(t *testing.T) {
	row := &repo.IntelRow{Kev: true, CVSSScore: 10, Maturity: "T2"}
	// KEV 30 + CVSS 20 + T2 8 = 58（未命中我方资产）。
	if got := urgencyOf(row); got != 58 {
		t.Fatalf("urgencyOf = %d, want 58", got)
	}
}
