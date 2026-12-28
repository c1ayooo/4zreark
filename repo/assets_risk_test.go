package repo

import (
	"testing"
	"time"
)

// TestEdgeTypeFor CDN 归属判定：无 IP 不猜；已知边缘段判回厂商结论；
// 不在任何已知段的 IP 按直连（local）处理——这是「公网直连加分」的依据。
func TestEdgeTypeFor(t *testing.T) {
	unknown := "unknown"
	if got := edgeTypeFor(nil); got != unknown {
		t.Fatalf("nil IP 应为 unknown，得到 %q", got)
	}
	empty := ""
	if got := edgeTypeFor(&empty); got != unknown {
		t.Fatalf("空 IP 应为 unknown，得到 %q", got)
	}
	cf := "104.16.1.1" // Cloudflare（内置精选表覆盖）
	if got := edgeTypeFor(&cf); got != "cdn" {
		t.Fatalf("Cloudflare IP 应为 cdn，得到 %q", got)
	}
	direct := "203.0.113.10" // 文档保留段，不在任何厂商网段
	if got := edgeTypeFor(&direct); got != "local" {
		t.Fatalf("未知段 IP 应为 local，得到 %q", got)
	}
}

func TestNormalizeSortFallsBack(t *testing.T) {
	cases := map[string]string{
		"risk":     "risk",
		"priority": "risk",
		"":         "",
		"RISK":     "",
		"bogus":    "",
	}
	for in, want := range cases {
		if got := normalizeSort(in); got != want {
			t.Fatalf("normalizeSort(%q)=%q，期望 %q", in, got, want)
		}
	}
}

func TestComputeSiteRiskUsesObservations(t *testing.T) {
	empty := riskInputRow{Host: "quiet.example.com"}
	emptyScore, emptyLevel, emptyFactors := computeSiteRisk(empty, vulnStat{}, nil)
	if len(emptyFactors) != 0 {
		t.Fatalf("无观测输入不应产生因子: %+v", emptyFactors)
	}

	risky := riskInputRow{
		Host:       "redis.example.com",
		Title:      "管理后台",
		Ports:      []int{6379},
		HTTPStatus: 200,
		State:      "reachable",
	}
	riskyScore, riskyLevel, riskyFactors := computeSiteRisk(risky, vulnStat{}, nil)
	if riskyScore <= emptyScore {
		t.Fatalf("有高危端口/后台语义的资产分数应更高: %d vs %d", riskyScore, emptyScore)
	}
	if riskyLevel == "p4" || emptyLevel != "p4" {
		t.Fatalf("档位不符合预期: risky=%s empty=%s", riskyLevel, emptyLevel)
	}
	var hasExposure, hasConsole bool
	for _, f := range riskyFactors {
		if f.Factor == "exposure" && f.Points > 0 {
			hasExposure = true
		}
		if f.Factor == "admin_console" && f.Points > 0 {
			hasConsole = true
		}
	}
	if !hasExposure {
		t.Fatalf("应暴露暴露面因子: %+v", riskyFactors)
	}
	if !hasConsole {
		t.Fatalf("应暴露管理后台因子: %+v", riskyFactors)
	}

	withVuln, withVulnLevel, withVulnFactors := computeSiteRisk(risky, vulnStat{Severity: 5, Count: 1}, nil)
	if withVuln < riskyScore {
		t.Fatalf("关联 critical 漏洞后分数下降: %d -> %d", riskyScore, withVuln)
	}
	if levelRankForTest(withVulnLevel) > levelRankForTest(riskyLevel) {
		t.Fatalf("关联 critical 漏洞后档位变差: %s -> %s", riskyLevel, withVulnLevel)
	}
	var hasVuln bool
	for _, f := range withVulnFactors {
		if f.Factor == "vuln" && f.Points == 25 {
			hasVuln = true
		}
	}
	if !hasVuln {
		t.Fatalf("应暴露漏洞实证因子: %+v", withVulnFactors)
	}
}

// TestBuildScoreInputFeedsTLSAndPaths 新接入的两个输入维度：
// 证书到期 → CertExpired；站点路径 → 高产路径先验（此前恒不触发）。
func TestBuildScoreInputFeedsTLSAndPaths(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour)
	future := time.Now().Add(365 * 24 * time.Hour)

	expired := buildScoreInput(riskInputRow{Host: "a.example.com", CertNotAfter: &past}, vulnStat{}, nil)
	if !expired.CertExpired {
		t.Fatal("过期证书应置 CertExpired")
	}
	valid := buildScoreInput(riskInputRow{Host: "a.example.com", CertNotAfter: &future}, vulnStat{}, nil)
	if valid.CertExpired {
		t.Fatal("未过期证书不应置 CertExpired")
	}
	none := buildScoreInput(riskInputRow{Host: "a.example.com"}, vulnStat{}, nil)
	if none.CertExpired {
		t.Fatal("未采集证书不应置 CertExpired")
	}

	paths := []string{"/admin/login", "/actuator/env", "/api/users"}
	withPaths := buildScoreInput(riskInputRow{Host: "b.example.com"}, vulnStat{}, paths)
	if len(withPaths.Paths) != 3 {
		t.Fatalf("路径未喂入: %+v", withPaths.Paths)
	}
	// 路径命中高产先验时应产生 success_signal 因子（与空路径对照）
	base, _, baseFactors := computeSiteRisk(riskInputRow{Host: "b.example.com", HTTPStatus: 200, State: "reachable"}, vulnStat{}, nil)
	with, _, withFactors := computeSiteRisk(riskInputRow{Host: "b.example.com", HTTPStatus: 200, State: "reachable"}, vulnStat{}, paths)
	if with <= base {
		t.Fatalf("命中高产路径的资产分数应更高: %d vs %d", with, base)
	}
	var hasSignal bool
	for _, f := range withFactors {
		if f.Factor == "success_signal" && f.Points > 0 {
			hasSignal = true
		}
	}
	if !hasSignal {
		t.Fatalf("命中高产路径应产生先验因子: %+v（对照 %+v）", withFactors, baseFactors)
	}
}

func levelRankForTest(level string) int {
	switch level {
	case "p0":
		return 0
	case "p1":
		return 1
	case "p2":
		return 2
	case "p3":
		return 3
	default:
		return 4
	}
}
