package repo

import (
	"strings"
	"testing"
)

// 紧迫度公式的拼装（AGENTS §4.6）。三项入参各就各位；晋级用的格式串只留一个 %d；
// 信号同步两段代入的是「本语句写入之后」的值，不能再读列——SET 列表里的 v.列 是
// 更新前的旧值。语义由 test 包的 PG 集成用例兜底，这里只防拼错。
func TestUrgencyExprAssembly(t *testing.T) {
	got := urgencyExpr("KEVX", "EPSSX", "MATX")
	for _, want := range []string{
		"LEAST(100::numeric",
		"30::numeric * (KEVX)",
		"25::numeric * (EPSSX)",
		"20::numeric * (COALESCE(v.cvss_score, 0) / 10.0)",
		"+ (MATX)",
		"h.match_type IN ('word','asset')",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("urgencyExpr 缺少 %q：\n%s", want, got)
		}
	}
	if n := strings.Count(intelUrgencySetExpr, "%"); n != 1 {
		t.Errorf("intelUrgencySetExpr 里的 %% 数 = %d, want 1（只给成熟度加分留位）", n)
	}
	if !strings.Contains(intelUrgencyByMaturityExpr, "+ ("+urgencyMaturityByColumn+")") {
		t.Errorf("intelUrgencyByMaturityExpr 的成熟度项应按列现算：\n%s", intelUrgencyByMaturityExpr)
	}

	// KEV 段：本语句把 kev 置真，公式里不能再读 v.kev。
	kevPhase := kernelSignalPhases[0].update
	if want := "urgency = " + urgencyExpr(`1`, urgencyEpssPercentileColumn, urgencyMaturityByColumn) + ","; !strings.Contains(kevPhase, want) {
		t.Errorf("KEV 段的紧迫度应按「kev 已置真」计算，缺 %q：\n%s", want, kevPhase)
	}
	// EPSS 段：百分位项必须与 SET 列是同一个新值表达式。
	epssPhase := kernelSignalPhases[2].update
	for _, want := range []string{
		"epss_percentile = " + signalEpssPercentileNew + ",",
		"25::numeric * (" + signalEpssPercentileNew + ")",
	} {
		if !strings.Contains(epssPhase, want) {
			t.Errorf("EPSS 段缺 %q（紧迫度会缺 EPSS 项）：\n%s", want, epssPhase)
		}
	}
}
