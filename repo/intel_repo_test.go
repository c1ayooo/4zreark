package repo

import (
	"strings"
	"testing"
	"time"
)

// intelColumns 与 scanIntelRow 的扫描顺序必须严格一致：统一实体扩展列追加后
// 是 35 列，新增列从第 23 列（下标 22）开始。错位会让整张情报列表的字段
// 全体偏移——这是 repo 层最典型的静默故障，所以逐列断言。
func TestScanIntelRowColumnOrder(t *testing.T) {
	kevAt := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	firstSeen := time.Date(2026, 11, 30, 9, 30, 0, 0, time.UTC)

	i, err := scanIntelRow(func(dest ...any) error {
		if len(dest) != 35 {
			t.Fatalf("scanIntelRow 列数 = %d，期望 35（统一实体扩展列后）", len(dest))
		}
		// 新增列逐个落值（下标 22–34）。
		*(dest[22].(*string)) = "VP-2026-000042"
		*(dest[23].(*string)) = "T2"
		*(dest[24].(*int)) = 87
		*(dest[25].(*bool)) = true
		*(dest[26].(**time.Time)) = &kevAt
		*(dest[27].(*float64)) = 0.0321
		*(dest[28].(*float64)) = 0.77
		*(dest[29].(*bool)) = true
		*(dest[30].(*string)) = "这是一个中文摘要"
		*(dest[31].(*string)) = "remote_http"
		*(dest[32].(**time.Time)) = &firstSeen
		*(dest[33].(*int)) = 92
		*(dest[34].(*int)) = 65
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if i.VPID != "VP-2026-000042" || i.Maturity != "T2" || i.Urgency != 87 {
		t.Fatalf("vp_id/maturity/urgency 错位: %q %q %d", i.VPID, i.Maturity, i.Urgency)
	}
	if !i.Kev || !i.KevDateAdded.Equal(kevAt) {
		t.Fatalf("kev/kev_date_added 错位: %v %v", i.Kev, i.KevDateAdded)
	}
	if i.Epss < 0.0320 || i.Epss > 0.0322 || i.EpssPercentile < 0.76 || i.EpssPercentile > 0.78 || !i.EpssSet {
		t.Fatalf("epss/epss_percentile/epss_set 错位: %v %v %v", i.Epss, i.EpssPercentile, i.EpssSet)
	}
	if i.SummaryZh != "这是一个中文摘要" || i.VerifyForm != "remote_http" || !i.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("summary_zh/verify_form/first_seen_at 错位")
	}
	if i.AiQualityScore != 92 || i.PoisonRisk != 65 {
		t.Fatalf("ai_quality_score/poison_risk 错位: %d %d", i.AiQualityScore, i.PoisonRisk)
	}
}

// 可空列落 NULL 时应回到零值语义：vp_id 空串、时间零值、epss_set=false、
// ai_quality_score=-1（列表口径「未研判」）。
func TestScanIntelRowNullables(t *testing.T) {
	i, err := scanIntelRow(func(dest ...any) error {
		if len(dest) != 35 {
			t.Fatalf("列数 = %d，期望 35", len(dest))
		}
		*(dest[22].(*string)) = ""
		*(dest[24].(*int)) = 0
		*(dest[25].(*bool)) = false
		*(dest[26].(**time.Time)) = nil
		*(dest[27].(*float64)) = 0
		*(dest[28].(*float64)) = 0
		*(dest[29].(*bool)) = false
		*(dest[32].(**time.Time)) = nil
		*(dest[33].(*int)) = -1
		*(dest[34].(*int)) = 0
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if i.VPID != "" || !i.KevDateAdded.IsZero() || !i.FirstSeenAt.IsZero() {
		t.Fatalf("可空时间/编号应回零值: vp=%q kev_at=%v first=%v", i.VPID, i.KevDateAdded, i.FirstSeenAt)
	}
	if i.EpssSet || i.AiQualityScore != -1 {
		t.Fatalf("epss_set/ai_quality_score 应为 false/-1: %v %d", i.EpssSet, i.AiQualityScore)
	}
}

// intelFilter 新增条件的 SQL 拼装：占位符编号必须与参数顺序一致，
// 用户可见输入只进参数、绝不进 SQL 文本。
func TestIntelFilterNewConditions(t *testing.T) {
	cond, args := intelFilter(IntelFilter{
		Maturity:    "T1",
		MinMaturity: "T3",
		WithoutCVE:  true,
		MineOfUser:  "u24hex0000000000000000",
		Year:        "2026",
	})
	for _, want := range []string{
		"maturity = $1",
		"CASE maturity WHEN 'T4' THEN 4 WHEN 'T3' THEN 3 WHEN 'T2' THEN 2 WHEN 'T1' THEN 1 ELSE 0 END >= $2",
		"cve = ''",
		"EXISTS (SELECT 1 FROM watch_hits h WHERE h.intel_id = vuln_intel.id AND h.match_type IN ('word','asset') AND (h.user_id = $3 OR h.user_id IS NULL))",
		"to_char(first_seen_at, 'YYYY') = $4",
	} {
		if !strings.Contains(cond, want) {
			t.Fatalf("条件缺片段 %q\ncond=%s", want, cond)
		}
	}
	if len(args) != 4 {
		t.Fatalf("参数个数 = %d，期望 4: %v", len(args), args)
	}
	if args[0] != "T1" || args[1] != 3 || args[2] != "u24hex0000000000000000" || args[3] != "2026" {
		t.Fatalf("参数值/顺序错: %v", args)
	}
}

// 年份只放行 YYYY：非法输入直接忽略该条件，绝不能进 SQL。
func TestIntelFilterYearValidation(t *testing.T) {
	for _, bad := range []string{"abcd", "202", "20266", "20'26", "'; drop table x;--"} {
		cond, args := intelFilter(IntelFilter{Year: bad})
		if strings.Contains(cond, "first_seen_at") {
			t.Fatalf("非法年份 %q 不应产生条件: %s", bad, cond)
		}
		if len(args) != 0 {
			t.Fatalf("非法年份 %q 不应带参数: %v", bad, args)
		}
	}
	cond, args := intelFilter(IntelFilter{Year: "2026"})
	if !strings.Contains(cond, "to_char(first_seen_at, 'YYYY') = $1") || len(args) != 1 {
		t.Fatalf("合法年份应生成条件: %s %v", cond, args)
	}
}

// MinMaturity 白名单外取值（含 any / 垃圾值）不应产生条件。
func TestIntelFilterMinMaturityWhitelist(t *testing.T) {
	for _, bad := range []string{"any", "T5", "t2", "drop"} {
		cond, args := intelFilter(IntelFilter{MinMaturity: bad})
		if strings.Contains(cond, "CASE maturity") || len(args) != 0 {
			t.Fatalf("MinMaturity %q 不应产生条件: %s %v", bad, cond, args)
		}
	}
}

// 排序白名单：只认三个内键，默认 CVE 编号新→旧（AGENTS §4.6 2026-12-25 修订：
// 紧迫度偏爱 KEV+T3 的多年老漏洞，作默认会让老 KEV 霸屏，降为次选）；用户输入
// 进不来 ORDER BY。
func TestIntelOrderClauseWhitelist(t *testing.T) {
	cveDesc := " ORDER BY (coalesce((regexp_match(cve, '^CVE-([0-9]{4})-'))[1], '0'))::int DESC," +
		" (coalesce((regexp_match(cve, '-([0-9]+)$'))[1], '0'))::bigint DESC, created_at DESC, id DESC"
	cases := map[string]string{
		"urgency":    " ORDER BY urgency DESC, created_at DESC, id DESC",
		"":           cveDesc,
		"drop--":     cveDesc,
		"first_seen": " ORDER BY first_seen_at DESC NULLS LAST, id DESC",
		"created":    " ORDER BY created_at DESC, id DESC",
	}
	for in, want := range cases {
		if got := intelOrderClause(in); got != want {
			t.Fatalf("intelOrderClause(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// SetEntityCore 的 SET 拼装（契约 §B.1 的零值跳过语义）：载荷为空时不产生
// 任何子句（幂等空操作），指针 nil 一律不写。
func TestIntelCoreSetClausesSkipZeroValues(t *testing.T) {
	clauses, args, err := intelCoreSetClauses(IntelEntityCore{})
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 0 || len(args) != 0 {
		t.Fatalf("空载荷不应产生子句: %v %v", clauses, args)
	}

	kev := true
	epss := 0.42
	in := IntelEntityCore{
		Kev:          &kev,
		Epss:         &epss,
		Urgency:      0, // 零值跳过
		SummaryZh:    "",
		Maturity:     "", // 空跳过
		FirstSeenAt:  nil,
		KevDateAdded: nil,
	}
	clauses, args, err = intelCoreSetClauses(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 2 || len(args) != 2 {
		t.Fatalf("应只有 kev/epss 两个子句: %v %v", clauses, args)
	}
	// kev / epss 是只升不降字段（契约 §C.1-3）：false 拉不低 true，低分盖不掉高分。
	if clauses[0] != "kev = kev OR $1" || clauses[1] != "epss = GREATEST(coalesce(epss, 0), $2)" {
		t.Fatalf("子句错: %v", clauses)
	}
}

// maturity 是归并器唯一带档位闸门的字段：只允许 T0/T1，T2+ 必须拒绝
// （晋级只能走载体审计/验证流水线，契约 §C.3/§B.2）。
func TestIntelCoreSetClausesMaturityGuard(t *testing.T) {
	for _, bad := range []string{"T2", "T3", "T4", "t0"} {
		if _, _, err := intelCoreSetClauses(IntelEntityCore{Maturity: bad}); err == nil {
			t.Fatalf("maturity=%q 应被拒绝", bad)
		}
	}
	for _, ok := range []string{"T0", "T1"} {
		clauses, _, err := intelCoreSetClauses(IntelEntityCore{Maturity: ok})
		if err != nil || len(clauses) != 1 {
			t.Fatalf("maturity=%q 应放行: %v %v", ok, clauses, err)
		}
	}
}

// summary_zh 只增不减、first_seen_at 只提前不推迟：两条 CASE 表达式各自
// 引用同一参数两次，占位符编号必须连续。
func TestIntelCoreSetClausesMonotonicParams(t *testing.T) {
	seen := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	clauses, args, err := intelCoreSetClauses(IntelEntityCore{
		VPID:        "VP-2026-000001",
		SummaryZh:   "更长的摘要",
		VerifyForm:  "remote_net",
		FirstSeenAt: &seen,
		Urgency:     55,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 5 || len(args) != 5 {
		t.Fatalf("应有 5 个子句/参数: %v %v", clauses, args)
	}
	want := []string{
		"vp_id = $1",
		"urgency = $2",
		"summary_zh = CASE WHEN length($3) > length(summary_zh) THEN $3 ELSE summary_zh END",
		"verify_form = $4",
		"first_seen_at = CASE WHEN first_seen_at IS NULL OR $5 < first_seen_at THEN $5 ELSE first_seen_at END",
	}
	for i, w := range want {
		if clauses[i] != w {
			t.Fatalf("子句[%d] = %q，期望 %q", i, clauses[i], w)
		}
	}
}

// VP 编号格式：VP-YYYY-NNNNNN，序列值右补零到 6 位。
func TestFormatVPID(t *testing.T) {
	if got := formatVPID(2026, 42); got != "VP-2026-000042" {
		t.Fatalf("formatVPID = %q", got)
	}
	if got := formatVPID(2026, 999999); got != "VP-2026-999999" {
		t.Fatalf("formatVPID = %q", got)
	}
	// 序列跨年不清零（契约 §C.1-2）：超 6 位的流水号按实际位数落，只保证唯一。
	if got := formatVPID(2027, 1000000); got != "VP-2027-1000000" {
		t.Fatalf("formatVPID = %q", got)
	}
}
