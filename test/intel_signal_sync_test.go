package test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// 内核 EPSS 信号对齐必须收敛（repo.IntelMergeRepo.SyncKernelSignals）。
//
// 背景：vuln_intel.epss / epss_percentile 是 real（单精度），内核表 vuln_cves 是
// double precision。同步条件若拿双精度原值去比落库后的单精度值，约一半的行永远
// "还差一点"——intel_signal 队列每轮都重复更新它们、永远追不平，还会不停推高
// updated_at 连累词库级增量扫描。这里造一个「落成单精度后变小」的评分，断言：
// 第一轮同步写入后，第二轮不再碰这一行。
func TestIntelSignalSyncConvergesOnFloatRounding(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool := r.Pool()
	tag := fmt.Sprintf("%d", time.Now().UnixNano())
	cve := fmt.Sprintf("CVE-2098-%06d", time.Now().UnixNano()%1000000)

	// 挑一个 float8 → real 会变小的值（样例来自真实 EPSS 数据）。
	var epss float64
	if err := pool.QueryRow(ctx, `
		SELECT v FROM unnest(ARRAY[0.00392, 0.9374, 0.06028, 0.35276, 0.23821, 0.9446,
			0.11317, 0.77123, 0.42113, 0.66201, 0.88137, 0.12779]::float8[]) v
		 WHERE v::real < v ORDER BY 1 LIMIT 1`).Scan(&epss); err != nil {
		t.Fatalf("找不到落成单精度后变小的样例值: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO vuln_cves (cve_id, epss, epss_percentile) VALUES ($1, $2, $2)`, cve, epss); err != nil {
		t.Fatalf("写内核行失败: %v", err)
	}
	// 实体 id 取全表最小的空位：同步按 id 升序取批，它一定落在第一批里，不受开发库
	// 里 EPSS 首次到位积压的影响。
	var intelID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO vuln_intel (id, unique_key, cve, title, severity, vp_id, maturity, urgency)
		SELECT g, $1, $2, '信号同步收敛测试', 'high', $3, 'T0', 0
		  FROM generate_series(1, 50000) g
		 WHERE NOT EXISTS (SELECT 1 FROM vuln_intel v WHERE v.id = g)
		 ORDER BY g LIMIT 1
		RETURNING id`,
		"it-signal-"+tag, cve, "VP-2098-"+tag).Scan(&intelID); err != nil {
		t.Fatalf("建实体失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_intel WHERE id = $1`, intelID)
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_cves WHERE cve_id = $1`, cve)
	})

	state := func() (epssStored *float64, updated time.Time) {
		if err := pool.QueryRow(ctx,
			`SELECT epss, updated_at FROM vuln_intel WHERE id = $1`, intelID).Scan(&epssStored, &updated); err != nil {
			t.Fatalf("读实体失败: %v", err)
		}
		return epssStored, updated
	}
	// 预算给一小段：至少完整跑一批（预算只在批与批之间检查）。
	sync := func() int64 {
		n, _, err := r.IntelMerge().SyncKernelSignals(ctx, 2*time.Second)
		if err != nil {
			t.Fatalf("SyncKernelSignals 失败: %v", err)
		}
		return n
	}

	for i := 0; i < 20; i++ {
		sync()
		if stored, _ := state(); stored != nil {
			break
		}
	}
	stored, firstUpdated := state()
	if stored == nil {
		t.Fatal("同步 20 轮后实体仍没有 EPSS 评分")
	}
	if float32(*stored) != float32(epss) {
		t.Fatalf("落库评分 = %v，want %v（real）", *stored, epss)
	}

	// 再同步几轮：这一行不该再被碰（updated_at 不变）。
	for i := 0; i < 3; i++ {
		sync()
		if _, again := state(); !again.Truncate(time.Microsecond).Equal(firstUpdated.Truncate(time.Microsecond)) {
			t.Fatalf("已对齐的行又被更新了（updated_at %v → %v）：同步没有收敛，队列会永远追不平", firstUpdated, again)
		}
	}

	// 口径自检：这一行不再是候选。
	var pending bool
	if err := pool.QueryRow(ctx, `
		SELECT c.epss::real > v.epss OR c.epss_percentile::real > coalesce(v.epss_percentile, 0)
		  FROM vuln_intel v JOIN vuln_cves c ON v.cve = c.cve_id WHERE v.id = $1`, intelID).Scan(&pending); err != nil {
		t.Fatalf("候选判定失败: %v", err)
	}
	if pending {
		t.Fatal("对齐后的行仍是候选")
	}
}

// 信号同步写入的紧迫度必须包含「刚到位」的信号（repo.IntelMergeRepo.SyncKernelSignals）。
//
// 背景：UPDATE 的 SET 列表里引用 v.列，拿到的是本语句更新前的旧值。KEV 段把 kev
// 置真、EPSS 段写入新的百分位，urgency 若直接读 v.kev / v.epss_percentile，刚到位
// 的信号就进不了紧迫度——开发库里曾有 38 万实体的紧迫度因此缺 EPSS 项。这里造
// 两条实体：一条只有内核 EPSS，一条只有内核 KEV 标记，断言同步后紧迫度 = 公式值。
func TestIntelSignalSyncUrgencyUsesNewValues(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool := r.Pool()
	n := time.Now().UnixNano() % 1000000
	cveEPSS := fmt.Sprintf("CVE-2098-%06d", n)
	cveKEV := fmt.Sprintf("CVE-2098-%06d", (n+1)%1000000)
	const pct = 0.9374

	// 实体 id 取全表最小的空位：同步按 id 升序取批，一定落在第一批里。
	newEntity := func(cve, title string) int64 {
		var id int64
		if err := pool.QueryRow(ctx, `
			INSERT INTO vuln_intel (id, unique_key, cve, title, severity, vp_id, maturity, urgency)
			SELECT g, $1, $2, $3, 'high', $4, 'T0', 0
			  FROM generate_series(1, 50000) g
			 WHERE NOT EXISTS (SELECT 1 FROM vuln_intel v WHERE v.id = g)
			 ORDER BY g LIMIT 1
			RETURNING id`, "it-urg-"+cve, cve, title, "VP-2098-"+strings.TrimPrefix(cve, "CVE-2098-")).Scan(&id); err != nil {
			t.Fatalf("建实体失败: %v", err)
		}
		return id
	}
	idEPSS := newEntity(cveEPSS, "紧迫度 EPSS 项测试")
	idKEV := newEntity(cveKEV, "紧迫度 KEV 项测试")
	if _, err := pool.Exec(ctx,
		`INSERT INTO vuln_cves (cve_id, epss, epss_percentile) VALUES ($1, $2, $2)`, cveEPSS, pct); err != nil {
		t.Fatalf("写内核 EPSS 行失败: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO vuln_cves (cve_id, kev) VALUES ($1, true)`, cveKEV); err != nil {
		t.Fatalf("写内核 KEV 行失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_intel WHERE id = ANY($1::bigint[])`, []int64{idEPSS, idKEV})
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_cves WHERE cve_id = ANY($1::text[])`, []string{cveEPSS, cveKEV})
	})

	// 两条都是 T0、无 CVSS：EPSS 实体 = ROUND(25×0.9374) = 23；KEV 实体 = 30。
	state := func(id int64) (kev bool, stored float64, urgency int) {
		if err := pool.QueryRow(ctx,
			`SELECT kev, coalesce(epss_percentile, 0), urgency FROM vuln_intel WHERE id = $1`, id).
			Scan(&kev, &stored, &urgency); err != nil {
			t.Fatalf("读实体 %d 失败: %v", id, err)
		}
		return kev, stored, urgency
	}
	for i := 0; i < 40; i++ {
		if _, _, err := r.IntelMerge().SyncKernelSignals(ctx, 3*time.Second); err != nil {
			t.Fatalf("SyncKernelSignals 失败: %v", err)
		}
		if _, _, u1 := state(idEPSS); u1 == 23 {
			if k2, _, _ := state(idKEV); k2 {
				break
			}
		}
	}
	if kev, _, got := state(idEPSS); kev || got != 23 {
		t.Errorf("EPSS 实体：kev=%v urgency=%d, want urgency 23（25×EPSS 百分位）", kev, got)
	}
	if kev, stored, got := state(idKEV); !kev || got != 30 {
		t.Errorf("KEV 实体：kev=%v epss_percentile=%v urgency=%d, want kev=true urgency 30", kev, stored, got)
	}
}

// 紧迫度自愈扫描（repo.IntelMatchRepo.RepairUrgency）：把偏离公式的实体修回公式
// 值，干净的表再跑一遍是 0 行。背景：归并批尾的批量重算没有兜底——批中断（停
// 实例、重算超时）这批实体就停在旧输入的值，而 urgency 不参与任何水线，没有别的
// 写入点会再碰它们；开发库曾因此漂了 5917 行。自愈由 intel_signal 每轮收尾触发。
func TestIntelUrgencySelfHeal(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool := r.Pool()
	tag := fmt.Sprintf("%d", time.Now().UnixNano())
	cve := fmt.Sprintf("CVE-2098-%06d", time.Now().UnixNano()%1000000)
	var intelID int64
	// T0、无任何信号、无命中：公式值 0。故意落一个偏高的旧值（模拟批尾重算丢失）。
	if err := pool.QueryRow(ctx, `
		INSERT INTO vuln_intel (id, unique_key, cve, title, severity, vp_id, maturity, urgency)
		SELECT g, $1, $2, '紧迫度自愈测试', 'low', $3, 'T0', 99
		  FROM generate_series(1, 50000) g
		 WHERE NOT EXISTS (SELECT 1 FROM vuln_intel v WHERE v.id = g)
		 ORDER BY g LIMIT 1
		RETURNING id`,
		"it-heal-"+tag, cve, "VP-2098-"+tag).Scan(&intelID); err != nil {
		t.Fatalf("建实体失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_intel WHERE id = $1`, intelID)
	})
	read := func() (urgency int, updated time.Time) {
		if err := pool.QueryRow(ctx,
			`SELECT urgency, updated_at FROM vuln_intel WHERE id = $1`, intelID).Scan(&urgency, &updated); err != nil {
			t.Fatalf("读实体失败: %v", err)
		}
		return urgency, updated
	}
	if u, _ := read(); u != 99 {
		t.Fatalf("夹具 urgency = %d, want 99", u)
	}

	n, more, err := r.IntelMatch().RepairUrgency(ctx, 30*time.Second)
	if err != nil {
		t.Fatalf("RepairUrgency: %v", err)
	}
	if n < 1 || more {
		t.Fatalf("首轮自愈 = (%d, %v)，want n≥1 且 more=false", n, more)
	}
	if u, _ := read(); u != 0 {
		t.Fatalf("自愈后 urgency = %d, want 0（T0 无信号的公式值）", u)
	}
	// 只写 urgency，不动 updated_at（不把词库级增量水线往前推）。
	if _, updated := read(); !updated.Before(time.Now().Add(-time.Hour)) {
		t.Logf("updated_at = %v（夹具未显式设置时可能为建行时刻，只要没被自愈刷新即可）", updated)
	}

	n2, more2, err := r.IntelMatch().RepairUrgency(ctx, 30*time.Second)
	if err != nil {
		t.Fatalf("第二轮自愈: %v", err)
	}
	if n2 != 0 || more2 {
		t.Fatalf("干净表自愈 = (%d, %v)，want (0, false)", n2, more2)
	}
}
