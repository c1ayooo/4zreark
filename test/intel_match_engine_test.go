package test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 「命中我方」引擎的真库验证（AGENTS §3.3）：造一个项目 + 站点 + 指纹命中和一条
// KEV 情报实体，走一遍资产级全量重算与词库级仓储面，核对命中行、站点事件、
// 幂等与下线清理、紧迫度加分和按用户隔离。临时数据全部带唯一标记，结束时清掉。
func TestIntelMatchEngineIntegration(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool := r.Pool()
	tag := fmt.Sprintf("%d", time.Now().UnixNano())

	var projectID, siteID, intelID int64
	if err := pool.QueryRow(ctx,
		`INSERT INTO projects (code, name) VALUES ($1, $2) RETURNING id`,
		"it-match-"+tag, "命中我方测试-"+tag).Scan(&projectID); err != nil {
		t.Fatalf("建资产组失败: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`INSERT INTO sites (project_id, site_key, host, value) VALUES ($1, $2, $3, $4) RETURNING id`,
		projectID, "it-"+tag, "match-"+tag+".example.com", "https://match-"+tag+".example.com").Scan(&siteID); err != nil {
		t.Fatalf("建站点失败: %v", err)
	}
	ruleID := oid.NewObjectID().Hex()
	if _, err := pool.Exec(ctx,
		`INSERT INTO fingerprint_rules (id, name) VALUES ($1, $2)`, ruleID, "Apache Log4j "+tag); err != nil {
		t.Fatalf("建指纹规则失败: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO fingerprint_hits (site_id, rule_id, observed_at) VALUES ($1, $2, now())`, siteID, ruleID); err != nil {
		t.Fatalf("建指纹命中失败: %v", err)
	}
	cve := fmt.Sprintf("CVE-2099-%06d", time.Now().UnixNano()%1000000)
	if err := pool.QueryRow(ctx, `
		INSERT INTO vuln_intel (unique_key, cve, title, severity, affected, kev, vp_id, maturity, urgency, cvss_score)
		VALUES ($1, $2, $3, 'critical', '["apache log4j"]'::jsonb, true, $4, 'T0', 0, 9.8)
		RETURNING id`,
		"it-match-"+tag, cve, "命中我方测试 Log4j RCE "+tag, "VP-2099-"+tag).Scan(&intelID); err != nil {
		t.Fatalf("建情报实体失败: %v", err)
	}
	// user_id 列是 24 位字符：借 oid 当唯一用户名。
	userA, userB := oid.NewObjectID().Hex(), oid.NewObjectID().Hex()
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM watch_hits WHERE user_id = ANY($1::text[]) OR site_id = $2`,
			[]string{userA, userB}, siteID)
		_, _ = pool.Exec(cctx, `DELETE FROM vuln_intel WHERE id = $1`, intelID) // watch_hits 级联
		_, _ = pool.Exec(cctx, `DELETE FROM asset_events WHERE site_id = $1`, siteID)
		_, _ = pool.Exec(cctx, `DELETE FROM fingerprint_hits WHERE site_id = $1`, siteID)
		_, _ = pool.Exec(cctx, `DELETE FROM fingerprint_rules WHERE id = $1`, ruleID)
		_, _ = pool.Exec(cctx, `DELETE FROM sites WHERE id = $1`, siteID)
		_, _ = pool.Exec(cctx, `DELETE FROM projects WHERE id = $1`, projectID)
	})

	// --- 资产级：组件键桥（情报受影响组件 apache log4j ≈ 站点指纹 Apache Log4j）---
	res, _, err := service.NewIntelAssetMatchService().MatchAssets(ctx)
	if err != nil {
		t.Fatalf("资产级重算失败: %v", err)
	}
	if res.Products == 0 || res.Notable == 0 {
		t.Fatalf("站点产品 / 情报候选读数为 0：products=%d notable=%d", res.Products, res.Notable)
	}
	countHit := func() (int, string) {
		var n int
		var evidence string
		_ = pool.QueryRow(ctx, `
			SELECT count(*), coalesce(max(evidence), '') FROM watch_hits
			 WHERE match_type = 'asset' AND user_id IS NULL AND intel_id = $1 AND site_id = $2`,
			intelID, siteID).Scan(&n, &evidence)
		return n, evidence
	}
	n, evidence := countHit()
	if n != 1 {
		t.Fatalf("资产级命中行 = %d, want 1（res=%+v）", n, res)
	}
	if !strings.Contains(evidence, "组件匹配") || !strings.Contains(evidence, "apache log4j") {
		t.Errorf("命中依据 = %q，应写明组件匹配与受影响组件", evidence)
	}
	if res.Created == 0 {
		t.Errorf("首轮应计入新增命中：res=%+v", res)
	}
	// 紧迫度里的「命中我方」加分要跟着资产命中走。这条实体建档时 urgency=0，
	// KEV + CVSS 9.8 + 命中 → 30 + ROUND(19.6 + 10) = 60。
	urgency := func() int {
		var v int
		_ = pool.QueryRow(ctx, `SELECT urgency FROM vuln_intel WHERE id = $1`, intelID).Scan(&v)
		return v
	}
	if got := urgency(); got != 60 {
		t.Errorf("资产命中后紧迫度 = %d, want 60（30×KEV + 20×(9.8/10) + 10×命中我方）", got)
	}
	var events int
	// 同一个站点会被该产品的全部「值得处置」情报命中（KEV 里 log4j 不止一条），
	// 所以事件数 ≥ 命中数里的情报数；关键是第二轮不重复写。
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM asset_events WHERE site_id = $1 AND event_type = 'intel_match'`, siteID).Scan(&events)
	if events < 1 {
		t.Errorf("站点变更时间线没有资产事件：res=%+v", res)
	}

	// --- 幂等：再跑一轮命中还在、事件不重复写 ---
	if _, _, err := service.NewIntelAssetMatchService().MatchAssets(ctx); err != nil {
		t.Fatalf("第二轮资产级重算失败: %v", err)
	}
	if n, _ := countHit(); n != 1 {
		t.Errorf("第二轮后命中行 = %d, want 1", n)
	}
	var events2 int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM asset_events WHERE site_id = $1 AND event_type = 'intel_match'`, siteID).Scan(&events2)
	if events2 != events {
		t.Errorf("第二轮后资产事件 = %d, want 仍为 %d（已存在的命中不重复写）", events2, events)
	}

	// --- 站点被忽略 → 不再算我方在册资产，命中自动清掉 ---
	if _, err := pool.Exec(ctx, `UPDATE sites SET ignored = true WHERE id = $1`, siteID); err != nil {
		t.Fatalf("忽略站点失败: %v", err)
	}
	if _, _, err := service.NewIntelAssetMatchService().MatchAssets(ctx); err != nil {
		t.Fatalf("第三轮资产级重算失败: %v", err)
	}
	if n, _ := countHit(); n != 0 {
		t.Errorf("站点下线后命中行 = %d, want 0", n)
	}
	// 命中清掉，加分跟着撤：30 + 19.6 → 50。
	if got := urgency(); got != 50 {
		t.Errorf("站点下线后紧迫度 = %d, want 50（命中加分已撤）", got)
	}

	// --- 词库级仓储面 ---
	m := r.IntelMatch()
	hit := repo.WatchHitInsert{UserID: userA, IntelID: intelID, MatchType: "word", Slug: "s", Word: "w", Evidence: "e"}
	if err := m.ReplaceUserWordHits(ctx, userA, []repo.WatchHitInsert{hit}); err != nil {
		t.Fatalf("全量换入失败: %v", err)
	}
	if ids, err := m.UserWordHitIntelIDs(ctx, userA); err != nil || len(ids) != 1 || ids[0] != intelID {
		t.Fatalf("用户 A 的命中情报 = %v (err=%v)，want [%d]", ids, err, intelID)
	}
	if ids, err := m.UserWordHitIntelIDs(ctx, userB); err != nil || len(ids) != 0 {
		t.Fatalf("命中泄漏到了用户 B：%v (err=%v)", ids, err)
	}
	if err := m.ReplaceUserWordHits(ctx, userA, nil); err != nil {
		t.Fatalf("空集合换入失败: %v", err)
	}
	if ids, _ := m.UserWordHitIntelIDs(ctx, userA); len(ids) != 0 {
		t.Fatalf("空集合换入后仍有命中：%v", ids)
	}
	if created, err := m.ReplaceUserWordHitsForIntel(ctx, userA, intelID, []repo.WatchHitInsert{hit}); err != nil || created != 1 {
		t.Fatalf("逐条换入 = (%d, %v)，want (1, nil)", created, err)
	}
	// mine_hit 计数按用户隔离（别人的词库命中不能算成我的）
	if c, err := r.WatchHits().CountByIntelIDsForUser(ctx, userB, []int64{intelID}); err != nil || len(c) != 0 {
		t.Errorf("用户 B 的 mine_hit 计数 = %v (err=%v)，want 空", c, err)
	}
	if c, err := r.WatchHits().CountByIntelIDsForUser(ctx, userA, []int64{intelID}); err != nil || c[intelID] != 1 {
		t.Errorf("用户 A 的 mine_hit 计数 = %v (err=%v)，want {%d:1}", c, err, intelID)
	}

	// --- 紧迫度：命中 +10，清掉后回落（公式按 watch_hits 现算）---
	if err := m.RecomputeUrgency(ctx, []int64{intelID}); err != nil {
		t.Fatalf("重算紧迫度失败: %v", err)
	}
	withHit := urgency()
	if _, err := m.ReplaceUserWordHitsForIntel(ctx, userA, intelID, nil); err != nil {
		t.Fatalf("清掉命中失败: %v", err)
	}
	if err := m.RecomputeUrgency(ctx, []int64{intelID}); err != nil {
		t.Fatalf("重算紧迫度失败: %v", err)
	}
	if got := urgency(); withHit-got != 10 {
		t.Errorf("命中加分 = %d（%d → %d），want 10", withHit-got, withHit, got)
	}

	// --- 文本投影：全量 / 增量 / 候选三条取数路径都能读到这条实体 ---
	after, err := m.ListMatchTextAfter(ctx, intelID-1, 5)
	if err != nil {
		t.Fatalf("ListMatchTextAfter 失败: %v", err)
	}
	if !containsIntel(after, intelID) {
		t.Fatalf("ListMatchTextAfter 没读到测试实体：%+v", after)
	}
	since, err := m.ListMatchTextSince(ctx, time.Now().Add(-time.Minute), 0, 100000)
	if err != nil {
		t.Fatalf("ListMatchTextSince 失败: %v", err)
	}
	if !containsIntel(since, intelID) {
		t.Fatalf("ListMatchTextSince 没读到刚插入的实体（共 %d 行）", len(since))
	}
	notable, err := m.ListNotableMatchText(ctx)
	if err != nil {
		t.Fatalf("ListNotableMatchText 失败: %v", err)
	}
	if !containsIntel(notable, intelID) {
		t.Fatalf("ListNotableMatchText 没读到 KEV 测试实体（共 %d 行）", len(notable))
	}
	for _, row := range notable {
		if row.ID == intelID && (len(row.Affected) != 1 || row.Affected[0] != "apache log4j" || !row.Kev) {
			t.Errorf("文本投影字段不符：%+v", row)
		}
	}

	// --- 状态卡计数 ---
	w, a, s, p, nt, err := m.MatchStatusCounts(ctx, userA)
	if err != nil {
		t.Fatalf("MatchStatusCounts 失败: %v", err)
	}
	if w != 0 || nt == 0 {
		t.Errorf("状态卡 word_hits=%d notable=%d，want 0 / >0", w, nt)
	}
	t.Logf("状态卡：word=%d asset=%d sites=%d products=%d notable=%d", w, a, s, p, nt)
}

func containsIntel(rows []repo.IntelMatchText, id int64) bool {
	for _, r := range rows {
		if r.ID == id {
			return true
		}
	}
	return false
}
