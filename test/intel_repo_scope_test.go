package test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// 情报统一实体 / 关注 / 订阅 repo 层的集成验收（intel-module 契约 §B）。
//
// 全部打真实 PG，缺 ZRE_PG_PASSWORD 时整体跳过（与 intel_test.go 同约定）。
// 重点是契约 §0.2-3 的跨用户隔离：关注清单、订阅规则、投递记录是用户私有
// 数据，每条 user_id 方法都要有一条跨用户用例。

const (
	scopeUserA = "a24hex0000000000000000a"
	scopeUserB = "b24hex0000000000000000b"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// seedIntel 造一条情报实体并写上 VP 编号，返回 id（测试结束清理）。
func seedIntel(t *testing.T, r *repo.Repo, ctx context.Context, key, vpID string) int64 {
	t.Helper()
	if _, err := r.Intels().UpsertIntel(ctx, repo.IntelUpsert{
		UniqueKey: key, Title: "集成测试 " + key, Severity: "high", SourceName: "test",
	}); err != nil {
		t.Fatalf("造情报实体失败: %v", err)
	}
	row, err := r.Intels().GetByUniqueKey(ctx, key)
	if err != nil {
		t.Fatalf("回读情报实体失败: %v", err)
	}
	if vpID != "" {
		if err := r.Intels().SetEntityCore(ctx, row.ID, repo.IntelEntityCore{VPID: vpID}); err != nil {
			t.Fatalf("写 vp_id 失败: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM vuln_intel WHERE unique_key = $1`, key)
	})
	return row.ID
}

// 跨用户隔离总用例：user_watch / watch_hits / sub_rules / notify_deliveries。
func TestWatchAndSubUserScope(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	r := openTestRepo(t)
	ctx := testCtx(t)

	intelID := seedIntel(t, r, ctx, "test:scope-"+time.Now().Format("150405.000000"), "")

	// --- user_watch_settings：A 的模式对 B 不可见（缺行=builtin） ---
	if err := r.UserWatch().SaveSettings(ctx, scopeUserA, "custom"); err != nil {
		t.Fatalf("A 保存生效模式失败: %v", err)
	}
	aSettings, err := r.UserWatch().GetSettings(ctx, scopeUserA)
	if err != nil || aSettings.Mode != "custom" {
		t.Fatalf("A 读回模式错: %+v %v", aSettings, err)
	}
	if bSettings, err := r.UserWatch().GetSettings(ctx, scopeUserB); err != nil || bSettings.Mode != "builtin" {
		t.Fatalf("B 不应看到 A 的模式: %+v %v", bSettings, err)
	}

	// --- user_watch_groups：B 删/改 A 的自定义组必须 ErrNotFound ---
	_, err = r.UserWatch().UpsertGroup(ctx, repo.UserWatchGroupUpsert{
		UserID: scopeUserA, Slug: "usr-scope-test", Name: "A 的私有组", Words: []string{"私有词"},
	})
	if err != nil {
		t.Fatalf("A 建自定义组失败: %v", err)
	}
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(),
			`DELETE FROM user_watch_groups WHERE user_id = $1 AND slug = 'usr-scope-test'`, scopeUserA)
		_, _ = r.Pool().Exec(context.Background(),
			`DELETE FROM user_watch_settings WHERE user_id = $1`, scopeUserA)
	})
	if err := r.UserWatch().DeleteGroup(ctx, scopeUserB, "usr-scope-test"); err != repo.ErrNotFound {
		t.Fatalf("B 删 A 的组应 ErrNotFound: %v", err)
	}
	if err := r.UserWatch().SetGroupEnabled(ctx, scopeUserB, "usr-scope-test", false); err != repo.ErrNotFound {
		t.Fatalf("B 启停 A 的组应 ErrNotFound: %v", err)
	}
	groups, err := r.UserWatch().ListGroups(ctx, scopeUserB)
	if err != nil || len(groups) != 0 {
		t.Fatalf("B 的清单应为空: %+v %v", groups, err)
	}

	// --- watch_hits：命中按用户隔离、系统级全体可见；删除只删自己的 ---
	isHit, err := r.WatchHits().RecordHit(ctx, repo.WatchHitInsert{
		UserID: scopeUserA, IntelID: intelID, MatchType: "word", Slug: "yonyou", Word: "用友",
	})
	if err != nil || !isHit {
		t.Fatalf("A 记录词库命中失败: %v %v", isHit, err)
	}
	if again, err := r.WatchHits().RecordHit(ctx, repo.WatchHitInsert{
		UserID: scopeUserA, IntelID: intelID, MatchType: "word", Slug: "yonyou", Word: "用友",
	}); err != nil || again {
		t.Fatalf("重复命中应吸收 created=false: %v %v", again, err)
	}
	if isHit, err = r.WatchHits().RecordHit(ctx, repo.WatchHitInsert{
		IntelID: intelID, MatchType: "asset", Slug: "yonyou", SiteID: 1,
	}); err != nil || !isHit {
		t.Fatalf("记录系统级资产命中失败: %v %v", isHit, err)
	}
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM watch_hits WHERE intel_id = $1`, intelID)
	})
	// B 能看到系统级资产命中，但看不到 A 的词库命中。
	bHits, total, err := r.WatchHits().ListByUser(ctx, scopeUserB, repo.WatchHitFilter{})
	if err != nil || total != 1 || len(bHits) != 1 || bHits[0].MatchType != "asset" {
		t.Fatalf("B 只应看到系统级命中: total=%d %+v %v", total, bHits, err)
	}
	aHits, total, err := r.WatchHits().ListByUser(ctx, scopeUserA, repo.WatchHitFilter{})
	if err != nil || total != 2 || len(aHits) != 2 {
		t.Fatalf("A 应看到个人+系统级两条: total=%d rows=%d %v", total, len(aHits), err)
	}
	// B 按 word 清理只删自己的（没有），A 的词库命中必须还在。
	if err := r.WatchHits().DeleteByUserAndType(ctx, scopeUserB, "word"); err != nil {
		t.Fatalf("B 清理失败: %v", err)
	}
	var wordHits int64
	if err := r.Pool().QueryRow(ctx,
		`SELECT count(*) FROM watch_hits WHERE intel_id=$1 AND match_type='word'`, intelID).Scan(&wordHits); err != nil {
		t.Fatal(err)
	}
	if wordHits != 1 {
		t.Fatalf("B 的清理不应动 A 的词库命中: %d", wordHits)
	}

	// --- sub_rules：跨用户读写一律 ErrNotFound ---
	ruleID, err := r.SubRules().CreateRule(ctx, scopeUserA, repo.SubRuleUpsert{
		Name: "A 的规则", MatchSource: "watch", MinMaturity: "T2", MinSeverity: "high", Enabled: true,
	})
	if err != nil {
		t.Fatalf("A 建规则失败: %v", err)
	}
	t.Cleanup(func() {
		// 软删过的行直接物理清理，避免残留影响下一轮。
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM sub_rules WHERE id = $1`, ruleID)
	})
	if err := r.SubRules().UpdateRule(ctx, ruleID, scopeUserB, repo.SubRuleUpsert{
		Name: "越权改名", MinMaturity: "any", MinSeverity: "any",
	}); err != repo.ErrNotFound {
		t.Fatalf("B 改 A 的规则应 ErrNotFound: %v", err)
	}
	// 投递器扫描（不带 user 条件）能看到 A 的启用规则。
	enabledRules, err := r.SubRules().EnabledRules(ctx)
	if err != nil {
		t.Fatalf("EnabledRules 查询失败: %v", err)
	}
	found := false
	for _, rule := range enabledRules {
		if rule.ID == ruleID {
			found = true
		}
	}
	if !found {
		t.Fatalf("投递器应扫到 A 的启用规则 %d", ruleID)
	}
	if err := r.SubRules().SetRuleEnabled(ctx, ruleID, scopeUserB, false); err != repo.ErrNotFound {
		t.Fatalf("B 启停 A 的规则应 ErrNotFound: %v", err)
	}
	if err := r.SubRules().DeleteRule(ctx, ruleID, scopeUserB); err != repo.ErrNotFound {
		t.Fatalf("B 软删 A 的规则应 ErrNotFound: %v", err)
	}
	bRules, err := r.SubRules().ListByUser(ctx, scopeUserB)
	if err != nil || len(bRules) != 0 {
		t.Fatalf("B 的规则列表应为空: %+v %v", bRules, err)
	}
	// 软删后 List 不再返回；同 id 重复软删也按 ErrNotFound（幂等口径收紧）。
	if err := r.SubRules().DeleteRule(ctx, ruleID, scopeUserA); err != nil {
		t.Fatalf("A 软删失败: %v", err)
	}
	aRules, err := r.SubRules().ListByUser(ctx, scopeUserA)
	if err != nil || len(aRules) != 0 {
		t.Fatalf("软删后列表应为空: %+v %v", aRules, err)
	}

	// --- notify_deliveries：列表/额度经 sub_rules JOIN user_id 过滤 ---
	dedup := "test:scope:" + strconv.FormatInt(ruleID, 10) + ":cfg1"
	delID, created, err := r.NotifyDeliveries().RecordDelivery(ctx, repo.NotifyDeliveryInsert{
		RuleID: ruleID, IntelID: intelID, DedupKey: dedup, Status: "pending",
	})
	if err != nil || !created {
		t.Fatalf("落投递记录失败: %v %v", created, err)
	}
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM notify_deliveries WHERE id = $1`, delID)
	})
	if dupID, dup, err := r.NotifyDeliveries().RecordDelivery(ctx, repo.NotifyDeliveryInsert{
		RuleID: ruleID, IntelID: intelID, DedupKey: dedup, Status: "pending",
	}); err != nil || dup || dupID != 0 {
		t.Fatalf("dedup_key 冲突应 created=false: %d %v %v", dupID, dup, err)
	}
	if err := r.NotifyDeliveries().SetStatus(ctx, dedup, "sent", ""); err != nil {
		t.Fatalf("回写状态失败: %v", err)
	}
	if n, err := r.NotifyDeliveries().CountUserDeliveredToday(ctx, scopeUserA); err != nil || n != 1 {
		t.Fatalf("A 当日额度应为 1: %d %v", n, err)
	}
	if n, err := r.NotifyDeliveries().CountUserDeliveredToday(ctx, scopeUserB); err != nil || n != 0 {
		t.Fatalf("B 不应看到 A 的投递: %d %v", n, err)
	}
	if rows, total, err := r.NotifyDeliveries().ListByUser(ctx, scopeUserB, repo.DeliveryFilter{}); err != nil || total != 0 {
		t.Fatalf("B 的投递列表应为空: %+v %v", rows, err)
	}
}

// 统一实体读写链路：VP 编号、SetEntityCore 合并语义、高危待捕口径。
func TestIntelEntityCoreAndHunting(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	r := openTestRepo(t)
	ctx := testCtx(t)

	vpID, err := r.Intels().NextVPID(ctx, time.Now().Year())
	if err != nil {
		t.Fatalf("取 VP 编号失败: %v", err)
	}
	if len(vpID) < 6 || vpID[:3] != "VP-" {
		t.Fatalf("VP 编号格式错: %q", vpID)
	}

	key := "test:core-" + time.Now().Format("150405.000000")
	intelID := seedIntel(t, r, ctx, key, vpID)

	// timestamptz 只有微秒精度，先截断才能做等值断言。
	firstSeen := time.Now().Add(-24 * time.Hour).Truncate(time.Microsecond)
	// 紧迫度取封顶值 100：高危待捕队列按 urgency DESC, id DESC 排，最新 id 的满分
	// 实体稳居首页。开发库 EPSS 到位后 KEV 实体的紧迫度普遍在 70–78，原先的 66
	// 挤不进前 100，断言会随真实数据漂移。
	if err := r.Intels().SetEntityCore(ctx, intelID, repo.IntelEntityCore{
		Maturity: "T1", Urgency: 100, Kev: boolPtr(true), SummaryZh: "短摘要",
		VerifyForm: "remote_http", FirstSeenAt: &firstSeen,
	}); err != nil {
		t.Fatalf("写实体核心列失败: %v", err)
	}
	// first_seen 只提前不推迟、summary 只增不减、kev 只升不降：
	// 第二次写更晚时间、更短摘要、kev=false 都不应生效。
	later := time.Now()
	if err := r.Intels().SetEntityCore(ctx, intelID, repo.IntelEntityCore{
		SummaryZh: "短", FirstSeenAt: &later, Kev: boolPtr(false), Maturity: "T0",
	}); err != nil {
		t.Fatalf("二次写失败: %v", err)
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		t.Fatalf("按 VP 取实体失败: %v", err)
	}
	if !row.FirstSeenAt.Equal(firstSeen.UTC()) || row.SummaryZh != "短摘要" || !row.Kev {
		t.Fatalf("合并语义失真: first=%v summary=%q kev=%v", row.FirstSeenAt, row.SummaryZh, row.Kev)
	}
	if row.Maturity != "T0" {
		t.Fatalf("T0/T1 允许显式覆盖: %q", row.Maturity)
	}
	// severity=high + maturity=T0/T1 → 应进高危待捕队列。
	found := false
	hits, total, err := r.Intels().ListHunting(ctx, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if h.ID == intelID {
			found = true
		}
	}
	if !found || total < 1 {
		t.Fatalf("实体应出现在高危待捕队列: found=%v total=%d", found, total)
	}
}
