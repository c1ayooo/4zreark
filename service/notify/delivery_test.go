package notify

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 订阅投递器的离线单测：规则门槛、关键词边界、去重键、额度、内容脱敏，
// 以及两条强制性质——跨用户隔离（规则只能命中归属用户自己的渠道）
// 与每用户每日额度（20 条）。

func TestPerUserDailyQuota(t *testing.T) {
	if PerUserDailyQuota != 20 {
		t.Errorf("PerUserDailyQuota = %d, want 20（原型口径）", PerUserDailyQuota)
	}
	if !deliveryQuotaOK(19) {
		t.Errorf("deliveryQuotaOK(19) = false, want true")
	}
	if deliveryQuotaOK(20) {
		t.Errorf("deliveryQuotaOK(20) = true, want false（额度 20 用尽即拦截）")
	}
}

func TestIntelDeliveryDedupKey(t *testing.T) {
	k1 := intelDeliveryDedupKey(1, 2, 3, "20261224")
	if !strings.Contains(k1, "rule:1:intel:2:config:3") {
		t.Errorf("dedup key 形状不对: %s", k1)
	}
	// 同一天同键；不同天不同键（成熟度晋级/新命中次日仍可触达）
	if intelDeliveryDedupKey(1, 2, 3, "20261224") != k1 {
		t.Errorf("同一天同参的 dedup key 不一致")
	}
	if intelDeliveryDedupKey(1, 2, 3, "20261225") == k1 {
		t.Errorf("跨天 dedup key 未变化")
	}
	// 不同渠道同天也不同键
	if intelDeliveryDedupKey(1, 2, 4, "20261224") == k1 {
		t.Errorf("不同渠道的 dedup key 未区分")
	}
}

func TestEvaluateSubRuleGates(t *testing.T) {
	hit := IntelHit{Title: "Yonyou NC cloud 未授权访问", Severity: "high", Maturity: "T1"}

	// 严重度门槛：high 规则放行 high；critical 规则不放行
	rule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		Name: "r1", MatchSource: "keywords", MinMaturity: "any", MinSeverity: "high",
		Keywords: []string{"yonyou"}, Enabled: true,
	}}
	if !EvaluateSubRule(rule, hit, false) {
		t.Errorf("high 命中未过 high 门槛")
	}
	crit := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		Name: "r2", MatchSource: "keywords", MinMaturity: "any", MinSeverity: "critical",
		Keywords: []string{"yonyou"}, Enabled: true,
	}}
	if EvaluateSubRule(crit, hit, false) {
		t.Errorf("high 命中不应过 critical 门槛")
	}
	// unknown 严重度（未评级）只放行 any 门槛——评级未定的情报不该触发「low 及以上」订阅
	unk := IntelHit{Title: "xx-legacy", Severity: "unknown", Maturity: "T0"}
	lowRule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		MatchSource: "keywords", MinMaturity: "any", MinSeverity: "low", Keywords: []string{"xx"},
	}}
	if EvaluateSubRule(lowRule, unk, false) {
		t.Errorf("unknown 不应过 low 门槛（未评级 ≠ 低危）")
	}
	anyRule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		MatchSource: "keywords", MinMaturity: "any", MinSeverity: "any", Keywords: []string{"xx"},
	}}
	if !EvaluateSubRule(anyRule, unk, false) {
		t.Errorf("unknown 应过 any 门槛")
	}
	// 成熟度门槛：T1 未到 T2
	t2 := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		MatchSource: "keywords", MinMaturity: "T2", MinSeverity: "any", Keywords: []string{"yonyou"},
	}}
	if EvaluateSubRule(t2, hit, false) {
		t.Errorf("T1 命中不应过 T2 门槛")
	}
}

// TestEvaluateSubRuleUserIsolation 关注命中是用户私有数据：
// match_source=watch 时，只有「该规则归属用户自己有命中」才放行——
// 其他用户的命中不能替他放行（跨用户隔离，AGENTS §2-7）。
func TestEvaluateSubRuleUserIsolation(t *testing.T) {
	watchRule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		Name: "watch-only", MatchSource: "watch", MinMaturity: "any", MinSeverity: "any",
	}}
	hit := IntelHit{Title: "泛微 ecology 漏洞", Severity: "high", Maturity: "T2"}

	if !EvaluateSubRule(watchRule, hit, true) {
		t.Errorf("本人关注命中未放行")
	}
	if EvaluateSubRule(watchRule, hit, false) {
		t.Errorf("本人无命中时 watch 来源规则不应放行（他人命中不可借用）")
	}
	// keywords 来源只看关键词，不看关注命中
	kwRule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{
		MatchSource: "keywords", MinMaturity: "any", MinSeverity: "any",
		Keywords: []string{"泛微"},
	}}
	if !EvaluateSubRule(kwRule, hit, false) {
		t.Errorf("关键词命中未放行")
	}
	if EvaluateSubRule(kwRule, IntelHit{Title: "无关标题"}, false) {
		t.Errorf("关键词未命中不应放行")
	}
}

func TestSubKeywordMatchBoundary(t *testing.T) {
	cases := []struct {
		text string
		kw   string
		want bool
	}{
		{"fofa 空间测绘", "oa", false},
		{"通达 oa", "oa", true},
		{"泛微 ecology 泄露", "泛微", true},
		{"yonyou nccloud", "nc", false},
		{"yonyou nc 泄露", "nc", true},
		{"seeyon v5", "v5", true},
		{"seeyon v50", "v5", false},
		{"a", "ab", false}, // 词比正文长
		{"标题里出现oa", "出现", true},
	}
	for _, c := range cases {
		if got := subKeywordMatch(strings.ToLower(c.text), c.kw); got != c.want {
			t.Errorf("subKeywordMatch(%q, %q) = %v, want %v", c.text, c.kw, got, c.want)
		}
	}
	// 过短关键词直接拒绝（与 watchWordOK 同门槛）
	if subKeywordMatch("anything", "a") {
		t.Errorf("单字符关键词不应放行")
	}
}

func TestSubMaturitySeverityRanks(t *testing.T) {
	if SubMaturityRank("any") != -1 || SubMaturityRank("T0") != 0 || SubMaturityRank("T4") != 4 {
		t.Errorf("maturity rank 口径错误")
	}
	if SubMaturityRank("") != -1 || SubMaturityRank("t3") != 3 {
		t.Errorf("maturity rank 兜底/小写错误")
	}
	if SubSeverityRank("any") != -1 || SubSeverityRank("low") != 1 || SubSeverityRank("critical") != 4 {
		t.Errorf("severity rank 口径错误")
	}
	if SubSeverityRank("unknown") != -1 {
		t.Errorf("unknown severity rank 应为 -1")
	}
}

func TestNotifyLevelForSeverity(t *testing.T) {
	cases := map[string]NotifyLevel{
		"critical": NotifyLevelCritical,
		"high":     NotifyLevelHigh,
		"medium":   NotifyLevelMedium,
		"low":      NotifyLevelLow,
		"unknown":  NotifyLevelInfo,
		"":         NotifyLevelInfo,
	}
	for sev, want := range cases {
		if got := NotifyLevelForSeverity(sev); got != want {
			t.Errorf("NotifyLevelForSeverity(%q) = %v, want %v", sev, got, want)
		}
	}
}

// TestGetConfigsForUserIsolation 跨用户隔离（强制用例）：
// 个人 Tab / 投递解析的「可见渠道」= 系统级 + 本人；他人的个人渠道永远不可见；
// 同名渠道在不同归属下互不覆盖。
func TestGetConfigsForUserIsolation(t *testing.T) {
	m := NewNotifyManager()

	m.AddConfigScoped(NotifyConfig{Name: "system-ding", Type: NotifyTypeDingTalk, Enabled: true}, "")
	m.AddConfigScoped(NotifyConfig{Name: "alice-feishu", Type: NotifyTypeFeishu, Enabled: true}, "user-alice")
	m.AddConfigScoped(NotifyConfig{Name: "bob-feishu", Type: NotifyTypeFeishu, Enabled: true}, "user-bob")

	alice := m.GetConfigsForUser("user-alice")
	if len(alice) != 2 {
		t.Fatalf("alice 可见渠道数 = %d, want 2（系统级 + 本人）", len(alice))
	}
	for _, c := range alice {
		if c.UserID == "user-bob" {
			t.Errorf("alice 视角出现了 bob 的个人渠道（跨用户隔离被破坏）")
		}
	}
	bob := m.GetConfigsForUser("user-bob")
	if len(bob) != 2 {
		t.Fatalf("bob 可见渠道数 = %d, want 2", len(bob))
	}
	for _, c := range bob {
		if c.UserID == "user-alice" {
			t.Errorf("bob 视角出现了 alice 的个人渠道（跨用户隔离被破坏）")
		}
	}
	// 同名同类型不同归属互不覆盖
	m.AddConfigScoped(NotifyConfig{Name: "shared-hook", Type: NotifyTypeWebhook, Enabled: true}, "user-alice")
	m.AddConfigScoped(NotifyConfig{Name: "shared-hook", Type: NotifyTypeWebhook, Enabled: false}, "user-bob")
	all := m.GetConfigs()
	shared := 0
	for _, c := range all {
		if c.Name == "shared-hook" {
			shared++
		}
	}
	if shared != 2 {
		t.Fatalf("shared-hook 渠道数 = %d, want 2（同名渠道按归属隔离）", shared)
	}
	// 跨用户更新不覆盖
	m.AddConfigScoped(NotifyConfig{Name: "shared-hook", Type: NotifyTypeWebhook, Enabled: true}, "user-alice")
	for _, c := range m.GetConfigs() {
		if c.Name == "shared-hook" && c.UserID == "user-bob" && c.Enabled {
			t.Errorf("alice 的更新覆盖了 bob 的同名渠道")
		}
	}
	// 删除同样按归属隔离：alice 的被删，bob 的（自建时就是停用态）原地不动
	m.RemoveConfigScoped("shared-hook", NotifyTypeWebhook, "user-alice")
	bobShared := false
	for _, c := range m.GetConfigs() {
		if c.Name == "shared-hook" && c.UserID == "user-alice" {
			t.Errorf("alice 的渠道未被删除")
		}
		if c.Name == "shared-hook" && c.UserID == "user-bob" {
			bobShared = true
		}
	}
	if !bobShared {
		t.Errorf("bob 的同名渠道不应被 alice 的删除影响")
	}
}

func TestMaskConfigSecrets(t *testing.T) {
	c := &NotifyConfig{
		DingTalkSecret:   "SEC1234567890abcdef",
		FeishuSecret:     "short",
		FeishuAppSecret:  "",
		TelegramBotToken: "1234567890:AAAAAAAAAAAAAAAAA",
	}
	MaskConfigSecrets(c)
	if strings.Contains(c.DingTalkSecret, "SEC1234567890") {
		t.Errorf("钉钉密钥未掩码: %s", c.DingTalkSecret)
	}
	if c.FeishuSecret != "****" {
		t.Errorf("短密钥掩码 = %q, want ****", c.FeishuSecret)
	}
	if c.FeishuAppSecret != "" {
		t.Errorf("空密钥不应产生掩码占位: %q", c.FeishuAppSecret)
	}
	if strings.Contains(c.TelegramBotToken, "AAAAAAAA") {
		t.Errorf("Telegram token 未掩码")
	}
}

func TestBuildIntelMessageMaskedAndSourced(t *testing.T) {
	rule := &repo.SubRuleRow{SubRuleUpsert: repo.SubRuleUpsert{Name: "高危订阅"}}
	hit := IntelHit{
		IntelID: 7, VPID: "VP-2026-000007",
		Title:    "token=super-secret-value 的情报",
		Severity: "critical", Maturity: "T2", Urgency: 88,
		Hits: []string{"用友全系 (用友)"},
		URL:  "/intel/VP-2026-000007",
	}
	msg := BuildIntelMessage(rule, hit, NotifyLevelForSeverity(hit.Severity))
	if !strings.Contains(msg.Content, "情报订阅自动投递") {
		t.Errorf("消息缺情报来源标识: %s", msg.Content)
	}
	if strings.Contains(msg.Content, "super-secret-value") || strings.Contains(msg.Title, "super-secret-value") {
		t.Errorf("消息未脱敏 secret 值: title=%q content=%q", msg.Title, msg.Content)
	}
	if msg.Extra["link"] != hit.URL {
		t.Errorf("Extra.link = %v, want %s", msg.Extra["link"], hit.URL)
	}
	if !strings.Contains(msg.Title, "漏洞情报") {
		t.Errorf("标题缺来源前缀: %s", msg.Title)
	}
}
