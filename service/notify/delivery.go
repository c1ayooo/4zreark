package notify

// 订阅投递器（intel-module 契约 §C.10，P08 原型）：
// watch_match 命中后构造 IntelHit → DeliverIntel 对一次命中评估全部启用订阅规则：
//
//   ① 规则匹配：成熟度/严重度门槛 +（关注命中 ∪ 关键词，watch 来源时取并集）；
//   ② 渠道解析：channels=[]/"all" → 该规则所属用户的全部启用渠道（个人 + 系统级，
//      按渠道 min_level 过滤）——只可能选中规则 user 自己的个人渠道与系统级渠道，
//      其他用户的个人渠道永远不在解析范围（跨用户隔离，§0.2-3）；
//   ③ 去重：notify_deliveries.dedup_key（rule×intel×config×当天）冲突 → skipped_dedup；
//   ④ 额度：当日已投递（status='sent'）≥ PerUserDailyQuota → skipped_quota；
//   ⑤ 逐渠道同步发送（本函数运行在 notify_deliver 队列 worker / 后台协程里，
//      不占 HTTP 路径；同步是为了把结果回写 notify_deliveries.status）；
//   ⑥ 内容脱敏复用 mask.go；每条消息带情报来源标识与详情链接。
//
// 冷却：notify_cooldowns 以 rule×intel 为键、24h TTL，命中一次后 24h 内同一
//（规则, 情报）不再重复触达（跨天去重键会换新，冷却兜住「同一条情报每天重推」）。
//
// 站内铃铛不投递：notifications 表没有 user 列（AGENTS §7.3-8 通知 ≠ 订阅），
// 写站内通知会广播给全体用户，故订阅投递只走外部渠道。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
)

// PerUserDailyQuota 每用户每日投递上限（原型口径 20 条）。
const PerUserDailyQuota = 20

// intelCooldownTTL 同一（规则, 情报）投递冷却。
const intelCooldownTTL = 24 * time.Hour

// IntelHit 是投递评估的输入（watch_match 命中后构造）。
type IntelHit struct {
	IntelID  int64    `json:"intel_id"`
	VPID     string   `json:"vp_id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Maturity string   `json:"maturity"`
	Urgency  int      `json:"urgency"`
	Hits     []string `json:"hits"` // 命中摘要（分组/词条/站点）
	URL      string   `json:"url"`  // 站内详情路径 /intel/<vpId>
}

// DeliveryItem 是一条投递的明细（P08 投递历史的数据形状）。
type DeliveryItem struct {
	RuleID   int64  `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Config   string `json:"config"` // name/type；""=无渠道级记录
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
}

// DeliveryReport 一轮投递评估的统计。
type DeliveryReport struct {
	RulesEvaluated int            `json:"rules_evaluated"`
	Sent           int            `json:"sent"`
	Failed         int            `json:"failed"`
	SkippedDedup   int            `json:"skipped_dedup"`
	SkippedQuota   int            `json:"skipped_quota"`
	SkippedOff     int            `json:"skipped_off"`
	Items          []DeliveryItem `json:"items,omitempty"`
}

// DeliverIntel 对一次命中评估全部启用订阅规则（契约 §C.10）。
// 在 notify_deliver 队列 worker（装配归集成修复工）或 watch 匹配协程里运行。
func (m *NotifyManager) DeliverIntel(ctx context.Context, hit IntelHit) (*DeliveryReport, error) {
	rep := &DeliveryReport{}
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	rules, err := r.SubRules().EnabledRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取订阅规则失败: %w", err)
	}
	rep.RulesEvaluated = len(rules)
	if len(rules) == 0 {
		return rep, nil
	}

	level := NotifyLevelForSeverity(hit.Severity)
	day := time.Now().Format("20060102")
	// 关注命中按（用户, 情报）查询缓存：同一轮里多条规则常属同一用户。
	hitCache := make(map[string]bool, 4)

	for _, rule := range rules {
		if rule == nil {
			continue
		}
		watchHit := false
		if rule.MatchSource != "keywords" {
			key := rule.UserID
			if v, ok := hitCache[key]; ok {
				watchHit = v
			} else {
				watchHit = userHasWatchHit(ctx, r, rule.UserID, hit.IntelID)
				hitCache[key] = watchHit
			}
		}
		if !EvaluateSubRule(rule, hit, watchHit) {
			continue
		}

		// 冷却：同一（规则, 情报）24h 内只发一轮。
		ok, err := r.NotifyCooldowns().Acquire(ctx,
			fmt.Sprintf("intel-sub:rule:%d:intel:%d", rule.ID, hit.IntelID), intelCooldownTTL)
		if err != nil {
			log.Printf("[IntelDeliver] 冷却闸门失败（放行，dedup 兜底） rule=%d: %v", rule.ID, err)
			ok = true
		}
		if !ok {
			rep.SkippedDedup++
			rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name,
				Status: "skipped_dedup", Error: "投递冷却期内"})
			continue
		}

		// 渠道解析：仅规则所属用户的个人渠道 + 系统级（跨用户隔离的关键闸）。
		targets, err := resolveRuleChannels(ctx, r, rule.UserID, rule.Channels, level)
		if err != nil {
			log.Printf("[IntelDeliver] 解析渠道失败 rule=%d: %v", rule.ID, err)
			continue
		}
		if len(targets) == 0 {
			rep.SkippedOff++
			_, _, _ = recordDeliveryRow(ctx, r, rule.ID, hit.IntelID, 0,
				intelDeliveryDedupKey(rule.ID, hit.IntelID, 0, day), "skipped_off")
			rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name, Status: "skipped_off",
				Error: "没有可用的启用渠道"})
			continue
		}

		// 当日额度（§C.10 ④）：超限的渠道按 skipped_quota 记账。
		sentToday, err := r.NotifyDeliveries().CountUserDeliveredToday(ctx, rule.UserID)
		if err != nil {
			log.Printf("[IntelDeliver] 读取当日额度失败 rule=%d（按 0 处理）: %v", rule.ID, err)
			sentToday = 0
		}
		msg := BuildIntelMessage(rule, hit, level)
		for _, tgt := range targets {
			if !deliveryQuotaOK(sentToday) {
				rep.SkippedQuota++
				_, _, _ = recordDeliveryRow(ctx, r, rule.ID, hit.IntelID, tgt.id,
					intelDeliveryDedupKey(rule.ID, hit.IntelID, tgt.id, day), "skipped_quota")
				rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name,
					Config: tgt.key(), Status: "skipped_quota", Error: "当日投递额度已用尽"})
				continue
			}
			dedup := intelDeliveryDedupKey(rule.ID, hit.IntelID, tgt.id, day)
			created, err := recordDeliveryCreated(ctx, r, rule.ID, hit.IntelID, tgt.id, dedup)
			if err != nil {
				log.Printf("[IntelDeliver] 投递记录失败 rule=%d: %v", rule.ID, err)
				continue
			}
			if !created {
				rep.SkippedDedup++
				rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name,
					Config: tgt.key(), Status: "skipped_dedup", Error: "重复投递被吸收"})
				continue
			}
			sendErr := m.sendToChannel(ctx, tgt.config, msg)
			if sendErr != nil {
				perr := MaskSensitive(sendErr.Error())
				if serr := r.NotifyDeliveries().SetStatus(ctx, dedup, "failed", perr); serr != nil {
					log.Printf("[IntelDeliver] 回写投递状态失败: %v", serr)
				}
				rep.Failed++
				rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name,
					Config: tgt.key(), Status: "failed", Error: perr})
				continue
			}
			if serr := r.NotifyDeliveries().SetStatus(ctx, dedup, "sent", ""); serr != nil {
				log.Printf("[IntelDeliver] 回写投递状态失败: %v", serr)
			}
			rep.Sent++
			sentToday++
			rep.append(DeliveryItem{RuleID: rule.ID, RuleName: rule.Name,
				Config: tgt.key(), Status: "sent"})
			if err := r.SubRules().MarkDelivered(ctx, rule.ID, time.Now()); err != nil {
				log.Printf("[IntelDeliver] 回写规则投递时间失败: %v", err)
			}
		}
	}
	return rep, nil
}

// UserConfigs 按（系统级 + 指定用户）视角返回渠道（掩码后），个人 Tab 使用。
func (m *NotifyManager) UserConfigs(ctx context.Context, userID string) []NotifyConfig {
	r := repo.Default()
	if r == nil {
		return nil
	}
	recs, err := r.Notify().ListConfigsForUser(ctx, userID)
	if err != nil {
		log.Printf("[IntelDeliver] 读取用户渠道失败: %v", err)
		return nil
	}
	out := make([]NotifyConfig, 0, len(recs))
	for _, rec := range recs {
		var c NotifyConfig
		if err := json.Unmarshal(rec.Config, &c); err != nil {
			log.Printf("[IntelDeliver] 渠道 %s/%s 解析失败: %v", rec.Name, rec.Type, err)
			continue
		}
		c.Name = rec.Name
		c.Type = NotifyType(rec.Type)
		c.Enabled = rec.Enabled
		c.UserID = rec.UserID
		MaskConfigSecrets(&c)
		out = append(out, c)
	}
	return out
}

// --- 渠道解析与发送 ---

// deliverTarget 一个待投递渠道：配置 + 落库主键（dedup_key 用）。
type deliverTarget struct {
	id     int64
	config NotifyConfig
}

func (t deliverTarget) key() string {
	if t.config.Name == "" {
		return fmt.Sprintf("config:%d", t.id)
	}
	return t.config.Name + "/" + string(t.config.Type)
}

// resolveRuleChannels 解析规则的目标渠道：规则所属用户的个人渠道 + 系统级启用渠道，
// 按 rule.Channels 名称过滤（空 / ["all"] = 全部），再按渠道 min_level 过滤。
// 数据源是 notify_configs 表按 user_id 的查询——其他用户的个人渠道不在结果集里。
func resolveRuleChannels(ctx context.Context, r *repo.Repo, userID string, want []string, level NotifyLevel) ([]deliverTarget, error) {
	recs, err := r.Notify().ListConfigsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	selected := make(map[string]bool, len(want))
	all := len(want) == 0
	for _, w := range want {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "all" {
			all = true
			continue
		}
		if w != "" {
			selected[w] = true
		}
	}
	out := make([]deliverTarget, 0, len(recs))
	for _, rec := range recs {
		if rec == nil || !rec.Enabled {
			continue
		}
		if !all && !selected[strings.ToLower(rec.Name)] {
			continue
		}
		var c NotifyConfig
		if err := json.Unmarshal(rec.Config, &c); err != nil {
			log.Printf("[IntelDeliver] 渠道 %s/%s 配置解析失败: %v", rec.Name, rec.Type, err)
			continue
		}
		c.Name = rec.Name
		c.Type = NotifyType(rec.Type)
		c.Enabled = rec.Enabled
		c.UserID = rec.UserID
		if !ChannelLevelAllowed(level, c.MinLevel) {
			continue
		}
		id, err := notifyConfigID(ctx, r, rec.Name, rec.Type, rec.UserID)
		if err != nil {
			log.Printf("[IntelDeliver] 渠道 %s/%s 主键查询失败: %v", rec.Name, rec.Type, err)
		}
		out = append(out, deliverTarget{id: id, config: c})
	}
	return out, nil
}

// notifyConfigID 查 notify_configs 主键（NotifyConfigRecord 无 id 列，
// 投递记录需要 config_id；经 repo.Pool() 查询，与 m13 迁移同口径）。
func notifyConfigID(ctx context.Context, r *repo.Repo, name, typ, userID string) (int64, error) {
	var id int64
	err := r.Pool().QueryRow(ctx,
		`SELECT id FROM notify_configs
		  WHERE name = $1 AND type = $2 AND user_id IS NOT DISTINCT FROM nullif($3,'')`,
		name, typ, userID).Scan(&id)
	return id, err
}

// sendToChannel 逐渠道发送（同步）；通知器从配置现场构造，
// 只发送 resolveRuleChannels 选中的配置——不经过 dispatch 全表，杜绝串户。
func (m *NotifyManager) sendToChannel(ctx context.Context, config NotifyConfig, msg *NotifyMessage) error {
	notifier := m.createNotifier(config)
	if notifier == nil {
		return errors.New("通知配置不完整：请检查渠道类型与必填字段")
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return notifier.Send(sctx, msg)
}

// recordDeliveryRow 投递记录落库（幂等：dedup_key 冲突 → created=false）。
func recordDeliveryRow(ctx context.Context, r *repo.Repo, ruleID, intelID, configID int64, dedup, status string) (int64, bool, error) {
	return r.NotifyDeliveries().RecordDelivery(ctx, repo.NotifyDeliveryInsert{
		RuleID: ruleID, IntelID: intelID, ConfigID: configID,
		DedupKey: dedup, Status: status,
	})
}

// recordDeliveryCreated 只关心「是否新落」的投递记录（pending 状态）。
func recordDeliveryCreated(ctx context.Context, r *repo.Repo, ruleID, intelID, configID int64, dedup string) (bool, error) {
	_, created, err := recordDeliveryRow(ctx, r, ruleID, intelID, configID, dedup, "pending")
	return created, err
}

// --- 纯函数（离线单测直接覆盖） ---

// intelDeliveryDedupKey 投递去重键：rule×intel×config×当天
// （§A.13 键格式加日期后缀——订阅语义是「同一条情报每天最多重推一次」，
// 成熟度晋级/新命中在次日仍可触达；此偏离已在交付说明回写）。
func intelDeliveryDedupKey(ruleID, intelID, configID int64, day string) string {
	return fmt.Sprintf("rule:%d:intel:%d:config:%d:d:%s", ruleID, intelID, configID, day)
}

// deliveryQuotaOK 当日额度闸门（契约 §C.10 ④）：sentToday 是该用户当日已投递条数。
func deliveryQuotaOK(sentToday int) bool { return sentToday < PerUserDailyQuota }

// EvaluateSubRule 规则匹配（契约 §C.10 ①）：
// 成熟度 ≥ 门槛 && 严重度 ≥ 门槛 &&（关注命中 ∪ 关键词；keywords 来源只看关键词）。
func EvaluateSubRule(rule *repo.SubRuleRow, hit IntelHit, watchHit bool) bool {
	if rule == nil {
		return false
	}
	if SubMaturityRank(hit.Maturity) < SubMaturityRank(rule.MinMaturity) {
		return false
	}
	if SubSeverityRank(hit.Severity) < SubSeverityRank(rule.MinSeverity) {
		return false
	}
	if subKeywordsHit(hit, rule.Keywords) {
		return true
	}
	if strings.TrimSpace(rule.MatchSource) == "keywords" {
		return false
	}
	return watchHit
}

// subKeywordsHit 关键词命中：对标题与命中摘要做子串匹配（ASCII 词带边界防误报）。
func subKeywordsHit(hit IntelHit, keywords []string) bool {
	if len(keywords) == 0 {
		return false
	}
	text := hit.Title
	if len(hit.Hits) > 0 {
		text += "\n" + strings.Join(hit.Hits, "\n")
	}
	text = strings.ToLower(text)
	for _, kw := range keywords {
		if subKeywordMatch(text, kw) {
			return true
		}
	}
	return false
}

// subKeywordMatch 单关键词匹配：CJK 词子串；ASCII 词要求左右边界不是字母/数字/下划线
// （与 service.watchMatchWord 同一套防误报口径；notify 不能 import service，故就地实现）。
func subKeywordMatch(textLower, keyword string) bool {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	if kw == "" || utf8.RuneCountInString(kw) < 2 {
		return false
	}
	if containsHanRune(kw) {
		return strings.Contains(textLower, kw)
	}
	for i := 0; i <= len(textLower)-len(kw); {
		j := strings.Index(textLower[i:], kw)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(kw)
		if subBoundaryOK(textLower, start, end) {
			return true
		}
		i = start + 1
	}
	return false
}

func subBoundaryOK(h string, start, end int) bool {
	if start > 0 {
		if c, _ := utf8.DecodeLastRuneInString(h[:start]); isSubWordy(c) {
			return false
		}
	}
	if end < len(h) {
		if c, _ := utf8.DecodeRuneInString(h[end:]); isSubWordy(c) {
			return false
		}
	}
	return true
}

// isSubWordy 与 service.isWatchWordyChar 同口径：ASCII 字母/数字/下划线算词内字符，
// CJK 等非 ASCII 字符是天然 token 边界（中英混排没有空格分词）。
func isSubWordy(r rune) bool {
	return r == '_' || (r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)))
}

func containsHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// SubMaturityRank 成熟度序：any=-1，T0..T4=0..4；未知按 T0（只挡 'any' 之外的门槛）。
func SubMaturityRank(v string) int {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "T0":
		return 0
	case "T1":
		return 1
	case "T2":
		return 2
	case "T3":
		return 3
	case "T4":
		return 4
	}
	return -1 // any / 空
}

// SubSeverityRank 严重度序：any=-1；unknown（未评级）同为 -1——
// 评级未定的情报只放行 'any' 门槛，不冒充「低危及以上」。
func SubSeverityRank(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high", "warning":
		return 3
	case "critical":
		return 4
	}
	return -1 // any / 空
}

// intelSeverityRank 情报严重度的排序值（unknown 最低）。
func intelSeverityRank(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// NotifyLevelForSeverity 情报严重度 → 通知级别（unknown → info 兜底）。
func NotifyLevelForSeverity(severity string) NotifyLevel {
	switch intelSeverityRank(severity) {
	case 4:
		return NotifyLevelCritical
	case 3:
		return NotifyLevelHigh
	case 2:
		return NotifyLevelMedium
	case 1:
		return NotifyLevelLow
	}
	return NotifyLevelInfo
}

// BuildIntelMessage 组装投递消息：带情报来源标识、门槛上下文与详情链接；
// 发送前统一走 MaskMessage 脱敏（复用 mask.go）。
func BuildIntelMessage(rule *repo.SubRuleRow, hit IntelHit, level NotifyLevel) *NotifyMessage {
	var b strings.Builder
	b.WriteString("**严重度**: " + strings.ToUpper(hit.Severity) + "\n")
	b.WriteString("**成熟度**: " + strings.ToUpper(hit.Maturity) + "\n")
	if hit.Urgency > 0 {
		b.WriteString(fmt.Sprintf("**紧迫度**: %d/100\n", hit.Urgency))
	}
	if len(hit.Hits) > 0 {
		b.WriteString("**命中**: " + strings.Join(hit.Hits, "、") + "\n")
	}
	if hit.URL != "" {
		b.WriteString("**详情**: " + hit.URL + "\n")
	}
	b.WriteString("---\n")
	b.WriteString("来源：平台漏洞情报订阅自动投递（规则 " + rule.Name + "）")

	title := "[漏洞情报] " + hit.Title
	msg := &NotifyMessage{
		Level:     level,
		Title:     title,
		Content:   b.String(),
		Source:    "intel-sub",
		Timestamp: time.Now(),
		Extra: map[string]interface{}{
			"link":     hit.URL,
			"intel_id": hit.IntelID,
			"vp_id":    hit.VPID,
			"rule_id":  rule.ID,
		},
	}
	MaskMessage(msg)
	return msg
}

// MaskConfigSecrets 掩码渠道密钥字段（口径同 api/notify_handler.go maskSecret）。
func MaskConfigSecrets(c *NotifyConfig) {
	if c == nil {
		return
	}
	c.DingTalkSecret = maskChannelSecret(c.DingTalkSecret)
	c.FeishuSecret = maskChannelSecret(c.FeishuSecret)
	c.FeishuAppSecret = maskChannelSecret(c.FeishuAppSecret)
	c.SMTPPassword = maskChannelSecret(c.SMTPPassword)
	c.TelegramBotToken = maskChannelSecret(c.TelegramBotToken)
}

func maskChannelSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// userHasWatchHit 该用户对该情报是否存在任何生效命中（词库级 + 系统级资产级）。
// 经 ListByUser 有界翻页扫描（仓储契约 §B.8 无按 intel 过滤的方法，500×5 页封顶；
// 常规用户命中量远小于该界，超界视为未命中并记日志）。
func userHasWatchHit(ctx context.Context, r *repo.Repo, userID string, intelID int64) bool {
	if userID == "" || intelID <= 0 {
		return false
	}
	const pageSize = 500
	for page := 1; page <= 5; page++ {
		rows, _, err := r.WatchHits().ListByUser(ctx, userID, repo.WatchHitFilter{Page: page, PageSize: pageSize})
		if err != nil {
			log.Printf("[IntelDeliver] 查询关注命中失败 (user=%s): %v", userID, err)
			return false
		}
		for _, h := range rows {
			if h != nil && h.IntelID == intelID {
				return true
			}
		}
		if len(rows) < pageSize {
			return false
		}
	}
	log.Printf("[IntelDeliver] 用户 %s 的命中数超出扫描上限（%d 页），intel=%d 的关注命中判定按未命中处理",
		userID, 5, intelID)
	return false
}

// append 追加明细并限长（防报告膨胀）。
func (rep *DeliveryReport) append(item DeliveryItem) {
	if len(rep.Items) < 50 {
		rep.Items = append(rep.Items, item)
	}
}
