package service

// 订阅规则（intel-module 契约 §C.9，P08 原型）：
// 每用户的漏洞订阅规则 CRUD + 当日投递额度（20 条，契约 §C.10）。
//
// 规则是用户私有数据：一切查询带 user_id，跨用户读写一律 repo.ErrNotFound → 404
//（AGENTS §2-7；仓储层的跨用户隔离测试见 repo/sub_repo_test.go）。
// 投递引擎在 service/notify/delivery.go（DeliverIntel）。

import (
	"context"
	"fmt"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// subMatchSources 产品来源白名单：
//
//	watch    = 关联生效关注产品（P08 默认；关注命中 ∪ 关键词）
//	keywords = 仅关键词（不查关注命中，跳过 watch_hits 查询）
var subMatchSources = map[string]bool{"watch": true, "keywords": true}

// subKeywordsMax / subKeywordLenMax / subChannelsMax 订阅规则字段规模上限
// （契约 §C.9：keywords ≤ 50 个、单词条 ≤ 64 字符）。
const (
	subKeywordsMax   = 50
	subKeywordLenMax = 64
	subChannelsMax   = 20
	subRuleNameMax   = 64
)

// SubRuleInput 订阅规则入参（契约 §C.9）。
type SubRuleInput struct {
	Name        string   `json:"name"`
	MatchSource string   `json:"match_source"`
	MinMaturity string   `json:"min_maturity"`
	MinSeverity string   `json:"min_severity"`
	Keywords    []string `json:"keywords"`
	Channels    []string `json:"channels"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

// SubRuleService 订阅规则服务。
type SubRuleService struct{}

func NewSubRuleService() *SubRuleService { return &SubRuleService{} }

func (s *SubRuleService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errRepoUnavailable
	}
	return r, nil
}

// ListRules 当前用户的订阅规则（软删过滤在仓储层）。
func (s *SubRuleService) ListRules(ctx context.Context, userID string) ([]*repo.SubRuleRow, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	rules, err := r.SubRules().ListByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取订阅规则失败: %w", err)
	}
	return rules, nil
}

// CreateRule 创建订阅规则；channels 只能包含本用户可见渠道或 "all"。
func (s *SubRuleService) CreateRule(ctx context.Context, userID string, in SubRuleInput) (int64, error) {
	r, err := s.store()
	if err != nil {
		return 0, err
	}
	upsert, err := s.validateInput(ctx, r, userID, in)
	if err != nil {
		return 0, err
	}
	id, err := r.SubRules().CreateRule(ctx, userID, upsert)
	if err != nil {
		return 0, fmt.Errorf("创建订阅规则失败: %w", err)
	}
	return id, nil
}

// UpdateRule 更新订阅规则；跨用户 → repo.ErrNotFound。
func (s *SubRuleService) UpdateRule(ctx context.Context, userID string, id int64, in SubRuleInput) error {
	r, err := s.store()
	if err != nil {
		return err
	}
	upsert, err := s.validateInput(ctx, r, userID, in)
	if err != nil {
		return err
	}
	if err := r.SubRules().UpdateRule(ctx, id, userID, upsert); err != nil {
		return fmt.Errorf("更新订阅规则失败: %w", err)
	}
	return nil
}

// DeleteRule 软删订阅规则。
func (s *SubRuleService) DeleteRule(ctx context.Context, userID string, id int64) error {
	r, err := s.store()
	if err != nil {
		return err
	}
	if err := r.SubRules().DeleteRule(ctx, id, userID); err != nil {
		return fmt.Errorf("删除订阅规则失败: %w", err)
	}
	return nil
}

// SetRuleEnabled 启停订阅规则。
func (s *SubRuleService) SetRuleEnabled(ctx context.Context, userID string, id int64, enabled bool) error {
	r, err := s.store()
	if err != nil {
		return err
	}
	if err := r.SubRules().SetRuleEnabled(ctx, id, userID, enabled); err != nil {
		return fmt.Errorf("保存订阅规则启停失败: %w", err)
	}
	return nil
}

// Quota 回显 P08 右上「额度 N / 20」：delivered=当日已投递（status='sent'），
// quota=notify.PerUserDailyQuota。
func (s *SubRuleService) Quota(ctx context.Context, userID string) (delivered, quota int, err error) {
	r, err := s.store()
	if err != nil {
		return 0, 0, err
	}
	delivered, err = r.NotifyDeliveries().CountUserDeliveredToday(ctx, userID)
	if err != nil {
		return 0, 0, fmt.Errorf("读取当日投递额度失败: %w", err)
	}
	return delivered, notify.PerUserDailyQuota, nil
}

// ListDeliveries 当前用户的投递记录（P08 投递历史；归属经 sub_rules JOIN 过滤）。
func (s *SubRuleService) ListDeliveries(ctx context.Context, userID string, f repo.DeliveryFilter) ([]*repo.NotifyDeliveryRow, int64, error) {
	r, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := r.NotifyDeliveries().ListByUser(ctx, userID, f)
	if err != nil {
		return nil, 0, fmt.Errorf("读取投递记录失败: %w", err)
	}
	return rows, total, nil
}

// --- 校验（纯逻辑尽量拆成可离线测的函数） ---

// validateInput 校验并转换为仓储载荷。channels 校验需要本用户可见渠道集合，
// 由 listAllowedChannels 从 notify_configs 拉取（系统级 + 个人）。
func (s *SubRuleService) validateInput(ctx context.Context, r *repo.Repo, userID string, in SubRuleInput) (repo.SubRuleUpsert, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return repo.SubRuleUpsert{}, fmt.Errorf("订阅规则名称为空")
	}
	if len(name) > subRuleNameMax {
		return repo.SubRuleUpsert{}, fmt.Errorf("订阅规则名称过长（上限 %d 字符）", subRuleNameMax)
	}
	matchSource := strings.TrimSpace(in.MatchSource)
	if matchSource == "" {
		matchSource = "watch"
	}
	if !subMatchSources[matchSource] {
		return repo.SubRuleUpsert{}, fmt.Errorf("产品来源只允许 watch/keywords")
	}
	if !subMinMaturityOK(in.MinMaturity) {
		return repo.SubRuleUpsert{}, fmt.Errorf("订阅成熟度门槛只允许 any/T0..T4")
	}
	if !subMinSeverityOK(in.MinSeverity) {
		return repo.SubRuleUpsert{}, fmt.Errorf("订阅严重度门槛只允许 any/low/medium/high/critical")
	}
	keywords := sanitizeSubKeywords(in.Keywords)
	if len(in.Keywords) > subKeywordsMax {
		return repo.SubRuleUpsert{}, fmt.Errorf("关键词过多（上限 %d 个）", subKeywordsMax)
	}
	channels, err := s.validateChannels(ctx, r, userID, in.Channels)
	if err != nil {
		return repo.SubRuleUpsert{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	return repo.SubRuleUpsert{
		Name:        name,
		MatchSource: matchSource,
		MinMaturity: in.MinMaturity,
		MinSeverity: in.MinSeverity,
		Keywords:    keywords,
		Channels:    channels,
		Enabled:     enabled,
	}, nil
}

// validateChannels channels 只能包含本用户可见渠道名（系统级 + 个人）或 "all"。
// 空列表 = 全部启用渠道（契约 §A.11），无需查库。
func (s *SubRuleService) validateChannels(ctx context.Context, r *repo.Repo, userID string, channels []string) ([]string, error) {
	if len(channels) == 0 {
		return nil, nil
	}
	if len(channels) > subChannelsMax {
		return nil, fmt.Errorf("目标渠道过多（上限 %d 个）", subChannelsMax)
	}
	allowed, err := listAllowedChannelNames(ctx, r, userID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(channels))
	seen := make(map[string]bool, len(channels))
	for _, c := range channels {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		if c != "all" && !allowed[c] {
			return nil, fmt.Errorf("目标渠道不可用: %s", c)
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

// listAllowedChannelNames 本用户可见渠道名集合（系统级 + 个人；仓储层按 user_id 过滤）。
func listAllowedChannelNames(ctx context.Context, r *repo.Repo, userID string) (map[string]bool, error) {
	recs, err := r.Notify().ListConfigsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取可见渠道失败: %w", err)
	}
	out := make(map[string]bool, len(recs))
	for _, rec := range recs {
		if rec != nil && rec.Name != "" {
			out[rec.Name] = true
		}
	}
	return out, nil
}

// sanitizeSubKeywords 关键词清洗：去空白、去重、丢超长与空词（门槛校验已先行）。
func sanitizeSubKeywords(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, k := range in {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > subKeywordLenMax || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// subMinMaturityOK / subMinSeverityOK 与 migration_sub_rules.sql 的 CHECK 同套白名单
// （契约 §0.2-11：repo 层 CHECK ＋ service 层校验双保险）。
func subMinMaturityOK(v string) bool {
	switch v {
	case "any", "T0", "T1", "T2", "T3", "T4":
		return true
	}
	return false
}

func subMinSeverityOK(v string) bool {
	switch v {
	case "any", "low", "medium", "high", "critical":
		return true
	}
	return false
}
