package service

// 关注清单（intel-module 契约 §C.8 管理半边，P07 原型）：
// 内置产品库只读 + 每用户关注清单（三种生效模式）读写 + 自定义组。
//
// 生效模式合并语义（repo/user_watch_repo.go 的 mergeWatchWordIndex 落地）：
//   builtin = 平台内置的精选产品库，可按分组开关
//   custom  = 仅当前账号自行添加/导入的产品清单
//   both    = 内置 ∪ 自定义（同名分组自定义行优先）
//
// 一切个人数据读写都带 user_id；跨用户一律 repo.ErrNotFound → 404（AGENTS §2-7）。

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// watchModes 与 migration_user_watch.sql 的 CHECK 同套白名单。
var watchModes = map[string]bool{"builtin": true, "custom": true, "both": true}

// watchCustomPrefix 自定义组 slug 约定前缀（migration_user_watch.sql 口径）。
const watchCustomPrefix = "usr-"

// watchGroupNameMax / watchGroupWordsMax 自定义组的规模上限（防滥用）。
const (
	watchGroupNameMax  = 64
	watchGroupWordsMax = 200
)

// WatchService 清单管理（内置库只读 + 个人数据读写）。
type WatchService struct{}

func NewWatchService() *WatchService { return &WatchService{} }

func (s *WatchService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errRepoUnavailable
	}
	return r, nil
}

// --- 响应形状（对齐契约 §E.2，前端 watch.ts 直接消费） ---

// WatchWordEntryJSON 是一个词条。
type WatchWordEntryJSON struct {
	Word     string `json:"word"`
	WordType string `json:"word_type"`
}

// WatchProductGroupJSON 是内置产品分组（含每用户启用态与命中计数）。
type WatchProductGroupJSON struct {
	Slug      string               `json:"slug"`
	Name      string               `json:"name"`
	Category  string               `json:"category"`
	PathLabel string               `json:"path_label"`
	Core      bool                 `json:"core"`
	Words     []WatchWordEntryJSON `json:"words"`
	HitCount  int                  `json:"hit_count"`
	Enabled   bool                 `json:"enabled"`
}

// WatchUserGroupJSON 是用户侧分组行（自定义组带词条，内置组是启停行）。
type WatchUserGroupJSON struct {
	Slug      string   `json:"slug"`
	Builtin   bool     `json:"builtin"`
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	PathLabel string   `json:"path_label"`
	Core      bool     `json:"core"`
	Words     []string `json:"words"`
	Enabled   bool     `json:"enabled"`
}

// WatchCategoryCountJSON 是分类芯片计数。
type WatchCategoryCountJSON struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}

// WatchOverviewStatsJSON 是清单状态卡统计。
// WatchOverviewStatsJSON 是清单状态卡统计。enabled_* 是「开关打开了多少」，
// effective_* 是「当前生效模式下真正参与匹配多少」——两者在「仅用我的」模式下
// 不一样（内置分组开着也不生效），页面要用 effective_* 说明命中来源是否为空。
type WatchOverviewStatsJSON struct {
	GroupTotal           int64 `json:"group_total"`
	WordTotal            int   `json:"word_total"`
	EnabledGroups        int   `json:"enabled_groups"`
	BuiltinEnabledGroups int   `json:"builtin_enabled_groups"`
	CustomEnabledGroups  int   `json:"custom_enabled_groups"`
	EffectiveGroups      int   `json:"effective_groups"`
	EffectiveWords       int   `json:"effective_words"`
}

// WatchOverview 一次取全 P07 清单状态卡数据。
type WatchOverview struct {
	Mode          string                   `json:"mode"`
	BuiltinGroups []WatchProductGroupJSON  `json:"builtin_groups"`
	CustomGroups  []WatchUserGroupJSON     `json:"custom_groups"`
	Categories    []WatchCategoryCountJSON `json:"categories"`
	Stats         WatchOverviewStatsJSON   `json:"stats"`
}

// WatchCustomGroupInput 创建/更新自定义组的入参。
type WatchCustomGroupInput struct {
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	PathLabel string   `json:"path_label"`
	Words     []string `json:"words"`
	Enabled   *bool    `json:"enabled,omitempty"`
}

// Overview 一次取全 P07 清单状态卡数据：生效模式、内置/自定义分组网格
// （含词条、命中计数、启用态）、分类芯片计数。
func (s *WatchService) Overview(ctx context.Context, userID string) (*WatchOverview, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, fmt.Errorf("关注清单 user_id 为空")
	}

	settings, err := r.UserWatch().GetSettings(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效模式失败: %w", err)
	}
	builtinRows, total, err := r.WatchProducts().ListGroups(ctx, repo.WatchGroupFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, fmt.Errorf("读取内置产品库失败: %w", err)
	}
	hitCounts, err := r.WatchProducts().GroupHitCounts(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取分组命中计数失败: %w", err)
	}
	userRows, err := r.UserWatch().ListGroups(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取用户关注清单失败: %w", err)
	}
	effective, err := r.UserWatch().EnabledWordIndex(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效词库失败: %w", err)
	}
	cats, err := r.WatchProducts().GroupCategories(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取分类计数失败: %w", err)
	}

	// 用户侧启停行 / 自定义行按 slug 索引。
	userBySlug := make(map[string]*repo.UserWatchGroupRow, len(userRows))
	for _, row := range userRows {
		userBySlug[row.Slug] = row
	}

	out := &WatchOverview{
		Mode:          settings.Mode,
		BuiltinGroups: make([]WatchProductGroupJSON, 0, len(builtinRows)),
		CustomGroups:  make([]WatchUserGroupJSON, 0, 4),
		Categories:    make([]WatchCategoryCountJSON, 0, len(cats)),
		Stats:         WatchOverviewStatsJSON{GroupTotal: total},
	}
	enabled, builtinEnabled, customEnabled := 0, 0, 0
	for _, e := range effective {
		if len(e.Words) > 0 {
			out.Stats.EffectiveGroups++
			out.Stats.EffectiveWords += len(e.Words)
		}
	}
	for _, g := range builtinRows {
		pg := WatchProductGroupJSON{
			Slug: g.Slug, Name: g.Name, Category: g.Category, PathLabel: g.PathLabel,
			Core: g.Core, HitCount: hitCounts[g.Slug],
			Words:   make([]WatchWordEntryJSON, 0, len(g.Words)),
			Enabled: true, // 没有启停行的内置组视为启用（migration_user_watch.sql 口径）
		}
		if row, ok := userBySlug[g.Slug]; ok && row.Builtin {
			pg.Enabled = row.Enabled
		}
		if pg.Enabled {
			enabled++
			builtinEnabled++
		}
		for _, w := range g.Words {
			pg.Words = append(pg.Words, WatchWordEntryJSON{Word: w.Word, WordType: w.WordType})
		}
		out.Stats.WordTotal += len(pg.Words)
		out.BuiltinGroups = append(out.BuiltinGroups, pg)
	}
	for _, row := range userRows {
		if row.Builtin {
			continue
		}
		ug := WatchUserGroupJSON{
			Slug: row.Slug, Builtin: row.Builtin, Name: row.Name,
			Category: row.Category, PathLabel: row.PathLabel, Core: row.Core,
			Words: row.Words, Enabled: row.Enabled,
		}
		if ug.Words == nil {
			ug.Words = []string{}
		}
		out.CustomGroups = append(out.CustomGroups, ug)
		if row.Enabled {
			enabled++
			customEnabled++
		}
	}
	for _, c := range cats {
		out.Categories = append(out.Categories, WatchCategoryCountJSON{Category: c.Category, Count: c.Count})
	}
	out.Stats.EnabledGroups = enabled
	out.Stats.BuiltinEnabledGroups, out.Stats.CustomEnabledGroups = builtinEnabled, customEnabled
	return out, nil
}

// GetSettings 返回生效模式（缺行=builtin）。
func (s *WatchService) GetSettings(ctx context.Context, userID string) (string, error) {
	r, err := s.store()
	if err != nil {
		return "", err
	}
	settings, err := r.UserWatch().GetSettings(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("读取生效模式失败: %w", err)
	}
	return settings.Mode, nil
}

// UpdateMode 更新生效模式：builtin/custom/both。
func (s *WatchService) UpdateMode(ctx context.Context, userID, mode string) error {
	if !watchModes[mode] {
		return fmt.Errorf("生效模式只允许 builtin/custom/both")
	}
	r, err := s.store()
	if err != nil {
		return err
	}
	if err := r.UserWatch().SaveSettings(ctx, userID, mode); err != nil {
		return fmt.Errorf("保存生效模式失败: %w", err)
	}
	return nil
}

// SetGroupEnabled 内置/自定义分组启停。没有启停行的内置组视为启用，
// 首次关闭时补一行启停行；目标分组不存在时返回 ErrNotFound（404）。
func (s *WatchService) SetGroupEnabled(ctx context.Context, userID, slug string, enabled bool) error {
	r, err := s.store()
	if err != nil {
		return err
	}
	if userID == "" || slug == "" {
		return fmt.Errorf("关注分组启停参数为空")
	}
	rows, err := r.UserWatch().ListGroups(ctx, userID)
	if err != nil {
		return fmt.Errorf("读取用户关注清单失败: %w", err)
	}
	var userRow *repo.UserWatchGroupRow
	for _, row := range rows {
		if row.Slug == slug {
			userRow = row
			break
		}
	}
	if userRow != nil {
		if err := r.UserWatch().SetGroupEnabled(ctx, userID, slug, enabled); err != nil {
			return fmt.Errorf("保存分组启停失败: %w", err)
		}
		return nil
	}
	// 没有行：允许对内置组补启停行；其余 slug（内置库不存在且非自定义）→ 404。
	if _, err := r.WatchProducts().GetGroup(ctx, slug); err != nil {
		return fmt.Errorf("关注分组不存在: %w", err)
	}
	if _, err := r.UserWatch().UpsertGroup(ctx, repo.UserWatchGroupUpsert{
		UserID: userID, Slug: slug, Enabled: enabled,
	}); err != nil {
		return fmt.Errorf("创建分组启停行失败: %w", err)
	}
	return nil
}

// CreateCustomGroup 新增自定义组，返回生成的 slug（usr- 前缀）。
func (s *WatchService) CreateCustomGroup(ctx context.Context, userID string, in WatchCustomGroupInput) (string, error) {
	r, err := s.store()
	if err != nil {
		return "", err
	}
	name, words, enabledFlag, err := normalizeWatchCustomInput(in)
	if err != nil {
		return "", err
	}
	slug, err := newWatchCustomSlug(r, ctx, userID)
	if err != nil {
		return "", err
	}
	if _, err := r.UserWatch().UpsertGroup(ctx, repo.UserWatchGroupUpsert{
		UserID: userID, Slug: slug, Name: name, Category: in.Category,
		PathLabel: in.PathLabel, Words: words, Enabled: enabledFlag,
	}); err != nil {
		return "", fmt.Errorf("创建自定义分组失败: %w", err)
	}
	return slug, nil
}

// UpdateCustomGroup 更新自定义组（仅限自己的 usr- 组）。
func (s *WatchService) UpdateCustomGroup(ctx context.Context, userID, slug string, in WatchCustomGroupInput) error {
	if !strings.HasPrefix(slug, watchCustomPrefix) {
		return fmt.Errorf("只允许更新自定义分组（usr- 前缀）")
	}
	r, err := s.store()
	if err != nil {
		return err
	}
	row, err := s.ownCustomGroup(ctx, r, userID, slug)
	if err != nil {
		return err
	}
	name, words, enabledFlag, err := normalizeWatchCustomInput(in)
	if err != nil {
		return err
	}
	if in.Enabled == nil {
		enabledFlag = row.Enabled // 未传 enabled 时保持现状
	}
	if _, err := r.UserWatch().UpsertGroup(ctx, repo.UserWatchGroupUpsert{
		UserID: userID, Slug: slug, Name: name,
		Category:  firstNonEmpty(in.Category, row.Category),
		PathLabel: firstNonEmpty(in.PathLabel, row.PathLabel),
		Words:     words, Enabled: enabledFlag,
	}); err != nil {
		return fmt.Errorf("更新自定义分组失败: %w", err)
	}
	return nil
}

// DeleteCustomGroup 删除自定义组（仅限自己的 usr- 组；内置启停行走 SetGroupEnabled）。
func (s *WatchService) DeleteCustomGroup(ctx context.Context, userID, slug string) error {
	if !strings.HasPrefix(slug, watchCustomPrefix) {
		return fmt.Errorf("只允许删除自定义分组（usr- 前缀）；内置分组请走启停")
	}
	r, err := s.store()
	if err != nil {
		return err
	}
	if _, err := s.ownCustomGroup(ctx, r, userID, slug); err != nil {
		return err
	}
	if err := r.UserWatch().DeleteGroup(ctx, userID, slug); err != nil {
		return fmt.Errorf("删除自定义分组失败: %w", err)
	}
	return nil
}

// CopyBuiltinAsCustom 「复制为自定义」：取内置组词条生成 usr-<slug> 自定义组。
// 已存在同名自定义组时整体覆盖（幂等）。
func (s *WatchService) CopyBuiltinAsCustom(ctx context.Context, userID, slug string) (string, error) {
	r, err := s.store()
	if err != nil {
		return "", err
	}
	g, err := r.WatchProducts().GetGroup(ctx, slug)
	if err != nil {
		return "", fmt.Errorf("内置分组不存在: %w", err)
	}
	words := make([]string, 0, len(g.Words))
	for _, w := range g.Words {
		words = append(words, w.Word)
	}
	customSlug := watchCustomPrefix + slug
	if _, err := r.UserWatch().UpsertGroup(ctx, repo.UserWatchGroupUpsert{
		UserID: userID, Slug: customSlug, Name: g.Name, Category: g.Category,
		PathLabel: g.PathLabel, Core: g.Core, Words: words, Enabled: true,
	}); err != nil {
		return "", fmt.Errorf("复制为自定义失败: %w", err)
	}
	return customSlug, nil
}

// ListProducts 内置产品库（分类/分组/词条，`?category=&q=&page=`）。
func (s *WatchService) ListProducts(ctx context.Context, f repo.WatchGroupFilter) ([]*repo.WatchGroupRow, int64, error) {
	r, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	groups, total, err := r.WatchProducts().ListGroups(ctx, f)
	if err != nil {
		return nil, 0, fmt.Errorf("读取内置产品库失败: %w", err)
	}
	return groups, total, nil
}

// --- 内部辅助 ---

// ownCustomGroup 校验 slug 是当前用户自己的自定义组，返回该行；否则 ErrNotFound。
func (s *WatchService) ownCustomGroup(ctx context.Context, r *repo.Repo, userID, slug string) (*repo.UserWatchGroupRow, error) {
	rows, err := r.UserWatch().ListGroups(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取用户关注清单失败: %w", err)
	}
	for _, row := range rows {
		if row.Slug == slug && !row.Builtin {
			return row, nil
		}
	}
	return nil, repo.ErrNotFound
}

// normalizeWatchCustomInput 校验自定义组入参：名称必填、词条过准入门槛并去重。
func normalizeWatchCustomInput(in WatchCustomGroupInput) (name string, words []string, enabled bool, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" {
		return "", nil, false, fmt.Errorf("自定义分组名称为空")
	}
	if len(name) > watchGroupNameMax {
		return "", nil, false, fmt.Errorf("自定义分组名称过长（上限 %d 字符）", watchGroupNameMax)
	}
	words = sanitizeWatchWords(in.Words)
	if len(words) == 0 {
		return "", nil, false, fmt.Errorf("自定义分组词条为空（词条需 ≥2 字符且非纯数字）")
	}
	enabled = true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	return name, words, enabled, nil
}

// sanitizeWatchWords 词条清洗：去空白、去重、丢不满足准入门槛的、截断到上限。
func sanitizeWatchWords(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, w := range in {
		w = strings.TrimSpace(w)
		if w == "" || !watchWordOK(w) || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
		if len(out) >= watchGroupWordsMax {
			break
		}
	}
	return out
}

// newWatchCustomSlug 生成不冲突的自定义组 slug（usr- + 8 位随机 hex）。
func newWatchCustomSlug(r *repo.Repo, ctx context.Context, userID string) (string, error) {
	for i := 0; i < 5; i++ {
		buf := make([]byte, 4)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("生成自定义分组标识失败: %w", err)
		}
		slug := watchCustomPrefix + hex.EncodeToString(buf)
		rows, err := r.UserWatch().ListGroups(ctx, userID)
		if err != nil {
			return "", fmt.Errorf("读取用户关注清单失败: %w", err)
		}
		conflict := false
		for _, row := range rows {
			if row.Slug == slug {
				conflict = true
				break
			}
		}
		if !conflict {
			return slug, nil
		}
	}
	return "", fmt.Errorf("生成自定义分组标识失败：请重试")
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
