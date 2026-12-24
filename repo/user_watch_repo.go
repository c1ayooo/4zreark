package repo

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 用户关注清单（intel-module 契约 §B.7）：user_watch_settings / user_watch_groups。
//
// 每条查询都带 user_id（契约 §0.2-3：跨用户读写一律 ErrNotFound）。
// 生效模式合并语义：
//
//	builtin = 内置启用组（没有启停行的内置组视为启用）
//	custom  = 仅自定义组
//	both    = 内置启用组 ∪ 自定义组；同一 slug 自定义行优先（同名覆盖规则）
type UserWatchSettings struct {
	UserID string
	Mode   string // builtin/custom/both
}

// UserWatchGroupRow 是用户关注清单里的一行：内置组=启停行（words 空），
// 自定义组=整行自带词条。
type UserWatchGroupRow struct {
	ID        int64
	Slug      string
	Builtin   bool
	Name      string
	Category  string
	PathLabel string
	Core      bool
	Words     []string
	Enabled   bool
}

// UserWatchGroupUpsert 是自定义组 / 内置启停行的写入载荷。
type UserWatchGroupUpsert struct {
	UserID    string
	Slug      string
	Name      string
	Category  string
	PathLabel string
	Core      bool
	Words     []string
	Enabled   bool
}

// WatchWordEntry 是匹配引擎消费的生效词条集合（契约 §B.7）。
type WatchWordEntry struct {
	Slug  string
	Name  string
	Words []string
	Core  bool
}

// UserWatchRepo 是用户关注清单的仓储入口（契约 §B.7）。
type UserWatchRepo interface {
	// GetSettings 缺行=builtin（不返回 ErrNotFound）。
	GetSettings(ctx context.Context, userID string) (*UserWatchSettings, error)
	SaveSettings(ctx context.Context, userID, mode string) error
	ListGroups(ctx context.Context, userID string) ([]*UserWatchGroupRow, error)
	UpsertGroup(ctx context.Context, in UserWatchGroupUpsert) (int64, error)
	DeleteGroup(ctx context.Context, userID, slug string) error
	SetGroupEnabled(ctx context.Context, userID, slug string, enabled bool) error
	// EnabledWordIndex 匹配引擎入口：按生效模式合并出 (slug, words, core) 列表。
	EnabledWordIndex(ctx context.Context, userID string) ([]WatchWordEntry, error)
}

type userWatchRepo struct{ r *Repo }

func (r *Repo) UserWatch() UserWatchRepo { return &userWatchRepo{r: r} }

// userWatchModes 与 migration_user_watch.sql 的 CHECK 同套白名单。
var userWatchModes = map[string]bool{"builtin": true, "custom": true, "both": true}

func (r *userWatchRepo) GetSettings(ctx context.Context, userID string) (*UserWatchSettings, error) {
	var s UserWatchSettings
	err := r.r.pool.QueryRow(ctx,
		`SELECT user_id, mode FROM user_watch_settings WHERE user_id = $1`, userID).
		Scan(&s.UserID, &s.Mode)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// 缺行=builtin：首次访问不落行，保持表干净。
			return &UserWatchSettings{UserID: userID, Mode: "builtin"}, nil
		}
		return nil, err
	}
	return &s, nil
}

func (r *userWatchRepo) SaveSettings(ctx context.Context, userID, mode string) error {
	if userID == "" {
		return errors.New("关注设置 user_id 为空")
	}
	if !userWatchModes[mode] {
		return errors.New("生效模式只允许 builtin/custom/both")
	}
	_, err := r.r.pool.Exec(ctx, `
		INSERT INTO user_watch_settings (user_id, mode)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()`,
		userID, mode)
	return err
}

func (r *userWatchRepo) ListGroups(ctx context.Context, userID string) ([]*UserWatchGroupRow, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT id, slug, builtin, name, category, path_label, core, words, enabled
		  FROM user_watch_groups
		 WHERE user_id = $1
		 ORDER BY builtin DESC, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*UserWatchGroupRow, 0, 16)
	for rows.Next() {
		g, err := scanUserWatchGroupRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (r *userWatchRepo) UpsertGroup(ctx context.Context, in UserWatchGroupUpsert) (int64, error) {
	if in.UserID == "" {
		return 0, errors.New("关注分组 user_id 为空")
	}
	if in.Slug == "" {
		return 0, errors.New("关注分组 slug 为空")
	}
	var id int64
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO user_watch_groups (user_id, slug, builtin, name, category,
			path_label, core, words, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)
		ON CONFLICT (user_id, slug) DO UPDATE SET
			builtin    = EXCLUDED.builtin,
			name       = EXCLUDED.name,
			category   = EXCLUDED.category,
			path_label = EXCLUDED.path_label,
			core       = EXCLUDED.core,
			words      = EXCLUDED.words,
			enabled    = EXCLUDED.enabled,
			updated_at = now()
		RETURNING id`,
		in.UserID, in.Slug, in.SlugBuiltin(), in.Name, in.Category,
		in.PathLabel, in.Core, jsonStringArray(in.Words), in.Enabled).Scan(&id)
	return id, err
}

func (r *userWatchRepo) DeleteGroup(ctx context.Context, userID, slug string) error {
	tag, err := r.r.pool.Exec(ctx,
		`DELETE FROM user_watch_groups WHERE user_id = $1 AND slug = $2`, userID, slug)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *userWatchRepo) SetGroupEnabled(ctx context.Context, userID, slug string, enabled bool) error {
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE user_watch_groups SET enabled = $3, updated_at = now()
		 WHERE user_id = $1 AND slug = $2`, userID, slug, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// EnabledWordIndex 按生效模式合并（契约 §B.7）。内置词条从 watch_product_words
// 读，自定义词条读行内 jsonb；合并语义在 mergeWatchWordIndex（纯函数，可离线测）。
func (r *userWatchRepo) EnabledWordIndex(ctx context.Context, userID string) ([]WatchWordEntry, error) {
	settings, err := r.GetSettings(ctx, userID)
	if err != nil {
		return nil, err
	}
	mode := settings.Mode
	if !userWatchModes[mode] {
		mode = "builtin"
	}

	customRows, err := r.ListGroups(ctx, userID)
	if err != nil {
		return nil, err
	}
	custom := make([]WatchWordEntry, 0, len(customRows))
	for _, row := range customRows {
		if row.Builtin || !row.Enabled {
			continue
		}
		words := row.Words
		if words == nil {
			words = []string{}
		}
		custom = append(custom, WatchWordEntry{Slug: row.Slug, Name: row.Name, Words: words, Core: row.Core})
	}

	builtin := make([]WatchWordEntry, 0, 16)
	if mode != "custom" {
		rows, err := r.r.pool.Query(ctx, `
			SELECT g.slug, g.name, g.core
			  FROM watch_product_groups g
			  LEFT JOIN user_watch_groups u
			         ON u.slug = g.slug AND u.user_id = $1 AND u.builtin
			 WHERE coalesce(u.enabled, true)
			 ORDER BY g.sort, g.id`, userID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var e WatchWordEntry
			if err := rows.Scan(&e.Slug, &e.Name, &e.Core); err != nil {
				return nil, err
			}
			e.Words = []string{}
			builtin = append(builtin, e)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if err := r.loadBuiltinWords(ctx, builtin); err != nil {
			return nil, err
		}
	}
	return mergeWatchWordIndex(mode, builtin, custom), nil
}

// loadBuiltinWords 一批补齐内置分组的词条（只要词，不要词型——匹配引擎用）。
func (r *userWatchRepo) loadBuiltinWords(ctx context.Context, entries []WatchWordEntry) error {
	if len(entries) == 0 {
		return nil
	}
	slugs := make([]string, 0, len(entries))
	bySlug := make(map[string]*WatchWordEntry, len(entries))
	for i := range entries {
		slugs = append(slugs, entries[i].Slug)
		bySlug[entries[i].Slug] = &entries[i]
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT g.slug, w.word
		  FROM watch_product_words w
		  JOIN watch_product_groups g ON g.id = w.group_id
		 WHERE g.slug = ANY($1)
		 ORDER BY w.word`, slugs)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var slug, word string
		if err := rows.Scan(&slug, &word); err != nil {
			return err
		}
		if e := bySlug[slug]; e != nil {
			e.Words = append(e.Words, word)
		}
	}
	return rows.Err()
}

// mergeWatchWordIndex 生效模式的合并语义（可离线测的纯函数）：
// builtin 只取内置；custom 只取自定义；both 取并集且同 slug 自定义行优先。
func mergeWatchWordIndex(mode string, builtin, custom []WatchWordEntry) []WatchWordEntry {
	switch mode {
	case "custom":
		return custom
	case "both":
		out := make([]WatchWordEntry, 0, len(builtin)+len(custom))
		customBySlug := make(map[string]WatchWordEntry, len(custom))
		for _, c := range custom {
			customBySlug[c.Slug] = c
		}
		for _, b := range builtin {
			if c, ok := customBySlug[b.Slug]; ok {
				// 同名覆盖规则：同一 slug 存在自定义行时以自定义行优先。
				out = append(out, c)
				delete(customBySlug, b.Slug)
				continue
			}
			out = append(out, b)
		}
		for _, c := range customBySlug {
			out = append(out, c)
		}
		return out
	default:
		return builtin
	}
}

func scanUserWatchGroupRow(scan func(...any) error) (*UserWatchGroupRow, error) {
	var g UserWatchGroupRow
	var wordsB []byte
	err := scan(&g.ID, &g.Slug, &g.Builtin, &g.Name, &g.Category, &g.PathLabel,
		&g.Core, &wordsB, &g.Enabled)
	if err != nil {
		return nil, err
	}
	g.Words = stringArrayFromJSON(wordsB)
	return &g, nil
}

// SlugBuiltin 判断 slug 是否内置组前缀：自定义组约定以 `usr-` 开头
// （migration_user_watch.sql 注释口径）。
func (in UserWatchGroupUpsert) SlugBuiltin() bool {
	return !strings.HasPrefix(in.Slug, "usr-")
}
