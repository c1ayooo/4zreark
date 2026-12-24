package repo

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 内置产品库（intel-module 契约 §B.6）：watch_product_groups / watch_product_words，
// 全部只读——内置库由迁移种子维护，用户侧启停与自定义在 UserWatchRepo。
type WatchWord struct {
	Word     string
	WordType string // zh/en/pinyin/alias
}

// WatchGroupFilter 是内置分组列表的查询条件。空值表示不筛。
type WatchGroupFilter struct {
	Category string
	Keyword  string
	Page     int
	PageSize int
}

// WatchGroupRow 是一个内置产品分组（含词条）。HitCount 不由本 repo 填充：
// 命中数依赖用户视角（系统级 + 传参用户），经 GroupHitCounts 由 service 合并。
type WatchGroupRow struct {
	ID        int64
	Slug      string
	Name      string
	Category  string
	PathLabel string
	Core      bool
	Sort      int
	Words     []WatchWord
	HitCount  int
}

// WatchCategoryCount 是 P07 分类芯片的计数。
type WatchCategoryCount struct {
	Category string
	Count    int64
}

// WatchRepo 是内置产品库的只读仓储入口（契约 §B.6）。
type WatchRepo interface {
	ListGroups(ctx context.Context, f WatchGroupFilter) ([]*WatchGroupRow, int64, error)
	// GetGroup 取单个内置分组（含词条）。
	GetGroup(ctx context.Context, slug string) (*WatchGroupRow, error)
	// ListWords 取分组词条（「复制为自定义」用）。
	ListWords(ctx context.Context, groupID int64) ([]WatchWord, error)
	// GroupCategories 分类芯片计数。
	GroupCategories(ctx context.Context) ([]WatchCategoryCount, error)
	// GroupHitCounts 分组命中计数：该分组词条在 watch_hits（系统级+传参用户级）
	// 命中的去重情报数，键为分组 slug。
	GroupHitCounts(ctx context.Context, userID string) (map[string]int, error)
}

type watchRepo struct{ r *Repo }

func (r *Repo) WatchProducts() WatchRepo { return &watchRepo{r: r} }

// watchGroupColumns 与 scanWatchGroupRow 的扫描顺序必须一致。
const watchGroupColumns = `SELECT id, slug, name, category, path_label, core, sort`

func (r *watchRepo) ListGroups(ctx context.Context, f WatchGroupFilter) ([]*WatchGroupRow, int64, error) {
	var cond strings.Builder
	var args []any
	if f.Category != "" {
		args = append(args, f.Category)
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`category = $` + strconv.Itoa(len(args)))
	}
	if f.Keyword != "" {
		args = append(args, "%"+f.Keyword+"%")
		n := strconv.Itoa(len(args))
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`(name ILIKE $` + n + ` OR slug ILIKE $` + n + `)`)
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM watch_product_groups`+cond.String(), args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := clampPage(f.Page, f.PageSize)
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := r.r.pool.Query(ctx,
		watchGroupColumns+` FROM watch_product_groups`+cond.String()+
			` ORDER BY sort, id LIMIT $`+strconv.Itoa(len(listArgs)-1)+
			` OFFSET $`+strconv.Itoa(len(listArgs)),
		listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	groups := make([]*WatchGroupRow, 0, pageSize)
	for rows.Next() {
		g, err := scanWatchGroupRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := r.loadWords(ctx, groups); err != nil {
		return nil, 0, err
	}
	return groups, total, nil
}

func (r *watchRepo) GetGroup(ctx context.Context, slug string) (*WatchGroupRow, error) {
	row := r.r.pool.QueryRow(ctx, watchGroupColumns+` FROM watch_product_groups WHERE slug=$1`, slug)
	g, err := scanWatchGroupRow(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := r.loadWords(ctx, []*WatchGroupRow{g}); err != nil {
		return nil, err
	}
	return g, nil
}

func (r *watchRepo) ListWords(ctx context.Context, groupID int64) ([]WatchWord, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT word, word_type FROM watch_product_words
		 WHERE group_id = $1 ORDER BY word`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WatchWord, 0, 16)
	for rows.Next() {
		var w WatchWord
		if err := rows.Scan(&w.Word, &w.WordType); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (r *watchRepo) GroupCategories(ctx context.Context) ([]WatchCategoryCount, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT category, count(*) FROM watch_product_groups
		 GROUP BY category ORDER BY count(*) DESC, category`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WatchCategoryCount, 0, 8)
	for rows.Next() {
		var c WatchCategoryCount
		if err := rows.Scan(&c.Category, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *watchRepo) GroupHitCounts(ctx context.Context, userID string) (map[string]int, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT h.slug, count(DISTINCT h.intel_id)
		  FROM watch_hits h
		 WHERE (h.user_id = $1 OR h.user_id IS NULL) AND h.slug <> ''
		 GROUP BY h.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int, 16)
	for rows.Next() {
		var slug string
		var n int
		if err := rows.Scan(&slug, &n); err != nil {
			return nil, err
		}
		out[slug] = n
	}
	return out, rows.Err()
}

// loadWords 一批补齐分组的词条，避免每分组一条查询。
func (r *watchRepo) loadWords(ctx context.Context, groups []*WatchGroupRow) error {
	if len(groups) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(groups))
	byID := make(map[int64]*WatchGroupRow, len(groups))
	for _, g := range groups {
		g.Words = []WatchWord{}
		ids = append(ids, g.ID)
		byID[g.ID] = g
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT group_id, word, word_type FROM watch_product_words
		 WHERE group_id = ANY($1) ORDER BY word`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var groupID int64
		var w WatchWord
		if err := rows.Scan(&groupID, &w.Word, &w.WordType); err != nil {
			return err
		}
		if g := byID[groupID]; g != nil {
			g.Words = append(g.Words, w)
		}
	}
	return rows.Err()
}

func scanWatchGroupRow(scan func(...any) error) (*WatchGroupRow, error) {
	var g WatchGroupRow
	err := scan(&g.ID, &g.Slug, &g.Name, &g.Category, &g.PathLabel, &g.Core, &g.Sort)
	if err != nil {
		return nil, err
	}
	return &g, nil
}
