package repo

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// 命中记录（intel-module 契约 §B.8）：watch_hits。
//
// 词库级命中（match_type='word'）按用户私有；资产级命中（'asset'）user_id
// 为空＝系统级、全体可见。UNIQUE(user_id, intel_id, match_type, slug, site_id)
// NULLS NOT DISTINCT 保证重复重算只记一次，重复写入吸收为 created=false。
type WatchHitInsert struct {
	UserID    string // 可空→系统级资产命中
	IntelID   int64
	MatchType string // word / asset
	Slug      string
	Word      string
	SiteID    int64 // 0=无（词库级）
	ProjectID int64
	Evidence  string
}

// WatchHitFilter 是命中列表的查询条件。空值表示不筛。
type WatchHitFilter struct {
	MatchType string
	Slug      string
	Page      int
	PageSize  int
}

// WatchHitRow 是 watch_hits 一行（全列）。
type WatchHitRow struct {
	ID        int64
	UserID    string // 空=系统级（全体可见）
	IntelID   int64
	MatchType string
	Slug      string
	Word      string
	SiteID    int64 // 0=无
	ProjectID int64
	Evidence  string
	MatchedAt time.Time
}

// WatchHitRepo 是命中记录的仓储入口（契约 §B.8）。
type WatchHitRepo interface {
	// RecordHit ON CONFLICT DO NOTHING（UNIQUE 见契约 §A.10）；created=false
	// 表示重复命中被吸收。
	RecordHit(ctx context.Context, in WatchHitInsert) (bool, error)
	// ListByUser 用户的命中列表：个人命中 ＋ 系统级资产命中（全体可见）。
	ListByUser(ctx context.Context, userID string, f WatchHitFilter) ([]*WatchHitRow, int64, error)
	// ListByIntel 一条情报的全部命中（跨用户；投递消息正文汇总用，limit 限条数）。
	ListByIntel(ctx context.Context, intelID int64, limit int) ([]*WatchHitRow, error)
	// DeleteByUserAndType 重算前的清理：只删该用户自己的某 match_type 命中
	//（匹配是全量重算语义；系统级资产命中不属任何用户，不在此删）。
	DeleteByUserAndType(ctx context.Context, userID, matchType string) error
	// CountByIntelIDsForUser intel 列表行上「命中我方资产」芯片的数据源：只数
	// 该用户自己的命中与系统级资产命中（AGENTS §2-7：别人的关注词命中不能泄漏
	// 成我的 mine_hit=true）。
	CountByIntelIDsForUser(ctx context.Context, userID string, intelIDs []int64) (map[int64]int, error)
}

type watchHitRepo struct{ r *Repo }

func (r *Repo) WatchHits() WatchHitRepo { return &watchHitRepo{r: r} }

// watchHitMatchTypes 与 migration_watch_hits.sql 的 CHECK 同套白名单。
var watchHitMatchTypes = map[string]bool{"word": true, "asset": true}

// watchHitColumns 与 scanWatchHitRow 的扫描顺序必须一致。
const watchHitColumns = `SELECT id, coalesce(user_id, ''), intel_id, match_type,
	slug, word, coalesce(site_id, 0), coalesce(project_id, 0), evidence, matched_at`

func (r *watchHitRepo) RecordHit(ctx context.Context, in WatchHitInsert) (bool, error) {
	if in.IntelID <= 0 {
		return false, errors.New("命中 intel_id 为空")
	}
	if !watchHitMatchTypes[in.MatchType] {
		return false, errors.New("命中类型只允许 word/asset")
	}
	var userID any
	if in.UserID != "" {
		userID = in.UserID
	}
	tag, err := r.r.pool.Exec(ctx, `
		INSERT INTO watch_hits (user_id, intel_id, match_type, slug, word,
			site_id, project_id, evidence)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (user_id, intel_id, match_type, slug, site_id) DO NOTHING`,
		userID, in.IntelID, in.MatchType, in.Slug, in.Word,
		int64OrNull(in.SiteID), int64OrNull(in.ProjectID), in.Evidence)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *watchHitRepo) ListByIntel(ctx context.Context, intelID int64, limit int) ([]*WatchHitRow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := r.r.pool.Query(ctx,
		watchHitColumns+` FROM watch_hits WHERE intel_id = $1
		 ORDER BY matched_at DESC, id DESC LIMIT $2`, intelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*WatchHitRow{}
	for rows.Next() {
		h, err := scanWatchHitRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r *watchHitRepo) ListByUser(ctx context.Context, userID string, f WatchHitFilter) ([]*WatchHitRow, int64, error) {
	var cond strings.Builder
	var args []any
	// 个人命中私有、资产命中全体可见：列表合并两个口径。
	cond.WriteString(` WHERE (user_id = $1 OR user_id IS NULL)`)
	args = append(args, userID)
	if f.MatchType != "" {
		args = append(args, f.MatchType)
		cond.WriteString(` AND match_type = $` + strconv.Itoa(len(args)))
	}
	if f.Slug != "" {
		args = append(args, f.Slug)
		cond.WriteString(` AND slug = $` + strconv.Itoa(len(args)))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM watch_hits`+cond.String(), args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := clampPage(f.Page, f.PageSize)
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := r.r.pool.Query(ctx,
		watchHitColumns+` FROM watch_hits`+cond.String()+
			` ORDER BY matched_at DESC, id DESC LIMIT $`+strconv.Itoa(len(listArgs)-1)+
			` OFFSET $`+strconv.Itoa(len(listArgs)),
		listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*WatchHitRow, 0, pageSize)
	for rows.Next() {
		h, err := scanWatchHitRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, h)
	}
	return out, total, rows.Err()
}

func (r *watchHitRepo) DeleteByUserAndType(ctx context.Context, userID, matchType string) error {
	if !watchHitMatchTypes[matchType] {
		return errors.New("命中类型只允许 word/asset")
	}
	_, err := r.r.pool.Exec(ctx,
		`DELETE FROM watch_hits WHERE user_id = $1 AND match_type = $2`, userID, matchType)
	return err
}

func (r *watchHitRepo) CountByIntelIDsForUser(ctx context.Context, userID string, intelIDs []int64) (map[int64]int, error) {
	out := make(map[int64]int, len(intelIDs))
	if len(intelIDs) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT intel_id, count(*) FROM watch_hits
		 WHERE intel_id = ANY($1) AND (user_id = $2 OR user_id IS NULL)
		 GROUP BY intel_id`, intelIDs, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var intelID int64
		var n int
		if err := rows.Scan(&intelID, &n); err != nil {
			return nil, err
		}
		out[intelID] = n
	}
	return out, rows.Err()
}

func scanWatchHitRow(scan func(...any) error) (*WatchHitRow, error) {
	var h WatchHitRow
	err := scan(&h.ID, &h.UserID, &h.IntelID, &h.MatchType, &h.Slug, &h.Word,
		&h.SiteID, &h.ProjectID, &h.Evidence, &h.MatchedAt)
	if err != nil {
		return nil, err
	}
	h.MatchedAt = h.MatchedAt.UTC()
	return &h, nil
}
