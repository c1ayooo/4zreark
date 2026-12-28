package repo

// 站点笔记仓储：站点详情页的协作者笔记（项目共享数据，非用户私有）。
// 作者只留署名（user_id + 用户名快照），任何人可读；改/删的「本人或管理员」
// 判定在 service 层做（它拿得到当前角色），这里只按主键与存在性干活。
//
// 表由 docs/sql/migration_site_notes.sql 落库，并已登记进两处启动必需表清单
// （repo/repo.go requiredTables 与 docs/sql/apply_all.sh REQUIRED_TABLES，
// 两处同笔维护）。这里的运行期兜底（CREATE TABLE IF NOT EXISTS 幂等，
// 与 site_governance_repo 同一模式）保留给没跑新脚本的老库，随首次调用补齐。

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

var siteNotesSchemaOnce sync.Once

// ensureSiteNotesSchema 保证 site_notes 表与 sites.screenshot_sha256 列存在。
// 进程内只跑一次；失败时清掉 once 标记让下次调用重试。
func (r *Repo) ensureSiteNotesSchema(ctx context.Context) error {
	var err error
	siteNotesSchemaOnce.Do(func() {
		_, err = r.pool.Exec(ctx, `
create table if not exists site_notes (
    id          bigserial primary key,
    site_id     bigint      not null references sites(id) on delete cascade,
    user_id     char(24)    not null default '',
    author_name text        not null default '',
    content     text        not null,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create index if not exists idx_site_notes_site_time on site_notes (site_id, created_at);
alter table sites add column if not exists screenshot_sha256 text not null default '';`)
		if err != nil {
			siteNotesSchemaOnce = sync.Once{}
		}
	})
	return err
}

// SiteNote 一条站点笔记。author_name 是发表时的用户名快照——用户改名后
// 历史笔记仍显示当时的署名。
type SiteNote struct {
	ID         int64     `json:"id"`
	SiteID     int64     `json:"site_id"`
	UserID     string    `json:"user_id"`
	AuthorName string    `json:"author_name"`
	Content    string    `json:"content"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// SiteNoteRepo 站点笔记仓储。
type SiteNoteRepo interface {
	// ListBySite 站点全部笔记，按时间正序（早的在前，协作记录读起来顺）。
	ListBySite(ctx context.Context, siteID int64) ([]*SiteNote, int64, error)
	// GetByID 单条笔记（作者归属判定用）；不存在返回 ErrNotFound。
	GetByID(ctx context.Context, id int64) (*SiteNote, error)
	// Create 新增笔记；site 不存在时返回 ErrNotFound（INSERT 前置存在性检查）。
	Create(ctx context.Context, siteID int64, userID, authorName, content string) (*SiteNote, error)
	// Update 覆盖内容并刷新 updated_at；不存在返回 ErrNotFound。
	Update(ctx context.Context, id int64, content string) (*SiteNote, error)
	// Delete 删除笔记；不存在返回 ErrNotFound。
	Delete(ctx context.Context, id int64) error
}

type siteNoteRepo struct{ r *Repo }

// SiteNotes 返回站点笔记仓储。
func (r *Repo) SiteNotes() SiteNoteRepo { return &siteNoteRepo{r: r} }

// scanSiteNote 把一行转成 SiteNote。user_id 是 char(24)，历史空值（” 默认）
// 会被库端按定长补空格，读出来统一去尾。
func scanSiteNote(scan func(dest ...any) error) (*SiteNote, error) {
	var n SiteNote
	if err := scan(&n.ID, &n.SiteID, &n.UserID, &n.AuthorName, &n.Content, &n.CreatedAt, &n.UpdatedAt); err != nil {
		return nil, err
	}
	n.UserID = strings.TrimSpace(n.UserID)
	return &n, nil
}

func (r *siteNoteRepo) ListBySite(ctx context.Context, siteID int64) ([]*SiteNote, int64, error) {
	if err := r.r.ensureSiteNotesSchema(ctx); err != nil {
		return nil, 0, err
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from site_notes where site_id = $1`, siteID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.r.pool.Query(ctx, `
select id, site_id, user_id, author_name, content, created_at, updated_at
  from site_notes
 where site_id = $1
 order by created_at asc, id asc`, siteID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*SiteNote, 0, 16)
	for rows.Next() {
		n, err := scanSiteNote(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, n)
	}
	return out, total, rows.Err()
}

func (r *siteNoteRepo) GetByID(ctx context.Context, id int64) (*SiteNote, error) {
	if err := r.r.ensureSiteNotesSchema(ctx); err != nil {
		return nil, err
	}
	row := r.r.pool.QueryRow(ctx, `
select id, site_id, user_id, author_name, content, created_at, updated_at
  from site_notes where id = $1`, id)
	n, err := scanSiteNote(row.Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (r *siteNoteRepo) Create(ctx context.Context, siteID int64, userID, authorName, content string) (*SiteNote, error) {
	if err := r.r.ensureSiteNotesSchema(ctx); err != nil {
		return nil, err
	}
	// 站点不存在 → 0 行插入 → ErrNotFound，不给已删/不存在的站点挂笔记。
	row := r.r.pool.QueryRow(ctx, `
insert into site_notes (site_id, user_id, author_name, content)
select $1, $2, $3, $4
 where exists (select 1 from sites where id = $1)
returning id, site_id, user_id, author_name, content, created_at, updated_at`,
		siteID, userID, authorName, content)
	n, err := scanSiteNote(row.Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (r *siteNoteRepo) Update(ctx context.Context, id int64, content string) (*SiteNote, error) {
	if err := r.r.ensureSiteNotesSchema(ctx); err != nil {
		return nil, err
	}
	row := r.r.pool.QueryRow(ctx, `
update site_notes set content = $2, updated_at = now()
 where id = $1
returning id, site_id, user_id, author_name, content, created_at, updated_at`, id, content)
	n, err := scanSiteNote(row.Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (r *siteNoteRepo) Delete(ctx context.Context, id int64) error {
	if err := r.r.ensureSiteNotesSchema(ctx); err != nil {
		return err
	}
	tag, err := r.r.pool.Exec(ctx, `delete from site_notes where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
