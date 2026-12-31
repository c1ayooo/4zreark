package repo

// 站点页面监控快照仓储（页面监控「历史快照 + 正文回看 + Diff」的持久层）。
//
// 表由 docs/sql/migration_site_snapshots.sql 落库；老库没跑迁移时这里按
// site_notes 同款模式在首次调用时运行期幂等建表（ensureSiteSnapshotsSchema）。
// 站点所属项目 / 访问权限由 service 与 api 层校验，这里只按 (site_id, id) 干活。
//
// 去重：dedupe_key 由 SnapshotDedupeKey 计算（优先归一化正文 hash text_hash，
// 为空时退回原始 HTML hash content_hash，各带 t:/c: 前缀）；(site_id, dedupe_key)
// 唯一索引 + ON CONFLICT DO NOTHING 保证并发写入也只留一行。重复写入返回已有
// 行 id 与 inserted=false。
//
// 保留：TrimSnapshots 按每站上限（默认 50，NormalizeSnapshotKeep 归一）删除
// 最旧的多余行；列表按 created_at DESC, id DESC 倒序，所以「最旧」= 排序末尾。

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// DefaultSnapshotLimit / MaxSnapshotLimit 列表默认页大小与上限。
	DefaultSnapshotLimit = 20
	MaxSnapshotLimit     = 100
	// DefaultSnapshotKeep / MaxSnapshotKeep 每站快照保留条数的默认值与上限。
	DefaultSnapshotKeep = 50
	MaxSnapshotKeep     = 1000
)

// NormalizeSnapshotPage 归一列表分页：limit <= 0 用默认 20，超上限截到 100；
// offset < 0 归零。
func NormalizeSnapshotPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = DefaultSnapshotLimit
	}
	if limit > MaxSnapshotLimit {
		limit = MaxSnapshotLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// NormalizeSnapshotKeep 归一站快照保留条数：<= 0 用默认 50，超上限截到 1000。
func NormalizeSnapshotKeep(keep int) int {
	if keep <= 0 {
		return DefaultSnapshotKeep
	}
	if keep > MaxSnapshotKeep {
		return MaxSnapshotKeep
	}
	return keep
}

// SnapshotDedupeKey 快照去重键：优先按归一化正文 hash（text_hash）判重，
// text_hash 为空时退回原始 HTML hash（content_hash）；两者都空返回空串。
// 前缀避免两种 hash 空间混淆。
func SnapshotDedupeKey(textHash, contentHash string) string {
	if textHash != "" {
		return "t:" + textHash
	}
	if contentHash != "" {
		return "c:" + contentHash
	}
	return ""
}

var siteSnapshotsSchemaOnce sync.Once

// ensureSiteSnapshotsSchema 保证 site_snapshots 表与索引存在（与迁移文件同款
// DDL）。进程内只跑一次；失败时清掉 once 标记让下次调用重试。
func (r *Repo) ensureSiteSnapshotsSchema(ctx context.Context) error {
	if r == nil || r.pool == nil {
		return fmt.Errorf("数据层未初始化")
	}
	var err error
	siteSnapshotsSchemaOnce.Do(func() {
		_, err = r.pool.Exec(ctx, `
create table if not exists site_snapshots (
    id            bigserial primary key,
    site_id       bigint      not null references sites(id) on delete cascade,
    project_id    bigint      not null default 0,
    url           text        not null default '',
    content_hash  text        not null default '',
    text_hash     text        not null default '',
    dedupe_key    text        not null,
    http_status   int         not null default 0,
    title         text        not null default '',
    raw_html      text        not null default '',
    text_sample   text        not null default '',
    changed       boolean     not null default false,
    created_at    timestamptz not null default now()
);
create index if not exists idx_site_snapshots_site_time
    on site_snapshots (site_id, created_at desc, id desc);
create unique index if not exists ux_site_snapshots_site_key
    on site_snapshots (site_id, dedupe_key);`)
		if err != nil {
			siteSnapshotsSchemaOnce = sync.Once{}
		}
	})
	return err
}

// EnsureSiteSnapshotsSchema 运行期幂等建表（启动装配 / 懒建共用）；未跑迁移的
// 老库也能工作。
func (r *Repo) EnsureSiteSnapshotsSchema(ctx context.Context) error {
	return r.ensureSiteSnapshotsSchema(ctx)
}

// SitePageSnapshot 一条站点的页面快照（完整字段，含大字段 raw_html / text_sample）。
type SitePageSnapshot struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"site_id"`
	ProjectID   int64     `json:"project_id"`
	URL         string    `json:"url"`
	ContentHash string    `json:"content_hash"`
	TextHash    string    `json:"text_hash"`
	HTTPStatus  int       `json:"http_status"`
	Title       string    `json:"title"`
	RawHTML     string    `json:"raw_html"`
	TextSample  string    `json:"text_sample"`
	Changed     bool      `json:"changed"`
	CreatedAt   time.Time `json:"created_at"`
}

// SitePageSnapshotSummary 列表摘要（不含 raw_html / text_sample 两个大字段）。
type SitePageSnapshotSummary struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"site_id"`
	URL         string    `json:"url"`
	ContentHash string    `json:"content_hash"`
	TextHash    string    `json:"text_hash"`
	HTTPStatus  int       `json:"http_status"`
	Title       string    `json:"title"`
	Changed     bool      `json:"changed"`
	CreatedAt   time.Time `json:"created_at"`
}

// SitePageSnapshotRepo 站点页面快照仓储。
type SitePageSnapshotRepo interface {
	// InsertSnapshot 写入一条快照并按 (site_id, dedupe_key) 去重。
	// 返回行 id 与是否新插入；重复时 id 为已有行 id、inserted=false。
	InsertSnapshot(ctx context.Context, snap *SitePageSnapshot) (id int64, inserted bool, err error)
	// ListSnapshots 按抓取时间倒序返回站点快照摘要（不含 raw_html / text_sample）
	// 与总数；limit / offset 经 NormalizeSnapshotPage 归一。
	ListSnapshots(ctx context.Context, siteID int64, limit, offset int) ([]*SitePageSnapshotSummary, int64, error)
	// GetSnapshot 取站点下的一条完整快照；不存在（或不属于该站点）返回 ErrNotFound。
	GetSnapshot(ctx context.Context, siteID, snapshotID int64) (*SitePageSnapshot, error)
	// DeleteSnapshot 删除站点下的一条快照；不存在返回 ErrNotFound。
	DeleteSnapshot(ctx context.Context, siteID, snapshotID int64) error
	// TrimSnapshots 只保留每站最新 keep 条（keep 经 NormalizeSnapshotKeep 归一），
	// 删掉更旧的行，返回删除行数。
	TrimSnapshots(ctx context.Context, siteID int64, keep int) (int64, error)
}

type sitePageSnapshotRepo struct{ r *Repo }

// SitePageSnapshots 返回站点页面快照仓储。
func (r *Repo) SitePageSnapshots() SitePageSnapshotRepo { return &sitePageSnapshotRepo{r: r} }

func scanSitePageSnapshot(scan func(dest ...any) error) (*SitePageSnapshot, error) {
	var s SitePageSnapshot
	if err := scan(&s.ID, &s.SiteID, &s.ProjectID, &s.URL, &s.ContentHash, &s.TextHash,
		&s.HTTPStatus, &s.Title, &s.RawHTML, &s.TextSample, &s.Changed, &s.CreatedAt); err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *sitePageSnapshotRepo) InsertSnapshot(ctx context.Context, snap *SitePageSnapshot) (int64, bool, error) {
	if snap == nil {
		return 0, false, fmt.Errorf("快照为空")
	}
	if err := r.r.ensureSiteSnapshotsSchema(ctx); err != nil {
		return 0, false, err
	}
	dedupeKey := SnapshotDedupeKey(snap.TextHash, snap.ContentHash)
	createdAt := snap.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	var id int64
	var createdAtDB time.Time
	err := r.r.pool.QueryRow(ctx, `
insert into site_snapshots
    (site_id, project_id, url, content_hash, text_hash, dedupe_key,
     http_status, title, raw_html, text_sample, changed, created_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
on conflict (site_id, dedupe_key) do nothing
returning id, created_at`,
		snap.SiteID, snap.ProjectID, snap.URL, snap.ContentHash, snap.TextHash, dedupeKey,
		snap.HTTPStatus, snap.Title, snap.RawHTML, snap.TextSample, snap.Changed, createdAt).
		Scan(&id, &createdAtDB)
	if err == nil {
		snap.ID = id
		snap.CreatedAt = createdAtDB
		return id, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, err
	}
	// 已被同站点同内容版本占用：返回已有行 id（inserted=false）。
	err = r.r.pool.QueryRow(ctx, `
select id, created_at from site_snapshots
 where site_id = $1 and dedupe_key = $2`, snap.SiteID, dedupeKey).Scan(&id, &createdAtDB)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, ErrNotFound
	}
	if err != nil {
		return 0, false, err
	}
	snap.ID = id
	snap.CreatedAt = createdAtDB
	return id, false, nil
}

func (r *sitePageSnapshotRepo) ListSnapshots(ctx context.Context, siteID int64, limit, offset int) ([]*SitePageSnapshotSummary, int64, error) {
	if err := r.r.ensureSiteSnapshotsSchema(ctx); err != nil {
		return nil, 0, err
	}
	limit, offset = NormalizeSnapshotPage(limit, offset)
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from site_snapshots where site_id = $1`, siteID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.r.pool.Query(ctx, `
select id, site_id, url, content_hash, text_hash, http_status, title, changed, created_at
  from site_snapshots
 where site_id = $1
 order by created_at desc, id desc
 limit $2 offset $3`, siteID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*SitePageSnapshotSummary, 0, limit)
	for rows.Next() {
		var s SitePageSnapshotSummary
		if err := rows.Scan(&s.ID, &s.SiteID, &s.URL, &s.ContentHash, &s.TextHash,
			&s.HTTPStatus, &s.Title, &s.Changed, &s.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, &s)
	}
	return out, total, rows.Err()
}

func (r *sitePageSnapshotRepo) GetSnapshot(ctx context.Context, siteID, snapshotID int64) (*SitePageSnapshot, error) {
	if err := r.r.ensureSiteSnapshotsSchema(ctx); err != nil {
		return nil, err
	}
	row := r.r.pool.QueryRow(ctx, `
select id, site_id, project_id, url, content_hash, text_hash,
       http_status, title, raw_html, text_sample, changed, created_at
  from site_snapshots
 where site_id = $1 and id = $2`, siteID, snapshotID)
	s, err := scanSitePageSnapshot(row.Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return s, err
}

func (r *sitePageSnapshotRepo) DeleteSnapshot(ctx context.Context, siteID, snapshotID int64) error {
	if err := r.r.ensureSiteSnapshotsSchema(ctx); err != nil {
		return err
	}
	tag, err := r.r.pool.Exec(ctx,
		`delete from site_snapshots where site_id = $1 and id = $2`, siteID, snapshotID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *sitePageSnapshotRepo) TrimSnapshots(ctx context.Context, siteID int64, keep int) (int64, error) {
	if err := r.r.ensureSiteSnapshotsSchema(ctx); err != nil {
		return 0, err
	}
	keep = NormalizeSnapshotKeep(keep)
	tag, err := r.r.pool.Exec(ctx, `
with ranked as (
    select id, row_number() over (order by created_at desc, id desc) as rn
      from site_snapshots
     where site_id = $1
)
delete from site_snapshots s
 using ranked r
 where s.id = r.id
   and r.rn > $2`, siteID, keep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
