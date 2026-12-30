package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/jackc/pgx/v5"
)

// PluginFilter 是插件列表的查询条件。
type PluginFilter struct {
	Type     string
	Language string
	Enabled  *bool
	Keyword  string
	Page     int
	PageSize int
}

// PluginRepo 是插件仓储入口。
type PluginRepo interface {
	Create(ctx context.Context, p *models.Plugin) error
	GetByID(ctx context.Context, id string) (*models.Plugin, error)
	GetByName(ctx context.Context, name string) (*models.Plugin, error)
	List(ctx context.Context, f PluginFilter) ([]*models.Plugin, int64, error)
	UpdateFields(ctx context.Context, id string, fields map[string]any) error
	Delete(ctx context.Context, id string) error
}

// DictRepo 是字典仓储入口。
type DictRepo interface {
	Create(ctx context.Context, d *models.Dictionary) error
	GetByID(ctx context.Context, id string) (*models.Dictionary, error)
	// GetByName 按名称取字典（内置词表同步副本查重用；不存在返回 ErrNotFound）。
	GetByName(ctx context.Context, name string) (*models.Dictionary, error)
	// CountLearned 学得词表计数（模板工坊「模板仓」页签的落地计数：
	// dirscan-learned-* / subdomain-learned-* 内置字典数）。
	CountLearned(ctx context.Context) (int64, error)
	List(ctx context.Context, dictType string, page, pageSize int) ([]*models.Dictionary, int64, error)
	Delete(ctx context.Context, id string) error

	// G4：词表条目 + 引用保护
	CreateWithEntries(ctx context.Context, d *models.Dictionary, segmentSize int, values []string) (int64, error)
	// UpsertBuiltin 内置词表同步：按 (type,name) 建行或更新元数据，
	// contentMarker（内容 sha 指纹）与行数都没变时跳过词表重写。
	UpsertBuiltin(ctx context.Context, d *models.Dictionary, contentMarker string, segmentSize int, values []string) (inserted int64, rewrote bool, err error)
	ListEntries(ctx context.Context, dictID string, segment, page, pageSize int) ([]string, int64, error)
	// ListEntriesForExpand 供种子展开一次取前 limit 条，不分页。
	ListEntriesForExpand(ctx context.Context, dictID string, limit int) ([]string, error)
	CountSeedRefs(ctx context.Context, id, name string) (int64, error)
}

type pluginRepo struct{ r *Repo }

type dictRepo struct{ r *Repo }

const pluginColumns = `id, name, description, author, version, type, language, entry_file,
	config, dependencies, enabled, installed, source, downloads, rating, tags,
	created_at, updated_at`

var pluginUpdatable = map[string]string{
	"name":         "name",
	"description":  "description",
	"author":       "author",
	"version":      "version",
	"type":         "type",
	"language":     "language",
	"entry_file":   "entry_file",
	"config":       "config",
	"dependencies": "dependencies",
	"enabled":      "enabled",
	"installed":    "installed",
	"source":       "source",
	"downloads":    "downloads",
	"rating":       "rating",
	"tags":         "tags",
}

var pluginColumnConv = map[string]func(any) (any, error){
	"config":       pluginConfigValue,
	"dependencies": textArrayValue,
	"tags":         textArrayValue,
	"enabled":      boolValue,
	"installed":    boolValue,
}

// pluginConfigValue 把插件的 config 落成 jsonb。
func pluginConfigValue(v any) (any, error) {
	switch x := v.(type) {
	case nil:
		return []byte("{}"), nil
	case map[string]interface{}:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		return b, nil
	default:
		return jsonb(v)
	}
}

func scanPlugin(row pgx.Row) (*models.Plugin, error) {
	var (
		p         models.Plugin
		hexID     string
		nodeType  string
		configB   []byte
		createdAt time.Time
		updatedAt time.Time
	)
	err := row.Scan(&hexID, &p.Name, &p.Description, &p.Author, &p.Version, &nodeType, &p.Language,
		&p.EntryFile, &configB, &p.Dependencies, &p.Enabled, &p.Installed, &p.Source,
		&p.Downloads, &p.Rating, &p.Tags, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if p.ID, err = objectIDFromHex(hexID); err != nil {
		return nil, err
	}
	p.Type = nodeType
	if len(configB) > 0 {
		_ = json.Unmarshal(configB, &p.Config)
	}
	p.CreatedAt = timeFromPG(&createdAt)
	p.UpdatedAt = timeFromPG(&updatedAt)
	return &p, nil
}

func (r *pluginRepo) Create(ctx context.Context, p *models.Plugin) error {
	if p.ID.IsZero() {
		p.ID = oid.NewObjectID()
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	cfg, err := pluginConfigValue(p.Config)
	if err != nil {
		return err
	}

	_, err = r.r.pool.Exec(ctx,
		`insert into plugins (`+pluginColumns+`)
		 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		p.ID.Hex(), p.Name, p.Description, p.Author, p.Version, p.Type, p.Language,
		p.EntryFile, cfg, textArray(p.Dependencies), p.Enabled, p.Installed, p.Source,
		p.Downloads, p.Rating, textArray(p.Tags), p.CreatedAt.UTC(), p.UpdatedAt.UTC())
	if isUniqueViolation(err) {
		return ErrDuplicate
	}
	return err
}

func (r *pluginRepo) GetByID(ctx context.Context, id string) (*models.Plugin, error) {
	if _, err := idFromString(id); err != nil {
		return nil, ErrNotFound
	}
	return scanPlugin(r.r.pool.QueryRow(ctx, `select `+pluginColumns+` from plugins where id = $1`, id))
}

func (r *pluginRepo) GetByName(ctx context.Context, name string) (*models.Plugin, error) {
	return scanPlugin(r.r.pool.QueryRow(ctx, `select `+pluginColumns+` from plugins where name = $1`, name))
}

func (r *pluginRepo) List(ctx context.Context, f PluginFilter) ([]*models.Plugin, int64, error) {
	page, pageSize := vulnPage(f.Page, f.PageSize)
	keyword := strings.TrimSpace(f.Keyword)
	args := []any{f.Type, f.Language, f.Enabled, keyword, likePattern(keyword)}

	const where = `where ($1 = '' or type = $1)
	                 and ($2 = '' or language = $2)
	                 and ($3::bool is null or enabled = $3)
	                 and ($4 = '' or name ilike $5 or description ilike $5)`

	var total int64
	if err := r.r.pool.QueryRow(ctx, `select count(*) from plugins `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.r.pool.Query(ctx,
		`select `+pluginColumns+` from plugins `+where+` order by name limit $6 offset $7`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []*models.Plugin
	for rows.Next() {
		p, err := scanPlugin(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

func (r *pluginRepo) UpdateFields(ctx context.Context, id string, fields map[string]any) error {
	if _, err := idFromString(id); err != nil {
		return ErrNotFound
	}
	if len(fields) == 0 {
		return nil
	}

	sets := make([]string, 0, len(fields)+1)
	args := make([]any, 0, len(fields)+2)
	i := 1
	for k, v := range fields {
		col, ok := pluginUpdatable[k]
		if !ok {
			continue
		}
		val := v
		if c, ok := pluginColumnConv[col]; ok {
			var err error
			if val, err = c(v); err != nil {
				return fmt.Errorf("字段 %s 取值非法: %w", k, err)
			}
		}
		sets = append(sets, fmt.Sprintf("%s = $%d", col, i))
		args = append(args, val)
		i++
	}
	if len(sets) == 0 {
		return nil
	}
	sets = append(sets, "updated_at = now()")
	args = append(args, id)

	tag, err := r.r.pool.Exec(ctx,
		"update plugins set "+strings.Join(sets, ", ")+fmt.Sprintf(" where id = $%d", i), args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *pluginRepo) Delete(ctx context.Context, id string) error {
	if _, err := idFromString(id); err != nil {
		return ErrNotFound
	}
	tag, err := r.r.pool.Exec(ctx, `delete from plugins where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- 字典

const dictColumns = `id, name, type, description, file_path, line_count, is_builtin,
	created_by, created_at, updated_at`

func scanDict(row pgx.Row) (*models.Dictionary, error) {
	var (
		d         models.Dictionary
		hexID     string
		createdBy *string
		createdAt time.Time
		updatedAt time.Time
	)
	err := row.Scan(&hexID, &d.Name, &d.Type, &d.Description, &d.FilePath, &d.LineCount,
		&d.IsBuiltin, &createdBy, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if d.ID, err = objectIDFromHex(hexID); err != nil {
		return nil, err
	}
	if createdBy != nil {
		if d.CreatedBy, err = objectIDFromHex(*createdBy); err != nil {
			return nil, err
		}
	}
	d.CreatedAt = timeFromPG(&createdAt)
	d.UpdatedAt = timeFromPG(&updatedAt)
	return &d, nil
}

func (r *dictRepo) Create(ctx context.Context, d *models.Dictionary) error {
	if d.ID.IsZero() {
		d.ID = oid.NewObjectID()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	}

	_, err := r.r.pool.Exec(ctx,
		`insert into dictionaries (`+dictColumns+`) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		d.ID.Hex(), d.Name, d.Type, d.Description, d.FilePath, d.LineCount, d.IsBuiltin,
		objectIDOrNil(d.CreatedBy), d.CreatedAt.UTC(), d.UpdatedAt.UTC())
	if isUniqueViolation(err) {
		return ErrDuplicate
	}
	return err
}

func (r *dictRepo) GetByID(ctx context.Context, id string) (*models.Dictionary, error) {
	if _, err := idFromString(id); err != nil {
		return nil, ErrNotFound
	}
	return scanDict(r.r.pool.QueryRow(ctx, `select `+dictColumns+` from dictionaries where id = $1`, id))
}

func (r *dictRepo) CountLearned(ctx context.Context) (int64, error) {
	var n int64
	err := r.r.pool.QueryRow(ctx,
		`select count(*) from dictionaries where name like '%-learned-%'`).Scan(&n)
	return n, err
}

func (r *dictRepo) GetByName(ctx context.Context, name string) (*models.Dictionary, error) {
	return scanDict(r.r.pool.QueryRow(ctx, `select `+dictColumns+` from dictionaries where name = $1 order by id limit 1`, name))
}

func (r *dictRepo) List(ctx context.Context, dictType string, page, pageSize int) ([]*models.Dictionary, int64, error) {
	page, pageSize = vulnPage(page, pageSize)

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from dictionaries where ($1 = '' or type = $1)`, dictType).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.r.pool.Query(ctx,
		`select `+dictColumns+` from dictionaries
		  where ($1 = '' or type = $1)
		  order by name limit $2 offset $3`, dictType, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []*models.Dictionary
	for rows.Next() {
		d, err := scanDict(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

func (r *dictRepo) Delete(ctx context.Context, id string) error {
	if _, err := idFromString(id); err != nil {
		return ErrNotFound
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// dict_entries 没有外键，删字典时一并清条目
	if _, err := tx.Exec(ctx, `delete from dict_entries where dict_id = $1`, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `delete from dictionaries where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

// CreateWithEntries 在一个事务里创建字典并物化词表条目。
// values 按 segmentSize 分段，segment 从 1 开始。
func (r *dictRepo) CreateWithEntries(ctx context.Context, d *models.Dictionary, segmentSize int, values []string) (int64, error) {
	if segmentSize <= 0 {
		segmentSize = 50000
	}
	if d.ID.IsZero() {
		d.ID = oid.NewObjectID()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	}

	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		`insert into dictionaries (`+dictColumns+`) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		d.ID.Hex(), d.Name, d.Type, d.Description, d.FilePath, d.LineCount, d.IsBuiltin,
		objectIDOrNil(d.CreatedBy), d.CreatedAt.UTC(), d.UpdatedAt.UTC()); err != nil {
		if isUniqueViolation(err) {
			return 0, ErrDuplicate
		}
		return 0, err
	}

	var inserted int64
	for seg := 0; seg*segmentSize < len(values); seg++ {
		end := (seg + 1) * segmentSize
		if end > len(values) {
			end = len(values)
		}
		tag, err := tx.Exec(ctx, `
insert into dict_entries (dict_id, segment, value)
select $1, $2, v from unnest($3::text[]) as v
on conflict do nothing`, d.ID.Hex(), seg+1, values[seg*segmentSize:end])
		if err != nil {
			return 0, err
		}
		inserted += tag.RowsAffected()
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return inserted, nil
}

// UpsertBuiltin 内置词表同步。与 CreateWithEntries 的差异：
//   - 目标行按 (type,name) 定位，存在则更新元数据而不是报重复；
//   - file_path 存内容指纹（builtin:<file>@<sha12>），指纹与行数都没变时
//     跳过条目重写——每日同步循环对两万行词表做全量替换太浪费。
//
// 条目重写用「先删后插」，dict id 不变，按 id/name 引用它的种子不受影响。
func (r *dictRepo) UpsertBuiltin(ctx context.Context, d *models.Dictionary, contentMarker string, segmentSize int, values []string) (int64, bool, error) {
	if segmentSize <= 0 {
		segmentSize = 50000
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback(ctx)

	var id string
	var oldMarker string
	var oldCount int
	err = tx.QueryRow(ctx,
		`select id, coalesce(file_path, ''), line_count from dictionaries
		  where type = $1 and name = $2 for update`,
		d.Type, d.Name).Scan(&id, &oldMarker, &oldCount)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if d.ID.IsZero() {
			d.ID = oid.NewObjectID()
		}
		now := time.Now()
		d.CreatedAt, d.UpdatedAt = now, now
		id = d.ID.Hex()
		if _, err := tx.Exec(ctx,
			`insert into dictionaries (`+dictColumns+`) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			id, d.Name, d.Type, d.Description, contentMarker, len(values), true,
			objectIDOrNil(d.CreatedBy), now.UTC(), now.UTC()); err != nil {
			if isUniqueViolation(err) {
				return 0, false, ErrDuplicate
			}
			return 0, false, err
		}
		oldMarker, oldCount = "", -1
	case err != nil:
		return 0, false, err
	default:
		if parsed, perr := oid.ObjectIDFromHex(id); perr == nil {
			d.ID = parsed
		}
	}

	if oldMarker == contentMarker && oldCount == len(values) {
		return 0, false, tx.Commit(ctx)
	}

	if _, err := tx.Exec(ctx,
		`update dictionaries set file_path = $2, line_count = $3, is_builtin = true, updated_at = now()
		  where id = $1`, id, contentMarker, len(values)); err != nil {
		return 0, false, err
	}
	if _, err := tx.Exec(ctx, `delete from dict_entries where dict_id = $1`, id); err != nil {
		return 0, false, err
	}
	var inserted int64
	for seg := 0; seg*segmentSize < len(values); seg++ {
		end := (seg + 1) * segmentSize
		if end > len(values) {
			end = len(values)
		}
		tag, err := tx.Exec(ctx, `
insert into dict_entries (dict_id, segment, value)
select $1, $2, v from unnest($3::text[]) as v
on conflict do nothing`, id, seg+1, values[seg*segmentSize:end])
		if err != nil {
			return 0, false, err
		}
		inserted += tag.RowsAffected()
	}
	return inserted, true, tx.Commit(ctx)
}

func (r *dictRepo) ListEntries(ctx context.Context, dictID string, segment, page, pageSize int) ([]string, int64, error) {
	page, pageSize = vulnPage(page, pageSize)
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from dict_entries where dict_id = $1 and ($2 = 0 or segment = $2)`,
		dictID, segment).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.r.pool.Query(ctx, `
select value from dict_entries
 where dict_id = $1 and ($2 = 0 or segment = $2)
 order by segment, value limit $3 offset $4`,
		dictID, segment, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]string, 0, pageSize)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

func (r *dictRepo) ListEntriesForExpand(ctx context.Context, dictID string, limit int) ([]string, error) {
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	rows, err := r.r.pool.Query(ctx, `
select value from dict_entries
 where dict_id = $1
 order by segment, value
 limit $2`, dictID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]string, 0, limit)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CountSeedRefs 统计引用该字典的种子（种子的 value 可能存字典 id 或名字）。
func (r *dictRepo) CountSeedRefs(ctx context.Context, id, name string) (int64, error) {
	var n int64
	err := r.r.pool.QueryRow(ctx,
		`select count(*) from seeds where kind = 'dict' and value in ($1, $2)`, id, name).Scan(&n)
	return n, err
}
