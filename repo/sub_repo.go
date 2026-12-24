package repo

import (
	"context"
	"errors"
	"time"
)

// 订阅规则（intel-module 契约 §B.9）：sub_rules，按用户私有。
//
// 一切查询带 user_id（跨用户 → ErrNotFound → 404）并过滤软删标记
// deleted_at IS NULL；投递器用的 EnabledRules 是唯一不带 user 条件的方法
// （契约 §B.9：跨用户保护靠调用方在投递时重新按规则 user_id 落库）。
type SubRuleUpsert struct {
	Name        string
	MatchSource string // watch=关联生效关注产品（P08 默认）
	MinMaturity string // any/T0..T4
	MinSeverity string // any/low/medium/high/critical
	Keywords    []string
	Channels    []string // 渠道 id 数组；[] 或 ["all"]=全部启用渠道
	Enabled     bool
}

// SubRuleRow 是 sub_rules 一行：Upsert 字段 ＋ 主键与归属。
type SubRuleRow struct {
	SubRuleUpsert

	ID              int64
	UserID          string
	LastDeliveredAt time.Time // 零值=从未投递
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// SubRuleRepo 是订阅规则的仓储入口（契约 §B.9）。
type SubRuleRepo interface {
	ListByUser(ctx context.Context, userID string) ([]*SubRuleRow, error)
	CreateRule(ctx context.Context, userID string, in SubRuleUpsert) (int64, error)
	// UpdateRule 跨用户 → ErrNotFound。
	UpdateRule(ctx context.Context, id int64, userID string, in SubRuleUpsert) error
	// DeleteRule 软删 deleted_at=now()。
	DeleteRule(ctx context.Context, id int64, userID string) error
	SetRuleEnabled(ctx context.Context, id int64, userID string, enabled bool) error
	// EnabledRules 投递器扫描：全部启用规则（不带 user 条件；跨用户保护靠
	// 调用方在投递时重新按规则 user_id 落库）。
	EnabledRules(ctx context.Context) ([]*SubRuleRow, error)
	MarkDelivered(ctx context.Context, id int64, at time.Time) error
}

type subRuleRepo struct{ r *Repo }

func (r *Repo) SubRules() SubRuleRepo { return &subRuleRepo{r: r} }

// subRuleMinMaturity / subRuleMinSeverity 与 migration_sub_rules.sql 的 CHECK
// 同套白名单（契约 §0.2-11：repo 层 CHECK ＋ service 层校验双保险）。
var subRuleMinMaturity = map[string]bool{"any": true, "T0": true, "T1": true, "T2": true, "T3": true, "T4": true}
var subRuleMinSeverity = map[string]bool{"any": true, "low": true, "medium": true, "high": true, "critical": true}

// validate 校验枚举白名单；DDL 的 CHECK 是最后一道闸，这里先拦给出中文错误。
func (in SubRuleUpsert) validate() error {
	if in.Name == "" {
		return errors.New("订阅规则名称为空")
	}
	if !subRuleMinMaturity[in.MinMaturity] {
		return errors.New("订阅成熟度门槛只允许 any/T0..T4")
	}
	if !subRuleMinSeverity[in.MinSeverity] {
		return errors.New("订阅严重度门槛只允许 any/low/medium/high/critical")
	}
	return nil
}

func (r *subRuleRepo) ListByUser(ctx context.Context, userID string) ([]*SubRuleRow, error) {
	rows, err := r.r.pool.Query(ctx,
		subRuleColumns+` FROM sub_rules
		 WHERE user_id = $1 AND deleted_at IS NULL
		 ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*SubRuleRow, 0, 8)
	for rows.Next() {
		rule, err := scanSubRuleRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (r *subRuleRepo) CreateRule(ctx context.Context, userID string, in SubRuleUpsert) (int64, error) {
	if userID == "" {
		return 0, errors.New("订阅规则 user_id 为空")
	}
	if err := in.validate(); err != nil {
		return 0, err
	}
	var id int64
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO sub_rules (user_id, name, match_source, min_maturity,
			min_severity, keywords, channels, enabled)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8)
		RETURNING id`,
		userID, in.Name, in.MatchSource, in.MinMaturity, in.MinSeverity,
		jsonStringArray(in.Keywords), jsonStringArray(in.Channels), in.Enabled).Scan(&id)
	return id, err
}

func (r *subRuleRepo) UpdateRule(ctx context.Context, id int64, userID string, in SubRuleUpsert) error {
	if err := in.validate(); err != nil {
		return err
	}
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE sub_rules SET name = $3, match_source = $4, min_maturity = $5,
		       min_severity = $6, keywords = $7::jsonb, channels = $8::jsonb,
		       enabled = $9, updated_at = now()
		 WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`,
		id, userID, in.Name, in.MatchSource, in.MinMaturity, in.MinSeverity,
		jsonStringArray(in.Keywords), jsonStringArray(in.Channels), in.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *subRuleRepo) DeleteRule(ctx context.Context, id int64, userID string) error {
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE sub_rules SET deleted_at = now(), updated_at = now()
		 WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *subRuleRepo) SetRuleEnabled(ctx context.Context, id int64, userID string, enabled bool) error {
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE sub_rules SET enabled = $3, updated_at = now()
		 WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, id, userID, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *subRuleRepo) EnabledRules(ctx context.Context) ([]*SubRuleRow, error) {
	rows, err := r.r.pool.Query(ctx,
		subRuleColumns+` FROM sub_rules
		 WHERE enabled AND deleted_at IS NULL
		 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*SubRuleRow, 0, 8)
	for rows.Next() {
		rule, err := scanSubRuleRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (r *subRuleRepo) MarkDelivered(ctx context.Context, id int64, at time.Time) error {
	tag, err := r.r.pool.Exec(ctx,
		`UPDATE sub_rules SET last_delivered_at = $2 WHERE id = $1`, id, timeToPG(at))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// subRuleColumns 与 scanSubRuleRow 的扫描顺序必须一致。
const subRuleColumns = `SELECT id, user_id, name, match_source, min_maturity, min_severity,
	keywords, channels, enabled, last_delivered_at, created_at, updated_at`

func scanSubRuleRow(scan func(...any) error) (*SubRuleRow, error) {
	var row SubRuleRow
	var keywordsB, channelsB []byte
	var lastDeliveredAt *time.Time
	err := scan(&row.ID, &row.UserID, &row.Name, &row.MatchSource, &row.MinMaturity,
		&row.MinSeverity, &keywordsB, &channelsB, &row.Enabled, &lastDeliveredAt,
		&row.CreatedAt, &row.UpdatedAt)
	if err != nil {
		return nil, err
	}
	row.Keywords = stringArrayFromJSON(keywordsB)
	row.Channels = stringArrayFromJSON(channelsB)
	row.LastDeliveredAt = timeFromPG(lastDeliveredAt)
	return &row, nil
}
