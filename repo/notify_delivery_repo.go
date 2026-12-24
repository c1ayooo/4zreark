package repo

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// 投递记录（intel-module 契约 §B.10）：notify_deliveries。
//
// dedup_key 全局唯一实现投递去重：冲突即 created=false，调用方按
// skipped_dedup 处理，不再触发真实发送。用户侧列表经 sub_rules JOIN
// user_id 过滤——投递记录本身不带 user 列，归属永远跟着规则走。
type NotifyDeliveryInsert struct {
	RuleID   int64
	IntelID  int64
	ConfigID int64 // 0=无（渠道可能未持久化）
	DedupKey string
	Status   string // pending/sent/failed/skipped_dedup/skipped_quota/skipped_off
}

// DeliveryFilter 是投递记录列表的查询条件。空值表示不筛。
type DeliveryFilter struct {
	Status   string
	Page     int
	PageSize int
}

// NotifyDeliveryRow 是一条投递记录（rule_name 经 JOIN sub_rules 带出）。
type NotifyDeliveryRow struct {
	ID          int64
	RuleID      int64
	RuleName    string
	IntelID     int64
	ConfigID    int64 // 0=无
	DedupKey    string
	Status      string
	Error       string
	DeliveredAt time.Time // 零值=未送达
	CreatedAt   time.Time
}

// NotifyDeliveryRepo 是投递记录的仓储入口（契约 §B.10）。
type NotifyDeliveryRepo interface {
	// RecordDelivery 幂等落库：dedup_key 冲突 → created=false（调用方按
	// skipped_dedup 处理）。
	RecordDelivery(ctx context.Context, in NotifyDeliveryInsert) (id int64, created bool, err error)
	// SetStatus 回写投递结果；status='sent' 时定格 delivered_at。
	SetStatus(ctx context.Context, dedupKey, status, errMsg string) error
	// ListByUser 用户侧投递记录（JOIN sub_rules 过滤）。
	ListByUser(ctx context.Context, userID string, f DeliveryFilter) ([]*NotifyDeliveryRow, int64, error)
	// CountUserDeliveredToday 当日已投递条数（额度 20，契约 §C.10）；
	// 按 status='sent'、created_at >= date_trunc('day', now()) 计数。
	CountUserDeliveredToday(ctx context.Context, userID string) (int, error)
}

type notifyDeliveryRepo struct{ r *Repo }

func (r *Repo) NotifyDeliveries() NotifyDeliveryRepo { return &notifyDeliveryRepo{r: r} }

// notifyDeliveryStatuses 与 migration_notify_deliveries.sql 的 CHECK 同套白名单。
var notifyDeliveryStatuses = map[string]bool{
	"pending": true, "sent": true, "failed": true,
	"skipped_dedup": true, "skipped_quota": true, "skipped_off": true,
}

func (r *notifyDeliveryRepo) RecordDelivery(ctx context.Context, in NotifyDeliveryInsert) (int64, bool, error) {
	if in.RuleID <= 0 || in.IntelID <= 0 {
		return 0, false, errors.New("投递记录 rule_id / intel_id 为空")
	}
	if !notifyDeliveryStatuses[in.Status] {
		return 0, false, errors.New("投递状态不在白名单内")
	}
	var id int64
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO notify_deliveries (rule_id, intel_id, config_id, dedup_key, status)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (dedup_key) DO NOTHING
		RETURNING id`,
		in.RuleID, in.IntelID, int64OrNull(in.ConfigID), in.DedupKey, in.Status).Scan(&id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// dedup_key 冲突：DO NOTHING 不返回行，即重复投递被吸收。
			return 0, false, nil
		}
		return 0, false, err
	}
	return id, true, nil
}

func (r *notifyDeliveryRepo) SetStatus(ctx context.Context, dedupKey, status, errMsg string) error {
	if !notifyDeliveryStatuses[status] {
		return errors.New("投递状态不在白名单内")
	}
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE notify_deliveries SET status = $2, error = $3,
		       delivered_at = CASE WHEN $2 = 'sent' THEN now() ELSE delivered_at END
		 WHERE dedup_key = $1`, dedupKey, status, errMsg)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *notifyDeliveryRepo) ListByUser(ctx context.Context, userID string, f DeliveryFilter) ([]*NotifyDeliveryRow, int64, error) {
	cond := ` WHERE r.user_id = $1`
	args := []any{userID}
	if f.Status != "" {
		args = append(args, f.Status)
		cond += ` AND d.status = $` + strconv.Itoa(len(args))
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM notify_deliveries d JOIN sub_rules r ON r.id = d.rule_id`+cond,
		args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := clampPage(f.Page, f.PageSize)
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := r.r.pool.Query(ctx,
		notifyDeliveryColumns+` FROM notify_deliveries d JOIN sub_rules r ON r.id = d.rule_id`+
			cond+` ORDER BY d.id DESC LIMIT $`+strconv.Itoa(len(listArgs)-1)+
			` OFFSET $`+strconv.Itoa(len(listArgs)),
		listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*NotifyDeliveryRow, 0, pageSize)
	for rows.Next() {
		row, err := scanNotifyDeliveryRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

func (r *notifyDeliveryRepo) CountUserDeliveredToday(ctx context.Context, userID string) (int, error) {
	var n int
	err := r.r.pool.QueryRow(ctx, `
		SELECT count(*)
		  FROM notify_deliveries d
		  JOIN sub_rules r ON r.id = d.rule_id
		 WHERE r.user_id = $1 AND d.status = 'sent'
		   AND d.created_at >= date_trunc('day', now())`, userID).Scan(&n)
	return n, err
}

// notifyDeliveryColumns 与 scanNotifyDeliveryRow 的扫描顺序必须一致。
const notifyDeliveryColumns = `SELECT d.id, d.rule_id, r.name, d.intel_id,
	coalesce(d.config_id, 0), d.dedup_key, d.status, d.error,
	d.delivered_at, d.created_at`

func scanNotifyDeliveryRow(scan func(...any) error) (*NotifyDeliveryRow, error) {
	var row NotifyDeliveryRow
	var deliveredAt *time.Time
	err := scan(&row.ID, &row.RuleID, &row.RuleName, &row.IntelID, &row.ConfigID,
		&row.DedupKey, &row.Status, &row.Error, &deliveredAt, &row.CreatedAt)
	if err != nil {
		return nil, err
	}
	row.DeliveredAt = timeFromPG(deliveredAt)
	return &row, nil
}
