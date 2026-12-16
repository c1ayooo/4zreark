package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// 通知冷却（巡航误报修复 P1）：资产变更类通知在 PG 侧的兜底去重。
// 通知漏斗（service/notify）本身无冷却，而巡航发现/内容巡检/判死恢复这些
// 事件会随重试与多来源重复触达 IM——这里提供「同 key 在 TTL 内只放行一次」
// 的原子闸门。key 是调用方拼好的格式化字符串（不做 hash）。
//
// 表由启动时 Ensure 幂等创建；Acquire 撞上表缺失（42P01）时也会懒建后重试，
// 保证只配了迁移没跑全的存量库不炸。
type NotifyCooldownRepo interface {
	// Ensure 幂等建表。
	Ensure(ctx context.Context) error
	// Acquire 原子抢一个冷却名额：key 无记录或已过期时写入新到期时间并返回
	// true；仍在冷却期内返回 false。单条 upsert + where 守卫，并发安全。
	Acquire(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

type notifyCooldownRepo struct{ r *Repo }

func (r *Repo) NotifyCooldowns() NotifyCooldownRepo { return &notifyCooldownRepo{r: r} }

func (c *notifyCooldownRepo) Ensure(ctx context.Context) error {
	if c.r == nil || c.r.pool == nil {
		return fmt.Errorf("数据层未初始化")
	}
	stmts := []string{
		`create table if not exists notify_cooldowns (
			key        text        primary key,
			fire_until timestamptz not null,
			updated_at timestamptz not null default now()
		)`,
	}
	for _, s := range stmts {
		if _, err := c.r.pool.Exec(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func (c *notifyCooldownRepo) Acquire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	ok, err := c.acquire(ctx, key, ttl)
	if err == nil {
		return ok, nil
	}
	// 表还不存在（启动 Ensure 未覆盖 / 新库）：建表后重试一次
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
		if eerr := c.Ensure(ctx); eerr != nil {
			return false, eerr
		}
		return c.acquire(ctx, key, ttl)
	}
	return false, err
}

func (c *notifyCooldownRepo) acquire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if c.r == nil || c.r.pool == nil {
		return false, fmt.Errorf("数据层未初始化")
	}
	tag, err := c.r.pool.Exec(ctx, `
insert into notify_cooldowns (key, fire_until)
values ($1, now() + make_interval(secs => $2::double precision))
on conflict (key) do update
	set fire_until = excluded.fire_until, updated_at = now()
	where notify_cooldowns.fire_until <= now()`, key, ttl.Seconds())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
