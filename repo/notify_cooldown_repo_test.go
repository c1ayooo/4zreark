package repo

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// 失败权重分级（误报修复 P4.2）：conn_fail/timeout 类是弱失败（阈值 5），
// dns_fail/tls_fail 是硬失败（维持阈值 3），未知码按硬失败处理与旧版一致。
func TestIsWeakConnectivityReason(t *testing.T) {
	weak := []string{"conn_fail", "tcp_timeout", "http_timeout", "timeout", "http_error", " conn_fail "}
	for _, rc := range weak {
		if !isWeakConnectivityReason(rc) {
			t.Fatalf("%q 应判弱失败", rc)
		}
	}
	hard := []string{"", "dns_fail", "dns_empty", "dns_timeout", "tls_fail", "http_ok", "non_http_only", "all_endpoints_failed", "custom_reason"}
	for _, rc := range hard {
		if isWeakConnectivityReason(rc) {
			t.Fatalf("%q 不应判弱失败（DNS/证书硬信号与未知码维持阈值 3）", rc)
		}
	}
}

// 代码内兜底阈值与迁移文件里的列默认值保持一致（migration_connectivity_weak_threshold.sql）。
func TestWeakFailureThresholdDefault(t *testing.T) {
	if weakFailureThresholdDefault != 5 {
		t.Fatalf("weakFailureThresholdDefault = %d, want 5（与迁移默认值同步）", weakFailureThresholdDefault)
	}
}

// 无库逻辑：仓储未初始化时 Acquire 返回错误、不放行（service 层会退化为直发）。
func TestNotifyCooldownAcquireWithoutRepo(t *testing.T) {
	r := &Repo{}
	ok, err := r.NotifyCooldowns().Acquire(context.Background(), "asset:1:down:host", time.Minute)
	if err == nil {
		t.Fatal("未初始化的仓储应返回错误")
	}
	if ok {
		t.Fatal("未初始化的仓储不应放行冷却名额")
	}
}

// 冷却集成验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过）：同 key 在 TTL 内只放行
// 一次，到期后可再次放行；不同 key 互不影响。
func TestNotifyCooldownAcquireIntegration(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx := context.Background()
	cooldowns := r.NotifyCooldowns()
	if err := cooldowns.Ensure(ctx); err != nil {
		t.Fatalf("建表失败: %v", err)
	}

	key := "asset:999:test:" + time.Now().Format("01021504.000000000")
	defer func() {
		_, _ = r.pool.Exec(ctx, `delete from notify_cooldowns where key = $1`, key)
	}()

	ok, err := cooldowns.Acquire(ctx, key, time.Minute)
	if err != nil {
		t.Fatalf("首次 Acquire 失败: %v", err)
	}
	if !ok {
		t.Fatal("首次 Acquire 应放行")
	}
	ok, err = cooldowns.Acquire(ctx, key, time.Minute)
	if err != nil {
		t.Fatalf("二次 Acquire 失败: %v", err)
	}
	if ok {
		t.Fatal("冷却期内二次 Acquire 不应放行")
	}
	// 人为把冷却拨到已过期：到期后应可再次放行
	if _, err := r.pool.Exec(ctx,
		`update notify_cooldowns set fire_until = now() - interval '1 second' where key = $1`, key); err != nil {
		t.Fatalf("拨快冷却失败: %v", err)
	}
	ok, err = cooldowns.Acquire(ctx, key, time.Minute)
	if err != nil {
		t.Fatalf("过期后 Acquire 失败: %v", err)
	}
	if !ok {
		t.Fatal("过期后 Acquire 应放行")
	}

	// 表缺失时懒建重试：删表后 Acquire 应自愈
	other := "asset:999:lazier:" + time.Now().Format("01021504.000000000")
	defer func() {
		_, _ = r.pool.Exec(ctx, `delete from notify_cooldowns where key = $1`, other)
	}()
	if _, err := r.pool.Exec(ctx, `drop table if exists notify_cooldowns`); err != nil {
		t.Fatalf("删表失败: %v", err)
	}
	ok, err = cooldowns.Acquire(ctx, other, time.Minute)
	if err != nil {
		t.Fatalf("缺表自愈失败: %v", err)
	}
	if !ok {
		t.Fatal("缺表懒建后 Acquire 应放行")
	}
}
