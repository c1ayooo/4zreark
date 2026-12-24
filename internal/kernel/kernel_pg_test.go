package kernel

// kernel_pg_test.go：适配器 + EnsureSchema 对真 PG 的端到端语义。
// 按 AGENTS §6.4：需要数据库的用例在未设 ZRE_PG_PASSWORD 时整体跳过，
// 不让本地没起库的人被无关失败挡路。连接参数吃 ZRE_PG_* 环境变量，
// 默认对齐 config/config.yaml 与 docker-compose 的 127.0.0.1:25433。

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/c1ayooo/4zrecon/intel"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	host := envOr("ZRE_PG_HOST", "127.0.0.1")
	port := envOr("ZRE_PG_PORT", "25433")
	user := envOr("ZRE_PG_USER", "zre")
	dbname := envOr("ZRE_PG_DBNAME", "zreark")
	dsn := "postgres://" + user + ":" + os.Getenv("ZRE_PG_PASSWORD") +
		"@" + host + ":" + port + "/" + dbname + "?sslmode=disable"
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("解析 DSN 失败: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		// 端口必须是数字，坏值退回默认。
		if _, err := strconv.Atoi(v); key == "ZRE_PG_PORT" && err != nil {
			return fallback
		}
		return v
	}
	return fallback
}

// TestKernelAdapterAndSchemaWithPostgres：EnsureSchema 幂等两遍 → 适配器跑
// SaveSyncState / GetSyncState / MarkKEV / GetVuln 的真实读写。这是离线假池
// 覆盖不到的部分：真实 pgconn.CommandTag、text[]、timestamptz 的形状转换。
func TestKernelAdapterAndSchemaWithPostgres(t *testing.T) {
	pool := openTestPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 幂等：连跑两遍 DDL，第二遍不许报错。
	if err := EnsureSchema(ctx, pool); err != nil {
		t.Fatalf("EnsureSchema 第一遍: %v", err)
	}
	if err := EnsureSchema(ctx, pool); err != nil {
		t.Fatalf("EnsureSchema 第二遍（幂等）: %v", err)
	}

	st := IntelStore(pool)

	// 同步水位读写。
	state := intel.SyncState{
		Source:      "kernel_selftest",
		LastSyncAt:  ptrTime(time.Now().UTC()),
		Cursor:      "2026-12-24T00:00:00Z",
		TotalSynced: 3,
		LastError:   "",
		Enabled:     true,
	}
	if err := st.SaveSyncState(ctx, state); err != nil {
		t.Fatalf("SaveSyncState: %v", err)
	}
	got, err := st.GetSyncState(ctx, "kernel_selftest")
	if err != nil {
		t.Fatalf("GetSyncState: %v", err)
	}
	if got.Cursor != state.Cursor || got.TotalSynced != 3 || !got.Enabled {
		t.Fatalf("水位回读不符: %+v", got)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM vuln_sync_state WHERE source='kernel_selftest'`)
	})

	// KEV stub：NVD 还没到的 CVE 也要可检索（intel.MarkKEVEntry 的语义）。
	cve := "CVE-9999-99999"
	if err := MarkKEV(ctx, st, cve, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("MarkKEV: %v", err)
	}
	hits, err := st.SearchVulns(ctx, "", "nonexistent-product-xyz", "", 5)
	if err == nil && len(hits) != 0 {
		t.Fatalf("无关组件不应命中: %+v", hits)
	}
	d, err := st.GetVuln(ctx, cve)
	if err != nil {
		t.Fatalf("GetVuln: %v", err)
	}
	if d == nil || !d.KEV {
		t.Fatalf("KEV stub 应可读回且 kev=true: %+v", d)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM vuln_cpe_products WHERE cve_id=$1`, cve)
		_, _ = pool.Exec(context.Background(), `DELETE FROM vuln_cves WHERE cve_id=$1`, cve)
	})
}

func ptrTime(t time.Time) *time.Time { return &t }
