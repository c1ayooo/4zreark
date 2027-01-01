package service

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestTaskRecoveryBoundedIntegration 用真实 PostgreSQL 验证孤儿扫描作业的有界重投：
//   - 每次自动恢复同时推进 run_epoch 与 auto_recoveries；
//   - 达到 maxTaskAutoRecoveries 后任务明确 failed，不再重投。
//
// 需要设置 ZRE_TEST_PG_DSN（已执行 docs/sql/apply_all.sh 且有 tasks/task_logs 表）；
// 未设置时跳过，不阻塞常规单测。测试会使用独立的 zre schema 表，不触碰 public 数据。
func TestTaskRecoveryBoundedIntegration(t *testing.T) {
	rawDSN := os.Getenv("ZRE_TEST_PG_DSN")
	if rawDSN == "" {
		t.Skip("ZRE_TEST_PG_DSN 未设置")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	u, err := url.Parse(rawDSN)
	if err != nil || u.Host == "" || u.User == nil {
		t.Fatalf("ZRE_TEST_PG_DSN 需要 URL 形式（postgres://user:pass@host:port/db?sslmode=disable）: %v", err)
	}
	adminPool, err := pgxpool.New(ctx, rawDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer adminPool.Close()

	// 仓库层把表限定在 zre schema；测试库只准备本用例需要的最小结构。
	stmts := []string{
		`create schema if not exists zre`,
		`create table if not exists zre.tasks (like public.tasks including all)`,
		`create table if not exists zre.task_logs (like public.task_logs including all)`,
		`create table if not exists zre.task_jobs (like public.task_jobs including all)`,
		`create table if not exists zre.river_job (
			id bigserial primary key,
			kind text not null default 'scan_task',
			args jsonb not null default '{}'::jsonb,
			state text not null default 'running',
			attempt integer not null default 1,
			errors jsonb,
			attempted_at timestamptz,
			finalized_at timestamptz,
			scheduled_at timestamptz default now(),
			unique_key bytea
		)`,
	}
	for _, stmt := range stmts {
		if _, err := adminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("prepare schema: %v", err)
		}
	}

	host := u.Hostname()
	port := 5432
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	password, _ := u.User.Password()
	pgCfg := &config.PostgresConfig{
		Host: host, Port: port, User: u.User.Username(), Password: password,
		DBName: strings.TrimPrefix(u.Path, "/"), Schema: "zre",
		SSLMode: u.Query().Get("sslmode"), MaxConns: 4,
	}
	prev := repo.Default()
	r, err := repo.Open(ctx, pgCfg)
	if err != nil {
		t.Fatalf("open zre schema repo: %v", err)
	}
	defer func() {
		r.Close()
		repo.SetDefaultForTest(prev)
	}()

	ws := oid.NewObjectID().Hex()
	taskID := oid.NewObjectID().Hex()
	cleanup := func() {
		_, _ = adminPool.Exec(context.Background(), `delete from zre.river_job where args->>'task_id' = $1`, taskID)
		_, _ = adminPool.Exec(context.Background(), `delete from zre.tasks where id = $1`, taskID)
		_, _ = adminPool.Exec(context.Background(), `delete from zre.task_logs where task_id = $1`, taskID)
	}
	cleanup()
	defer cleanup()

	if _, err := adminPool.Exec(ctx, `insert into zre.tasks
		(id, workspace_id, name, type, status, updated_at, run_epoch, auto_recoveries)
		values ($1,$2,'epoch-recovery-test','subdomain','running', now() - interval '1 hour', 5, 0)`, taskID, ws); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	insertJob := func() {
		if _, err := adminPool.Exec(ctx, `insert into zre.river_job
			(kind, args, state, attempt, attempted_at)
			values ('scan_task', jsonb_build_object('task_id', $1::text), 'running', 1, now())`, taskID); err != nil {
			t.Fatalf("insert river job: %v", err)
		}
	}
	makeOldJob := func() {
		if _, err := adminPool.Exec(ctx, `update zre.tasks set updated_at = now() - interval '1 hour' where id = $1`, taskID); err != nil {
			t.Fatalf("age task: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `update zre.river_job set state='running', attempt=1, unique_key='x', finalized_at=now(), attempted_at=now()
			where args->>'task_id' = $1`, taskID); err != nil {
			t.Fatalf("reset river job: %v", err)
		}
	}
	insertJob()
	svc := NewTaskService()

	for round := 1; round <= maxTaskAutoRecoveries; round++ {
		if round > 1 {
			makeOldJob()
		}
		n, err := svc.RequeueOrphanedScanJobs(ctx, time.Minute)
		if err != nil {
			t.Fatalf("round %d RequeueOrphanedScanJobs: %v", round, err)
		}
		if n != 1 {
			t.Fatalf("round %d requeued = %d, want 1", round, n)
		}
		var epoch int64
		var recoveries int
		var status string
		if err := adminPool.QueryRow(ctx, `select run_epoch, auto_recoveries, status from zre.tasks where id=$1`, taskID).
			Scan(&epoch, &recoveries, &status); err != nil {
			t.Fatalf("read task after round %d: %v", round, err)
		}
		if epoch != int64(5+round) || recoveries != round || status != string(models.TaskStatusRunning) {
			t.Fatalf("round %d task state = epoch %d recoveries %d status %s", round, epoch, recoveries, status)
		}
		var state string
		var attempt int
		var uniqueKey []byte
		if err := adminPool.QueryRow(ctx, `select state, attempt, unique_key from zre.river_job where args->>'task_id'=$1`, taskID).
			Scan(&state, &attempt, &uniqueKey); err != nil {
			t.Fatalf("read job after round %d: %v", round, err)
		}
		if state != "available" || attempt != 0 || uniqueKey != nil {
			t.Fatalf("round %d job state = %s attempt=%d unique_key=%v", round, state, attempt, uniqueKey)
		}
	}

	// 第三次达到上限：不再入队，任务明确 failed，代际也前进。
	makeOldJob()
	n, err := svc.RequeueOrphanedScanJobs(ctx, time.Minute)
	if err != nil {
		t.Fatalf("exhausted RequeueOrphanedScanJobs: %v", err)
	}
	if n != 0 {
		t.Fatalf("exhausted requeued = %d, want 0", n)
	}
	var epoch int64
	var recoveries int
	var status, lastError string
	if err := adminPool.QueryRow(ctx, `select run_epoch, auto_recoveries, status, last_error from zre.tasks where id=$1`, taskID).
		Scan(&epoch, &recoveries, &status, &lastError); err != nil {
		t.Fatalf("read exhausted task: %v", err)
	}
	if status != string(models.TaskStatusFailed) || recoveries != maxTaskAutoRecoveries || epoch != int64(5+maxTaskAutoRecoveries+1) {
		t.Fatalf("exhausted task = status %s recoveries %d epoch %d", status, recoveries, epoch)
	}
	if !strings.Contains(lastError, "自动恢复已达上限") {
		t.Fatalf("exhausted last_error = %q", lastError)
	}
}
