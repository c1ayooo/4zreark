package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/riverqueue/river"
)

// 采集 worker 收尾衔接判定的带库验证（真实 PG ＋ 临时 git 仓库；缺 ZRE_PG_PASSWORD 或
// 本机没有 git 时跳过，风格照 proxy_node_repo_test.go）。
//
// 此前只有调度器每个周期捡一次待判定提交：采集刚落库的新提交要等满一个采集间隔
// （仓库默认 60 分钟）才开始判定。现在采集 worker 采到新提交就立刻把它们入队。压三条线：
//   - mirror 里有一条新提交 → 采集落库后，sentinel_judge_commit 作业立即出现在 River；
//   - 没有新提交的采集不触发衔接（不重复入队）；
//   - 衔接入队的作业按提交 id 去重，调度器下一轮再捡时不会产生第二条。
//
// mirror 预先放好，Collect 对已有 mirror 只做本地增量读取，不联网。
func TestSentinelCollectWorkerEnqueuesJudges(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("跳过：本机没有 git")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{
			"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
		}, args...)...)
		if dir != "" {
			cmd.Dir = dir
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v 失败: %v\n%s", args, err, out)
		}
	}

	// 仓库行与它的 bare mirror（MirrorPath ＝ MirrorDir/<repoID>.git）。
	repoID := repo.NewChatID() // 与线上同形的 24 位十六进制 id（commit.repo_id 是 character(24)）
	scfg := cfg.Sentinel
	scfg.MirrorDir = t.TempDir()
	mirror := filepath.Join(scfg.MirrorDir, repoID+".git")
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	git(work, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "fix: avoid deserialization of untrusted input")
	git("", "init", "-q", "--bare", mirror)
	git(work, "push", "-q", mirror, "HEAD:refs/heads/main")

	if err := r.Sentinel().CreateRepo(ctx, &repo.GitRepo{
		ID: repoID, FullName: "collect-test/" + repoID, CloneURL: "https://github.com/collect-test/" + repoID,
		DefaultBranch: "main", Branch: "main", IntervalMinutes: 60,
	}); err != nil {
		t.Fatalf("建测试仓库失败: %v", err)
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = r.Pool().Exec(bg, `delete from river_job where kind = $1
			and args->>'commit_id' in (select id::text from commit where repo_id = $2)`, SentinelJudgeJobKind, repoID)
		_ = r.Sentinel().DeleteRepo(bg, repoID)
	})

	q, err := NewSentinelQueue(ctx, r.Pool(), scfg, nil, nil, false)
	if err != nil {
		t.Fatalf("初始化哨兵队列失败: %v", err)
	}
	hookCalls := 0
	w := newSentinelCollectWorker(NewSentinelSource(scfg), func(ctx context.Context, repoID string) {
		hookCalls++
		if n := q.EnqueueRepoJudges(ctx, repoID); n != 1 {
			t.Errorf("一条新提交应入队 1 条判定，得到 %d", n)
		}
	})
	job := &river.Job[SentinelCollectArgs]{Args: SentinelCollectArgs{RepoID: repoID}}

	// 第一次采集：落库 1 条新提交，判定作业立即出现。
	if err := w.Work(ctx, job); err != nil {
		t.Fatalf("采集失败: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("采到新提交应触发 1 次衔接，得到 %d", hookCalls)
	}
	var commitID int64
	if err := r.Pool().QueryRow(ctx, `select id from commit where repo_id = $1`, repoID).Scan(&commitID); err != nil {
		t.Fatalf("提交未落库: %v", err)
	}
	judgeJobs := func() (int, int) {
		var n, priority int
		if err := r.Pool().QueryRow(ctx, `
			select count(*), coalesce(max(priority), 0) from river_job
			 where kind = $1 and (args->>'commit_id')::bigint = $2`, SentinelJudgeJobKind, commitID).Scan(&n, &priority); err != nil {
			t.Fatalf("查询判定作业失败: %v", err)
		}
		return n, priority
	}
	if n, priority := judgeJobs(); n != 1 {
		t.Fatalf("采集后应立即有 1 条判定作业（priority=%d），得到 %d 条", priority, n)
	}

	// 第二次采集：没有新提交，不触发衔接，也不多出作业。
	if err := w.Work(ctx, job); err != nil {
		t.Fatalf("二次采集失败: %v", err)
	}
	if hookCalls != 1 {
		t.Errorf("没有新提交的采集不应触发衔接，得到 %d 次", hookCalls)
	}
	// 调度器下一轮再把同一提交入队：被去重吸收，不产生第二条作业。
	if err := q.EnqueueJudgePriority(ctx, commitID, sentinelJudgePriority(0)); err != nil {
		t.Fatalf("重复入队应被吸收而不是报错: %v", err)
	}
	if n, _ := judgeJobs(); n != 1 {
		t.Errorf("同一提交重复入队后仍应只有 1 条判定作业，得到 %d 条", n)
	}
}

// sentinelJudgePriority：预评分高的排前面，低的走批量档；不丢任何提交。
func TestSentinelJudgePriority(t *testing.T) {
	for score, want := range map[int]int{0: SentinelJudgePriorityBulk, 4: SentinelJudgePriorityBulk, 5: SentinelJudgePriorityHot, 99: SentinelJudgePriorityHot} {
		if got := sentinelJudgePriority(score); got != want {
			t.Errorf("sentinelJudgePriority(%d) = %d, want %d", score, got, want)
		}
	}
}
