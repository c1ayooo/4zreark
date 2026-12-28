package service

// 模板仓发布器离线单测：完整 git 流程跑在本地 bare 仓上（不打 GitHub），
// 覆盖：首次 push、内容一致跳过、内容更新再推、远端前移后 fetch --ff-only
// 跟进、远端分叉 rebase 重放、rebase 冲突跳过、校验不通过回滚、提交消息
// 注明来源漏洞与产物哈希、token 只进 extraheader 不进错误信息。
// 需要本机 git；没有就跳过（AGENTS §6.4：不靠网络的用例也要能离线跑）。

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zrecon/intel"
)

// runTestGit 在 t 内执行 git 命令（测试辅助，独立参数不经 shell）。
func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v 失败: %v\n%s", args, err, out)
	}
	return string(out)
}

// initBareRepoWithSeed 建一个本地 bare 仓并种一个 main 分支的初始提交。
func initBareRepoWithSeed(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("本机没有 git，跳过发布器 git 流程测试")
	}
	bare := filepath.Join(t.TempDir(), "template.git")
	runTestGit(t, "", "init", "--bare", "--initial-branch=main", bare)

	seed := filepath.Join(t.TempDir(), "seed")
	runTestGit(t, "", "init", "--initial-branch=main", seed)
	runTestGit(t, seed, "config", "user.email", "seed@test")
	runTestGit(t, seed, "config", "user.name", "seed")
	if err := os.MkdirAll(filepath.Join(seed, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "pocs", "README.md"), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, seed, "add", ".")
	runTestGit(t, seed, "commit", "-m", "seed")
	runTestGit(t, seed, "push", bare, "main")
	return bare
}

// newTestPublisher 构造注入了本地 bare 仓与校验 stub 的发布器。
func newTestPublisher(t *testing.T, bare string, validate func(string) error) *IntelPublishService {
	t.Helper()
	return &IntelPublishService{
		tokenFn:    func(context.Context) string { return "" },
		validateFn: validate,
		remoteURL:  func(string) string { return bare },
		cloneDir:   filepath.Join(t.TempDir(), "clone"),
		settingsFn: func(context.Context) (map[string]string, error) {
			return map[string]string{pocPublishEnabledKey: "true"}, nil
		},
	}
}

func testPublishTarget(dirKey, content, message string) publishTarget {
	return publishTarget{
		cfg:        publishConfig{Enabled: true, Repo: "local/template", Ref: "main"},
		dirKey:     dirKey,
		filePath:   "pocs/" + dirKey + "/test-template.yaml",
		content:    content,
		message:    message,
		templateID: "test-template",
	}
}

func TestPublishToRepoHappyPath(t *testing.T) {
	bare := initBareRepoWithSeed(t)
	pub := newTestPublisher(t, bare, func(string) error { return nil })
	ctx := context.Background()

	const content = "id: test-template\ninfo:\n  name: T\n"
	msg := publishCommitMessage("test-template", "CVE-2024-1234",
		&repo.IntelPocRow{Origin: "github", ExternalKey: "o/r", URL: "https://github.com/o/r"},
		"aa11bb22cc33")
	commit, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-1234", content, msg))
	if err != nil {
		t.Fatalf("发布失败: %v", err)
	}
	if commit == "" {
		t.Fatal("首次发布应返回新 commit")
	}

	// bare 里有提交，消息注明来源漏洞、产物哈希与出处。
	logOut := runTestGit(t, bare, "log", "--format=%s%n%b", "-1", "main")
	if !strings.Contains(logOut, "CVE-2024-1234") {
		t.Fatalf("提交消息缺来源漏洞: %q", logOut)
	}
	if !strings.Contains(logOut, "sha256:aa11bb22cc33") {
		t.Fatalf("提交消息缺产物哈希: %q", logOut)
	}
	if !strings.Contains(logOut, "github o/r") {
		t.Fatalf("提交消息缺载体出处: %q", logOut)
	}
	// 文件确实进了 pocs/<CVE>/。
	showOut, err := pub.gitOut(ctx, bare, bare, "", "cat-file", "-p", "main:pocs/CVE-2024-1234/test-template.yaml")
	if err != nil || strings.TrimSpace(showOut) == "" {
		t.Fatalf("bare 里没有模板文件: %v", err)
	}

	// 第二次发布同样内容：无新提交（幂等跳过）。
	commit2, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-1234", content, msg))
	if err != nil {
		t.Fatalf("重复发布失败: %v", err)
	}
	if commit2 != "" {
		t.Fatalf("内容一致应跳过，got commit %s", commit2)
	}

	// 内容更新：再推一个新提交。
	commit3, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-1234", content+"# v2\n", msg))
	if err != nil {
		t.Fatalf("更新发布失败: %v", err)
	}
	if commit3 == "" || commit3 == commit {
		t.Fatalf("更新应产生新 commit: %s vs %s", commit, commit3)
	}
}

// 远端前移（本地落后）：fetch --ff-only 跟进后照常推送。
func TestPublishToRepoRemoteAheadFastForward(t *testing.T) {
	bare := initBareRepoWithSeed(t)
	pub := newTestPublisher(t, bare, func(string) error { return nil })
	ctx := context.Background()

	if _, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-0001", "id: a\n", "m1")); err != nil {
		t.Fatalf("首次发布失败: %v", err)
	}

	// 另一个克隆从远端推一个无关文件，模拟他人前移远端。
	other := filepath.Join(t.TempDir(), "other")
	runTestGit(t, "", "clone", bare, other)
	runTestGit(t, other, "config", "user.email", "o@test")
	runTestGit(t, other, "config", "user.name", "o")
	if err := os.MkdirAll(filepath.Join(other, "pocs", "CVE-2024-0002"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "pocs", "CVE-2024-0002", "b.yaml"), []byte("id: b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, other, "add", ".")
	runTestGit(t, other, "commit", "-m", "remote advance")
	runTestGit(t, other, "push", "origin", "main")

	commit, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-0003", "id: c\n", "m3"))
	if err != nil {
		t.Fatalf("远端前移后发布失败（应 fetch --ff-only 跟进）: %v", err)
	}
	if commit == "" {
		t.Fatal("应产生新 commit")
	}
}

// 远端分叉但本地提交不冲突：rebase 重放后照常推送。
func TestPublishToRepoDivergedReplays(t *testing.T) {
	bare := initBareRepoWithSeed(t)
	pub := newTestPublisher(t, bare, func(string) error { return nil })
	ctx := context.Background()

	// 发布一条但不成功（模拟本地已有未推提交）：先推一条建立克隆状态，
	// 然后远端前移，最后发布新内容 → 本地 clone 只有上一条已推提交，
	// 不会分叉。要构造分叉：让 pub 克隆先推一条，再把远端 reset 掉这条
	// 并推不同的历史。
	if _, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-0010", "id: x\n", "mx")); err != nil {
		t.Fatalf("首次发布失败: %v", err)
	}
	// 他人在远端追加提交（远端比 pub 克隆新）。
	other := filepath.Join(t.TempDir(), "other")
	runTestGit(t, "", "clone", bare, other)
	runTestGit(t, other, "config", "user.email", "o@test")
	runTestGit(t, other, "config", "user.name", "o")
	if err := os.MkdirAll(filepath.Join(other, "pocs", "CVE-2024-0011"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "pocs", "CVE-2024-0011", "y.yaml"), []byte("id: y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, other, "add", ".")
	runTestGit(t, other, "commit", "-m", "advance")
	runTestGit(t, other, "push", "origin", "main")

	// 现在给 pub 克隆塞一个未推提交（模拟上次发布 push 网络失败留下的本地提交），
	// 再跑一次发布：本地领先+远端领先 → rebase 重放。
	cloneDir := pub.cloneDir
	runTestGit(t, cloneDir, "config", "user.email", "p@test")
	runTestGit(t, cloneDir, "config", "user.name", "p")
	if err := os.MkdirAll(filepath.Join(cloneDir, "pocs", "CVE-2024-0012"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cloneDir, "pocs", "CVE-2024-0012", "pending.yaml"), []byte("id: pending\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, cloneDir, "add", ".")
	runTestGit(t, cloneDir, "commit", "-m", "pending local commit")

	commit, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-0013", "id: z\n", "mz"))
	if err != nil {
		t.Fatalf("分叉 rebase 后发布失败: %v", err)
	}
	if commit == "" {
		t.Fatal("应产生新 commit")
	}
	// rebase 后未推的 pending 提交也应被一起推上去。
	runTestGit(t, bare, "cat-file", "-e", "main:pocs/CVE-2024-0012/pending.yaml")
	runTestGit(t, bare, "cat-file", "-e", "main:pocs/CVE-2024-0013/test-template.yaml")
}

// 远端分叉且同一文件冲突：syncBranch rebase 失败 → 跳过并记录，远端不留半成品。
func TestPublishToRepoDivergedConflictSkips(t *testing.T) {
	bare := initBareRepoWithSeed(t)
	pub := newTestPublisher(t, bare, func(string) error { return nil })
	ctx := context.Background()

	const path = "pocs/CVE-2024-0020/dupe.yaml"
	// 本地先推一份。
	if _, err := pub.publishToRepo(ctx, publishTarget{
		cfg:    publishConfig{Enabled: true, Repo: "l/t", Ref: "main"},
		dirKey: "CVE-2024-0020", filePath: path,
		content: "id: dupe\norigin: local\n", message: "m", templateID: "dupe",
	}); err != nil {
		t.Fatalf("首次发布失败: %v", err)
	}
	// 他人 force 改写同一文件（远端历史与本地分叉且同文件冲突）。
	other := filepath.Join(t.TempDir(), "other")
	runTestGit(t, "", "clone", bare, other)
	runTestGit(t, other, "config", "user.email", "o@test")
	runTestGit(t, other, "config", "user.name", "o")
	if err := os.WriteFile(filepath.Join(other, path), []byte("id: dupe\norigin: remote\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, other, "add", ".")
	runTestGit(t, other, "commit", "-m", "rewrite dupe")
	runTestGit(t, other, "push", "origin", "main")
	// 把 pub 克隆里该文件的祖先提交去掉：让本地分支从分叉点以外开始——
	// 直接 revert 本地该文件后 amend，制造分叉且必然冲突的历史。
	runTestGit(t, pub.cloneDir, "config", "user.email", "p@test")
	runTestGit(t, pub.cloneDir, "config", "user.name", "p")
	if err := os.WriteFile(filepath.Join(pub.cloneDir, path), []byte("id: dupe\norigin: local2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, pub.cloneDir, "add", ".")
	runTestGit(t, pub.cloneDir, "commit", "-m", "local divergent edit")

	_, err := pub.publishToRepo(ctx, publishTarget{
		cfg:    publishConfig{Enabled: true, Repo: "l/t", Ref: "main"},
		dirKey: "CVE-2024-0020", filePath: path,
		content: "id: dupe\norigin: local3\n", message: "m2", templateID: "dupe",
	})
	if err == nil {
		t.Fatal("同文件分叉应跳过（rebase 冲突）")
	}
	if !strings.Contains(err.Error(), "rebase") {
		t.Fatalf("错误应说明 rebase 冲突: %v", err)
	}
	// 本地克隆工作区应被恢复干净（rebase abort）。
	st := runTestGit(t, pub.cloneDir, "status", "--porcelain")
	if strings.TrimSpace(st) != "" {
		t.Fatalf("工作区应有残留: %q", st)
	}
}

// 整仓校验不通过：commit 前阻断并回滚工作区（硬规则 9）。
func TestPublishToRepoValidateGateRollsBack(t *testing.T) {
	bare := initBareRepoWithSeed(t)
	pub := newTestPublisher(t, bare, func(string) error { return errors.New("模板校验发现 1 个阻断错误") })
	ctx := context.Background()

	_, err := pub.publishToRepo(ctx, testPublishTarget("CVE-2024-0030", "id: bad\n", "m"))
	if err == nil {
		t.Fatal("校验不通过应报错")
	}
	if !strings.Contains(err.Error(), "整仓校验") {
		t.Fatalf("错误应说明校验阻断: %v", err)
	}
	// 远端没有新提交。
	logCount := strings.TrimSpace(runTestGit(t, bare, "rev-list", "--count", "main"))
	if logCount != "1" { // 只有 seed
		t.Fatalf("远端不应有新提交, count=%s", logCount)
	}
	// 本地工作区干净（目标文件被 reset 清掉）。
	st := runTestGit(t, pub.cloneDir, "status", "--porcelain")
	if strings.TrimSpace(st) != "" {
		t.Fatalf("回滚后工作区应干净: %q", st)
	}
}

// 凭据纪律：错误信息与日志不回显 token（硬规则 6）。
func TestRedactAuthAndTokenNotInLogs(t *testing.T) {
	leaky := "git push 失败: fatal: http.extraheader=AUTHORIZATION: basic dG9rZW4xMjM= refused"
	clean := intel.RedactAuth(leaky)
	if strings.Contains(clean, "dG9rZW4xMjM=") {
		t.Fatalf("错误信息泄露 token: %q", clean)
	}
	if !strings.Contains(clean, "[已脱敏]") {
		t.Fatalf("脱敏占位缺失: %q", clean)
	}
	// gitOut 组装参数时 token 只进 http.extraheader，不进 URL。
	pub := &IntelPublishService{tokenFn: func(context.Context) string { return "tok" }}
	args := pub.gitExtraArgs("https://github.com/x/y.git", "tok")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "http.extraheader=AUTHORIZATION: basic ") {
		t.Fatalf("缺 extraheader: %v", args)
	}
	if strings.Contains(joined, "https://github.com/x/y.git") && strings.Contains(joined, "x-access-token:") {
		t.Fatalf("token 不应进 URL 形态的参数: %s", joined)
	}
	// 本地路径远端：按远端范围放开 file 传输（测试 bare 仓/本地镜像），
	// 且不带认证头。
	localArgs := pub.gitExtraArgs("/tmp/bare.git", "tok")
	if !strings.Contains(strings.Join(localArgs, " "), "protocol.file.allow=always") {
		t.Fatalf("本地远端缺 file 传输放行: %v", localArgs)
	}
	if strings.Contains(strings.Join(localArgs, " "), "extraheader") {
		t.Fatalf("本地远端不应带认证头: %v", localArgs)
	}
}

// PublishToken 两档解析（环境变量 → ~/.config/4zrecon/github.env）。
func TestPublishTokenResolution(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "env-token")
	if got := PublishToken(context.Background()); got != "env-token" {
		t.Fatalf("PublishToken = %q, want env-token", got)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	dir := filepath.Join(home, ".config", "4zrecon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	envFile := "# comment\nGH_TOKEN=\"file-token\"\n"
	if err := os.WriteFile(filepath.Join(dir, "github.env"), []byte(envFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := PublishToken(context.Background()); got != "file-token" {
		t.Fatalf("PublishToken = %q, want file-token", got)
	}
}

// 目标目录键：CVE 优先、VP 兜底、都不给则空。
func TestPublishDirKey(t *testing.T) {
	if got := publishDirKey([]string{"CVE-2024-1"}, "VP-2026-000001"); got != "CVE-2024-1" {
		t.Fatalf("CVE 应优先: %q", got)
	}
	if got := publishDirKey(nil, "VP-2026-000001"); got != "VP-2026-000001" {
		t.Fatalf("VP 兜底失败: %q", got)
	}
	if got := publishDirKey(nil, ""); got != "" {
		t.Fatalf("无 CVE 无 VP 应为空: %q", got)
	}
	if got := publishDirKey([]string{"../evil"}, ""); got != "" {
		t.Fatalf("不合法 CVE 应拒绝: %q", got)
	}
}
