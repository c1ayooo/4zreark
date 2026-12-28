package service

// 统一取号解析器的顺序用例（github_token.go）。全部经 ghTokenDeps 测试缝注入，
// 不触网、不依赖真实库；缝替换后 t.Cleanup 还原，环境变量用 t.Setenv 隔离。
// 涉及 ghTokenDeps 的用例按惯例放本包（package service），api 与 test 包不得引用。

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubGhTokenDeps 替换测试缝并在测试结束还原原值（硬要求：t.Cleanup 还原）。
// 传 nil 的腿保留生产默认实现（读真实环境变量 / github.env / 库与池的守卫路径），
// 想钉死某条腿就显式传闭包；需要「全空」的用例一律显式传空串闭包，保证确定性。
func stubGhTokenDeps(
	t *testing.T,
	envRepo, envFile, envSearch func() string,
	dbRepo, poolPick, poolRR func(context.Context) string,
) {
	t.Helper()
	orig := ghTokenDeps
	t.Cleanup(func() { ghTokenDeps = orig })
	if envRepo != nil {
		ghTokenDeps.envRepo = envRepo
	}
	if envFile != nil {
		ghTokenDeps.envFile = envFile
	}
	if envSearch != nil {
		ghTokenDeps.envSearch = envSearch
	}
	if dbRepo != nil {
		ghTokenDeps.dbRepo = dbRepo
	}
	if poolPick != nil {
		ghTokenDeps.poolPick = poolPick
	}
	if poolRR != nil {
		ghTokenDeps.poolRR = poolRR
	}
}

// ghEmpty / ghEmptyCtx 返回恒空串的腿闭包（钉死用）。
func ghEmpty() func() string { return func() string { return "" } }
func ghEmptyCtx() func(context.Context) string {
	return func(context.Context) string { return "" }
}

// ghFixed / ghFixedCtx 返回恒定值的腿闭包。
func ghFixed(v string) func() string { return func() string { return v } }
func ghFixedCtx(v string) func(context.Context) string {
	return func(context.Context) string { return v }
}

// writeGithubEnvFile 在临时 HOME 下摆一份 4zrecon github.env，供 envFile 腿的
// 默认实现（kernel.GithubEnvFileToken）读取。
func writeGithubEnvFile(t *testing.T, content string) {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "4zrecon")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建 github.env 目录失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "github.env"), []byte(content), 0o600); err != nil {
		t.Fatalf("写 github.env 失败: %v", err)
	}
	t.Setenv("HOME", home)
}

func TestResolveRepoAccessPrefersZreEnv(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "  tok-zre  ") // 生产默认实现会去空格
	stubGhTokenDeps(t, nil, ghEmpty(), ghEmpty(),
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghFixedCtx("tok-rr"))
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenRepoAccess); got != "tok-zre" {
		t.Fatalf("repo_access 应取 ZRE_GITHUB_TOKEN（去空格），得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenRepoAccess); got != "env_zre" {
		t.Fatalf("来源应为 env_zre，得到 %q", got)
	}
}

func TestResolveRepoAccessFallsBackToEnvFile(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	// envFile 不替换：走默认实现 kernel.GithubEnvFileToken 真读文件，
	// 顺带验证第二腿的文件解析。
	writeGithubEnvFile(t, "# 注释行\nGH_TOKEN=\"tok-file\"\n")
	stubGhTokenDeps(t, ghEmpty(), nil, ghEmpty(),
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghFixedCtx("tok-rr"))
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenRepoAccess); got != "tok-file" {
		t.Fatalf("repo_access 应回退 github.env 的 GH_TOKEN，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenRepoAccess); got != "env_ghenv" {
		t.Fatalf("来源应为 env_ghenv，得到 %q", got)
	}
}

func TestResolveRepoAccessFallsBackToDB(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(),
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghFixedCtx("tok-rr"))
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenRepoAccess); got != "tok-db" {
		t.Fatalf("repo_access 应回退库内令牌，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenRepoAccess); got != "db" {
		t.Fatalf("来源应为 db，得到 %q", got)
	}
}

func TestResolveSearchPrefersGITHUB_TOKEN(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "tok-search")
	stubGhTokenDeps(t,
		ghFixed("tok-zre"), ghFixed("tok-file"), nil, // envSearch 走默认实现（读 GITHUB_TOKEN）
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghFixedCtx("tok-rr"))
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenSearch); got != "tok-search" {
		t.Fatalf("search 应优先 GITHUB_TOKEN，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenSearch); got != "env_search" {
		t.Fatalf("来源应为 env_search，得到 %q", got)
	}
}

func TestResolveSearchPicksFromPool(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	pickCalls := 0
	stubGhTokenDeps(t,
		ghFixed("tok-zre"), ghFixed("tok-file"), ghEmpty(),
		ghFixedCtx("tok-db"),
		func(context.Context) string {
			pickCalls++
			return "tok-pool"
		},
		ghFixedCtx("tok-rr"))
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenSearch); got != "tok-pool" {
		t.Fatalf("search 应取检索池，得到 %q", got)
	}
	if pickCalls != 1 {
		t.Fatalf("poolPick 应被调用一次，实际 %d 次", pickCalls)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenSearch); got != "pool" {
		t.Fatalf("来源应为 pool，得到 %q", got)
	}
}

func TestResolveSearchNilPoolReturnsEmpty(t *testing.T) {
	// 模拟 GitHubTokenPool() 返回 nil（无库/建表失败）时的守卫路径：
	// 生产 poolPick 闭包此时返回空串，search 档回空串、不 panic。
	t.Setenv("GITHUB_TOKEN", "")
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(),
		ghEmptyCtx(), ghEmptyCtx(), ghEmptyCtx())
	ctx := context.Background()
	if got := ResolveGitHubToken(ctx, GitHubTokenSearch); got != "" {
		t.Fatalf("池未就绪且仓库令牌链全空时 search 应回空串，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenSearch); got != "" {
		t.Fatalf("来源应为空，得到 %q", got)
	}
}

func TestResolveSearchFallsBackToRepoAccessChain(t *testing.T) {
	ctx := context.Background()
	// 兜底命中第一腿（ZRE_GITHUB_TOKEN）：来源逐腿报真实来源 env_zre。
	t.Setenv("GITHUB_TOKEN", "")
	stubGhTokenDeps(t, ghFixed("tok-zre"), ghFixed("tok-file"), ghEmpty(),
		ghFixedCtx("tok-db"), ghEmptyCtx(), ghEmptyCtx())
	if got := ResolveGitHubToken(ctx, GitHubTokenSearch); got != "tok-zre" {
		t.Fatalf("search 兜底应命中仓库令牌第一腿，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenSearch); got != "env_zre" {
		t.Fatalf("兜底来源应逐腿报 env_zre，得到 %q", got)
	}
	// 兜底命中第三腿（库内）：来源报 db。
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(),
		ghFixedCtx("tok-db"), ghEmptyCtx(), ghEmptyCtx())
	if got := ResolveGitHubToken(ctx, GitHubTokenSearch); got != "tok-db" {
		t.Fatalf("search 兜底应命中仓库令牌第三腿，得到 %q", got)
	}
	if got := GitHubTokenSource(ctx, GitHubTokenSearch); got != "db" {
		t.Fatalf("兜底来源应逐腿报 db，得到 %q", got)
	}
}

func TestResolveGitAuthRotatesPoolThenRepoAccessThenEmpty(t *testing.T) {
	ctx := context.Background()
	// 第一腿：检索池 rr 轮转。
	stubGhTokenDeps(t, ghFixed("tok-zre"), ghFixed("tok-file"), ghFixed("tok-search"),
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghFixedCtx("tok-git"))
	if got := ResolveGitHubToken(ctx, GitHubTokenGitAuth); got != "tok-git" {
		t.Fatalf("git_auth 应先走检索池 rr 轮转，得到 %q", got)
	}
	// 第二腿：池空回仓库访问令牌链。
	stubGhTokenDeps(t, ghFixed("tok-zre"), ghFixed("tok-file"), ghFixed("tok-search"),
		ghFixedCtx("tok-db"), ghFixedCtx("tok-pool"), ghEmptyCtx())
	if got := ResolveGitHubToken(ctx, GitHubTokenGitAuth); got != "tok-zre" {
		t.Fatalf("git_auth 池空应回仓库访问令牌链，得到 %q", got)
	}
	// 全空：回空串（哨兵回匿名克隆，行为同现状）。
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(),
		ghEmptyCtx(), ghEmptyCtx(), ghEmptyCtx())
	if got := ResolveGitHubToken(ctx, GitHubTokenGitAuth); got != "" {
		t.Fatalf("git_auth 全空应回空串，得到 %q", got)
	}
}

func TestGitHubTokenSourceLabelsEachLeg(t *testing.T) {
	ctx := context.Background()
	type leg struct {
		purpose GitHubTokenPurpose
		want    string
	}
	cases := []struct {
		name string
		// 各腿的取值；空串腿视为未配置
		envRepo, envFile, envSearch, dbRepo, poolPick, poolRR string
		checks                                                []leg
	}{
		{
			name:    "三档各自命中第一来源",
			envRepo: "tok-zre", envSearch: "tok-search", poolRR: "tok-git",
			checks: []leg{
				{GitHubTokenRepoAccess, "env_zre"},
				{GitHubTokenSearch, "env_search"},
				{GitHubTokenGitAuth, "pool"},
			},
		},
		{
			name:    "search 第二来源是检索池",
			envRepo: "tok-zre", poolPick: "tok-pool",
			checks: []leg{{GitHubTokenSearch, "pool"}},
		},
		{
			name:   "全链兜底逐腿报 db",
			dbRepo: "tok-db",
			checks: []leg{
				{GitHubTokenRepoAccess, "db"},
				{GitHubTokenSearch, "db"},
				{GitHubTokenGitAuth, "db"},
			},
		},
		{
			name:   "全空来源为空",
			checks: []leg{{GitHubTokenRepoAccess, ""}, {GitHubTokenSearch, ""}, {GitHubTokenGitAuth, ""}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", "") // 隔离真实环境（腿值已全部显式钉死）
			stubGhTokenDeps(t, ghFixed(tc.envRepo), ghFixed(tc.envFile), ghFixed(tc.envSearch),
				ghFixedCtx(tc.dbRepo), ghFixedCtx(tc.poolPick), ghFixedCtx(tc.poolRR))
			for _, c := range tc.checks {
				if got := GitHubTokenSource(ctx, c.purpose); got != c.want {
					t.Fatalf("%s 来源应为 %q，得到 %q", c.purpose, c.want, got)
				}
			}
		})
	}
}

// ghRepoTokenDisplayCase 表驱动 RepoTokenDisplay 三腿用例共用的断言：
// masked 必须是「前 4 ＋ … ＋ 后 4」，且 source 与 masked 同源于注入明文的那一腿，
// 组装结果里绝不能出现明文本体（掩码泄漏 = 硬规则 6 失守）。
func ghRepoTokenDisplayCase(t *testing.T, name, secret, wantSource string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		ctx := context.Background()
		configured, masked, source := RepoTokenDisplay(ctx)
		if !configured {
			t.Fatalf("注入了非空明文，configured 应为 true")
		}
		if source != wantSource {
			t.Fatalf("source 应与生效腿一致为 %q，得到 %q", wantSource, source)
		}
		wantMasked := secret[:4] + "…" + secret[len(secret)-4:]
		if masked != wantMasked {
			t.Fatalf("masked 应为 %q（前 4＋…＋后 4），得到 %q", wantMasked, masked)
		}
		if strings.Contains(masked, secret) {
			t.Fatalf("masked %q 不能包含明文本体", masked)
		}
	})
}

func TestRepoTokenDisplayPerLegMaskedAndSource(t *testing.T) {
	// 逐腿注入假明文：断言 masked / source 恒同源于实际产出明文的那一腿，
	// 且明文不出函数（结果里只允许掩码）。
	env := "ghp_aaaabbbbccccdddd1"
	file := "ghp_eeeeffffgggghhhh2"
	db := "ghp_kkkkllllmmmmnnnn3"

	t.Setenv("GITHUB_TOKEN", "") // 与展示无关，隔离真实环境
	// 第一腿 env_zre：ZRE_GITHUB_TOKEN。
	t.Setenv("ZRE_GITHUB_TOKEN", env)
	stubGhTokenDeps(t, nil, ghFixed(file), ghEmpty(), ghFixedCtx(db), ghEmptyCtx(), ghEmptyCtx())
	ghRepoTokenDisplayCase(t, "envRepo 腿", env, "env_zre")

	// 第二腿 env_ghenv：第一腿清空、走注入的 envFile。
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	stubGhTokenDeps(t, ghEmpty(), ghFixed(file), ghEmpty(), ghFixedCtx(db), ghEmptyCtx(), ghEmptyCtx())
	ghRepoTokenDisplayCase(t, "envFile 腿", file, "env_ghenv")

	// 第三腿 db：前两腿全空。
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(), ghFixedCtx(db), ghEmptyCtx(), ghEmptyCtx())
	ghRepoTokenDisplayCase(t, "dbRepo 腿", db, "db")
}

func TestRepoTokenDisplayAllLegsEmpty(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	stubGhTokenDeps(t, ghEmpty(), ghEmpty(), ghEmpty(), ghEmptyCtx(), ghEmptyCtx(), ghEmptyCtx())
	configured, masked, source := RepoTokenDisplay(context.Background())
	if configured {
		t.Fatalf("三腿全空 configured 应为 false")
	}
	if masked != "" || source != "" {
		t.Fatalf("三腿全空 masked/source 应为空串，得到 (%q, %q)", masked, source)
	}
}

func TestRepoTokenDisplayEnvBeatsDB(t *testing.T) {
	// 环境变量与库内并存：masked/source 必须取 env 腿（展示口径 = 取号口径，
	// 环境变量优先级更高；若取错腿，管理员会误以为改库内值能立刻生效）。
	env := "ghp_zzzzyyyyxxxxwwww4"
	db := "ghp_ddddddddddddddd5"
	t.Setenv("ZRE_GITHUB_TOKEN", env)
	stubGhTokenDeps(t, nil, ghEmpty(), ghEmpty(), ghFixedCtx(db), ghEmptyCtx(), ghEmptyCtx())
	configured, masked, source := RepoTokenDisplay(context.Background())
	if !configured {
		t.Fatalf("env 腿非空，configured 应为 true")
	}
	if source != "env_zre" {
		t.Fatalf("并存时 source 应取 env 腿 env_zre，得到 %q", source)
	}
	wantMasked := env[:4] + "…" + env[len(env)-4:]
	if masked != wantMasked {
		t.Fatalf("并存时 masked 应取 env 腿 %q，得到 %q", wantMasked, masked)
	}
	if strings.Contains(masked, db) || strings.Contains(masked, env) {
		t.Fatalf("masked %q 不能包含任何明文本体", masked)
	}
}
