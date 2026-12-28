package test

// 存量 GitHub 凭据迁移（service/github_token_migrate.go）的带库验收：
// sources 表 kind='github' 与项目监控 token 两路并入检索池、无凭据源行下线、
// 幂等、跨来源去重、占位行清理。缺 ZRE_PG_PASSWORD 时整体跳过。

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/githubtokens"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"

	"github.com/jackc/pgx/v5/stdlib"
)

// 整个测试二进制共用一个库连接：MigrateGitHubCredentials 经 repo.Default()
// （repo.Open 时指向测试库）与 GitHubTokenStore() 单例（sync.Once，进程内只装配
// 一次）取号——若每个用例各自 openTestRepo 再 close，第二个用例拿到的单例会指向
// 已关闭的连接池。这里只开不关，进程结束随测试二进制退出。
var (
	ghMigrateRepoOnce sync.Once
	ghMigrateRepo     *repo.Repo
	ghMigrateRepoErr  error
)

func sharedMigrateRepo(t *testing.T) *repo.Repo {
	t.Helper()
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	ghMigrateRepoOnce.Do(func() {
		cfg := config.LoadConfig("../config/config.yaml")
		r, err := repo.Open(context.Background(), &cfg.Postgres)
		if err != nil {
			ghMigrateRepoErr = err
			return
		}
		ghMigrateRepo = r
	})
	if ghMigrateRepoErr != nil {
		t.Fatalf("连接 PG 失败: %v", ghMigrateRepoErr)
	}
	return ghMigrateRepo
}

// ghMigrateSetup 建共享连接、确保监控表已建（迁移前置约定同 m13）、设置一次性
// secretbox 密钥、幂等建池表，并注册夹具清理。suffix 供各用例隔离同批并发写入。
// 不再返回 store：池内容读回一律走 ghPoolRows（对共享库里的他人存量行容错，
// 见其注释）；这里的 NewStore 只为幂等 CREATE TABLE IF NOT EXISTS——全新库上
// 本文件的直查依赖该表先存在。
func ghMigrateSetup(t *testing.T) (*sql.DB, string) {
	t.Helper()
	r := sharedMigrateRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// 与生产时序一致：M13 凭据迁移在监控表 EnsureSchema 之后执行。
	if err := r.GitHubMonitor().EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema 失败: %v", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("生成测试密钥失败: %v", err)
	}
	t.Setenv("ZRE_SECRET_KEY", hex.EncodeToString(key))
	sqldb := stdlib.OpenDBFromPool(r.Pool())
	if _, err := githubtokens.NewStore(sqldb); err != nil {
		t.Fatalf("构造 Token 池 store 失败: %v", err)
	}
	suffix := time.Now().Format("150405.000000") + "-" + randHex(t, 4)
	t.Cleanup(func() {
		cleanup := []string{
			`delete from github_token_pool where label like 'migr-src-%' or label like '监控·migr-proj-%' or id like 'migr-ph-%'`,
			`delete from source_credentials where ref like 'migr-ref-%'`,
			`delete from sources where kind = 'github' and name like 'migr-src-%'`,
			`delete from github_monitor_settings where project_id in (select id from projects where name like 'migr-proj-%')`,
			`delete from projects where name like 'migr-proj-%'`,
		}
		for _, q := range cleanup {
			if _, err := sqldb.Exec(q); err != nil {
				t.Logf("清理夹具失败（%s）: %v", q, err)
			}
		}
	})
	return sqldb, suffix
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("生成随机串失败: %v", err)
	}
	return hex.EncodeToString(b)
}

// ghTestToken 造一个形状真实的 PAT（realPATShape 校验通过、主体非重复字符），
// 不会被 store.Add 当占位值拒绝。
func ghTestToken(suffix string) string {
	var b strings.Builder
	for _, r := range suffix {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	return "ghp_migr" + b.String() + "e5f6"
}

// seedGithubSource 种一行 kind='github' 的数据源；withCred 时连同 source_credentials
// 密文一起种。返回 (源行 id, credential_ref)。
func seedGithubSource(t *testing.T, sqldb *sql.DB, name, plain string, withCred bool) (int64, string) {
	t.Helper()
	ref := ""
	if withCred {
		ref = "migr-ref-" + name
	}
	var id int64
	if err := sqldb.QueryRow(
		`insert into sources (kind, name, endpoint, enabled, config, credential_ref)
		 values ('github', $1, '', true, '{}'::jsonb, nullif($2, '')) returning id`,
		name, ref).Scan(&id); err != nil {
		t.Fatalf("种 github 数据源失败: %v", err)
	}
	if withCred {
		ct, nonce, err := service.EncryptSecret(plain)
		if err != nil {
			t.Fatalf("加密源凭据失败: %v", err)
		}
		if _, err := sqldb.Exec(
			`insert into source_credentials (ref, ciphertext, nonce) values ($1, $2, $3)`,
			ref, ct, nonce); err != nil {
			t.Fatalf("种源凭据失败: %v", err)
		}
	}
	return id, ref
}

// seedMonitorToken 种一个项目与其监控 token（enc:v1 密文，与存量生产数据同形）。
// 返回项目 id。
func seedMonitorToken(t *testing.T, sqldb *sql.DB, name, plain string) int64 {
	t.Helper()
	enc, err := secretbox.EncryptText(plain)
	if err != nil {
		t.Fatalf("加密监控 token 失败: %v", err)
	}
	var pid int64
	if err := sqldb.QueryRow(
		`insert into projects (code, name) values ($1, $1) returning id`, name).Scan(&pid); err != nil {
		t.Fatalf("种项目失败: %v", err)
	}
	if _, err := sqldb.Exec(
		`insert into github_monitor_settings (project_id, enabled, token, updated)
		 values ($1, true, $2, now())
		 on conflict (project_id) do update set token = excluded.token, updated = now()`,
		pid, enc); err != nil {
		t.Fatalf("种监控设置失败: %v", err)
	}
	return pid
}

// ghPoolRow 池行读回的最小视图（只需 id / label / 解密后的明文）。
type ghPoolRow struct {
	ID    string
	Label string
	Token string
}

// ghPoolRows 直查整池并逐行解密。对解不开的行跳过而非整批失败：池是无 WHERE
// 的共享表，本地复用开发库跑门禁时可能存有他人密钥加密的存量行（本文件以
// 一次性随机密钥运行，任何他人密文都解不开），而 store.List 对单行解密失败
// 会整批报错、把无关存量放大成假失败；本文件断言只看自己的夹具行，他人行
// 与断言无关。畸形密文（nonce 长度不对时 GCM.Open 直接 panic）由
// ghDecryptTolerant 降级为跳过，不让一行脏数据炸掉整个测试二进制。
func ghPoolRows(t *testing.T, sqldb *sql.DB) []ghPoolRow {
	t.Helper()
	rows, err := sqldb.Query(`select id, label, token from github_token_pool order by created_at`)
	if err != nil {
		t.Fatalf("读取 Token 池失败: %v", err)
	}
	defer rows.Close()
	var out []ghPoolRow
	for rows.Next() {
		var p ghPoolRow
		var stored string
		if err := rows.Scan(&p.ID, &p.Label, &stored); err != nil {
			t.Fatalf("扫描池行失败: %v", err)
		}
		plain, derr := ghDecryptTolerant(stored)
		if derr != nil {
			t.Logf("跳过解不开的池行（他人密钥或畸形密文，id=%s）: %v", p.ID, derr)
			continue
		}
		p.Token = plain
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历 Token 池失败: %v", err)
	}
	return out
}

// ghDecryptTolerant 容错解密单行：GCM.Open 对错误长度 nonce 是 panic 而非
// 返回错误（crypto/cipher 行为），recover 后按解密失败处理。
func ghDecryptTolerant(stored string) (plain string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("密文格式无效（panic: %v）", r)
		}
	}()
	return secretbox.DecryptText(stored)
}

// poolTokensByPlain 把 ghPoolRows 的结果按明文建索引（成员断言用；注意 map 键
// 会掩盖同明文重复行，逐行计数走 ghPoolRows）。
func poolTokensByPlain(t *testing.T, sqldb *sql.DB) map[string]ghPoolRow {
	t.Helper()
	m := make(map[string]ghPoolRow)
	for _, tok := range ghPoolRows(t, sqldb) {
		m[tok.Token] = tok
	}
	return m
}

func countRows(t *testing.T, sqldb *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := sqldb.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("计数查询失败（%s）: %v", query, err)
	}
	return n
}

func TestMigrateGitHubCredentialsMovesSourcesAndProjectTokens(t *testing.T) {
	sqldb, suffix := ghMigrateSetup(t)
	ctx := context.Background()

	srcToken := ghTestToken(suffix + "-src")
	srcName := "migr-src-" + suffix + "-src"
	srcID, srcRef := seedGithubSource(t, sqldb, srcName, srcToken, true)
	monToken := ghTestToken(suffix + "-mon")
	monName := "migr-proj-" + suffix + "-mon"
	monProj := seedMonitorToken(t, sqldb, monName, monToken)

	service.MigrateGitHubCredentials(ctx)

	pool := poolTokensByPlain(t, sqldb)
	got, ok := pool[srcToken]
	if !ok {
		t.Fatalf("sources 凭据应迁入检索池")
	}
	if got.Label != srcName {
		t.Fatalf("入池标签应取源名 %q，得到 %q", srcName, got.Label)
	}
	gotMon, ok := pool[monToken]
	if !ok {
		t.Fatalf("项目监控 token 应迁入检索池")
	}
	if want := "监控·" + monName; gotMon.Label != want {
		t.Fatalf("监控 token 入池标签应为 %q，得到 %q", want, gotMon.Label)
	}
	// 迁移后：凭据与源行删除、监控 token 列清空（列保留，不做破坏性 DDL）。
	if n := countRows(t, sqldb, `select count(*) from sources where id = $1`, srcID); n != 0 {
		t.Fatalf("github 数据源行应已删除，仍剩 %d 行", n)
	}
	if n := countRows(t, sqldb, `select count(*) from source_credentials where ref = $1`, srcRef); n != 0 {
		t.Fatalf("源凭据行应已删除，仍剩 %d 行", n)
	}
	var tok string
	if err := sqldb.QueryRow(
		`select token from github_monitor_settings where project_id = $1`, monProj).Scan(&tok); err != nil {
		t.Fatalf("回读监控设置失败: %v", err)
	}
	if tok != "" {
		t.Fatalf("监控 token 列应已清空，仍是非空值（长度 %d）", len(tok))
	}
}

func TestMigrateGitHubCredentialsDeletesCredentiallessGithubRows(t *testing.T) {
	sqldb, suffix := ghMigrateSetup(t)
	ctx := context.Background()

	name := "migr-src-" + suffix + "-nocred"
	srcID, _ := seedGithubSource(t, sqldb, name, "", false)

	service.MigrateGitHubCredentials(ctx)

	if n := countRows(t, sqldb, `select count(*) from sources where id = $1`, srcID); n != 0 {
		t.Fatalf("无凭据的 github 数据源行应一并下线，仍剩 %d 行", n)
	}
	// 池里不应出现任何以本用例标记开头的行。
	for plain, tok := range poolTokensByPlain(t, sqldb) {
		if strings.HasPrefix(tok.Label, "migr-src-") {
			t.Fatalf("无凭据迁移不应写池，发现 %s…（标签 %q）", plain[:8], tok.Label)
		}
	}
}

func TestMigrateGitHubCredentialsIsIdempotent(t *testing.T) {
	sqldb, suffix := ghMigrateSetup(t)
	ctx := context.Background()

	srcToken := ghTestToken(suffix + "-src")
	srcName := "migr-src-" + suffix + "-src"
	srcID, srcRef := seedGithubSource(t, sqldb, srcName, srcToken, true)
	monToken := ghTestToken(suffix + "-mon")
	monName := "migr-proj-" + suffix + "-mon"
	monProj := seedMonitorToken(t, sqldb, monName, monToken)

	service.MigrateGitHubCredentials(ctx)
	first := poolTokensByPlain(t, sqldb)
	service.MigrateGitHubCredentials(ctx)
	second := poolTokensByPlain(t, sqldb)

	// 池是无 WHERE 的共享表：本地复用开发库跑门禁时可能存有他人的存量 token，
	// 断言全池恰好 2 个会在共享库上假失败（CI 全新库没问题）。只数本用例的两条
	// 夹具行（按夹具标签精确匹配），幂等性看「夹具行数不变」。
	countFixture := func(m map[string]ghPoolRow) int {
		n := 0
		for _, tok := range m {
			if tok.Label == srcName || tok.Label == "监控·"+monName {
				n++
			}
		}
		return n
	}
	if n := countFixture(first); n != 2 {
		t.Fatalf("首轮迁移后池内应有 2 个夹具 token，实际 %d 个", n)
	}
	if n := countFixture(second); n != 2 {
		t.Fatalf("重复执行不应改变池内容：二轮夹具 token 应仍为 2 个，实际 %d 个", n)
	}
	if _, ok := second[srcToken]; !ok {
		t.Fatalf("重复执行后 sources 凭据仍在池中")
	}
	if _, ok := second[monToken]; !ok {
		t.Fatalf("重复执行后监控 token 仍在池中")
	}
	// 源行已删（二轮查询为空、零写入）；监控 token 列保持空。
	if n := countRows(t, sqldb, `select count(*) from sources where id = $1`, srcID); n != 0 {
		t.Fatalf("重复执行后源行不应复活，仍剩 %d 行", n)
	}
	if n := countRows(t, sqldb, `select count(*) from source_credentials where ref = $1`, srcRef); n != 0 {
		t.Fatalf("重复执行后源凭据不应复活，仍剩 %d 行", n)
	}
	var tok string
	if err := sqldb.QueryRow(
		`select token from github_monitor_settings where project_id = $1`, monProj).Scan(&tok); err != nil {
		t.Fatalf("回读监控设置失败: %v", err)
	}
	if tok != "" {
		t.Fatalf("重复执行后监控 token 列应保持为空")
	}
}

func TestMigrateGitHubCredentialsDedupsSameTokenAcrossOrigins(t *testing.T) {
	sqldb, suffix := ghMigrateSetup(t)
	ctx := context.Background()

	same := ghTestToken(suffix + "-same")
	seedGithubSource(t, sqldb, "migr-src-"+suffix+"-same", same, true)
	seedMonitorToken(t, sqldb, "migr-proj-"+suffix+"-same", same)

	service.MigrateGitHubCredentials(ctx)

	// 同一明文在池中应只有一行（重复入池会把同一账号当成两个额度号）。
	// map 键会掩盖重复行，这里按池行逐条核对（ghPoolRows 对共享库里的
	// 他人存量行容错，只数本用例夹具）。
	rows := 0
	for _, tok := range ghPoolRows(t, sqldb) {
		if tok.Token == same {
			rows++
		}
	}
	if rows != 1 {
		t.Fatalf("同一明文在池中应只有一行，实际 %d 行", rows)
	}
	if _, ok := poolTokensByPlain(t, sqldb)[same]; !ok {
		t.Fatalf("同号应入池一份")
	}
}

func TestMigrateGitHubCredentialsPrunesPlaceholderRows(t *testing.T) {
	sqldb, suffix := ghMigrateSetup(t)
	ctx := context.Background()

	phID := "migr-ph-" + suffix
	// 占位行绕过 store.Add（Add 会拒绝占位值）直接种库，模拟历史版本播种的遗留。
	if _, err := sqldb.Exec(
		`insert into github_token_pool (id, label, token, created_at, updated_at)
		 values ($1, 'migr-ph-label', 'YOUR_GITHUB_TOKEN', now(), now())`, phID); err != nil {
		t.Fatalf("种占位行失败: %v", err)
	}

	service.MigrateGitHubCredentials(ctx)

	for _, tok := range ghPoolRows(t, sqldb) {
		if tok.ID == phID {
			t.Fatalf("占位行应被收尾清理删除（标签 %q）", tok.Label)
		}
	}
	if n := countRows(t, sqldb, `select count(*) from github_token_pool where id = $1`, phID); n != 0 {
		t.Fatalf("占位行应已从池表删除，仍剩 %d 行", n)
	}
}
