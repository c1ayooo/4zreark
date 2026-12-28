package test

// 仓库访问令牌（app_settings 键 github.repo_token）保存/展示/删除的带库回归：
// 落库是 secretbox 密文（enc:v1: 前缀）、GET 只回掩码且不含明文、删除后展示
// 不再出现明文。package test 够不着未导出的 ghTokenDeps 测试缝，envFile 腿
// 无法注入，断言一律不锁定具体腿——逐腿同源性由 service 包 TestRepoTokenDisplay*
// 覆盖，这里只钉「明文永不回传、密文才落库」这条硬规则。

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/c1ayooo/4zreark/api"
	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/stdlib"
)

var (
	repoTokenRepoOnce sync.Once
	repoTokenRepo     *repo.Repo
	repoTokenRepoErr  error
)

// sharedRepoTokenRepo 整个测试二进制共用一个库连接：repo.Open 会置全局
// repo.Default()，handler 与统一解析器都走它；GitHubTokenStore 单例（sync.Once）
// 也只在首个调用点装配一次——若某用例结束就 close，后续用例拿到的单例会指向
// 已关闭的连接池。这里只开不关，进程结束随测试二进制退出。
func sharedRepoTokenRepo(t *testing.T) *repo.Repo {
	t.Helper()
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	repoTokenRepoOnce.Do(func() {
		cfg := config.LoadConfig("../config/config.yaml")
		r, err := repo.Open(context.Background(), &cfg.Postgres)
		if err != nil {
			repoTokenRepoErr = err
			return
		}
		repoTokenRepo = r
	})
	if repoTokenRepoErr != nil {
		t.Fatalf("连接 PG 失败: %v", repoTokenRepoErr)
	}
	return repoTokenRepo
}

// repoTokenEngine 三条 /api/github/repo-token 路由的最小引擎（真实处理器）。
func repoTokenEngine() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := api.NewGitHubTokenHandler()
	r.GET("/api/github/repo-token", h.RepoTokenGet)
	r.PUT("/api/github/repo-token", h.RepoTokenSave)
	r.DELETE("/api/github/repo-token", h.RepoTokenDelete)
	return r
}

func doJSON(t *testing.T, r *gin.Engine, method, path, body, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	var rd *strings.Reader
	if body == "" {
		rd = strings.NewReader("")
	} else {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestRepoTokenSaveAndGetRoundTrip(t *testing.T) {
	r := sharedRepoTokenRepo(t)
	sqldb := stdlib.OpenDBFromPool(r.Pool())
	// envRepo 腿清空，库内腿才有机会成为生效腿；envFile 腿无法注入，不锁具体腿。
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	// secretbox 密钥一次性随机（ghRepoTokenFromDB 与 EncryptText 同进程同密钥）。
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("生成测试密钥失败: %v", err)
	}
	t.Setenv("ZRE_SECRET_KEY", hex.EncodeToString(key))

	// 夹具隔离：备份既有键值，结束后按原样还原（存在则写回、不存在则删）。
	var prev sql.NullString
	if err := sqldb.QueryRow(
		`select value #>> '{}' from app_settings where key = 'github.repo_token'`).Scan(&prev); err != nil && err != sql.ErrNoRows {
		t.Fatalf("备份既有 github.repo_token 失败: %v", err)
	}
	t.Cleanup(func() {
		if prev.Valid {
			if _, err := sqldb.Exec(
				`insert into app_settings (key, value, updated_at) values ('github.repo_token', $1::jsonb, now())
				 on conflict (key) do update set value = excluded.value, updated_at = now()`, prev.String); err != nil {
				t.Logf("还原 github.repo_token 失败: %v", err)
			}
		} else if _, err := sqldb.Exec(`delete from app_settings where key = 'github.repo_token'`); err != nil {
			t.Logf("清理 github.repo_token 失败: %v", err)
		}
	})

	plain := "ghp_roundtrip_aaaabbbbccccdddd9"
	engine := repoTokenEngine()

	// PUT：占位闸放行真实形状 PAT；rate_limit 校验对假令牌必然失败，但
	// 校验失败不打断保存——断言只看保存本身成功（HTTP 200 / 业务码 0）。
	w := doJSON(t, engine, http.MethodPut, "/api/github/repo-token", `{"token":"`+plain+`"}`, "")
	if w.Code != http.StatusOK {
		t.Fatalf("PUT 应 200，实际 %d: %s", w.Code, w.Body.String())
	}

	// 落库必须是密文：jsonb 原文带双引号，先用 #>> '{}' 解 JSON 字符串再比前缀。
	var cipher string
	if err := sqldb.QueryRow(
		`select value #>> '{}' from app_settings where key = 'github.repo_token'`).Scan(&cipher); err != nil {
		t.Fatalf("回读 github.repo_token 失败: %v", err)
	}
	if !strings.HasPrefix(cipher, "enc:v1:") {
		t.Fatalf("库内值应是 secretbox 密文（enc:v1: 前缀），实际前缀 %q", cipher[:minInt(12, len(cipher))])
	}
	if strings.Contains(cipher, plain) {
		t.Fatal("库内值不能出现明文（信封加密硬规则）")
	}

	// GET：configured=true、masked 非空且不含所存明文。
	w = doJSON(t, engine, http.MethodGet, "/api/github/repo-token", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Configured bool   `json:"configured"`
			Masked     string `json:"masked"`
			Source     string `json:"source"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if resp.Code != 0 {
		t.Fatalf("业务码应为 0: %s", w.Body.String())
	}
	if !resp.Data.Configured {
		t.Fatalf("保存后 GET configured 应为 true: %s", w.Body.String())
	}
	if resp.Data.Masked == "" {
		t.Fatal("保存后 GET masked 应非空")
	}
	if strings.Contains(resp.Data.Masked, plain) {
		t.Fatalf("masked %q 不能包含明文本体", resp.Data.Masked)
	}

	// DELETE：之后 GET 的 masked 不再含明文（configured 值不锁定——envFile 腿
	// 非空的机器上仍为 true，逐腿同源性由 service 包用例覆盖）。
	w = doJSON(t, engine, http.MethodDelete, "/api/github/repo-token", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, engine, http.MethodGet, "/api/github/repo-token", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE 后 GET 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("DELETE 后响应不是合法 JSON: %v", err)
	}
	if strings.Contains(resp.Data.Masked, plain) {
		t.Fatalf("删除后 masked %q 仍含明文本体", resp.Data.Masked)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
