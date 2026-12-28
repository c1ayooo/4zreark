package test

// /github 凭据路由的权限与收口回归（带库）：
//   - operator 无 settings:write → 启停与仓库令牌写入端点 403；
//   - operator 有 asset:read → /api/github-monitor/tokens 只读配额视图 200（回归）；
//   - 旧 /api/github-tokens 七条路由已随收口删除 → 404。
//
// 认证墙先于权限校验：users 表必须先种 operator 行——非 24-hex 的 userID 会被
// IsTokenRevoked 直接判吊销 → 401，到不了权限层的 403。走真实路由表
//（SetupRouterWithWebSocket，与路由快照同源），404 断言才能证明「路由已删」
// 而不是「迷你引擎没注册」。缺 ZRE_PG_PASSWORD 时整体跳过。

import (
	"crypto/md5"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/router"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/stdlib"
)

// permOpUserID 按方案指定种子的 operator 用户 id：substr(md5('perm-op-user'),1,24)，
// 24-hex 才能过 user_repo 的 ObjectIDFromHex 吊销检查。
func permOpUserID() string {
	return fmt.Sprintf("%x", md5.Sum([]byte("perm-op-user")))[:24]
}

// seedPermOperator 种 operator 用户并签发 JWT，返回 bearer token。
func seedPermOperator(t *testing.T) string {
	t.Helper()
	r := sharedRepoTokenRepo(t)
	sqldb := stdlib.OpenDBFromPool(r.Pool())
	uid := permOpUserID()
	// 同名用户先清再种，保证 username 唯一约束不因历史残留炸掉（用例夹具，非共享数据）。
	if _, err := sqldb.Exec(`delete from users where username = 'op-test'`); err != nil {
		t.Fatalf("清理历史夹具用户失败: %v", err)
	}
	if _, err := sqldb.Exec(
		`insert into users (id, username, password, role, token_version)
		 values ($1, 'op-test', 'x', 'operator', 0)`, uid); err != nil {
		t.Fatalf("种 operator 用户失败: %v", err)
	}
	t.Cleanup(func() {
		if _, err := sqldb.Exec(`delete from users where id = $1`, uid); err != nil {
			t.Logf("清理 operator 用户失败: %v", err)
		}
	})
	tok, err := utils.GenerateToken(uid, "op-test", "operator")
	if err != nil {
		t.Fatalf("签发 JWT 失败: %v", err)
	}
	return tok
}

// permGithubEngine 真实路由表（与路由快照同源）；config 必须先加载，
// 部分处理器构造期读配置，缺失会直接退出进程。
func permGithubEngine(t *testing.T) *gin.Engine {
	t.Helper()
	config.LoadConfig("../config/config.yaml")
	return router.SetupRouterWithWebSocket(nil, nil)
}

func permDo(t *testing.T, r *gin.Engine, method, path, body, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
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

func TestOperatorDeniedOnGithubTokenWrite(t *testing.T) {
	r := permGithubEngine(t)
	bearer := seedPermOperator(t)

	// 新增的池启停端点：operator 无 settings:write → 403。
	w := permDo(t, r, http.MethodPatch, "/api/github/tokens/abc123def456/enabled", `{"enabled":false}`, bearer)
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator 打 PATCH /github/tokens/:id/enabled 应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	// 新增的仓库访问令牌写入端点：同权限码 → 403（权限层先于处理器，假令牌不会落库）。
	w = permDo(t, r, http.MethodPut, "/api/github/repo-token", `{"token":"ghp_permtest_aaaabbbbccccdddd"}`, bearer)
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator 打 PUT /github/repo-token 应 403，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestOperatorCanReadGithubMonitorTokens(t *testing.T) {
	r := permGithubEngine(t)
	bearer := seedPermOperator(t)

	// 只读配额视图回归：operator 有 asset:read → 200（掩码列表，不含明文）。
	w := permDo(t, r, http.MethodGet, "/api/github-monitor/tokens", "", bearer)
	if w.Code != http.StatusOK {
		t.Fatalf("operator 打 GET /github-monitor/tokens 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestDeletedGithubTokensRoutesReturn404(t *testing.T) {
	r := permGithubEngine(t)
	bearer := seedPermOperator(t)

	// 收口删除的七条旧路径，认证通过后仍应 404（NoRoute 对 /api 明确回 API 404，
	// 不被 SPA 兜底吞掉）。
	cases := []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/github-tokens", ""},
		{http.MethodPost, "/api/github-tokens", `{}`},
		{http.MethodDelete, "/api/github-tokens/abc123def456", ""},
		{http.MethodPatch, "/api/github-tokens/abc123def456/enabled", `{"enabled":true}`},
		{http.MethodPost, "/api/github-tokens/abc123def456/refresh", ""},
		{http.MethodPost, "/api/github-tokens/refresh", ""},
		{http.MethodPost, "/api/github-tokens/prune", ""},
	}
	for _, tc := range cases {
		w := permDo(t, r, tc.method, tc.path, tc.body, bearer)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s 已删除应 404，实际 %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}
