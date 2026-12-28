package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// 四档范围的角色收口自测（api/assets_handler.go ListAssets）：
//   - all 档仅 admin/operator（判定在 handler 内，不依赖数据库——与路由层的
//     RequirePermission 不同，后者查库，单测无库时只会 1007，测不了角色语义）；
//   - group 档缺 group_id 明确 400；
//   - 其余档不设角色门槛（asset:read 由路由层管）。
//
// 断言口径：未初始化数据层时，越过本 handler 收口的请求得到业务错误 200/1007，
// 而不是 403——403 只可能来自本文件的角色判定。
func TestListAssetsScopeTierRoleGate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newRouter := func(role string) *gin.Engine {
		r := gin.New()
		protected := r.Group("/api")
		protected.Use(func(c *gin.Context) {
			c.Set("role", role)
			c.Set("user_id", "507f1f77bcf86cd799439011")
			c.Set("username", "tester")
			c.Next()
		})
		protected.GET("/assets", func(c *gin.Context) { NewAssetHandler().ListAssets(c) })
		return r
	}

	for _, role := range []string{"admin", "operator"} {
		w := httptest.NewRecorder()
		newRouter(role).ServeHTTP(w, httptest.NewRequest("GET", "/api/assets?scope_tier=all", nil))
		if w.Code == http.StatusForbidden {
			t.Fatalf("角色 %s 的 all 档不应被 403：%s", role, w.Body.String())
		}
	}

	// viewer 传 all 档 → 403（alias ?scope= 同样收口）
	for _, raw := range []string{"?scope_tier=all", "?scope=all"} {
		w := httptest.NewRecorder()
		newRouter("viewer").ServeHTTP(w, httptest.NewRequest("GET", "/api/assets"+raw, nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("viewer 传 %s 应返回 403，实际 %d：%s", raw, w.Code, w.Body.String())
		}
	}

	// group 档缺 group_id → 400
	w := httptest.NewRecorder()
	newRouter("viewer").ServeHTTP(w, httptest.NewRequest("GET", "/api/assets?scope_tier=group", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("group 档缺 group_id 应返回 400，实际 %d：%s", w.Code, w.Body.String())
	}

	// viewer 传 managed/project 档 → 不设角色门槛（无库时业务 1007，而非 403）
	for _, raw := range []string{"?scope_tier=managed", "?scope_tier=project", ""} {
		w := httptest.NewRecorder()
		newRouter("viewer").ServeHTTP(w, httptest.NewRequest("GET", "/api/assets"+raw, nil))
		if w.Code == http.StatusForbidden {
			t.Fatalf("viewer 传 %s 不应在 handler 层被 403：%s", raw, w.Body.String())
		}
	}
}
