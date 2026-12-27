package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// TestRegisterExportRoutes 导出命名空间的路由形态与参数解析。
// gin 的参数节点捕获整段（findWildcard 到 / 才结束），:id.xlsx 注册出来的
// 参数键是 "id.xlsx"、捕获值带 .xlsx 后缀——这里验证两条路径都能注册、
// handler 剥后缀后拿到的才是纯 ID。注册与参数解析不依赖数据库，
// 合法 ID 走到业务层会拿到「仓储未初始化」的业务错误（HTTP 200 + 非零 code）。
func TestRegisterExportRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	protected := r.Group("/api")
	protected.Use(func(c *gin.Context) {
		c.Set("role", "admin")
		c.Set("user_id", "507f1f77bcf86cd799439011")
		c.Set("username", "tester")
		c.Next()
	})
	RegisterExportRoutes(protected)

	got := map[string]bool{}
	for _, ri := range r.Routes() {
		got[ri.Method+" "+ri.Path] = true
	}
	for _, want := range []string{
		"GET /api/exports/tasks/:id.xlsx",
		"GET /api/exports/assets.xlsx",
	} {
		if !got[want] {
			t.Fatalf("缺少路由 %s", want)
		}
	}

	// 非法任务 ID：剥掉 .xlsx 后缀校验，返回 400。
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/exports/tasks/not-an-id.xlsx", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法任务 ID 应返回 400，实际 %d：%s", w.Code, w.Body.String())
	}

	// 合法任务 ID：参数解析通过，进入业务层（无数据库 → 业务错误码，HTTP 200）。
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/exports/tasks/507f1f77bcf86cd799439011.xlsx", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("合法任务 ID 应进入业务层（HTTP 200），实际 %d：%s", w.Code, w.Body.String())
	}
	var body struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应体不是 JSON 包：%v", err)
	}
	if body.Code != utils.ErrCodeDatabaseError {
		t.Fatalf("未初始化数据层应返回业务错误码 %d，实际 %d（%s）",
			utils.ErrCodeDatabaseError, body.Code, body.Message)
	}
}

// TestExportAssetsXlsxAllTierRoleGate assets.xlsx 的 all 档角色收口：
// 仅 admin/operator 可传 scope_tier=all，其余角色 403（与 /api/assets 同一判定）。
// 这里直接挂处理器做单元级验证：生产链上还有 RequirePermission("asset:read")，
// 而它在无数据库环境会对非 admin 角色先行以业务错误码中止（middleware.RequireAnyPermission
// 查权限表需要连接池），端到端 403 只有在集成环境才能观察。
func TestExportAssetsXlsxAllTierRoleGate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newRouter := func(role string) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("role", role)
			c.Set("user_id", "507f1f77bcf86cd799439011")
			c.Set("username", "tester")
			c.Next()
		})
		h := NewExportHandler()
		r.GET("/api/exports/assets.xlsx", h.ExportAssetsXlsx)
		return r
	}

	for _, role := range []string{"admin", "operator"} {
		w := httptest.NewRecorder()
		newRouter(role).ServeHTTP(w, httptest.NewRequest("GET", "/api/exports/assets.xlsx?scope_tier=all", nil))
		// 角色放行后进入业务层；未初始化数据层 → 业务错误码（HTTP 200），而不是 403。
		if w.Code == http.StatusForbidden {
			t.Fatalf("角色 %s 的 all 档不应被 403：%s", role, w.Body.String())
		}
	}

	w := httptest.NewRecorder()
	newRouter("viewer").ServeHTTP(w, httptest.NewRequest("GET", "/api/exports/assets.xlsx?scope_tier=all", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer 传 scope_tier=all 应返回 403，实际 %d：%s", w.Code, w.Body.String())
	}

	// 非法档位回落 project 默认档，任何角色都不因档位名被 403。
	w = httptest.NewRecorder()
	newRouter("viewer").ServeHTTP(w, httptest.NewRequest("GET", "/api/exports/assets.xlsx?scope_tier=whatever", nil))
	if w.Code == http.StatusForbidden {
		t.Fatalf("非法档位应回落 project 而不是 403：%s", w.Body.String())
	}
}
