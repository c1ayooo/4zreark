package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestIsAuditedOperation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name   string
		method string
		path   string
		ctx    map[string]any
		want   bool
	}{
		{"authenticated POST api", http.MethodPost, "/api/tasks", map[string]any{"user_id": "u1"}, true},
		{"authenticated PUT via username", http.MethodPut, "/api/settings", map[string]any{"username": "admin"}, true},
		{"api key DELETE", http.MethodDelete, "/api/api-keys/1", map[string]any{"api_key": &struct{}{}}, true},
		{"unauthenticated POST api", http.MethodPost, "/api/login", nil, false},
		{"public POST pages", http.MethodPost, "/assets", map[string]any{"user_id": "u1"}, false},
		{"authenticated GET api", http.MethodGet, "/api/tasks", map[string]any{"user_id": "u1"}, false},
		{"authenticated HEAD api", http.MethodHead, "/api/tasks", map[string]any{"user_id": "u1"}, false},
		{"authenticated OPTIONS api", http.MethodOptions, "/api/tasks", map[string]any{"user_id": "u1"}, false},
		{"empty context value", http.MethodPost, "/api/tasks", map[string]any{"user_id": ""}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(tc.method, tc.path, nil)
			for k, v := range tc.ctx {
				c.Set(k, v)
			}
			if got := isAuditedOperation(c); got != tc.want {
				t.Fatalf("isAuditedOperation = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAuditPrefilterDoesNotNeedActorBeforeAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 复现中间件顺序：OperationLogMiddleware 在全局注册、早于 AuthMiddleware。
	// 入口时没有 user_id，仍需放行到 c.Next()，等鉴权中间件写入上下文后落审计。
	r := gin.New()
	r.Use(func(c *gin.Context) {
		// 占位：验证仅靠请求形状即可进入审计流程。
		if !isAuditableRequest(c) {
			t.Fatal("受保护的 API 写请求应在认证前进入审计中间件")
		}
		c.Next()
	})
	r.POST("/api/tasks", func(c *gin.Context) {
		c.Set("user_id", "u1")
		c.Set("username", "admin")
		c.Status(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", nil)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}
