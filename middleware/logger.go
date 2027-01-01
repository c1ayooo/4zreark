package middleware

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/gin-gonic/gin"
)

// OperationLogMiddleware logs user operations
func OperationLogMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// 审计只记录「已认证的 API 写操作」：GET/HEAD/OPTIONS 是读请求；
		// 非 /api/ 的写请求可能是公网扫描器打到 SPA 路由的噪声。
		// 本中间件注册在全局、早于 AuthMiddleware，所以先只按方法/路径预筛；
		// 认证身份要等 c.Next() 走完受保护路由后再判断（见下方）。
		if !isAuditableRequest(c) {
			c.Next()
			return
		}

		startTime := time.Now()

		c.Next()
		// AuthMiddleware 在 c.Next() 内运行并写入 user_id/username/api_key。
		// 未认证或认证失败的请求不记成功审计。
		if !isAuditedOperation(c) {
			return
		}

		// Get user info from context
		userID, _ := c.Get("user_id")
		username, _ := c.Get("username")

		// Create operation log
		log := models.OperationLog{
			Action:    c.Request.Method,
			Module:    getModuleFromPath(c.Request.URL.Path),
			Target:    c.Request.URL.Path,
			IP:        c.ClientIP(),
			UserAgent: c.Request.UserAgent(),
			Status:    getStatusFromCode(c.Writer.Status()),
			CreatedAt: startTime,
		}

		if userIDStr, ok := userID.(string); ok && userIDStr != "" {
			objID, _ := oid.ObjectIDFromHex(userIDStr)
			log.UserID = objID
		}
		if usernameStr, ok := username.(string); ok {
			log.Username = usernameStr
		}
		// 外部平台 / MCP 走 API key，没有用户上下文；
		// 把 key 名记进审计，便于区分调用来源。
		if keyVal, ok := c.Get("api_key"); ok {
			if key, ok := keyVal.(*repo.APIKey); ok && key != nil {
				log.Username = "apikey:" + key.Name
			}
		}

		// Save log asynchronously
		go saveOperationLog(log)
	}
}

// isAuditableRequest 是写审计的请求级预筛：仅非只读的 /api 写请求。
func isAuditableRequest(c *gin.Context) bool {
	switch c.Request.Method {
	case "GET", "HEAD", "OPTIONS":
		return false
	}
	if !strings.HasPrefix(c.Request.URL.Path, "/api/") {
		return false
	}
	return true
}

// isAuditedOperation 判断一次请求是否应写入操作审计。
// 依赖鉴权中间件写入的 user_id / username / api_key 上下文；必须在
// c.Next() 返回后调用（中间件全局注册时 AuthMiddleware 尚未运行）。
func isAuditedOperation(c *gin.Context) bool {
	if !isAuditableRequest(c) {
		return false
	}
	if v, ok := c.Get("user_id"); ok && v != nil && v != "" {
		return true
	}
	if v, ok := c.Get("username"); ok && v != nil && v != "" {
		return true
	}
	if v, ok := c.Get("api_key"); ok && v != nil {
		return true
	}
	return false
}

func saveOperationLog(entry models.OperationLog) {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := r.Audits().Add(ctx, &entry); err != nil {
		log.Printf("[audit] 写操作日志失败: %v", err)
	}
}

func getModuleFromPath(path string) string {
	modules := map[string]string{
		"/api/auth":     "认证",
		"/api/user":     "用户管理",
		"/api/asset":    "资产管理",
		"/api/task":     "任务管理",
		"/api/vuln":     "漏洞管理",
		"/api/node":     "节点管理",
		"/api/plugin":   "插件管理",
		"/api/system":   "系统设置",
		"/api/mcp":      "MCP 接入",
		"/api/api-keys": "MCP 接入",
	}

	for prefix, module := range modules {
		if len(path) >= len(prefix) && path[:len(prefix)] == prefix {
			return module
		}
	}
	return "其他"
}

func getStatusFromCode(code int) int {
	if code >= 200 && code < 400 {
		return 1
	}
	return 0
}
