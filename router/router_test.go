package router

import (
	"testing"

	"github.com/c1ayooo/4zreark/config"

	"github.com/gin-gonic/gin"
)

// 路由表是外部接入的契约：MCP 端点与 API key 管理接口都不能被后续重构静默移除。
func TestMCPAndAPIKeyRoutesRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 部分 handler 构造时读取全局配置；测试不连库，只加载 YAML。
	config.LoadConfig("../config/config.yaml")
	r := SetupRouter()

	routes := make(map[string]bool, len(r.Routes()))
	for _, route := range r.Routes() {
		routes[route.Method+" "+route.Path] = true
	}

	for _, want := range []string{
		"POST /api/mcp",
		"GET /api/mcp",
		"DELETE /api/mcp",
		"GET /api/mcp/skill.md",
		"GET /api/api-keys",
		"POST /api/api-keys",
		"PUT /api/api-keys/:id",
		"DELETE /api/api-keys/:id",
		"GET /api/mcp-governance",
		"PUT /api/mcp-governance/tools/:name",
		"PUT /api/mcp-governance/rate-limit",
	} {
		if !routes[want] {
			t.Errorf("缺少路由 %s", want)
		}
	}
}

// TestCollectionTargetsRoutesRegistered 断言采集目标页依赖的两条新路由已注册：
// 合并表只读聚合与种子启停（UI-DESIGN §6.24，契约 docs/contracts/collection-targets.md）。
// 快照测试靠环境变量门控，常规 CI 覆盖不到；这里常开，防后续重构静默移除。
func TestCollectionTargetsRoutesRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 部分 handler 构造时读取全局配置；测试不连库，只加载 YAML。
	config.LoadConfig("../config/config.yaml")
	r := SetupRouter()

	routes := make(map[string]bool, len(r.Routes()))
	for _, route := range r.Routes() {
		routes[route.Method+" "+route.Path] = true
	}

	for _, want := range []string{
		"GET /api/collection/targets",
		"PUT /api/seeds/:id",
	} {
		if !routes[want] {
			t.Errorf("缺少路由 %s", want)
		}
	}
}
