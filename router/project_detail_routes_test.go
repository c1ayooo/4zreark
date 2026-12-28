package router

import (
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/c1ayooo/4zreark/config"
)

// 资产组详情页聚合接口（契约 docs/contracts/project-detail.md）两条只读路由必须注册。
// 快照测试靠环境变量门控（routes_snapshot_test.go），常规 CI 覆盖不到；这里常开，
// 防后续重构静默移除。模式与 router_test.go 的 TestMCPAndAPIKeyRoutesRegistered 一致。
func TestProjectCollectionOverviewRoutesRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 部分 handler 构造时读取全局配置；测试不连库，只加载 YAML。
	config.LoadConfig("../config/config.yaml")
	r := SetupRouter()

	routes := make(map[string]bool, len(r.Routes()))
	for _, route := range r.Routes() {
		routes[route.Method+" "+route.Path] = true
	}

	for _, want := range []string{
		"GET /api/projects/:id/collection-overview",
		"GET /api/projects/:id/ports",
	} {
		if !routes[want] {
			t.Errorf("缺少路由 %s", want)
		}
	}
}
