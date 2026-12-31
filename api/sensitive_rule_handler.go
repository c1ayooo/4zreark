package api

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
)

// SensitiveRuleHandler 是敏感规则运营层的 HTTP 入口（规则 CRUD/启停/正则测试、
// 结果统计、命中原文与上下文回查）。
//
// 权限：读接口要求 governance:read，写接口要求 governance:write。
// 命中原文/响应体快照属于敏感数据，回查接口只挂治理读权限，不写入日志与导出包。
type SensitiveRuleHandler struct {
	svc *service.SensitiveRuleService
}

// NewSensitiveRuleHandler 创建 handler（服务构造时会尽力从数据库加载启用规则）。
func NewSensitiveRuleHandler() *SensitiveRuleHandler {
	return &SensitiveRuleHandler{svc: service.NewSensitiveRuleService()}
}

// NewSensitiveRuleHandlerWithService 用注入的服务构造 handler（单测/嵌入用）。
func NewSensitiveRuleHandlerWithService(svc *service.SensitiveRuleService) *SensitiveRuleHandler {
	return &SensitiveRuleHandler{svc: svc}
}

func (h *SensitiveRuleHandler) service() *service.SensitiveRuleService {
	if h != nil && h.svc != nil {
		return h.svc
	}
	return service.NewSensitiveRuleService()
}

// RegisterSensitiveRuleRoutes 在已鉴权的 protected 路由组（由 router 挂 /api 与
// JWT/API Key 中间件）上注册敏感规则运营层路由。不修改 router/router.go 本身：
//
//	GET    /api/sensitive-rules
//	POST   /api/sensitive-rules
//	GET    /api/sensitive-rules/stats
//	POST   /api/sensitive-rules/test
//	POST   /api/sensitive-rules/refresh
//	PUT    /api/sensitive-rules/:id
//	DELETE /api/sensitive-rules/:id
//	POST   /api/sensitive-rules/:id/toggle
//	GET    /api/sensitive-results/:result_id/body
func RegisterSensitiveRuleRoutes(protected *gin.RouterGroup) {
	h := NewSensitiveRuleHandler()
	g := protected.Group("/sensitive-rules")
	{
		g.GET("", middleware.RequirePermission("governance:read"), h.List)
		g.GET("/stats", middleware.RequirePermission("governance:read"), h.Stats)

		g.POST("", middleware.RequirePermission("governance:write"), h.Create)
		g.POST("/test", middleware.RequirePermission("governance:write"), h.Test)
		g.POST("/refresh", middleware.RequirePermission("governance:write"), h.Refresh)
		g.PUT("/:id", middleware.RequirePermission("governance:write"), h.Update)
		g.DELETE("/:id", middleware.RequirePermission("governance:write"), h.Delete)
		g.POST("/:id/toggle", middleware.RequirePermission("governance:write"), h.Toggle)
	}
	protected.GET("/sensitive-results/:result_id/body", middleware.RequirePermission("governance:read"), h.GetResultBody)
}

// parseSensitiveRuleID 解析路径参数 :id（正整数）。
func parseSensitiveRuleID(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("规则 ID 不合法")
	}
	return id, nil
}

// parseSensitiveRuleEnabled 解析列表筛选的 enabled 查询参数：空为 nil，true/false/1/0 大小写不敏感。
func parseSensitiveRuleEnabled(raw string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return nil, nil
	case "true", "1":
		v := true
		return &v, nil
	case "false", "0":
		v := false
		return &v, nil
	default:
		return nil, fmt.Errorf("enabled 只能是 true 或 false")
	}
}

// parseSensitiveProjectID 解析 project_id 查询参数：空为 0，非法或负数报错。
func parseSensitiveProjectID(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 0 {
		return 0, fmt.Errorf("project_id 不合法")
	}
	return id, nil
}

// parseSensitiveStatsDays 解析 days 查询参数：空或 0 取默认 30，负数/非数字报错，上限由 service 截断。
func parseSensitiveStatsDays(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return service.SensitiveRuleStatsDefaultDays, nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 0 {
		return 0, fmt.Errorf("days 不合法")
	}
	if days == 0 {
		return service.SensitiveRuleStatsDefaultDays, nil
	}
	return days, nil
}

// writeSensitiveRuleError 把服务/仓储错误映射为 HTTP 状态码。
func writeSensitiveRuleError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrSensitiveRuleInvalid):
		utils.BadRequest(c, err.Error())
	case errors.Is(err, service.ErrSensitiveRuleDuplicate):
		utils.Conflict(c, err.Error())
	case errors.Is(err, repo.ErrDuplicate):
		// 仓储层的唯一约束错误文本偏技术化，统一转成可直接展示给前端的中文提示。
		utils.Conflict(c, "敏感规则名称已存在")
	case errors.Is(err, service.ErrSensitiveRuleBuiltin):
		utils.Forbidden(c, err.Error())
	case errors.Is(err, service.ErrSensitiveRuleNotFound),
		errors.Is(err, service.ErrSensitiveResultNotFound):
		utils.NotFound(c, err.Error())
	case errors.Is(err, repo.ErrNotFound):
		utils.NotFound(c, "记录不存在")
	default:
		utils.InternalError(c, err.Error())
	}
}

// List 是 GET /api/sensitive-rules：按 search / enabled / category 筛选规则列表。
func (h *SensitiveRuleHandler) List(c *gin.Context) {
	enabled, err := parseSensitiveRuleEnabled(c.Query("enabled"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	rules, err := h.service().ListRules(c.Request.Context(), c.Query("search"), enabled, c.Query("category"))
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	if rules == nil {
		rules = []*repo.SensitiveRule{}
	}
	utils.Success(c, gin.H{"items": rules, "total": len(rules)})
}

// Create 是 POST /api/sensitive-rules：新建自定义规则（builtin 恒为 false）。
// 请求体：{"name","pattern","severity","color","category","description","enabled"}。
func (h *SensitiveRuleHandler) Create(c *gin.Context) {
	var patch service.SensitiveRulePatch
	if err := c.ShouldBindJSON(&patch); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON: "+err.Error())
		return
	}
	rule, err := h.service().CreateRule(c.Request.Context(), patch)
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "规则已创建", rule)
}

// Update 是 PUT /api/sensitive-rules/:id：部分更新（缺省字段不变）；内置规则不可改名。
func (h *SensitiveRuleHandler) Update(c *gin.Context) {
	id, err := parseSensitiveRuleID(c.Param("id"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	var patch service.SensitiveRulePatch
	if err := c.ShouldBindJSON(&patch); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON: "+err.Error())
		return
	}
	rule, err := h.service().UpdateRule(c.Request.Context(), id, patch)
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "规则已更新", rule)
}

// Delete 是 DELETE /api/sensitive-rules/:id：删除自定义规则；内置规则返回 403（只能停用）。
func (h *SensitiveRuleHandler) Delete(c *gin.Context) {
	id, err := parseSensitiveRuleID(c.Param("id"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	if err := h.service().DeleteRule(c.Request.Context(), id); err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "规则已删除", gin.H{"id": id})
}

// Toggle 是 POST /api/sensitive-rules/:id/toggle：请求体 {"enabled": true|false} 可省略，
// 省略时取反当前状态。
func (h *SensitiveRuleHandler) Toggle(c *gin.Context) {
	id, err := parseSensitiveRuleID(c.Param("id"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		utils.BadRequest(c, "请求体不是合法 JSON: "+err.Error())
		return
	}
	rule, err := h.service().ToggleRule(c.Request.Context(), id, body.Enabled)
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "规则状态已更新", rule)
}

// Test 是 POST /api/sensitive-rules/test：请求体 {"pattern","text"}，用 Go regexp
// 在内存中试跑，不访问数据库也不修改扫描器规则。返回命中明细（最多 20 条）。
func (h *SensitiveRuleHandler) Test(c *gin.Context) {
	var body struct {
		Pattern string `json:"pattern"`
		Text    string `json:"text"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON: "+err.Error())
		return
	}
	res, err := service.TestSensitivePattern(body.Pattern, body.Text)
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.Success(c, res)
}

// Refresh 是 POST /api/sensitive-rules/refresh：重新从数据库加载启用规则到扫描器。
func (h *SensitiveRuleHandler) Refresh(c *gin.Context) {
	n, err := h.service().Refresh(c.Request.Context())
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "扫描器敏感规则已刷新", gin.H{"active": n})
}

// Stats 是 GET /api/sensitive-rules/stats?project_id=&task_id=&days=：
// 聚合最近 days 天（默认 30，上限 3650）的 type='sensitive' 扫描结果。
func (h *SensitiveRuleHandler) Stats(c *gin.Context) {
	projectID, err := parseSensitiveProjectID(c.Query("project_id"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	days, err := parseSensitiveStatsDays(c.Query("days"))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	stats, err := h.service().GetStats(c.Request.Context(), projectID, c.Query("task_id"), days)
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.Success(c, stats)
}

// GetResultBody 是 GET /api/sensitive-results/:result_id/body?task_id=：
// 回查一条敏感结果的命中原文（matches）、上下文（context/line）与受限响应体快照。
// task_id 可选，传入时结果必须属于该任务，否则 404。要求 governance:read 权限。
func (h *SensitiveRuleHandler) GetResultBody(c *gin.Context) {
	ev, err := h.service().GetSensitiveResultBody(c.Request.Context(), c.Param("result_id"), c.Query("task_id"))
	if err != nil {
		writeSensitiveRuleError(c, err)
		return
	}
	utils.Success(c, ev)
}
