package api

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/gin-gonic/gin"
)

// CruiseHandler 巡航任务处理器
type CruiseHandler struct {
	cruiseService *service.CruiseService
}

// NewCruiseHandler 创建巡航处理器
func NewCruiseHandler() *CruiseHandler {
	return &CruiseHandler{
		cruiseService: service.NewCruiseService(),
	}
}

// GetCruiseService 获取巡航服务（用于启动调度器）
func (h *CruiseHandler) GetCruiseService() *service.CruiseService {
	return h.cruiseService
}

// CreateCruise 创建巡航任务
// @Summary 创建巡航任务
// @Tags Cruise
// @Accept json
// @Produce json
// @Param request body models.CruiseTaskCreateRequest true "巡航任务信息"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises [post]
func (h *CruiseHandler) CreateCruise(c *gin.Context) {
	var req models.CruiseTaskCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		log.Printf("[CruiseHandler] Failed to bind JSON: %v", err)
		utils.Error(c, http.StatusBadRequest, "Invalid request: "+err.Error())
		return
	}

	log.Printf("[CruiseHandler] Creating cruise: %s, targets: %v", req.Name, req.Targets)

	// 验证必填字段
	if req.Name == "" {
		log.Printf("[CruiseHandler] Name is empty")
		utils.Error(c, http.StatusBadRequest, "Name is required")
		return
	}
	if req.CronExpr == "" {
		log.Printf("[CruiseHandler] CronExpr is empty")
		utils.Error(c, http.StatusBadRequest, "Cron expression is required")
		return
	}
	if req.ProjectID <= 0 {
		utils.Error(c, http.StatusBadRequest, "Project is required")
		return
	}
	source := strings.ToLower(strings.TrimSpace(req.TargetSource))
	if source == "" {
		source = models.CruiseTargetSourceStatic
	}
	if source != models.CruiseTargetSourceStatic && source != models.CruiseTargetSourceProject {
		utils.Error(c, http.StatusBadRequest, "Invalid target source")
		return
	}
	if source == models.CruiseTargetSourceStatic && len(req.Targets) == 0 {
		log.Printf("[CruiseHandler] Targets is empty")
		utils.Error(c, http.StatusBadRequest, "At least one target is required for static mode")
		return
	}

	// 获取用户ID
	userID, exists := c.Get("user_id")
	if !exists {
		log.Printf("[CruiseHandler] User not authenticated")
		utils.Error(c, http.StatusUnauthorized, "User not authenticated")
		return
	}
	userObjID, _ := oid.ObjectIDFromHex(userID.(string))
	log.Printf("[CruiseHandler] UserID: %s", userObjID.Hex())

	// 获取工作区ID（可选）
	var workspaceID oid.ObjectID
	if wsID := c.GetHeader("X-Workspace-ID"); wsID != "" {
		workspaceID, _ = oid.ObjectIDFromHex(wsID)
		log.Printf("[CruiseHandler] WorkspaceID: %s", workspaceID.Hex())
	} else {
		log.Printf("[CruiseHandler] No WorkspaceID provided")
	}

	cruise, err := h.cruiseService.CreateCruise(&req, userObjID, workspaceID)
	if err != nil {
		log.Printf("[CruiseHandler] Failed to create cruise: %v", err)
		utils.Error(c, http.StatusInternalServerError, "Failed to create cruise: "+err.Error())
		return
	}

	log.Printf("[CruiseHandler] Successfully created cruise: %s", cruise.ID.Hex())
	maskCruiseDigital(cruise)
	utils.Success(c, cruise)
}

// UpdateCruise 更新巡航任务
// @Summary 更新巡航任务
// @Tags Cruise
// @Accept json
// @Produce json
// @Param id path string true "巡航任务ID"
// @Param request body models.CruiseTaskUpdateRequest true "更新信息"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id} [put]
func (h *CruiseHandler) UpdateCruise(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	var req models.CruiseTaskUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Error(c, http.StatusBadRequest, "Invalid request: "+err.Error())
		return
	}

	if err := h.cruiseService.UpdateCruise(cruiseID, &req); err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to update cruise: "+err.Error())
		return
	}

	utils.Success(c, gin.H{"message": "Cruise updated successfully"})
}

// DeleteCruise 删除巡航任务
// @Summary 删除巡航任务
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id} [delete]
func (h *CruiseHandler) DeleteCruise(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	if err := h.cruiseService.DeleteCruise(cruiseID); err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to delete cruise: "+err.Error())
		return
	}

	utils.Success(c, gin.H{"message": "Cruise deleted successfully"})
}

// maskCruiseDigital 数字资产会话的 password/cookie 是凭据（硬规则 6：API 响应
// 不含明文）：输出统一掩码；更新时服务层按星号串保住真值。
func maskCruiseDigital(cruise *models.CruiseTask) {
	if cruise == nil {
		return
	}
	cruise.Digital.Password = maskSecret(cruise.Digital.Password)
	cruise.Digital.Cookie = maskSecret(cruise.Digital.Cookie)
}

// GetCruise 获取单个巡航任务
// @Summary 获取巡航任务详情
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id} [get]
func (h *CruiseHandler) GetCruise(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	cruise, err := h.cruiseService.GetCruise(cruiseID)
	if err != nil {
		utils.Error(c, http.StatusNotFound, "Cruise not found")
		return
	}

	maskCruiseDigital(cruise)
	utils.Success(c, cruise)
}

// ListCruises 列出巡航任务
// @Summary 列出巡航任务
// @Tags Cruise
// @Param page query int false "页码" default(1)
// @Param pageSize query int false "每页数量" default(10)
// @Param search query string false "搜索关键词"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises [get]
func (h *CruiseHandler) ListCruises(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("pageSize", "10"))
	search := c.Query("search")

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}

	// 获取工作区ID（可选）
	var workspaceID oid.ObjectID
	if wsID := c.GetHeader("X-Workspace-ID"); wsID != "" {
		workspaceID, _ = oid.ObjectIDFromHex(wsID)
	}

	cruises, total, err := h.cruiseService.ListCruises(workspaceID, page, pageSize, search)
	if err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to list cruises: "+err.Error())
		return
	}

	for i := range cruises {
		maskCruiseDigital(&cruises[i])
	}

	utils.Success(c, gin.H{
		"items":    cruises,
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
	})
}

// EnableCruise 启用巡航任务
// @Summary 启用巡航任务
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id}/enable [post]
func (h *CruiseHandler) EnableCruise(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	if err := h.cruiseService.EnableCruise(cruiseID); err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to enable cruise: "+err.Error())
		return
	}

	utils.Success(c, gin.H{"message": "Cruise enabled successfully"})
}

// DisableCruise 禁用巡航任务
// @Summary 禁用巡航任务
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id}/disable [post]
func (h *CruiseHandler) DisableCruise(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	if err := h.cruiseService.DisableCruise(cruiseID); err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to disable cruise: "+err.Error())
		return
	}

	utils.Success(c, gin.H{"message": "Cruise disabled successfully"})
}

// RunNow 立即执行巡航任务
// @Summary 立即执行一次巡航任务
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id}/run [post]
func (h *CruiseHandler) RunNow(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	if err := h.cruiseService.RunNow(cruiseID); err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to run cruise: "+err.Error())
		return
	}

	utils.Success(c, gin.H{"message": "Cruise execution started"})
}

// BatchCruiseOps 批量操作巡航：立即执行 / 启用 / 停用
// POST /api/cruises/batch
// 逐项复用既有单巡航 service 方法（run 允许禁用态手动执行、enable 遇 running 拒绝等
// 语义同源），单项失败不中断其余项；响应 data 带 results（逐项）＋ ok / failed 计数。
func (h *CruiseHandler) BatchCruiseOps(c *gin.Context) {
	var req struct {
		Action string   `json:"action"`
		IDs    []string `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}
	if len(req.IDs) == 0 {
		utils.BadRequest(c, "ids 不能为空")
		return
	}
	if len(req.IDs) > service.CruiseBatchMaxIDs {
		utils.BadRequest(c, "单次批量最多 100 个巡航任务")
		return
	}

	okCount, failedCount, items := h.cruiseService.BatchCruiseAction(req.Action, req.IDs)
	utils.SuccessWithMessage(c, fmt.Sprintf("成功 %d · 失败 %d", okCount, failedCount), gin.H{
		"results": items,
		"ok":      okCount,
		"failed":  failedCount,
	})
}

// GetCruiseLogs 获取巡航执行日志
// @Summary 获取巡航执行日志
// @Tags Cruise
// @Param id path string true "巡航任务ID"
// @Param page query int false "页码" default(1)
// @Param pageSize query int false "每页数量" default(10)
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/{id}/logs [get]
func (h *CruiseHandler) GetCruiseLogs(c *gin.Context) {
	cruiseID := c.Param("id")
	if cruiseID == "" {
		utils.Error(c, http.StatusBadRequest, "Cruise ID is required")
		return
	}

	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("pageSize", "10"))

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}

	logs, total, err := h.cruiseService.GetCruiseLogs(cruiseID, page, pageSize)
	if err != nil {
		utils.Error(c, http.StatusInternalServerError, "Failed to get logs: "+err.Error())
		return
	}

	utils.Success(c, gin.H{
		"items":    logs,
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
	})
}

// PreviewProjectTargets 预览项目整体资产会派生出的巡航目标
// @Summary 预览项目派生的巡航目标
// @Tags Cruise
// @Param project_id query int true "项目ID"
// @Param target_type query string false "目标类型" default(domain)
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/preview-targets [get]
func (h *CruiseHandler) PreviewProjectTargets(c *gin.Context) {
	projectID, err := strconv.ParseInt(c.Query("project_id"), 10, 64)
	if err != nil || projectID <= 0 {
		utils.Error(c, http.StatusBadRequest, "Invalid project_id")
		return
	}
	targetType := c.DefaultQuery("target_type", "domain")

	preview, err := h.cruiseService.PreviewProjectTargets(projectID, targetType)
	if err != nil {
		utils.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	utils.Success(c, preview)
}

// GetCruiseStats 获取巡航统计
// @Summary 获取巡航统计信息
// @Tags Cruise
// @Success 200 {object} utils.Response
// @Router /api/v1/cruises/stats [get]
func (h *CruiseHandler) GetCruiseStats(c *gin.Context) {
	// 获取工作区ID（可选）
	var workspaceID oid.ObjectID
	if wsID := c.GetHeader("X-Workspace-ID"); wsID != "" {
		workspaceID, _ = oid.ObjectIDFromHex(wsID)
	}

	stats := h.cruiseService.GetStats(workspaceID)
	utils.Success(c, stats)
}
