package api

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/gin-gonic/gin"
)

type TaskHandler struct {
	taskService *service.TaskService
}

func NewTaskHandler() *TaskHandler {
	return &TaskHandler{
		taskService: service.NewTaskService(),
	}
}

// maskTaskEngineKeys 任务 API 输出统一掩码测绘引擎 key（回显掩码、不泄明文；
// 真值只在执行期使用）。历史任务行里可能存有明文 key（旧版盖章落库），这里兜底。
func maskTaskEngineKeys(task *models.Task) {
	if task == nil {
		return
	}
	task.Config.FofaKey = maskSecret(task.Config.FofaKey)
	task.Config.HunterKey = maskSecret(task.Config.HunterKey)
	task.Config.QuakeKey = maskSecret(task.Config.QuakeKey)
	task.Config.ZoomeyeKey = maskSecret(task.Config.ZoomeyeKey)
	task.Config.ShodanKey = maskSecret(task.Config.ShodanKey)
	task.Config.SecurityTrailsKey = maskSecret(task.Config.SecurityTrailsKey)
}

// mergeMaskedTaskKeys 更新任务时保住掩码回显：前端回传 "abcd****wxyz" 的字段
// 用库里的原值替换，避免把真值覆盖成星号导致引擎失效。
func mergeMaskedTaskKeys(cfg map[string]interface{}, existing *models.TaskConfig) {
	if cfg == nil || existing == nil {
		return
	}
	pairs := map[string]*string{
		"fofa_key":           &existing.FofaKey,
		"hunter_key":         &existing.HunterKey,
		"quake_key":          &existing.QuakeKey,
		"zoomeye_key":        &existing.ZoomeyeKey,
		"shodan_key":         &existing.ShodanKey,
		"securitytrails_key": &existing.SecurityTrailsKey,
	}
	for k, ref := range pairs {
		v, ok := cfg[k].(string)
		if !ok || !strings.Contains(v, "****") {
			continue
		}
		cfg[k] = *ref
	}
}

// ListTasks lists tasks with filtering and pagination
// GET /api/tasks
func (h *TaskHandler) ListTasks(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	workspaceID := c.Query("workspace_id")
	taskType := c.Query("type")
	status := c.Query("status")
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}

	if cursor, hasCursor := c.GetQuery("cursor"); hasCursor {
		tasks, next, hasMore, err := h.taskService.ListTasksCursor(workspaceID, taskType, status, projectID, cursor, pageSize)
		if err != nil {
			utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
			return
		}
		for _, t := range tasks {
			maskTaskEngineKeys(t)
		}
		c.JSON(200, gin.H{
			"code": 0, "message": "success", "data": tasks,
			"total": 0, "page": 1, "size": pageSize,
			"next_cursor": next, "has_more": hasMore,
		})
		return
	}

	tasks, total, err := h.taskService.ListTasks(workspaceID, taskType, status, projectID, page, pageSize)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}

	for _, t := range tasks {
		maskTaskEngineKeys(t)
	}

	utils.SuccessWithPagination(c, tasks, total, page, pageSize)
}

// GetTask gets a single task by ID
// GET /api/tasks/:id
func (h *TaskHandler) GetTask(c *gin.Context) {
	taskID := c.Param("id")

	task, err := h.taskService.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}

	maskTaskEngineKeys(task)

	utils.Success(c, task)
}

// GetTaskThrottle GET /api/tasks/:id/throttle — 覆盖项、实际生效值与全局工具预算。
func (h *TaskHandler) GetTaskThrottle(c *gin.Context) {
	status, err := h.taskService.GetTaskThrottle(c.Param("id"))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			utils.NotFound(c, err.Error())
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, status)
}

// PutTaskThrottle PUT /api/tasks/:id/throttle — 全量替换覆盖项；{} 恢复任务默认。
func (h *TaskHandler) PutTaskThrottle(c *gin.Context) {
	var override models.TaskThrottle
	if err := c.ShouldBindJSON(&override); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}
	if err := h.taskService.SetTaskThrottle(c.Param("id"), &override); err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidTaskThrottle):
			utils.BadRequest(c, err.Error())
		case errors.Is(err, repo.ErrNotFound):
			utils.NotFound(c, err.Error())
		default:
			utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		}
		return
	}
	status, err := h.taskService.GetTaskThrottle(c.Param("id"))
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "运行节奏已更新", status)
}

// CreateTask creates a new task
// POST /api/tasks
func (h *TaskHandler) CreateTask(c *gin.Context) {
	userID, _ := c.Get("user_id")

	var req struct {
		WorkspaceID string            `json:"workspace_id"`
		ProjectID   int64             `json:"project_id"`
		Name        string            `json:"name" binding:"required"`
		Description string            `json:"description"`
		Type        models.TaskType   `json:"type" binding:"required"`
		Targets     []string          `json:"targets" binding:"required"`
		TargetType  string            `json:"target_type" binding:"required"`
		Config      models.TaskConfig `json:"config"`
		Tags        []string          `json:"tags"`
		NodeID      string            `json:"node_id"`
		// EgressID 任务出口（代理池行 id，可选）：端口扫描 / 目录扫描 / 爬虫经该 SOCKS5
		// 出口出网。只是个引用；出口 URL 不进任务配置与任何响应。
		EgressID int64 `json:"egress_id"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	task := &models.Task{
		ProjectID:   req.ProjectID,
		Name:        req.Name,
		Description: req.Description,
		Type:        req.Type,
		Targets:     req.Targets,
		TargetType:  req.TargetType,
		Config:      req.Config,
		Tags:        req.Tags,
		NodeID:      req.NodeID,
		EgressID:    req.EgressID,
	}

	if req.WorkspaceID != "" {
		wsID, _ := oid.ObjectIDFromHex(req.WorkspaceID)
		task.WorkspaceID = wsID
	}

	if userID != nil {
		uid, _ := oid.ObjectIDFromHex(userID.(string))
		task.CreatedBy = uid
	}

	task.ResultStats = models.TaskResultStats{
		TotalTargets: len(req.Targets),
	}

	if err := h.taskService.CreateTask(task); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "创建成功", gin.H{"id": task.ID.Hex()})
}

// UpdateTask updates a task
// PUT /api/tasks/:id
func (h *TaskHandler) UpdateTask(c *gin.Context) {
	taskID := c.Param("id")

	var req map[string]interface{}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	// Remove protected fields
	delete(req, "id")
	delete(req, "_id")
	delete(req, "created_at")
	delete(req, "status")

	// config 里的引擎 key 是掩码回显：更新前用库里的真值替换回传的星号串。
	if rawCfg, ok := req["config"].(map[string]interface{}); ok {
		if existing, gerr := h.taskService.GetTaskByID(taskID); gerr == nil {
			mergeMaskedTaskKeys(rawCfg, &existing.Config)
		}
	}

	if err := h.taskService.UpdateTask(taskID, req); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "更新成功", nil)
}

// DeleteTask deletes a task
// DELETE /api/tasks/:id
func (h *TaskHandler) DeleteTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.DeleteTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "删除成功", nil)
}

// StartTask starts a task
// POST /api/tasks/:id/start
func (h *TaskHandler) StartTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.StartTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeTaskRunning, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已启动", nil)
}

// PauseTask pauses a task
// POST /api/tasks/:id/pause
func (h *TaskHandler) PauseTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.PauseTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已暂停", nil)
}

// ResumeTask resumes a paused task
// POST /api/tasks/:id/resume
func (h *TaskHandler) ResumeTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.ResumeTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已恢复", nil)
}

// CancelTask cancels a task
// POST /api/tasks/:id/cancel
func (h *TaskHandler) CancelTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.CancelTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已取消", nil)
}

// RetryTask retries a failed task
// POST /api/tasks/:id/retry
func (h *TaskHandler) RetryTask(c *gin.Context) {
	taskID := c.Param("id")

	if err := h.taskService.RetryTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已重试", nil)
}

// BatchTaskOps 批量操作任务：暂停 / 停止 / 删除 / 重试
// POST /api/tasks/batch
// 逐项复用既有单任务 service 方法（状态守卫与错误文案同源），单项失败不中断其余项；
// 前端批量条据此保留失败行。响应 data 带 results（逐项）＋ ok / failed 计数。
func (h *TaskHandler) BatchTaskOps(c *gin.Context) {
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
	if len(req.IDs) > service.TaskBatchMaxIDs {
		utils.BadRequest(c, "单次批量最多 100 个任务")
		return
	}

	okCount, failedCount, items := h.taskService.BatchTaskAction(req.Action, req.IDs)
	utils.SuccessWithMessage(c, fmt.Sprintf("成功 %d · 失败 %d", okCount, failedCount), gin.H{
		"results": items,
		"ok":      okCount,
		"failed":  failedCount,
	})
}

// RescanTask rescans a completed task
// POST /api/tasks/:id/rescan
func (h *TaskHandler) RescanTask(c *gin.Context) {
	taskID := c.Param("id")

	// 默认继续扫描（不从头开始）
	var req struct {
		FromScratch bool `json:"from_scratch"`
	}
	c.ShouldBindJSON(&req)

	if err := h.taskService.RescanTask(taskID, req.FromScratch); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	if req.FromScratch {
		utils.SuccessWithMessage(c, "任务已重新开始扫描", nil)
	} else {
		utils.SuccessWithMessage(c, "任务已继续扫描", nil)
	}
}

// GetTaskStats returns task statistics
// GET /api/tasks/stats
func (h *TaskHandler) GetTaskStats(c *gin.Context) {
	workspaceID := c.Query("workspace_id")

	stats, err := h.taskService.GetTaskStats(workspaceID)
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.Success(c, stats)
}

// GetTaskLogs gets task logs
// GET /api/tasks/:id/logs
func (h *TaskHandler) GetTaskLogs(c *gin.Context) {
	taskID := c.Param("id")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))

	logs, total, err := h.taskService.GetTaskLogs(taskID, page, pageSize)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}

	utils.SuccessWithPagination(c, logs, total, page, pageSize)
}

// ListTaskTemplates lists task templates
// GET /api/tasks/templates
func (h *TaskHandler) ListTaskTemplates(c *gin.Context) {
	workspaceID := c.Query("workspace_id")

	templates, err := h.taskService.ListTaskTemplates(workspaceID, nil)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}

	utils.Success(c, templates)
}

// GetTaskTemplate gets a task template by ID
// GET /api/tasks/templates/:id
func (h *TaskHandler) GetTaskTemplate(c *gin.Context) {
	templateID := c.Param("id")

	template, err := h.taskService.GetTaskTemplate(templateID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}

	utils.Success(c, template)
}

// CreateTaskTemplate creates a task template
// POST /api/tasks/templates
func (h *TaskHandler) CreateTaskTemplate(c *gin.Context) {
	userID, _ := c.Get("user_id")

	var req struct {
		WorkspaceID string            `json:"workspace_id"`
		Name        string            `json:"name" binding:"required"`
		Description string            `json:"description"`
		Type        models.TaskType   `json:"type" binding:"required"`
		Config      models.TaskConfig `json:"config"`
		IsPublic    bool              `json:"is_public"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	template := &models.TaskTemplate{
		Name:        req.Name,
		Description: req.Description,
		Type:        req.Type,
		Config:      req.Config,
		IsPublic:    req.IsPublic,
	}

	if req.WorkspaceID != "" {
		wsID, _ := oid.ObjectIDFromHex(req.WorkspaceID)
		template.WorkspaceID = wsID
	}

	if userID != nil {
		uid, _ := oid.ObjectIDFromHex(userID.(string))
		template.CreatedBy = uid
	}

	if err := h.taskService.CreateTaskTemplate(template); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "创建成功", gin.H{"id": template.ID.Hex()})
}

// UpdateTaskTemplate updates a task template
// PUT /api/tasks/templates/:id
func (h *TaskHandler) UpdateTaskTemplate(c *gin.Context) {
	templateID := c.Param("id")

	var req struct {
		Name        string            `json:"name" binding:"required"`
		Description string            `json:"description"`
		Type        models.TaskType   `json:"type" binding:"required"`
		Config      models.TaskConfig `json:"config"`
		IsPublic    bool              `json:"is_public"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	if err := h.taskService.UpdateTaskTemplate(templateID, &models.TaskTemplate{
		Name:        req.Name,
		Description: req.Description,
		Type:        req.Type,
		Config:      req.Config,
		IsPublic:    req.IsPublic,
	}); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "更新成功", nil)
}

// DeleteTaskTemplate deletes a task template
// DELETE /api/tasks/templates/:id
func (h *TaskHandler) DeleteTaskTemplate(c *gin.Context) {
	templateID := c.Param("id")

	if err := h.taskService.DeleteTaskTemplate(templateID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "删除成功", nil)
}

// CreateTaskFromTemplate creates a task from template
// POST /api/tasks/from-template
func (h *TaskHandler) CreateTaskFromTemplate(c *gin.Context) {
	userID, _ := c.Get("user_id")

	var req struct {
		TemplateID  string   `json:"template_id" binding:"required"`
		WorkspaceID string   `json:"workspace_id"`
		ProjectID   int64    `json:"project_id" binding:"required"`
		Name        string   `json:"name" binding:"required"`
		Targets     []string `json:"targets" binding:"required"`
		TargetType  string   `json:"target_type" binding:"required"`
		// 可选：只保留策略里的这些模块。策略同时勾了流水线模块与独立执行器类型时，
		// 前端按同一规则拆单，流水线任务不该再带着不在这里执行的类型（与任务创建表单一致）。
		// 不传＝原样拷贝策略配置。
		ScanTypes []string `json:"scan_types"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	template, err := h.taskService.GetTaskTemplate(req.TemplateID)
	if err != nil {
		utils.NotFound(c, "模板不存在")
		return
	}

	config, err := restrictTemplateScanTypes(template.Config, req.ScanTypes)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}

	task := &models.Task{
		ProjectID:  req.ProjectID,
		Name:       req.Name,
		Type:       template.Type,
		Targets:    req.Targets,
		TargetType: req.TargetType,
		Config:     config,
		ResultStats: models.TaskResultStats{
			TotalTargets: len(req.Targets),
		},
	}

	if req.WorkspaceID != "" {
		wsID, _ := oid.ObjectIDFromHex(req.WorkspaceID)
		task.WorkspaceID = wsID
	}

	if userID != nil {
		uid, _ := oid.ObjectIDFromHex(userID.(string))
		task.CreatedBy = uid
	}

	if err := h.taskService.CreateTask(task); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "创建成功", gin.H{"id": task.ID.Hex()})
}

// restrictTemplateScanTypes 把模板配置里的模块集收窄到 want。nil＝不收窄；这是「收窄」
// 而不是「改写」——want 里的类型必须在模板原模块集内，空集收窄出一个没有入口模块的
// 任务（起不来），两者都按参数错误拒绝。
func restrictTemplateScanTypes(cfg models.TaskConfig, want []string) (models.TaskConfig, error) {
	if want == nil {
		return cfg, nil
	}
	if len(want) == 0 {
		return cfg, errors.New("scan_types 不能为空")
	}
	has := make(map[string]bool, len(cfg.ScanTypes))
	for _, t := range cfg.ScanTypes {
		has[t] = true
	}
	seen := make(map[string]bool, len(want))
	kept := make([]string, 0, len(want))
	for _, t := range want {
		if seen[t] {
			continue
		}
		seen[t] = true
		if !has[t] {
			return cfg, fmt.Errorf("模块 %s 不在策略的模块集内", t)
		}
		kept = append(kept, t)
	}
	cfg.ScanTypes = kept
	return cfg, nil
}
