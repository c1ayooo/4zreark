package api

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

// TaskProgressProvider 是进度矩阵 handler 依赖的服务（接口便于单测注入 fake）。
type TaskProgressProvider interface {
	GetTaskProgressMatrix(ctx context.Context, taskID string, opts service.TaskProgressOptions) (*service.TaskProgressMatrix, error)
}

// TaskProgressHandler 任务进度矩阵接口：GET /tasks/:id/progress-matrix。
type TaskProgressHandler struct {
	svc TaskProgressProvider
}

// NewTaskProgressHandler 构造默认 handler（内部使用 service.NewTaskProgressService()）。
func NewTaskProgressHandler() *TaskProgressHandler {
	return &TaskProgressHandler{svc: service.NewTaskProgressService()}
}

// NewTaskProgressHandlerWithService 注入自定义 provider（单测/扩展用）。
func NewTaskProgressHandlerWithService(svc TaskProgressProvider) *TaskProgressHandler {
	return &TaskProgressHandler{svc: svc}
}

// GetTaskProgressMatrix 读取 :id 任务 ID，返回目标 × 阶段进度矩阵。
//
// 沿用任务详情接口的校验模式：按 :id 查任务，不存在返回 404；权限由路由上的
// middleware.RequirePermission("task:read") 承担（任务详情接口同样只校验任务存在，
// 没有额外的项目可见性过滤）。
//
// 可选查询参数：max_targets、max_results（正整数；缺省/非法/非正数用服务默认值，
// 超过硬上限由服务端收敛）。
func (h *TaskProgressHandler) GetTaskProgressMatrix(c *gin.Context) {
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		utils.BadRequest(c, "任务 ID 不能为空")
		return
	}
	if h == nil || h.svc == nil {
		utils.Error(c, utils.ErrCodeInternalError, "任务进度服务未初始化")
		return
	}
	opts := service.TaskProgressOptions{
		MaxTargets: parsePositiveQueryInt(c, "max_targets"),
		MaxResults: parsePositiveQueryInt(c, "max_results"),
	}
	matrix, err := h.svc.GetTaskProgressMatrix(c.Request.Context(), taskID, opts)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			utils.NotFound(c, "任务不存在")
		case errors.Is(err, service.ErrTaskProgressMissingTaskID):
			utils.BadRequest(c, err.Error())
		default:
			utils.Error(c, utils.ErrCodeDatabaseError, "获取任务进度矩阵失败: "+err.Error())
		}
		return
	}
	utils.Success(c, matrix)
}

// parsePositiveQueryInt 读取可选正整数查询参数；缺省/非法/非正数返回 0 表示使用服务默认值。
func parsePositiveQueryInt(c *gin.Context, key string) int {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return 0
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// RegisterTaskProgressRoutes 把进度矩阵路由挂到已鉴权的任务路由组上：
//
//	GET /tasks/:id/progress-matrix   （要求权限 task:read）
//
// 不修改 router/router.go，由路由注册处调用本函数完成挂载。
func RegisterTaskProgressRoutes(protected *gin.RouterGroup) {
	if protected == nil {
		return
	}
	h := NewTaskProgressHandler()
	protected.GET("/tasks/:id/progress-matrix", middleware.RequirePermission("task:read"), h.GetTaskProgressMatrix)
}
