package api

import (
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/service/queue"
	"github.com/c1ayooo/4zreark/utils"
	"time"

	"github.com/gin-gonic/gin"
)

// QueueHandler 队列处理器（存储为 PostgreSQL 的 task_jobs，不再依赖 Redis）
type QueueHandler struct {
	taskQueue *queue.TaskQueue
}

// defaultQueueHandler 记录进程内创建的队列实例：worker 在路由注册副作用里启动，
// 优雅关停由 main 通过 StopQueueHandler 触发（否则 SIGTERM 时在跑的 handler 被硬杀）。
var defaultQueueHandler *QueueHandler

// NewQueueHandler 创建队列处理器
func NewQueueHandler(config *queue.QueueConfig) (*QueueHandler, error) {
	taskQueue, err := queue.NewTaskQueue(config)
	if err != nil {
		return nil, err
	}

	// 注册内置任务处理器

	// 启动工作者
	taskQueue.Start()

	h := &QueueHandler{
		taskQueue: taskQueue,
	}
	defaultQueueHandler = h
	return h, nil
}

// StopQueueHandler 停止通用队列 worker（幂等；未创建时为 no-op）。
func StopQueueHandler() {
	if defaultQueueHandler != nil {
		defaultQueueHandler.taskQueue.Stop()
	}
}

// GetTaskQueue 获取任务队列实例
func (h *QueueHandler) GetTaskQueue() *queue.TaskQueue {
	return h.taskQueue
}

// DefaultQueueHandler 返回进程内创建的队列处理器；未创建（数据层未就绪）时为 nil。
// 队列并发热调（router 装配）用它把通用队列的在线改法挂进管理器。
func DefaultQueueHandler() *QueueHandler {
	return defaultQueueHandler
}

// GetStats 获取队列统计
// @Summary 获取队列统计信息
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/stats [get]
func (h *QueueHandler) GetStats(c *gin.Context) {
	ctx := c.Request.Context()

	stats, err := h.taskQueue.GetStats(ctx)
	if err != nil {
		utils.InternalError(c, "获取统计失败: "+err.Error())
		return
	}

	// 现役作业都在 River，task_jobs 只剩遗留：按 river_job 补齐队列页要的
	// 已完成 / 失败 / 总处理量 / Worker 位（口径见 service/queue_stats.go）。
	stats, err = service.QueueStatsView(ctx, stats)
	if err != nil {
		utils.InternalError(c, "获取统计失败: "+err.Error())
		return
	}

	utils.Success(c, stats)
}

// GetTaskResult 获取任务结果
// @Summary 获取任务执行结果
// @Tags Queue
// @Security ApiKeyAuth
// @Param id path string true "任务ID"
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/{id}/result [get]
func (h *QueueHandler) GetTaskResult(c *gin.Context) {
	taskID := c.Param("id")

	ctx := c.Request.Context()
	result, err := h.taskQueue.GetResult(ctx, taskID)
	if err != nil {
		utils.NotFound(c, "任务结果不存在或已过期")
		return
	}

	utils.Success(c, result)
}

// GetPendingTasks 获取待处理任务
// @Summary 获取待处理任务列表
// @Tags Queue
// @Security ApiKeyAuth
// @Param limit query int false "返回数量"
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/pending [get]
func (h *QueueHandler) GetPendingTasks(c *gin.Context) {
	limit, _ := strconv.ParseInt(c.DefaultQuery("limit", "100"), 10, 64)

	ctx := c.Request.Context()
	tasks, err := h.taskQueue.GetPendingTasks(ctx, limit)
	if err != nil {
		utils.InternalError(c, "获取任务失败: "+err.Error())
		return
	}

	utils.Success(c, tasks)
}

// GetProcessingTasks 获取处理中的任务
// @Summary 获取处理中的任务列表
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/processing [get]
func (h *QueueHandler) GetProcessingTasks(c *gin.Context) {
	ctx := c.Request.Context()
	tasks, err := h.taskQueue.GetProcessingTasks(ctx)
	if err != nil {
		utils.InternalError(c, "获取任务失败: "+err.Error())
		return
	}

	utils.Success(c, tasks)
}

// GetDeadLetterTasks 获取死信任务
// @Summary 获取死信队列任务
// @Tags Queue
// @Security ApiKeyAuth
// @Param limit query int false "返回数量"
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/deadletter [get]
func (h *QueueHandler) GetDeadLetterTasks(c *gin.Context) {
	limit, _ := strconv.ParseInt(c.DefaultQuery("limit", "100"), 10, 64)

	ctx := c.Request.Context()
	tasks, err := h.taskQueue.GetDeadLetterTasks(ctx, limit)
	if err != nil {
		utils.InternalError(c, "获取任务失败: "+err.Error())
		return
	}

	utils.Success(c, tasks)
}

// RetryDeadLetterTask 重试死信任务
// @Summary 重试死信队列中的任务
// @Tags Queue
// @Security ApiKeyAuth
// @Param id path string true "任务ID"
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/deadletter/{id}/retry [post]
func (h *QueueHandler) RetryDeadLetterTask(c *gin.Context) {
	taskID := c.Param("id")

	ctx := c.Request.Context()
	if err := h.taskQueue.RetryDeadLetter(ctx, taskID); err != nil {
		utils.NotFound(c, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "任务已重新入队", nil)
}

// ClearDeadLetter 清空死信队列
// @Summary 清空死信队列
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/tasks/deadletter [delete]
func (h *QueueHandler) ClearDeadLetter(c *gin.Context) {
	ctx := c.Request.Context()
	if err := h.taskQueue.ClearDeadLetter(ctx); err != nil {
		utils.InternalError(c, "清空失败: "+err.Error())
		return
	}

	utils.SuccessWithMessage(c, "死信队列已清空", nil)
}

// GetTaskTypes 获取支持的任务类型。
// 只返回真实注册过的 handler；通用队列没有内置 demo handler，
// 未注册时返回空列表，避免前端把演示类型当成可执行任务。
// @Summary 获取支持的任务类型
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/types [get]
func (h *QueueHandler) GetTaskTypes(c *gin.Context) {
	types := make([]map[string]interface{}, 0)
	for _, t := range h.taskQueue.RegisteredTypes() {
		types = append(types, map[string]interface{}{
			"type": t, "name": t, "description": "已注册任务类型",
		})
	}
	utils.Success(c, types)
}

// GetWorkerStatus 获取Worker状态
// @Summary 获取Worker状态
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/workers [get]
func (h *QueueHandler) GetWorkerStatus(c *gin.Context) {
	ctx := c.Request.Context()

	status, err := h.taskQueue.GetWorkerStatus(ctx)
	if err != nil {
		utils.InternalError(c, "获取Worker状态失败: "+err.Error())
		return
	}

	utils.Success(c, status)
}

// GetRiverJobs 获取 River 队列作业（跨所有队列，处理中＋等待中）。
// task_jobs 只有扫描任务；哨兵/情报/发布等 River 队列的真实作业
// 在 river_job 表——这张表由 River 迁移创建、所有客户端共享。
func (h *QueueHandler) GetRiverJobs(c *gin.Context) {
	state := c.DefaultQuery("state", "")
	states := riverStatesForFilter(state)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	jobs, err := repo.Default().Jobs().ListRiverJobs(c.Request.Context(), states, limit)
	if err != nil {
		utils.InternalError(c, "获取 River 作业失败: "+err.Error())
		return
	}
	utils.Success(c, jobs)
}

// riverStatesForFilter 把队列页页签映射到 River 状态集合。
// failed 同时包含重试耗尽（discarded）与人工取消（cancelled）两种非成功终态。
func riverStatesForFilter(state string) []string {
	switch state {
	case "processing":
		return []string{"running"}
	case "pending":
		return []string{"available", "retryable", "pending"}
	case "failed":
		return []string{"discarded", "cancelled"}
	case "deadletter":
		return []string{"discarded"}
	}
	return []string{"running", "available"}
}

// GetPocPublishLog 获取 PoC 发布日志（最近 N 条）。
func (h *QueueHandler) GetPocPublishLog(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		utils.InternalError(c, "数据层未初始化")
		return
	}
	// 发布总闸关闭时曾给每个自动入队作业写一条「功能关闭/跳过」日志，属于实现
	// 噪声而非发布结果；默认过滤，只有显式传 include_disabled=1 才返回。
	includeDisabled := c.Query("include_disabled") == "1" || c.Query("include_disabled") == "true"
	rows, err := r.Pool().Query(c.Request.Context(),
		`select id, coalesce(poc_id,0), coalesce(template_id,''), coalesce(title,''),
		        coalesce(status,''), coalesce(commit,''), coalesce(path,''), coalesce(error,''), created_at
		   from poc_publish_log
		  where ($2 OR NOT (status = 'skipped' AND error LIKE '功能关闭%'))
		  order by id desc limit $1`, limit, includeDisabled)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	defer rows.Close()
	type PocPublishLogEntry struct {
		ID         int64     `json:"id"`
		PocID      int64     `json:"poc_id"`
		TemplateID string    `json:"template_id"`
		Title      string    `json:"title"`
		Status     string    `json:"status"`
		Commit     string    `json:"commit"`
		Path       string    `json:"path"`
		Error      string    `json:"error"`
		CreatedAt  time.Time `json:"created_at"`
	}
	items := make([]PocPublishLogEntry, 0)
	for rows.Next() {
		var e PocPublishLogEntry
		if err := rows.Scan(&e.ID, &e.PocID, &e.TemplateID, &e.Title, &e.Status, &e.Commit, &e.Path, &e.Error, &e.CreatedAt); err != nil {
			utils.InternalError(c, err.Error())
			return
		}
		// 兼容旧记录：早期成功行写的是 "ok"，前端状态映射只认 published。
		if e.Status == "ok" {
			e.Status = "published"
		}
		items = append(items, e)
	}
	utils.Success(c, gin.H{"items": items, "enabled": service.PocPublishEnabled(c.Request.Context())})
}
