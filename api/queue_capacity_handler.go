package api

import (
	"errors"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// QueueCapacityHandler 队列并发热调处理器。
//
// GET /api/queue/capacity：当前生效值、排空中待生效值与预算上限（登录即可读）。
// PUT /api/queue/capacity：{queues:{scan: n, ...}}，仅 admin（容量关乎全平台
// 吞吐与 pgxpool 连接预算，不给操作员）。应用经 ComputeConcurrencyBudget 钳制，
// 返回生效值与被钳制说明；仅 master/all 进程装配了管理器，其他角色明确拒绝。
// 已有一轮调整在执行时回 409（管理器串行化 plan+apply，重试即可）。
type QueueCapacityHandler struct {
	// managerFn 取管理器；nil 取进程级 Default（单测注入）。
	managerFn func() *service.QueueCapacityManager
}

func NewQueueCapacityHandler() *QueueCapacityHandler {
	return &QueueCapacityHandler{}
}

// manager 取管理器；未装配（worker / 测试环境）返回 nil。
func (h *QueueCapacityHandler) manager() *service.QueueCapacityManager {
	if h.managerFn != nil {
		return h.managerFn()
	}
	return service.DefaultQueueCapacityManager()
}

// Get 当前队列容量与预算上限。
// @Summary 获取队列并发热调状态
// @Tags Queue
// @Security ApiKeyAuth
// @Success 200 {object} utils.Response
// @Router /api/queue/capacity [get]
func (h *QueueCapacityHandler) Get(c *gin.Context) {
	mgr := h.manager()
	if mgr == nil {
		utils.Forbidden(c, "当前进程不支持队列热调（仅 master/all 角色装配了队列管理器）")
		return
	}
	status := mgr.Status()
	if status == nil {
		utils.InternalError(c, "读取队列容量状态失败")
		return
	}
	utils.Success(c, status)
}

// Put 应用队列容量请求。
// @Summary 热调队列并发
// @Tags Queue
// @Security ApiKeyAuth
// @Param body body queueCapacityRequest true "队列并发请求"
// @Success 200 {object} utils.Response
// @Router /api/queue/capacity [put]
func (h *QueueCapacityHandler) Put(c *gin.Context) {
	mgr := h.manager()
	if mgr == nil {
		utils.Forbidden(c, "当前进程不支持队列热调（仅 master/all 角色装配了队列管理器）")
		return
	}

	var req queueCapacityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "请求体格式错误：需要 {\"queues\":{\"scan\":8}}")
		return
	}
	if len(req.Queues) == 0 {
		utils.BadRequest(c, "缺少 queues 字段：需要 {\"queues\":{\"scan\":8}}")
		return
	}

	effective, notes, err := mgr.SetCapacities(c.Request.Context(), req.Queues)
	if err != nil {
		// 已有一轮调整在执行：并发状态冲突，真实 409（重试即可）。
		// 预算校验类失败（未知队列 / 非法值）是参数错误；落到 River 失败是运行态问题。
		if errors.Is(err, service.ErrQueueCapacityBusy) {
			utils.Conflict(c, err.Error())
		} else if errors.Is(err, service.ErrQueueCapacityApply) {
			utils.InternalError(c, err.Error())
		} else {
			utils.BadRequest(c, err.Error())
		}
		return
	}

	// 生效值里区分「当前已在跑的容量」与「排空中待生效的增量」。
	type queueResult struct {
		Applied int `json:"applied"` // 本次接受的容量（含待生效）
		Current int `json:"current"` // 当前已生效容量
	}
	status := mgr.Status()
	current := make(map[string]int, len(effective))
	if status != nil {
		for _, q := range status.Queues {
			current[q.Queue] = q.Current
		}
	}
	results := make(map[string]queueResult, len(effective))
	for key, applied := range effective {
		results[key] = queueResult{Applied: applied, Current: current[key]}
	}
	utils.SuccessWithMessage(c, "队列容量已应用", gin.H{
		"queues": results,
		"notes":  notes,
		"budget": statusBudget(status),
	})
}

type queueCapacityRequest struct {
	Queues map[string]int `json:"queues" binding:"required"`
}

// statusBudget 从状态里抽预算快照；状态不可用时返回零值结构。
func statusBudget(status *service.QueueCapacityStatus) service.QueueBudgetView {
	if status == nil {
		return service.QueueBudgetView{}
	}
	return status.Budget
}
