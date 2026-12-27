package api

import (
	"strconv"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ScheduleHandler 计划与调度门面：三源调度计划的只读聚合视图。
// 启停 / 立即执行等变更不在这里——前端按 source 直调各源既有 API
// （cruises / plans），权限档位沿用原路径。
type ScheduleHandler struct {
	scheduleService *service.ScheduleService
}

func NewScheduleHandler() *ScheduleHandler {
	return &ScheduleHandler{scheduleService: service.NewScheduleService()}
}

// List GET /api/schedule?type=&status=&page=&page_size=
// 返回统一计划行（service.ScheduleRow），分页口径 page/page_size：默认 10、上限 100。
func (h *ScheduleHandler) List(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}

	rows, total, err := h.scheduleService.List(c.Request.Context(), service.ScheduleFilter{
		Type:     c.Query("type"),
		Status:   c.Query("status"),
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		utils.InternalError(c, "查询计划与调度失败: "+err.Error())
		return
	}
	utils.SuccessWithPagination(c, rows, total, page, pageSize)
}
