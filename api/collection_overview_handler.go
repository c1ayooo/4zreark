package api

import (
	"errors"
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// CollectionOverviewHandler 资产组详情页聚合读入口（契约 docs/contracts/project-detail.md）：
// 头部关键数字 / 采集进度条 / 巡航摘要一次取齐，另给「端口」页签一条聚合查询。
// 与 collect_overview_handler 同款：只做参数绑定与错误映射，编排在 service、SQL 在 repo。
type CollectionOverviewHandler struct {
	svc *service.CollectionOverviewService
}

func NewCollectionOverviewHandler() *CollectionOverviewHandler {
	return &CollectionOverviewHandler{svc: service.NewCollectionOverviewService()}
}

func collectionProjectID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法资产组 ID")
		return 0, false
	}
	return id, true
}

// GetCollectionOverview GET /api/projects/:id/collection-overview
func (h *CollectionOverviewHandler) GetCollectionOverview(c *gin.Context) {
	id, ok := collectionProjectID(c)
	if !ok {
		return
	}
	out, err := h.svc.Build(c.Request.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrProjectInput):
			utils.BadRequest(c, err.Error())
		case errors.Is(err, repo.ErrNotFound):
			utils.NotFound(c, "资产组不存在")
		default:
			utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		}
		return
	}
	utils.Success(c, out)
}

// ListPorts GET /api/projects/:id/ports?q=&page=&page_size=
func (h *CollectionOverviewHandler) ListPorts(c *gin.Context) {
	id, ok := collectionProjectID(c)
	if !ok {
		return
	}
	// 全站分页口径：page ≥ 1，page_size 默认 20、上限 100；响应回显归一后的值。
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	items, total, err := h.svc.Ports(c.Request.Context(), id, c.Query("q"), page, pageSize)
	if err != nil {
		if errors.Is(err, service.ErrProjectInput) {
			utils.BadRequest(c, err.Error())
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	if items == nil {
		items = []*repo.ProjectPortRow{}
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}
