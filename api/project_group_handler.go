package api

import (
	"errors"
	"strconv"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

// 集团层接口（docs/contracts/arl-baseline.md §2：ARL-Next asset_group → project_groups）。
// 权限档位与 /projects 对齐（router 装配处）：读 project:read，写 project:write，
// 删 project:delete。集团只做归集与汇总、不参与授权（契约 §8），故不设新权限码。
//
// 工作区约束：workspace_id 取 query 参数，空值由 service 回退零 oid（遗留单租户
// 默认工作区）；仓储层每条 SQL 都带 workspace_id，跨工作区读写一律 404。

// ProjectGroupHandler 集团接口处理器。
type ProjectGroupHandler struct {
	svc *service.ProjectGroupService
}

func NewProjectGroupHandler() *ProjectGroupHandler {
	return &ProjectGroupHandler{svc: service.NewProjectGroupService()}
}

// groupErr 映射集团域错误：哨兵错误转真实状态码，其余落到业务码 1007。
// 返回 true 表示已写响应。
func groupErr(c *gin.Context, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, service.ErrGroupNotFound):
		utils.NotFound(c, err.Error())
	case errors.Is(err, service.ErrGroupDuplicate):
		utils.Error(c, utils.ErrCodeDuplicate, err.Error())
	case errors.Is(err, service.ErrGroupNotEmpty), errors.Is(err, service.ErrGroupInput):
		utils.BadRequest(c, err.Error())
	default:
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
	}
	return true
}

func groupIDParam(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "无效的集团 id")
		return 0, false
	}
	return id, true
}

// ListGroups 集团列表（分页，带旗下项目计数）。
// GET /api/project-groups?workspace_id=&page=&page_size=
func (h *ProjectGroupHandler) ListGroups(c *gin.Context) {
	page, pageSize := pageParams(c)
	items, total, err := h.svc.List(c.Request.Context(), c.Query("workspace_id"), page, pageSize)
	if groupErr(c, err) {
		return
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}

// CreateGroup 建集团。
// POST /api/project-groups　body: {"name": "...", "description": "..."}
func (h *ProjectGroupHandler) CreateGroup(c *gin.Context) {
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	g, err := h.svc.Create(c.Request.Context(), c.Query("workspace_id"), body.Name, body.Description)
	if groupErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "集团已创建", g)
}

// UpdateGroup 改集团名称与描述。
// PUT /api/project-groups/:id　body: {"name": "...", "description": "..."}
func (h *ProjectGroupHandler) UpdateGroup(c *gin.Context) {
	id, ok := groupIDParam(c)
	if !ok {
		return
	}
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	g, err := h.svc.Update(c.Request.Context(), c.Query("workspace_id"), id, body.Name, body.Description)
	if groupErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "集团已更新", g)
}

// DeleteGroup 删集团（非空拒绝：旗下仍有项目时返回 400，先解绑或改派）。
// DELETE /api/project-groups/:id
func (h *ProjectGroupHandler) DeleteGroup(c *gin.Context) {
	id, ok := groupIDParam(c)
	if !ok {
		return
	}
	if err := h.svc.Delete(c.Request.Context(), c.Query("workspace_id"), id); groupErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "集团已删除", nil)
}

// AssignProjects 把一批项目改派到集团。
// POST /api/project-groups/:id/assign　body: {"project_ids": [1, 2]}
// 响应: {"assigned": 2, "failed": [9]}——failed 为不存在 / 跨工作区的项目 ID。
func (h *ProjectGroupHandler) AssignProjects(c *gin.Context) {
	id, ok := groupIDParam(c)
	if !ok {
		return
	}
	var body struct {
		ProjectIDs []int64 `json:"project_ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	assigned, failed, err := h.svc.Assign(c.Request.Context(), c.Query("workspace_id"), id, body.ProjectIDs)
	if groupErr(c, err) {
		return
	}
	msg := "已改派 " + strconv.Itoa(assigned) + " 个资产组"
	if len(failed) > 0 {
		msg += "，" + strconv.Itoa(len(failed)) + " 个失败"
	}
	utils.SuccessWithMessage(c, msg, gin.H{"assigned": assigned, "failed": failed})
}
