package api

import (
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ICPFissionHandler ICP 备案号裂变反查（sites.icp → 测绘引擎反查 → 资产候选池）。
type ICPFissionHandler struct {
	svc *service.ICPFissionService
}

func NewICPFissionHandler() *ICPFissionHandler {
	return &ICPFissionHandler{svc: service.GetICPFissionService()}
}

// Run POST /api/icp/fission/run
//
// 手动触发一轮裂变反查。body 可带 project_id；不带或 0 = 全部项目。
// 周期调度由 icp_fission.enabled 控制，手动触发不受开关限制。
func (h *ICPFissionHandler) Run(c *gin.Context) {
	var body struct {
		ProjectID int64 `json:"project_id"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			utils.BadRequest(c, "参数错误: "+err.Error())
			return
		}
	}
	res, err := h.svc.RunOnce(c.Request.Context(), body.ProjectID)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "裂变反查完成", res)
}
