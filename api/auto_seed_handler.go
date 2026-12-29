package api

import (
	"strconv"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

// AutoSeedHandler 项目级「子域自动入种子」开关。
type AutoSeedHandler struct{}

func NewAutoSeedHandler() *AutoSeedHandler { return &AutoSeedHandler{} }

func (h *AutoSeedHandler) Get(c *gin.Context) {
	projectID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || projectID <= 0 {
		utils.BadRequest(c, "非法资产组 ID")
		return
	}
	enabled, err := service.AutoSeedEnabled(c.Request.Context(), projectID)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"enabled": enabled})
}

func (h *AutoSeedHandler) Put(c *gin.Context) {
	projectID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || projectID <= 0 {
		utils.BadRequest(c, "非法资产组 ID")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		utils.BadRequest(c, "enabled 必填")
		return
	}
	if err := service.SetAutoSeedEnabled(c.Request.Context(), projectID, *body.Enabled); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "设置已保存", gin.H{"enabled": *body.Enabled})
}
