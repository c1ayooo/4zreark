package api

import (
	"errors"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// SystemUpdateHandler 平台自更新：检测 GitHub 更高版本、下载替换、进度轮询。
type SystemUpdateHandler struct{}

func NewSystemUpdateHandler() *SystemUpdateHandler { return &SystemUpdateHandler{} }

// Version GET /api/system/version — 当前版本 + GitHub 最新版（缓存 10 分钟）。
func (h *SystemUpdateHandler) Version(c *gin.Context) {
	utils.Success(c, service.CheckVersion(c.Request.Context()))
}

// UpdateStatus GET /api/system/update/status — 更新进度（前端轮询渲染进度条）。
func (h *SystemUpdateHandler) UpdateStatus(c *gin.Context) {
	utils.Success(c, service.GetUpdateState())
}

// StartUpdate POST /api/system/update — 启动自更新。
//
// 409 取舍：本仓的约定是「业务错误走 HTTP 200 ＋ 非零 code」（见 AGENTS.md §4.3），
// 但「更新已在途」不是参数错误也不是业务失败，而是并发状态冲突——旧版把它当幂等
// 情形返回 200 + 当前状态，前端无法区分「这次触发已受理」和「早就有人触发了」，
// 轮询进度条会按错误路径渲染。这里改用真实 HTTP 409 让客户端（以及中间的代理、
// 网关的重试策略）把「别再点了」和「正常失败可重试」区分开；响应体仍是统一的
// {code, message} 包（utils.Conflict），现有解析逻辑不破坏。其余失败（参数、
// 数据层错误）仍走 400/500 + 统一包。
func (h *SystemUpdateHandler) StartUpdate(c *gin.Context) {
	var body struct {
		Version string `json:"version"`
	}
	_ = c.ShouldBindJSON(&body)
	state, busy, err := service.StartSelfUpdate(body.Version)
	if err != nil {
		if errors.Is(err, service.ErrUpdateInProgress) {
			utils.Conflict(c, err.Error())
			return
		}
		utils.BadRequest(c, err.Error())
		return
	}
	// 前置检提示：任务占用不阻断触发，只并入响应（更新重启会中断在队/运行中任务）。
	resp := gin.H{"state": state, "tasks": busy}
	if hint := busy.Hint(); hint != "" {
		resp["hint"] = hint
	}
	utils.SuccessWithMessage(c, "更新已启动", resp)
}
