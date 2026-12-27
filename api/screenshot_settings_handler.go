package api

// 站点截图开关端点：读写 app_settings 键 assets.screenshot.enabled
// （internal/screenshot.SettingKeyEnabled，默认关，章程 §2.4：会主动触达
// 目标的能力默认 off）。手动截图与流水线钩子共用这一个键，改完即时生效。
//
// 权限档位（UI-DESIGN §6.15：属内容采集类危险能力，开启需管理员）：
//   - GET：所有登录角色——设置页面板对非管理员也展示当前状态；
//   - PUT：仅管理员（AdminMiddleware）。开启/关闭都记一次审计语境下的
//     服务层日志（service.SetScreenshotEnabled 内 log.Printf），与既有
//     settings 类 handler（scanner_denylist 等）一致，不另建操作日志。

import (
	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ScreenshotSettingsHandler 站点截图开关端点。
type ScreenshotSettingsHandler struct{}

func NewScreenshotSettingsHandler() *ScreenshotSettingsHandler {
	return &ScreenshotSettingsHandler{}
}

// GetScreenshotSettings GET /api/site-screenshots/settings → {enabled: bool}
func (h *ScreenshotSettingsHandler) GetScreenshotSettings(c *gin.Context) {
	utils.Success(c, gin.H{"enabled": service.ScreenshotEnabled(c.Request.Context())})
}

// UpdateScreenshotSettings PUT /api/site-screenshots/settings  body: {"enabled": bool}
// 返回修改后的生效值（service 层写库并记日志）。
func (h *ScreenshotSettingsHandler) UpdateScreenshotSettings(c *gin.Context) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		utils.BadRequest(c, "请求体格式错误")
		return
	}
	on, err := service.SetScreenshotEnabled(c.Request.Context(), *body.Enabled)
	if err != nil {
		utils.InternalError(c, "保存站点截图开关失败: "+err.Error())
		return
	}
	message := "站点截图已开启"
	if !on {
		message = "站点截图已关闭，任务流水线与手动截图都停止（已存截图保留可看）"
	}
	utils.SuccessWithMessage(c, message, gin.H{"enabled": on})
}

// RegisterScreenshotSettingsRoutes 把站点截图开关端点挂到登录态路由组。
// 与 RegisterSiteCollabRoutes 的 /site-screenshots/:sha256 同级：gin 静态段
// 优先于参数段（既有 /assets/export 已证明），settings 不会被 sha 兜走。
func RegisterScreenshotSettingsRoutes(protected *gin.RouterGroup) {
	h := NewScreenshotSettingsHandler()
	protected.GET("/site-screenshots/settings", h.GetScreenshotSettings)
	protected.PUT("/site-screenshots/settings", middleware.AdminMiddleware(), h.UpdateScreenshotSettings)
}
