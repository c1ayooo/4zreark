package api

// 站点笔记与站点截图的 HTTP 面。
//
// 权限档位（章程既定：笔记是项目共享协作数据，登录即可用）：
//   - 笔记读/写：所有登录角色（protected 组的 AuthMiddleware 即门槛）；
//   - 笔记改/删：本人或管理员（service 层判定，handler 映射 403）；
//   - 手动截图：operator+ 档位（asset:write，会主动触达目标，普通用户不给扳机）；
//   - 截图读取：所有登录角色（截图是资产详情的一部分）。
//
// 注册：本文件提供 RegisterSiteCollabRoutes（router/router.go 本次不许改动，
// 装配者在 setupRouter 的 protected 组上补一行调用即可，见函数注释）。

import (
	"errors"
	"strconv"

	"github.com/c1ayooo/4zreark/internal/screenshot"
	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ---------- 站点笔记 ----------

// SiteNoteHandler 站点笔记端点。
type SiteNoteHandler struct {
	notes *service.SiteNoteService
}

func NewSiteNoteHandler() *SiteNoteHandler {
	return &SiteNoteHandler{notes: service.NewSiteNoteService()}
}

// actor 从鉴权中间件取当前用户（user_id + 用户名快照）与角色。
func (h *SiteNoteHandler) actor(c *gin.Context) (userID, username string, isAdmin bool) {
	uid, _ := c.Get("user_id")
	name, _ := c.Get("username")
	role, _ := c.Get("role")
	roleS, _ := role.(string)
	userID, _ = uid.(string)
	username, _ = name.(string)
	return userID, username, roleS == "admin"
}

// List 站点笔记列表。GET /api/sites/:id/notes
func (h *SiteNoteHandler) List(c *gin.Context) {
	siteID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || siteID <= 0 {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	items, total, err := h.notes.ListNotes(c.Request.Context(), siteID)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": items, "total": total})
}

// Create 发表笔记。POST /api/sites/:id/notes  body: {"content": "..."}
func (h *SiteNoteHandler) Create(c *gin.Context) {
	siteID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || siteID <= 0 {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体格式错误")
		return
	}
	userID, username, _ := h.actor(c)
	note, err := h.notes.CreateNote(c.Request.Context(), siteID, userID, username, body.Content)
	if err != nil {
		noteError(c, err)
		return
	}
	utils.Success(c, note)
}

// Update 改笔记（本人或管理员）。PUT /api/site-notes/:id  body: {"content": "..."}
func (h *SiteNoteHandler) Update(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法笔记 ID")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体格式错误")
		return
	}
	userID, _, isAdmin := h.actor(c)
	note, err := h.notes.UpdateNote(c.Request.Context(), id, userID, isAdmin, body.Content)
	if err != nil {
		noteError(c, err)
		return
	}
	utils.Success(c, note)
}

// Delete 删笔记（本人或管理员）。DELETE /api/site-notes/:id
func (h *SiteNoteHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法笔记 ID")
		return
	}
	userID, _, isAdmin := h.actor(c)
	if err := h.notes.DeleteNote(c.Request.Context(), id, userID, isAdmin); err != nil {
		noteError(c, err)
		return
	}
	utils.SuccessWithMessage(c, "已删除", gin.H{"id": id})
}

// noteError 笔记域错误 → 响应码：归属不符 403、不存在 404、其余（校验类
// 中文错误）按参数错误返回——与 intel 设置更新同一条错误映射惯例。
func noteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrNoteForbidden):
		utils.Forbidden(c, err.Error())
	case errors.Is(err, repo.ErrNotFound):
		utils.NotFound(c, "站点或笔记不存在")
	default:
		utils.BadRequest(c, err.Error())
	}
}

// ---------- 站点截图 ----------

// ScreenshotHandler 站点截图端点。
type ScreenshotHandler struct {
	svc *service.ScreenshotService
}

func NewScreenshotHandler() *ScreenshotHandler {
	return &ScreenshotHandler{svc: service.NewScreenshotService()}
}

// Capture 手动截图一张站点图。POST /api/sites/:id/screenshot
// 同步执行（单张内部上限 30s），返回 sha256 供前端立即拼接预览地址。
func (h *ScreenshotHandler) Capture(c *gin.Context) {
	siteID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || siteID <= 0 {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	out, err := h.svc.CaptureSite(c.Request.Context(), siteID)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			utils.NotFound(c, "站点不存在")
		case errors.Is(err, service.ErrScreenshotDisabled):
			// 总开关关闭（默认态）：明确 400 指路设置页，不归外部依赖类。
			utils.BadRequest(c, err.Error())
		default:
			// 浏览器缺失 / 目标拒绝 / 渲染失败都归外部依赖类错误。
			utils.Error(c, utils.ErrCodeThirdPartyError, err.Error())
		}
		return
	}
	utils.Success(c, out)
}

// GetScreenshot 按内容寻址读回 PNG。GET /api/site-screenshots/:sha256
// 仿 /api/asset-icons 的实现，但不放公开组：截图可能拍到内部系统画面，
// 登录态内可见；内容寻址不可变，可长缓存。
func (h *ScreenshotHandler) GetScreenshot(c *gin.Context) {
	sha := c.Param("sha256")
	data, err := screenshot.Read(sha)
	if err != nil {
		c.Status(404)
		return
	}
	c.Header("Cache-Control", "public, max-age=31536000, immutable")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(200, "image/png", data)
}

// RegisterSiteCollabRoutes 把站点笔记与截图端点挂到登录态路由组。
//
// 装配提示（router/router.go 本次不许改动，属装配者的一行接线）：
//
//	api.RegisterSiteCollabRoutes(protected)
//
// 放在 setupRouter 的显式注册清单里即可。路由形态：
//
//	GET    /api/sites/:id/notes          所有登录角色
//	POST   /api/sites/:id/notes          所有登录角色
//	PUT    /api/site-notes/:id           本人或管理员（服务层判定）
//	DELETE /api/site-notes/:id           本人或管理员（服务层判定）
//	POST   /api/sites/:id/screenshot     asset:write（operator+）
//	GET    /api/site-screenshots/:sha256 所有登录角色
func RegisterSiteCollabRoutes(protected *gin.RouterGroup) {
	noteHandler := NewSiteNoteHandler()
	protected.GET("/sites/:id/notes", noteHandler.List)
	protected.POST("/sites/:id/notes", noteHandler.Create)
	protected.PUT("/site-notes/:id", noteHandler.Update)
	protected.DELETE("/site-notes/:id", noteHandler.Delete)

	screenshotHandler := NewScreenshotHandler()
	protected.POST("/sites/:id/screenshot", middleware.RequirePermission("asset:write"), screenshotHandler.Capture)
	protected.GET("/site-screenshots/:sha256", screenshotHandler.GetScreenshot)
}
