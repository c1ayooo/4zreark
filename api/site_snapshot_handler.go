package api

// 站点页面监控快照历史 + 正文回看 + Diff 的 HTTP 面。
//
// 注册：本文件提供 RegisterSiteSnapshotRoutes（router/router.go 不在本功能改动
// 范围内，装配者在 setupRouter 的 protected 组上补一行调用即可）：
//
//	api.RegisterSiteSnapshotRoutes(protected)
//
// 路由形态（protected 组已带登录态 / JWT / API Key 中间件）：
//
//	GET    /api/sites/:id/snapshots?limit=&offset=   asset:read   摘要列表（不含大字段）
//	GET    /api/sites/:id/snapshots/diff?from=&to=   asset:read   正文行级 diff
//	GET    /api/sites/:id/snapshots/:snapshotId      asset:read   完整快照（含 raw_html / text_sample）
//	DELETE /api/sites/:id/snapshots/:snapshotId      asset:write  删除单条快照
//
// 权限口径沿用现有站点详情（/api/assets/:id、/api/sites/:id/watch-status）：
// 读 = asset:read（admin / operator / user / viewer 均可读，不限项目）；
// 写（删除） = asset:write（operator+）；坏参数 400、站点或快照不存在 404、
// 没有权限由中间件 403；数据库故障按业务错误包（HTTP 200 + 非零 code 1007）。

import (
	"errors"
	"log"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// SiteSnapshotHandler 站点页面快照端点。
type SiteSnapshotHandler struct {
	snapshots *service.SiteSnapshotService
}

// NewSiteSnapshotHandler 构造快照端点。
func NewSiteSnapshotHandler() *SiteSnapshotHandler {
	return &SiteSnapshotHandler{snapshots: service.NewSiteSnapshotService()}
}

func parseSnapshotPositiveID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// parseSnapshotQueryInt 解析非负整数 query 参数；缺省 / 空串取 def。
func parseSnapshotQueryInt(c *gin.Context, name string, def int) (int, bool) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// parseSnapshotOptionalID 解析可省略的正整数 query 参数：空串返回 0（省略）。
func parseSnapshotOptionalID(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	return parseSnapshotPositiveID(raw)
}

// snapshotAPIError 错误映射：不存在 → 404；其余数据库 / 内部错误记录日志并返回
// 业务错误码 1007（不把底层 SQL 错误回显给客户端）。
func snapshotAPIError(c *gin.Context, action string, err error) {
	if errors.Is(err, repo.ErrNotFound) {
		utils.NotFound(c, "站点或快照不存在")
		return
	}
	log.Printf("[SiteSnapshot] %s失败: %v", action, err)
	utils.Error(c, utils.ErrCodeDatabaseError, "站点快照"+action+"失败")
}

// List 快照摘要列表。GET /api/sites/:id/snapshots?limit=&offset=
// data: {items:[{id,site_id,url,content_hash,text_hash,http_status,title,changed,created_at}], total}
// 按抓取时间倒序；limit 默认 20、上限 100，offset 默认 0。
func (h *SiteSnapshotHandler) List(c *gin.Context) {
	siteID, ok := parseSnapshotPositiveID(c.Param("id"))
	if !ok {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	limit, ok := parseSnapshotQueryInt(c, "limit", repo.DefaultSnapshotLimit)
	if !ok {
		utils.BadRequest(c, "非法 limit 参数")
		return
	}
	offset, ok := parseSnapshotQueryInt(c, "offset", 0)
	if !ok {
		utils.BadRequest(c, "非法 offset 参数")
		return
	}
	items, total, err := h.snapshots.ListSnapshots(c.Request.Context(), siteID, limit, offset)
	if err != nil {
		snapshotAPIError(c, "列表查询", err)
		return
	}
	utils.Success(c, gin.H{"items": items, "total": total})
}

// Get 完整快照（含 raw_html / text_sample）。GET /api/sites/:id/snapshots/:snapshotId
func (h *SiteSnapshotHandler) Get(c *gin.Context) {
	siteID, ok := parseSnapshotPositiveID(c.Param("id"))
	if !ok {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	snapshotID, ok := parseSnapshotPositiveID(c.Param("snapshotId"))
	if !ok {
		utils.BadRequest(c, "非法快照 ID")
		return
	}
	snap, err := h.snapshots.GetSnapshot(c.Request.Context(), siteID, snapshotID)
	if err != nil {
		snapshotAPIError(c, "详情查询", err)
		return
	}
	utils.Success(c, snap)
}

// Diff 正文行级 diff。GET /api/sites/:id/snapshots/diff?from=&to=
// data: {from_id,to_id,from,to,lines:[{type,text,old_line,new_line}],truncated,stats:{add,del,eq}}
// from / to 省略规则见 service.SiteSnapshotService.DiffSnapshots。
func (h *SiteSnapshotHandler) Diff(c *gin.Context) {
	siteID, ok := parseSnapshotPositiveID(c.Param("id"))
	if !ok {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	fromID, ok := parseSnapshotOptionalID(c.Query("from"))
	if !ok {
		utils.BadRequest(c, "非法 from 快照 ID")
		return
	}
	toID, ok := parseSnapshotOptionalID(c.Query("to"))
	if !ok {
		utils.BadRequest(c, "非法 to 快照 ID")
		return
	}
	res, err := h.snapshots.DiffSnapshots(c.Request.Context(), siteID, fromID, toID)
	if err != nil {
		if errors.Is(err, service.ErrSnapshotInsufficient) {
			utils.BadRequest(c, err.Error())
			return
		}
		snapshotAPIError(c, "Diff", err)
		return
	}
	utils.Success(c, res)
}

// Delete 删除单条快照。DELETE /api/sites/:id/snapshots/:snapshotId
func (h *SiteSnapshotHandler) Delete(c *gin.Context) {
	siteID, ok := parseSnapshotPositiveID(c.Param("id"))
	if !ok {
		utils.BadRequest(c, "非法站点 ID")
		return
	}
	snapshotID, ok := parseSnapshotPositiveID(c.Param("snapshotId"))
	if !ok {
		utils.BadRequest(c, "非法快照 ID")
		return
	}
	if err := h.snapshots.DeleteSnapshot(c.Request.Context(), siteID, snapshotID); err != nil {
		snapshotAPIError(c, "删除", err)
		return
	}
	utils.SuccessWithMessage(c, "已删除", gin.H{"id": snapshotID})
}

// RegisterSiteSnapshotRoutes 把快照端点挂到登录态路由组（装配提示：
// api.RegisterSiteSnapshotRoutes(protected)）。静态路径 .../snapshots/diff 先于
// .../snapshots/:snapshotId 注册，避免被参数路由吞掉。
func RegisterSiteSnapshotRoutes(protected *gin.RouterGroup) {
	h := NewSiteSnapshotHandler()
	read := middleware.RequirePermission("asset:read")
	write := middleware.RequirePermission("asset:write")

	protected.GET("/sites/:id/snapshots", read, h.List)
	protected.GET("/sites/:id/snapshots/diff", read, h.Diff)
	protected.GET("/sites/:id/snapshots/:snapshotId", read, h.Get)
	protected.DELETE("/sites/:id/snapshots/:snapshotId", write, h.Delete)
}
