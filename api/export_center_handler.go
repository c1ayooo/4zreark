package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
)

// 导出中心 HTTP 路由（最终由 router/router.go 调用 RegisterExportCenterRoutes 注册）：
//
//	POST   /api/exports/jobs             创建异步导出作业（task / assets）
//	GET    /api/exports/jobs             分页列表（?project_id=&page=&page_size=&status=）
//	GET    /api/exports/jobs/:id         单条作业
//	GET    /api/exports/jobs/:id/download 下载 xlsx（仅 succeeded 且未过期）
//	DELETE /api/exports/jobs/:id         删除作业与文件（running 禁止）
//	POST   /api/exports/jobs/:id/retry   仅 failed/succeeded 可重试，返回新作业
//
// 权限：路由层用 RequireAnyPermission("task:read", "asset:read") 放行任一导出权限，
// handler 内再按作业 kind 收口（task→task:read，assets→asset:read）；资产导出
// scope_tier=all 另需 admin/operator（roleAllowsAllScope）。用户隔离：created_by 记录
// 当前 user_id；非 admin/operator 只能列出/读取/下载/删除/重试自己创建的作业，访问他人
// 作业一律 404（不泄露存在性），admin/operator 可管理全部（与聊天记录等资源的隔离口径一致）。
//
// 两种导出权限常量与同步导出接口保持一致（均为字符串字面量，避免依赖具体常量名）。
const (
	exportPermTaskRead  = "task:read"
	exportPermAssetRead = "asset:read"
)

// exportCenterService / exportCenterCan 为可替换的依赖入口（单测注入 fake service 与
// 权限判定；生产环境始终是默认服务与真实角色权限查询）。
var (
	exportCenterService = service.DefaultExportCenter
	exportCenterCan     = exportCenterHasPermission
)

// RegisterExportCenterRoutes 在受保护路由组（通常 protected = /api，已挂 AuthMiddleware）
// 下注册导出中心路由。
func RegisterExportCenterRoutes(protected *gin.RouterGroup) {
	registerExportCenterRoutes(protected, middleware.RequireAnyPermission)
}

func registerExportCenterRoutes(protected *gin.RouterGroup, anyPerm func(codes ...string) gin.HandlerFunc) {
	group := protected.Group("/exports")
	perm := anyPerm(exportPermTaskRead, exportPermAssetRead)
	group.POST("/jobs", perm, createExportJob)
	group.GET("/jobs", perm, listExportJobs)
	group.GET("/jobs/:id", perm, getExportJob)
	group.GET("/jobs/:id/download", perm, downloadExportJob)
	group.DELETE("/jobs/:id", perm, deleteExportJob)
	group.POST("/jobs/:id/retry", perm, retryExportJob)
}

// exportCenterHasPermission 查询当前角色是否拥有权限码（admin 始终放行，与
// middleware.RequireAnyPermission 同口径）。
func exportCenterHasPermission(c *gin.Context, code string) bool {
	role := strings.TrimSpace(c.GetString("role"))
	if role == "" {
		return false
	}
	if role == "admin" {
		return true
	}
	r := repo.Default()
	if r == nil {
		return false
	}
	ok, err := r.Roles().HasPermission(c.Request.Context(), role, code)
	return err == nil && ok
}

// exportCenterActor 从 gin 上下文取当前用户；user_id 缺失视为未登录。
func exportCenterActor(c *gin.Context) (service.ExportActor, bool) {
	userID := strings.TrimSpace(c.GetString("user_id"))
	if userID == "" {
		return service.ExportActor{}, false
	}
	return service.ExportActor{
		UserID:   userID,
		Role:     c.GetString("role"),
		AllScope: roleAllowsAllScope(c),
	}, true
}

func exportCenterKindPermitted(c *gin.Context, kind string) bool {
	switch kind {
	case repo.ExportKindTask:
		return exportCenterCan(c, exportPermTaskRead)
	case repo.ExportKindAssets:
		return exportCenterCan(c, exportPermAssetRead)
	default:
		return false
	}
}

func exportCenterKindPermissionCode(kind string) string {
	if kind == repo.ExportKindTask {
		return exportPermTaskRead
	}
	return exportPermAssetRead
}

// respondExportError 把服务层错误映射为统一的 JSON 错误响应。
func respondExportError(c *gin.Context, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, service.ErrExportInvalidParams):
		utils.BadRequest(c, "导出参数无效")
	case errors.Is(err, service.ErrExportForbidden):
		utils.Forbidden(c, "无权执行该导出操作（全库导出仅管理员与操作员可用）")
	case errors.Is(err, service.ErrExportNotFound):
		utils.NotFound(c, "导出任务不存在")
	case errors.Is(err, service.ErrExportNotReady):
		utils.Conflict(c, "导出任务尚未完成，请稍后重试")
	case errors.Is(err, service.ErrExportFailed):
		utils.Conflict(c, "导出任务失败，没有可下载的文件")
	case errors.Is(err, service.ErrExportExpired):
		c.JSON(http.StatusGone, utils.Response{Code: http.StatusGone, Message: "导出文件已过期，请重新导出"})
	case errors.Is(err, service.ErrExportConflict):
		utils.Conflict(c, "导出任务正在运行，暂不可操作")
	case errors.Is(err, service.ErrExportTooMany):
		utils.Error(c, utils.ErrCodeTooManyRequests, "待处理的导出任务过多（每个用户最多 3 个），请稍后再试")
	default:
		utils.InternalError(c, "导出任务操作失败")
	}
}

// respondExportDownloadError 下载接口的错误映射：缺失/过期/未完成/失败分别给出
// 404/410/409，均返回明确 JSON 错误，不 panic。
func respondExportDownloadError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrExportExpired):
		c.JSON(http.StatusGone, utils.Response{Code: http.StatusGone, Message: "导出文件已过期，请重新导出"})
	case errors.Is(err, service.ErrExportNotFound):
		utils.NotFound(c, "导出文件不存在或已被清理")
	case errors.Is(err, service.ErrExportNotReady):
		utils.Conflict(c, "导出任务尚未完成，请稍后重试")
	case errors.Is(err, service.ErrExportFailed):
		utils.Conflict(c, "导出任务失败，没有可下载的文件")
	default:
		utils.InternalError(c, "导出下载失败")
	}
}

// createExportJob 创建导出作业并立即入队。
//
// 请求体：
//
//	{"kind":"task","task_id":"<24位hex任务ID>"}
//	{"kind":"assets","params":{"project_id":1,"group_id":0,"scope_tier":"project",
//	  "workspace_id":"","q":"","catalog":"","view":"","sort":"","starred":null,
//	  "tag":""}}
//
// 返回 {code:0,message:"success",data:<ExportJob>}；status 初始为 queued。
func createExportJob(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	var body struct {
		Kind   string          `json:"kind"`
		TaskID string          `json:"task_id"`
		Params json.RawMessage `json:"params"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求参数格式错误，需为 JSON 对象")
		return
	}
	ctx := c.Request.Context()
	center := exportCenterService()
	switch strings.ToLower(strings.TrimSpace(body.Kind)) {
	case repo.ExportKindTask:
		if !exportCenterCan(c, exportPermTaskRead) {
			utils.Forbidden(c, "缺少权限："+exportPermTaskRead)
			return
		}
		job, err := center.CreateTaskExport(ctx, actor, body.TaskID)
		if err != nil {
			respondExportError(c, err)
			return
		}
		utils.Success(c, job)
	case repo.ExportKindAssets:
		if !exportCenterCan(c, exportPermAssetRead) {
			utils.Forbidden(c, "缺少权限："+exportPermAssetRead)
			return
		}
		job, err := center.CreateAssetsExport(ctx, actor, body.Params)
		if err != nil {
			respondExportError(c, err)
			return
		}
		utils.Success(c, job)
	default:
		utils.BadRequest(c, "kind 仅支持 task 或 assets")
	}
}

// listExportJobs 分页列表：仅返回当前角色有权读取的 kind；非 admin/operator 只返回
// 自己创建的作业。响应：
//
//	{code:0,message:"success",data:{items:[<ExportJob>...]},total,page,size}
func listExportJobs(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	kinds := make([]string, 0, 2)
	if exportCenterCan(c, exportPermTaskRead) {
		kinds = append(kinds, repo.ExportKindTask)
	}
	if exportCenterCan(c, exportPermAssetRead) {
		kinds = append(kinds, repo.ExportKindAssets)
	}
	if len(kinds) == 0 {
		utils.Forbidden(c, "缺少权限：task:read 或 asset:read")
		return
	}
	filter := repo.ExportJobFilter{Kinds: kinds}
	// 可选 kind 过滤（前端列表页会传）：只能收窄到当前角色有权读取的类型，越权返回 403。
	if v := strings.TrimSpace(c.Query("kind")); v != "" {
		switch v {
		case repo.ExportKindTask, repo.ExportKindAssets:
			permitted := false
			for _, k := range kinds {
				if k == v {
					permitted = true
					break
				}
			}
			if !permitted {
				utils.Forbidden(c, "缺少权限："+exportCenterKindPermissionCode(v))
				return
			}
			filter.Kinds = []string{v}
		default:
			utils.BadRequest(c, "kind 仅支持 task 或 assets")
			return
		}
	}
	if v := strings.TrimSpace(c.Query("status")); v != "" {
		switch v {
		case repo.ExportStatusQueued, repo.ExportStatusRunning, repo.ExportStatusSucceeded, repo.ExportStatusFailed:
			filter.Status = v
		default:
			utils.BadRequest(c, "status 仅支持 queued/running/succeeded/failed")
			return
		}
	}
	if v := strings.TrimSpace(c.Query("project_id")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			utils.BadRequest(c, "project_id 非法")
			return
		}
		filter.ProjectID = n
	}
	page := 1
	if v := strings.TrimSpace(c.Query("page")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			utils.BadRequest(c, "page 非法")
			return
		}
		page = n
	}
	pageSize := 20
	if v := strings.TrimSpace(c.Query("page_size")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			utils.BadRequest(c, "page_size 非法")
			return
		}
		if n > 100 {
			n = 100
		}
		pageSize = n
	}
	filter.Page = page
	filter.PageSize = pageSize
	jobs, total, err := exportCenterService().List(c.Request.Context(), actor, filter)
	if err != nil {
		respondExportError(c, err)
		return
	}
	items := make([]repo.ExportJob, 0, len(jobs))
	for _, job := range jobs {
		if job != nil {
			items = append(items, *job)
		}
	}
	utils.SuccessWithPagination(c, gin.H{"items": items}, total, page, pageSize)
}

// getExportJob 单条作业详情。访问他人作业（非 admin/operator）返回 404。
func getExportJob(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	id := c.Param("id")
	if !repo.ValidID(id) {
		utils.BadRequest(c, "非法任务 ID")
		return
	}
	job, err := exportCenterService().Get(c.Request.Context(), actor, id)
	if err != nil {
		respondExportError(c, err)
		return
	}
	if !exportCenterKindPermitted(c, job.Kind) {
		utils.Forbidden(c, "缺少权限："+exportCenterKindPermissionCode(job.Kind))
		return
	}
	utils.Success(c, job)
}

// downloadExportJob 下载导出文件。
//   - 成功：200，Content-Type 为 xlsx，Content-Disposition: attachment; filename="..."，
//     带 Content-Length 与 Cache-Control: private, no-store。
//   - 缺失/无效路径：404；过期：410；未完成/失败：409；参数/任务不存在：按 respondExportError。
func downloadExportJob(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	if !repo.ValidID(id) {
		utils.BadRequest(c, "非法任务 ID")
		return
	}
	job, err := exportCenterService().Get(ctx, actor, id)
	if err != nil {
		respondExportError(c, err)
		return
	}
	if !exportCenterKindPermitted(c, job.Kind) {
		utils.Forbidden(c, "缺少权限："+exportCenterKindPermissionCode(job.Kind))
		return
	}
	path, err := exportCenterService().DownloadPath(ctx, job)
	if err != nil {
		respondExportDownloadError(c, err)
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		utils.NotFound(c, "导出文件不存在或已被清理")
		return
	}
	name := job.FileName
	if name == "" {
		name = filepath.Base(path)
	}
	c.Header("Content-Type", xlsxContentType)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	c.Header("Content-Length", strconv.FormatInt(info.Size(), 10))
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.File(path)
}

// deleteExportJob 删除作业记录与导出文件；running 返回 409，未知/他人作业返回 404，
// 非法 ID 返回 400（由服务层 Get 区分：格式非法按参数错误处理）。
func deleteExportJob(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	if !repo.ValidID(id) {
		utils.BadRequest(c, "非法任务 ID")
		return
	}
	center := exportCenterService()
	job, err := center.Get(ctx, actor, id)
	if err != nil {
		respondExportError(c, err)
		return
	}
	if !exportCenterKindPermitted(c, job.Kind) {
		utils.Forbidden(c, "缺少权限："+exportCenterKindPermissionCode(job.Kind))
		return
	}
	if job.Status == repo.ExportStatusRunning {
		utils.Conflict(c, "导出任务正在运行，暂不可删除")
		return
	}
	if err := center.DeleteForActor(ctx, actor, job.ID); err != nil {
		respondExportError(c, err)
		return
	}
	utils.Success(c, gin.H{"id": job.ID, "deleted": true})
}

// retryExportJob 重试 failed/succeeded 作业：新建一条 queued 作业（新 id、新文件名与
// 保留期），原作业与原文件保持不变；返回新作业。queued/running 返回 409。
func retryExportJob(c *gin.Context) {
	actor, ok := exportCenterActor(c)
	if !ok {
		utils.Unauthorized(c, "未登录")
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	if !repo.ValidID(id) {
		utils.BadRequest(c, "非法任务 ID")
		return
	}
	center := exportCenterService()
	job, err := center.Get(ctx, actor, id)
	if err != nil {
		respondExportError(c, err)
		return
	}
	if !exportCenterKindPermitted(c, job.Kind) {
		utils.Forbidden(c, "缺少权限："+exportCenterKindPermissionCode(job.Kind))
		return
	}
	newJob, err := center.RetryJob(ctx, actor, job)
	if err != nil {
		respondExportError(c, err)
		return
	}
	utils.Success(c, newJob)
}
