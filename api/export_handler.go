package api

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ExportHandler 多工作表 XLSX 导出（契约 §6 P2）：
//
//	GET /api/exports/tasks/:id.xlsx —— 任务全维度工作簿；
//	GET /api/exports/assets.xlsx   —— 按资产列表筛选（与列表同参）分维度工作簿。
//
// 权限档位对齐既有导出端点：任务导出走 task:read（同 /tasks/:id/results/export），
// 资产导出走 asset:read（同 /assets/export）。注册入口是 RegisterExportRoutes，
// router 侧一行调用即可，不改既有注册函数。
type ExportHandler struct {
	multi *service.MultiExportService
}

func NewExportHandler() *ExportHandler {
	return &ExportHandler{multi: service.NewMultiExportService()}
}

// xlsxContentType 是 .xlsx 的标准 MIME。
const xlsxContentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

// RegisterExportRoutes 把导出命名空间挂到 protected 组（登录态中间件已在组上）。
// 用法：在 router.SetupRouter 的注册序列里加一行 `api.RegisterExportRoutes(protected)`。
// 路由快照基线会记录这两条新路径（改路由必跑快照测试）。
func RegisterExportRoutes(protected *gin.RouterGroup) {
	h := NewExportHandler()
	g := protected.Group("/exports")
	{
		g.GET("/tasks/:id.xlsx", middleware.RequirePermission("task:read"), h.ExportTaskXlsx)
		g.GET("/assets.xlsx", middleware.RequirePermission("asset:read"), h.ExportAssetsXlsx)
	}
}

// xlsxHeaders 下发附件响应头。被截断的工作表名经 X-Export-Truncated-Sheets
// 通报（逗号分隔；无截断不下发该头，避免客户端把空串当语义）。
func xlsxHeaders(c *gin.Context, filename string, truncated []string) {
	c.Header("Content-Type", xlsxContentType)
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	if len(truncated) > 0 {
		c.Header("X-Export-Truncated-Sheets", strings.Join(truncated, ","))
	}
}

// ExportTaskXlsx 任务全维度工作簿。GET /api/exports/tasks/:id.xlsx
// 无查询参数；维度与数据源口径见 service.MultiExportService。
func (h *ExportHandler) ExportTaskXlsx(c *gin.Context) {
	// gin 的参数节点捕获整段（findWildcard 到 / 才结束），:id.xlsx 的参数键是
	// "id.xlsx"、值带 .xlsx 后缀，这里剥掉再校验（非法 ID 一律 400）。
	taskID := strings.TrimSuffix(c.Param("id.xlsx"), ".xlsx")
	if !repo.ValidID(taskID) {
		utils.BadRequest(c, "非法任务 ID")
		return
	}
	res, err := h.multi.BuildTaskWorkbook(c.Request.Context(), taskID)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	xlsxHeaders(c, "task-"+taskID+"-"+time.Now().Format("20060102-150405")+".xlsx", res.Truncated)
	c.Data(200, xlsxContentType, res.Data)
}

// ExportAssetsXlsx 按资产列表筛选的工作簿。GET /api/exports/assets.xlsx
//
// 与列表同参（GET /api/assets）：project_id、scope_tier（或 ?scope= 别名，
// project/group/managed/all，非法值回落 project；all 档仅 admin/operator）、
// group_id（group 档必填，配 workspace_id 做集团可见性校验）、
// q（DSL，作用于站点/子域/IP 三维；其余维度退化为 host/url ILIKE）、
// catalog、view、starred、tag、sort。响应头 X-Export-Truncated-Sheets 通报截断表。
func (h *ExportHandler) ExportAssetsXlsx(c *gin.Context) {
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	groupID, _ := strconv.ParseInt(c.Query("group_id"), 10, 64)

	// 范围档：与 /api/assets 同一取值与别名口径（normalizeScopeParam），
	// 非法值回落 project 默认档。
	scopeTier := normalizeScopeParam(c.Query("scope_tier"), c.Query("scope"))
	if scopeTier == "group" && groupID <= 0 {
		utils.BadRequest(c, "按集团筛选需要 group_id")
		return
	}
	// all 档跨项目全量，角色收口与 /api/assets 同一判定（仅 admin/operator，
	// 明确 403 不静默降级——降级会让用户误以为看到了全部）。
	if scopeTier == "all" && !roleAllowsAllScope(c) {
		utils.Forbidden(c, "全库导出仅管理员与操作员可用")
		return
	}

	q := repo.AssetQuery{
		ProjectID: projectID,
		Q:         c.Query("q"),
		Catalog:   c.Query("catalog"),
		View:      c.Query("view"),
		Sort:      c.Query("sort"),
		Starred:   starredParam(c.Query("starred")),
		Tag:       c.Query("tag"),
		ScopeTier: scopeTier,
		GroupID:   groupID,
		// group 档可见性校验用：与 /api/project-groups 同一取值口径（query 参数，空回退零 oid）
		GroupWorkspaceID: c.Query("workspace_id"),
	}
	res, err := h.multi.BuildAssetsWorkbook(c.Request.Context(), q)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrDSLSyntax):
			utils.Error(c, utils.ErrCodeInvalidParams, err.Error())
		case errors.Is(err, service.ErrGroupInput):
			// group_id 缺失或 workspace_id 非法（service 层校验）
			utils.BadRequest(c, err.Error())
		case errors.Is(err, service.ErrGroupNotFound):
			// group 档集团不存在或跨工作区（同形 404，不泄露存在性）
			utils.NotFound(c, err.Error())
		default:
			utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		}
		return
	}
	xlsxHeaders(c, "assets-"+time.Now().Format("20060102-150405")+".xlsx", res.Truncated)
	c.Data(200, xlsxContentType, res.Data)
}
