package api

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
)

// CollectionHandler 暴露信息收集计划与阶段账本（只读），以及采集目标合并表（UI-DESIGN §6.24）。
type CollectionHandler struct {
	store *repo.CollectionRepo
	// hasPermission 判定角色是否具备权限码。生产读 roles 表；测试注入，避免为了验权限分支连库。
	hasPermission func(ctx context.Context, role, code string) bool
}

func NewCollectionHandler() *CollectionHandler {
	return &CollectionHandler{
		store: repo.NewCollectionRepo(),
		hasPermission: func(ctx context.Context, role, code string) bool {
			r := repo.Default()
			if r == nil {
				return false
			}
			ok, err := r.Roles().HasPermission(ctx, role, code)
			return err == nil && ok
		},
	}
}

// ListPlans GET /api/collection/plans
func (h *CollectionHandler) ListPlans(c *gin.Context) {
	if h.store == nil {
		utils.InternalError(c, "数据层未初始化")
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	status := c.Query("status")
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	plans, total, err := h.store.ListPlans(c.Request.Context(), projectID, status, page, pageSize)
	if err != nil {
		utils.InternalError(c, "查询信息收集计划失败: "+err.Error())
		return
	}
	utils.SuccessWithPagination(c, plans, total, page, pageSize)
}

// GetPlan GET /api/collection/plans/:id
// 返回计划 + 阶段时间线（含子任务名称/状态/进度），前端一次拉齐。
func (h *CollectionHandler) GetPlan(c *gin.Context) {
	if h.store == nil {
		utils.InternalError(c, "数据层未初始化")
		return
	}
	id := c.Param("id")
	if id == "" {
		utils.BadRequest(c, "计划 ID 不能为空")
		return
	}

	plan, err := h.store.GetPlan(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			utils.NotFound(c, "信息收集计划不存在")
			return
		}
		utils.InternalError(c, "查询信息收集计划失败: "+err.Error())
		return
	}
	stages, err := h.store.ListStagesWithTask(c.Request.Context(), id)
	if err != nil {
		utils.InternalError(c, "查询阶段账本失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{"plan": plan, "stages": stages})
}

// targetSourcePerm 每个源在其既有列表接口上的读权限码。合并端点按调用方可读的源过滤：
// 档位不能取最松的源——user/viewer 只有 project:read ＋ asset:read，放开就会经合并表读到
// 本就 403 的种子值（授权目标信息）；也不能取最严的源——发现候选在资产组详情页对 user/viewer
// 可见（/projects/:id/candidates 是 asset:read），搬进合并表后不能丢。
var targetSourcePerm = map[repo.CollectionTargetSrc]string{
	repo.TargetSrcSeed:       "governance:read",
	repo.TargetSrcEnterprise: "digital:read",
	repo.TargetSrcDiscovery:  "asset:read",
}

// readableTargetSources 返回调用方可读的源，顺序同 repo.AllTargetSrcs。has 判定权限码
// （调用方负责把 admin 短路成恒真）。want 非空时只看该源：可读则返回它，不可读返回空
// （端点回 403）；want 为空时返回全部可读源，可能为空。
func readableTargetSources(has func(code string) bool, want string) []repo.CollectionTargetSrc {
	out := make([]repo.CollectionTargetSrc, 0, len(repo.AllTargetSrcs))
	for _, src := range repo.AllTargetSrcs {
		if want != "" && string(src) != want {
			continue
		}
		if has(targetSourcePerm[src]) {
			out = append(out, src)
		}
	}
	return out
}

// ListTargets GET /api/collection/targets
// 采集目标合并表：种子 / 企业候选 / 发现候选三类只读聚合，服务端筛选与分页。
// 查询参数 project_id（0/缺省＝全部资产组）、type（seed|enterprise|discovery）、status、q、
// page / page_size（默认 10、上限 100）。只返回调用方可读的源（见 targetSourcePerm）。
func (h *CollectionHandler) ListTargets(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	typ := strings.TrimSpace(c.Query("type"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	switch typ {
	case "", string(repo.TargetSrcSeed), string(repo.TargetSrcEnterprise), string(repo.TargetSrcDiscovery):
	default:
		utils.BadRequest(c, "type 只支持 seed / enterprise / discovery")
		return
	}

	role, _ := c.Get("role")
	roleName, _ := role.(string)
	has := h.hasPermission
	if has == nil {
		has = func(context.Context, string, string) bool { return false }
	}
	sources := readableTargetSources(func(code string) bool {
		return roleName == "admin" || has(c.Request.Context(), roleName, code)
	}, typ)
	if len(sources) == 0 {
		utils.Forbidden(c, "权限不足：没有可读的采集目标源")
		return
	}
	if h.store == nil {
		utils.InternalError(c, "数据层未初始化")
		return
	}

	items, total, err := h.store.ListTargets(c.Request.Context(), repo.CollectionTargetFilter{
		ProjectID: projectID,
		Sources:   sources,
		Status:    c.Query("status"),
		Keyword:   c.Query("q"),
		Page:      page,
		PageSize:  pageSize,
	})
	if err != nil {
		if errors.Is(err, repo.ErrInvalidTargetSrc) {
			utils.BadRequest(c, err.Error())
			return
		}
		utils.InternalError(c, "查询采集目标失败: "+err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}
