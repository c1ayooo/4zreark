package api

import (
	"context"
	"errors"
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// EnterpriseHandler 企业身份线索：手工维护、数据源采集、与数字资产名单对齐。
type EnterpriseHandler struct {
	svc *service.EnterpriseService
}

func NewEnterpriseHandler() *EnterpriseHandler {
	return &EnterpriseHandler{svc: service.NewEnterpriseService()}
}

// List GET /api/enterprise-entities?project_id=&q=&status=&page=&page_size=
func (h *EnterpriseHandler) List(c *gin.Context) {
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	minCap, _ := strconv.ParseFloat(c.Query("min_capital_wan"), 64)
	items, total, err := h.svc.List(c.Request.Context(), repo.EnterpriseFilter{
		ProjectID: projectID, Query: c.Query("q"), Status: c.Query("status"),
		MinRegisteredCapitalWan: minCap,
		Page:                    page, PageSize: pageSize,
	})
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}

// Upsert POST /api/enterprise-entities
func (h *EnterpriseHandler) Upsert(c *gin.Context) {
	var body struct {
		ProjectID int64 `json:"project_id"`
		repo.EnterpriseInput
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	entity, err := h.svc.Upsert(c.Request.Context(), body.ProjectID, body.EnterpriseInput)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "企业线索已保存", entity)
}

// Delete DELETE /api/enterprise-entities/:id
func (h *EnterpriseHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		utils.BadRequest(c, "非法企业 ID")
		return
	}
	if err := h.svc.Delete(c.Request.Context(), id); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			utils.NotFound(c, "企业线索不存在")
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已删除", nil)
}

// Import POST /api/enterprise-entities/import
func (h *EnterpriseHandler) Import(c *gin.Context) {
	var body struct {
		ProjectID int64                  `json:"project_id"`
		Source    string                 `json:"source"`
		Items     []repo.EnterpriseInput `json:"items"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	if body.Source == "" {
		body.Source = "import"
	}
	inserted, updated, err := h.svc.Import(c.Request.Context(), body.ProjectID, body.Items, body.Source)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "企业线索已导入", gin.H{
		"inserted": inserted, "updated": updated, "total": len(body.Items),
	})
}

// AlignedAssets GET /api/enterprise-entities/:id/assets
func (h *EnterpriseHandler) AlignedAssets(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		utils.BadRequest(c, "非法企业 ID")
		return
	}
	entity, err := h.svc.Get(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			utils.NotFound(c, "企业线索不存在")
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	items, err := h.svc.AlignedAssets(c.Request.Context(), entity.ProjectID, entity.Name)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"entity": entity, "items": items, "total": len(items)})
}

// Providers GET /api/enterprise-entities/providers
// PurgeDead POST /api/enterprise-entities/purge-dead
// 清理注销/吊销主体及其关联候选（评估通知风险项的处置动作）。
func (h *EnterpriseHandler) PurgeDead(c *gin.Context) {
	var body struct {
		ProjectID int64 `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.ProjectID <= 0 {
		utils.BadRequest(c, "project_id 必填")
		return
	}
	entities, digitalCand, domainCand, err := h.svc.PurgeDeadEntities(c.Request.Context(), body.ProjectID)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已清理注销/吊销主体", gin.H{
		"entities":           entities,
		"digital_candidates": digitalCand,
		"domain_candidates":  domainCand,
	})
}

func (h *EnterpriseHandler) Providers(c *gin.Context) {
	utils.Success(c, gin.H{"items": h.svc.Providers()})
}

// Collect POST /api/enterprise-entities/collect
func (h *EnterpriseHandler) Collect(c *gin.Context) {
	var body service.EnterpriseCollectInput
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	res, err := h.svc.Collect(c.Request.Context(), body)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			utils.BadRequest(c, "企业数据源响应超时")
			return
		}
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "采集完成", res)
}

// SearchProvider POST /api/enterprise-entities/search
// 只读：按企业名搜索上游，返回 ext_id/name 供下一步深度采集选择。
func (h *EnterpriseHandler) SearchProvider(c *gin.Context) {
	var body service.EnterpriseCollectInput
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	refs, err := h.svc.SearchProvider(c.Request.Context(), body)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": refs, "total": len(refs)})
}

// Discover POST /api/enterprise-entities/discover
// 启动后台 BFS 采集（分支/投资逐层展开），立即返回任务。
func (h *EnterpriseHandler) Discover(c *gin.Context) {
	var body service.EnterpriseDiscoverInput
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	body.Owner = c.GetString("username")
	job, err := h.svc.Discover(c.Request.Context(), body)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "采集任务已启动", job)
}

// GetSettings GET /api/enterprise-entities/settings
// 深度采集硬上限（层级/节点）。前端配置入口与深度采集弹窗共用。
func (h *EnterpriseHandler) GetSettings(c *gin.Context) {
	st, err := h.svc.EnterpriseSettings()
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.Success(c, st)
}

// UpdateSettings PUT /api/enterprise-entities/settings
// 白名单：max_depth / max_nodes。热更新：保存即生效，后续任务按新上限钳制，无需重启。
func (h *EnterpriseHandler) UpdateSettings(c *gin.Context) {
	var in map[string]any
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	if err := h.svc.SetEnterpriseSettings(in); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	st, _ := h.svc.EnterpriseSettings()
	utils.SuccessWithMessage(c, "设置已保存并即时生效", st)
}

// Jobs GET /api/enterprise-entities/jobs?project_id=&limit=
func (h *EnterpriseHandler) Jobs(c *gin.Context) {
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	jobs, err := h.svc.Jobs(c.Request.Context(), projectID, limit)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": jobs, "total": len(jobs)})
}

// GetJob GET /api/enterprise-entities/jobs/:id
func (h *EnterpriseHandler) GetJob(c *gin.Context) {
	job, err := h.svc.Job(c.Request.Context(), c.Param("id"))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			utils.NotFound(c, "采集任务不存在")
			return
		}
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, job)
}

// CancelJob POST /api/enterprise-entities/jobs/:id/cancel
func (h *EnterpriseHandler) CancelJob(c *gin.Context) {
	ok, err := h.svc.CancelJob(c.Param("id"))
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	if !ok {
		utils.BadRequest(c, "任务不在运行中（或已结束）")
		return
	}
	utils.SuccessWithMessage(c, "已请求取消", gin.H{"id": c.Param("id")})
}

// Candidates GET /api/enterprise-entities/candidates?project_id=&status=&limit=
func (h *EnterpriseHandler) Candidates(c *gin.Context) {
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	items, err := h.svc.Candidates(c.Request.Context(), projectID, c.Query("status"), limit)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": items, "total": len(items)})
}

// ConfirmCandidates POST /api/enterprise-entities/candidates/confirm
// 候选域名批量转 domain 种子（集团成员/无备案域名的人工确认通道）。
func (h *EnterpriseHandler) ConfirmCandidates(c *gin.Context) {
	var body struct {
		ProjectID int64   `json:"project_id"`
		IDs       []int64 `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.ProjectID <= 0 || len(body.IDs) == 0 {
		utils.BadRequest(c, "project_id 与 ids 必填")
		return
	}
	seeded, err := h.svc.PromoteCandidates(c.Request.Context(), body.ProjectID, body.IDs)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已转入域名种子", gin.H{"seeded": seeded, "confirmed": len(body.IDs)})
}

// RejectCandidates POST /api/enterprise-entities/candidates/reject
func (h *EnterpriseHandler) RejectCandidates(c *gin.Context) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.IDs) == 0 {
		utils.BadRequest(c, "ids 必填")
		return
	}
	rejected, err := h.svc.RejectCandidates(c.Request.Context(), body.IDs)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已忽略候选域名", gin.H{"rejected": rejected})
}

// Wizard POST /api/enterprise/wizard
// 企业测绘向导：勾选候选域名 → 新建资产组（projects）＋ domain 种子，
// 可选挂 P2 集团、可选立即首扫（信息收集预设，漏洞模块关）。
// 权限 admin/operator（与企业既有写档位 digital:write 对齐，路由装配处挂）。
func (h *EnterpriseHandler) Wizard(c *gin.Context) {
	var body service.EnterpriseWizardInput
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	res, err := h.svc.CreateGroupFromCandidates(c.Request.Context(), body, c.GetString("username"), c.ClientIP())
	if err != nil {
		switch {
		case errors.Is(err, service.ErrWizardDuplicateName):
			utils.Error(c, utils.ErrCodeDuplicate, err.Error())
		case errors.Is(err, service.ErrGroupNotFound):
			utils.NotFound(c, err.Error())
		default:
			// ErrWizardInput 与各步编排错误都带中文语义；企业域既有惯例落 400
			utils.BadRequest(c, err.Error())
		}
		return
	}
	utils.SuccessWithMessage(c, "资产组已创建", res)
}
