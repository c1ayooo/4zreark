package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// SentinelAuditHandler 仓级 AI 审计（审计任务工作区）HTTP 入口（契约 sentinel-audit.md §3）。
// 只做参数解析与响应封装；会话生命周期与预算规则全在 service 层。
type SentinelAuditHandler struct {
	store *repo.Sentinel
}

// NewSentinelAuditHandler 构造处理器。
func NewSentinelAuditHandler() *SentinelAuditHandler {
	return &SentinelAuditHandler{store: repo.Default().Sentinel()}
}

// svc 取进程级审计服务；未装配（Sentinel 关闭/测试）返回 nil，由调用方给 503。
func (h *SentinelAuditHandler) svc() *service.SentinelAuditService {
	return service.DefaultSentinelAuditService()
}

// auditError 统一错误映射：输入/配置类 400，未找到 404，其余 500。
func auditError(c *gin.Context, message string, err error) {
	switch {
	case err == nil:
		utils.BadRequest(c, message)
	case errors.Is(err, repo.ErrNotFound):
		utils.NotFound(c, message)
	case errors.Is(err, repo.ErrDuplicate):
		utils.BadRequest(c, message+": "+err.Error())
	case service.IsSentinelConfigError(err):
		utils.BadRequest(c, err.Error())
	default:
		utils.InternalError(c, message+": "+err.Error())
	}
}

// ---------------------------------------------------------------- 会话

type sentinelAuditCreateReq struct {
	RepoID      string                `json:"repo_id"`
	SHA         string                `json:"sha"`
	Mode        string                `json:"mode"`
	BaseSHA     string                `json:"base_sha"`
	Scope       map[string][]string   `json:"scope"`
	Budgets     *service.AuditBudgets `json:"budgets"`
	Model       string                `json:"model"`
	AutoApprove bool                  `json:"auto_approve"`
}

// CreateSession 创建审计会话并入队计划作业。
func (h *SentinelAuditHandler) CreateSession(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	var req sentinelAuditCreateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数不合法: "+err.Error())
		return
	}
	sess, err := svc.CreateSession(c.Request.Context(), service.CreateAuditSessionInput{
		RepoID:      strings.TrimSpace(req.RepoID),
		SHA:         strings.TrimSpace(req.SHA),
		Mode:        strings.TrimSpace(req.Mode),
		BaseSHA:     strings.TrimSpace(req.BaseSHA),
		Scope:       req.Scope,
		Budgets:     req.Budgets,
		Model:       strings.TrimSpace(req.Model),
		AutoApprove: req.AutoApprove,
		Actor:       c.GetString("username"),
	})
	if err != nil {
		auditError(c, "创建审计会话失败", err)
		return
	}
	utils.Success(c, sess)
}

// ListSessions 会话分页列表。
func (h *SentinelAuditHandler) ListSessions(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	items, total, err := h.store.ListAuditSessions(c.Request.Context(), repo.AuditSessionFilter{
		RepoID: strings.TrimSpace(c.Query("repo_id")),
		Status: strings.TrimSpace(c.Query("status")),
		Page:   page, Size: size,
	})
	if err != nil {
		utils.InternalError(c, "查询审计会话失败: "+err.Error())
		return
	}
	if items == nil {
		items = []*repo.AuditSession{}
	}
	utils.SuccessWithPagination(c, items, total, page, size)
}

// GetSession 会话详情＋链路计数。
func (h *SentinelAuditHandler) GetSession(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法会话 ID")
		return
	}
	sess, err := h.store.GetAuditSession(c.Request.Context(), id)
	if err != nil {
		auditError(c, "查询审计会话失败", err)
		return
	}
	counts, cerr := h.store.CountAuditChains(c.Request.Context(), id)
	if cerr != nil {
		utils.InternalError(c, "统计链路失败: "+cerr.Error())
		return
	}
	utils.Success(c, gin.H{"session": sess, "counts": counts})
}

// ListSessionUnits 会话单元列表（分页）。
func (h *SentinelAuditHandler) ListSessionUnits(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法会话 ID")
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("page_size", "100"))
	items, total, err := h.store.ListAuditUnits(c.Request.Context(), id, page, size)
	if err != nil {
		utils.InternalError(c, "查询审计单元失败: "+err.Error())
		return
	}
	if items == nil {
		items = []*repo.AuditUnit{}
	}
	utils.SuccessWithPagination(c, items, total, page, size)
}

// ListSessionChains 会话链路列表（分页＋筛选）。
func (h *SentinelAuditHandler) ListSessionChains(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法会话 ID")
		return
	}
	unitID, _ := strconv.ParseInt(c.Query("unit_id"), 10, 64)
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	items, total, err := h.store.ListAuditChains(c.Request.Context(), repo.AuditChainFilter{
		SessionID:    id,
		UnitID:       unitID,
		Status:       strings.TrimSpace(c.Query("status")),
		Verdict:      strings.TrimSpace(c.Query("verdict")),
		Confirmation: strings.TrimSpace(c.Query("confirmation")),
		Page:         page, Size: size,
	})
	if err != nil {
		utils.InternalError(c, "查询审计链路失败: "+err.Error())
		return
	}
	if items == nil {
		items = []*repo.AuditChain{}
	}
	utils.SuccessWithPagination(c, items, total, page, size)
}

// ListSessionEvents 会话事件流（run_event 续传）。
func (h *SentinelAuditHandler) ListSessionEvents(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法会话 ID")
		return
	}
	sess, err := h.store.GetAuditSession(c.Request.Context(), id)
	if err != nil {
		auditError(c, "查询审计会话失败", err)
		return
	}
	if sess.RunID == nil {
		utils.Success(c, gin.H{"items": []interface{}{}, "last_seq": 0})
		return
	}
	afterSeq, _ := strconv.ParseInt(c.DefaultQuery("after_seq", "0"), 10, 64)
	items, err := h.store.EventsAfter(c.Request.Context(), *sess.RunID, afterSeq, 200)
	if err != nil {
		utils.InternalError(c, "查询事件失败: "+err.Error())
		return
	}
	run, rerr := h.store.GetRun(c.Request.Context(), *sess.RunID)
	var lastSeq int64
	if rerr == nil && run != nil {
		lastSeq = run.LastSeq
	}
	if items == nil {
		items = []*repo.SentinelRunEvent{}
	}
	utils.Success(c, gin.H{"items": items, "last_seq": lastSeq})
}

type sentinelAuditApproveReq struct {
	Plan json.RawMessage `json:"plan"`
}

// ApproveSession 人工批准（可带编辑后的计划）。
func (h *SentinelAuditHandler) ApproveSession(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法会话 ID")
		return
	}
	var req sentinelAuditApproveReq
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Plan) == 0 {
		utils.BadRequest(c, "缺少计划 JSON（plan 字段）")
		return
	}
	sess, err := svc.ApproveSession(c.Request.Context(), id, req.Plan, c.GetString("username"))
	if err != nil {
		auditError(c, "批准失败", err)
		return
	}
	utils.Success(c, sess)
}

// TransitionSession 暂停/恢复/取消（action 由路由区分）。
func (h *SentinelAuditHandler) TransitionSession(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		svc := h.svc()
		if svc == nil {
			utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
			return
		}
		id, err := strconv.ParseInt(c.Param("id"), 10, 64)
		if err != nil || id <= 0 {
			utils.BadRequest(c, "非法会话 ID")
			return
		}
		sess, err := svc.TransitionSession(c.Request.Context(), id, action, c.GetString("username"))
		if err != nil {
			auditError(c, "操作失败", err)
			return
		}
		utils.Success(c, sess)
	}
}

// RequeueChain 手动重跑单链。
func (h *SentinelAuditHandler) RequeueChain(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	sessionID, err1 := strconv.ParseInt(c.Param("id"), 10, 64)
	chainID, err2 := strconv.ParseInt(c.Param("chainId"), 10, 64)
	if err1 != nil || err2 != nil || sessionID <= 0 || chainID <= 0 {
		utils.BadRequest(c, "非法 ID")
		return
	}
	chain, err := svc.RequeueChain(c.Request.Context(), sessionID, chainID, c.GetString("username"))
	if err != nil {
		auditError(c, "重跑失败", err)
		return
	}
	utils.Success(c, chain)
}

// RecheckChain 第二意见（可选模型覆盖）。
func (h *SentinelAuditHandler) RecheckChain(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	sessionID, err1 := strconv.ParseInt(c.Param("id"), 10, 64)
	chainID, err2 := strconv.ParseInt(c.Param("chainId"), 10, 64)
	if err1 != nil || err2 != nil || sessionID <= 0 || chainID <= 0 {
		utils.BadRequest(c, "非法 ID")
		return
	}
	var req struct {
		Model string `json:"model"`
	}
	_ = c.ShouldBindJSON(&req) // body 可省略（用会话模型）
	chain, err := svc.RecheckChain(c.Request.Context(), sessionID, chainID, strings.TrimSpace(req.Model), c.GetString("username"))
	if err != nil {
		auditError(c, "请求第二意见失败", err)
		return
	}
	utils.Success(c, chain)
}

// ---------------------------------------------------------------- 文件树 / 文件

// RepoTree 文件树（blob 列表，truncated 标记）。
func (h *SentinelAuditHandler) RepoTree(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	sha := strings.TrimSpace(c.Query("sha"))
	if sha == "" {
		utils.BadRequest(c, "缺少 sha")
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "2000"))
	entries, truncated, err := svc.Source().ListTree(c.Request.Context(), c.Param("id"), sha,
		strings.TrimSpace(c.Query("path")), limit)
	if err != nil {
		auditError(c, "读取文件树失败", err)
		return
	}
	if entries == nil {
		entries = []service.SentinelTreeEntry{}
	}
	utils.Success(c, gin.H{"items": entries, "truncated": truncated})
}

// RepoFile 读目标提交里的单个文件（256KiB 截断）。
func (h *SentinelAuditHandler) RepoFile(c *gin.Context) {
	svc := h.svc()
	if svc == nil {
		utils.InternalError(c, "审计服务未初始化（Sentinel 未启用）")
		return
	}
	sha := strings.TrimSpace(c.Query("sha"))
	path := strings.TrimSpace(c.Query("path"))
	if sha == "" || path == "" {
		utils.BadRequest(c, "缺少 sha 或 path")
		return
	}
	limit, _ := strconv.ParseInt(c.DefaultQuery("limit", "262144"), 10, 64)
	content, err := svc.Source().ReadCommitFile(c.Request.Context(), c.Param("id"), sha, path, limit)
	if err != nil {
		auditError(c, "读取文件失败", err)
		return
	}
	utils.Success(c, gin.H{"path": path, "sha": sha, "content": content})
}

// ListCommitJudgments 多判定列表（提交详情的比较视图数据源）。
func (h *SentinelAuditHandler) ListCommitJudgments(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法提交 ID")
		return
	}
	items, err := h.store.ListJudgmentsByCommit(c.Request.Context(), id)
	if err != nil {
		utils.InternalError(c, "查询判定失败: "+err.Error())
		return
	}
	if items == nil {
		items = []*repo.CommitJudgment{}
	}
	utils.Success(c, gin.H{"items": items})
}

// FindingAuditChains 按 finding 反查关联审计链路（发现详情的利用链卡数据源）。
func (h *SentinelAuditHandler) FindingAuditChains(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "非法发现 ID")
		return
	}
	items, err := h.store.ListAuditChainsByFinding(c.Request.Context(), id)
	if err != nil {
		utils.InternalError(c, "查询关联链路失败: "+err.Error())
		return
	}
	if items == nil {
		items = []*repo.AuditChain{}
	}
	utils.Success(c, gin.H{"items": items})
}
