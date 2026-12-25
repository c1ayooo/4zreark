package api

import (
	"strconv"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

// 指纹候选（被动学习最小闭环）的治理接口：列表 / 手动分析 / 确认 / 驳回。
// 权限沿用指纹治理（router 装配处）：读 fingerprint:read，写 fingerprint:write。

type FingerprintCandidateHandler struct {
	svc *service.FingerprintCandidateService
}

func NewFingerprintCandidateHandler() *FingerprintCandidateHandler {
	return &FingerprintCandidateHandler{svc: service.NewFingerprintCandidateService()}
}

// ListCandidates 候选列表。GET /api/governance/fingerprint-candidates?status=pending&page=&page_size=
func (h *FingerprintCandidateHandler) ListCandidates(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	items, total, err := h.svc.List(c.Request.Context(), c.Query("status"), page, pageSize)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}

// RunCandidates 手动跑一轮候选分析。POST /api/governance/fingerprint-candidates/run
func (h *FingerprintCandidateHandler) RunCandidates(c *gin.Context) {
	created, scanned, err := h.svc.Run(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "指纹候选分析完成", gin.H{
		"created": created,
		"scanned": scanned,
	})
}

// ConfirmCandidate 确认候选为 learned 规则。POST /api/governance/fingerprint-candidates/:id/confirm
// body 可选 {"name": "规则名"}——不传时用候选的名称建议。
func (h *FingerprintCandidateHandler) ConfirmCandidate(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "无效的候选 id")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选；解析失败按空名处理
	cand, err := h.svc.Confirm(c.Request.Context(), id, body.Name)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已确认为指纹规则（来源 learned）", gin.H{"candidate": cand})
}

// RejectCandidate 驳回候选（驳回后不再复现）。POST /api/governance/fingerprint-candidates/:id/reject
func (h *FingerprintCandidateHandler) RejectCandidate(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "无效的候选 id")
		return
	}
	if err := h.svc.Reject(c.Request.Context(), id); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已驳回，该候选不再复现", nil)
}
