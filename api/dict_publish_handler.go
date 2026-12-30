package api

// 词表发布候选治理接口（2026-12-28 路径；2026-12-30 扩子域）：列表 / 生成 /
// 审批 / 入队发布 / 日志。kind 查询参数选词表类型（path 默认 / subdomain），
// 只加参数不改既有形状——不带 kind 的旧调用方行为不变。
// 形态对齐指纹候选（api/fingerprint_candidate_handler.go）；权限在 router
// 装配处：读 dictionary:read，写 dictionary:write。发布是对外推送动作，
// 入队即写 operation_logs（硬规则 4/6）。

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

type DictPublishHandler struct {
	svc *service.DictPublishCandidateService
}

func NewDictPublishHandler() *DictPublishHandler {
	return &DictPublishHandler{svc: service.NewDictPublishCandidateService()}
}

// ListCandidates 候选列表。GET /api/dict-learning/publish/candidates?kind=&status=&category=&page=&page_size=
func (h *DictPublishHandler) ListCandidates(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	items, total, err := h.svc.List(c.Request.Context(), c.Query("kind"), c.Query("status"), c.Query("category"), page, pageSize)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	// sample_hosts 的 jsonb 原文在仓储层不展开，这里转成结构化数组给前端。
	type candDTO struct {
		ID           int64            `json:"id"`
		Kind         string           `json:"kind"`
		Value        string           `json:"value"`
		Category     string           `json:"category"`
		Hits         int              `json:"hits"`
		HostCount    int              `json:"host_count"`
		Score        int              `json:"score"`
		Status       string           `json:"status"`
		Advice       string           `json:"advice"`
		AdviceReason string           `json:"advice_reason"`
		SampleHosts  []map[string]any `json:"sample_hosts"`
		DecidedAt    *string          `json:"decided_at,omitempty"`
		PublishLogID int64            `json:"publish_log_id"`
		UpdatedAt    string           `json:"updated_at"`
	}
	out := make([]candDTO, 0, len(items))
	for _, it := range items {
		dto := candDTO{
			ID: it.ID, Kind: it.Kind, Value: it.Value, Category: it.Category, Hits: it.Hits,
			HostCount: it.HostCount, Score: it.Score, Status: it.Status,
			Advice: it.Advice, AdviceReason: it.AdviceReason,
			SampleHosts:  dictPublishSampleHosts(it.SampleHostsRaw),
			PublishLogID: it.PublishLogID,
		}
		if it.DecidedAt != nil {
			s := it.DecidedAt.Format("2006-01-02 15:04:05")
			dto.DecidedAt = &s
		}
		dto.UpdatedAt = it.UpdatedAt.Format("2006-01-02 15:04:05")
		out = append(out, dto)
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// Generate 生成/刷新候选。POST /api/dict-learning/publish/generate
// body 可选 {"kind": "subdomain"}——空按 path（与旧行为一致）。
func (h *DictPublishHandler) Generate(c *gin.Context) {
	var body struct {
		Kind string `json:"kind"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选
	summary, err := h.svc.Generate(c.Request.Context(), body.Kind)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "候选生成完成", summary)
}

// parseIDList body {"ids":[...]}。
func parseIDList(c *gin.Context) ([]int64, bool) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.IDs) == 0 {
		utils.BadRequest(c, "参数错误：ids 不能为空")
		return nil, false
	}
	for _, id := range body.IDs {
		if id <= 0 {
			utils.BadRequest(c, "参数错误：候选 id 非法")
			return nil, false
		}
	}
	return body.IDs, true
}

// Approve 批量批准。POST /api/dict-learning/publish/candidates/approve
func (h *DictPublishHandler) Approve(c *gin.Context) {
	ids, ok := parseIDList(c)
	if !ok {
		return
	}
	n, err := h.svc.Approve(c.Request.Context(), ids)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已批准，可入队发布", gin.H{"updated": n})
}

// Reject 批量驳回（同时拉黑扫描热词）。POST /api/dict-learning/publish/candidates/reject
func (h *DictPublishHandler) Reject(c *gin.Context) {
	ids, ok := parseIDList(c)
	if !ok {
		return
	}
	n, err := h.svc.Reject(c.Request.Context(), ids)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已驳回，该词不再进扫描热词", gin.H{"updated": n})
}

// Enqueue 入队发布。POST /api/dict-learning/publish/enqueue
// body 可选 {"kind": "subdomain", "category": ""}——空 kind 按 path、空 category 发布全部已批准分类。
func (h *DictPublishHandler) Enqueue(c *gin.Context) {
	var body struct {
		Kind     string `json:"kind"`
		Category string `json:"category"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选
	q := service.DefaultPocPublishQueue()
	if q == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "发布队列未就绪（应用重启后重试）")
		return
	}
	if err := q.EnqueueDictPublish(c.Request.Context(), body.Kind, body.Category); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "词表发布已入队（模板仓 dicts/，kind="+body.Kind+"）", "kind="+body.Kind+",category="+body.Category)
	utils.SuccessWithMessage(c, "已入队，发布结果见发布日志", nil)
}

// ApplyAdvice 按建议一键处理。POST /api/dict-learning/publish/apply-advice
// body {"kind": "subdomain"}（空按 path）：批准全部「发布」档 pending、
// 驳回全部「放弃」档 pending（驳回复用拉黑闭环），「待酌」档留人工。
// 批量审批动作：写操作日志。
func (h *DictPublishHandler) ApplyAdvice(c *gin.Context) {
	var body struct {
		Kind string `json:"kind"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选，空按 path
	approved, rejected, err := h.svc.ApplyAdvice(c.Request.Context(), body.Kind)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "词表按建议一键处理",
		fmt.Sprintf("kind=%s approved=%d rejected=%d", body.Kind, approved, rejected))
	utils.SuccessWithMessage(c, "已按建议处理", gin.H{"approved": approved, "rejected": rejected})
}

// PublishLog 最近发布记录。GET /api/dict-learning/publish/log?limit=
func (h *DictPublishHandler) PublishLog(c *gin.Context) {
	r := defaultRepo()
	if r == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "数据层未初始化")
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	items, err := r.DictPublishLog().Recent(c.Request.Context(), limit)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": items})
}

// dictPublishSampleHosts 解析候选的样例站点 jsonb 文本（坏数据返回空数组）。
func dictPublishSampleHosts(raw string) []map[string]any {
	if raw == "" {
		return []map[string]any{}
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []map[string]any{}
	}
	return out
}

// CountsByStatus 按状态计数（页签徽标）。GET /api/dict-learning/publish/stats?kind=
func (h *DictPublishHandler) CountsByStatus(c *gin.Context) {
	counts, err := h.svc.CountsByStatus(c.Request.Context(), c.Query("kind"))
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"counts": counts})
}
