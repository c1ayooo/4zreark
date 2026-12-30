package api

// 模板工坊「情报转换」接口（2026-12-30）：台账查询 / 手动轮 / 确认入库 / 跳过 /
// 归档发布 / 配置读写。权限在 router 装配处：读 fingerprint:read，写
// fingerprint:write，配置 settings:write。转换与发布都是危险面动作，
// 动作全部写 operation_logs（硬规则 4）。

import (
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

type WorkshopConvertHandler struct{}

func NewWorkshopConvertHandler() *WorkshopConvertHandler {
	return &WorkshopConvertHandler{}
}

// ListCandidates GET /api/workshop/intel-convert/candidates?status=&severity=&q=&page=&page_size=
func (h *WorkshopConvertHandler) ListCandidates(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	q := repo.IntelConvertQuery{
		Status:   c.Query("status"),
		Severity: c.Query("severity"),
		Keyword:  c.Query("q"),
		Limit:    pageSize,
		Offset:   (page - 1) * pageSize,
	}
	r := repo.Default()
	if r == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "数据层未初始化")
		return
	}
	items, total, err := r.IntelConverts().List(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	counts, err := r.IntelConverts().CountsByStatus(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, gin.H{"items": items, "counts": counts}, total, page, pageSize)
}

// RunRound POST /api/workshop/intel-convert/round —— 手动跑一轮（开关关闭时空转）。
func (h *WorkshopConvertHandler) RunRound(c *gin.Context) {
	scanned, acted, err := service.RunIntelConvertRound(c.Request.Context(), 0)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "情报转换轮已执行", "scanned="+strconv.Itoa(scanned)+",acted="+strconv.Itoa(acted))
	utils.SuccessWithMessage(c, "转换轮完成", gin.H{"scanned": scanned, "acted": acted})
}

// parseIDListC 复用语义：body {"ids":[...]}。
func parseIDListC(c *gin.Context) ([]int64, bool) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.IDs) == 0 {
		utils.BadRequest(c, "参数错误：ids 不能为空")
		return nil, false
	}
	for _, id := range body.IDs {
		if id <= 0 {
			utils.BadRequest(c, "参数错误：ids 非法")
			return nil, false
		}
	}
	return body.IDs, true
}

// ImportPending POST /api/workshop/intel-convert/import —— T2 待审确认入库。
func (h *WorkshopConvertHandler) ImportPending(c *gin.Context) {
	ids, ok := parseIDListC(c)
	if !ok {
		return
	}
	okN, err := service.ConvertImportPending(c.Request.Context(), ids)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "情报转换模板确认入库", "confirmed="+strconv.Itoa(okN))
	utils.SuccessWithMessage(c, "已入库", gin.H{"updated": okN})
}

// Skip POST /api/workshop/intel-convert/skip
func (h *WorkshopConvertHandler) Skip(c *gin.Context) {
	ids, ok := parseIDListC(c)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	okN, err := service.ConvertSkip(c.Request.Context(), ids, body.Reason)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "情报转换候选跳过", "skipped="+strconv.Itoa(okN))
	utils.SuccessWithMessage(c, "已跳过", gin.H{"updated": okN})
}

// PublishArchive POST /api/workshop/intel-convert/publish —— 归档产物发布入队。
func (h *WorkshopConvertHandler) PublishArchive(c *gin.Context) {
	ids, ok := parseIDListC(c)
	if !ok {
		return
	}
	okN, err := service.ConvertEnqueueArchivePublish(c.Request.Context(), ids)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "情报归档发布入队", "enqueued="+strconv.Itoa(okN))
	utils.SuccessWithMessage(c, "已入发布队列", gin.H{"updated": okN})
}

// GetConfig GET /api/workshop/intel-convert/config
func (h *WorkshopConvertHandler) GetConfig(c *gin.Context) {
	cfg, err := service.GetIntelConvertConfig(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, cfg)
}

// SaveConfig PUT /api/workshop/intel-convert/config
func (h *WorkshopConvertHandler) SaveConfig(c *gin.Context) {
	var body service.IntelConvertConfig
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误："+err.Error())
		return
	}
	if err := service.SetIntelConvertConfig(c.Request.Context(), body); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "情报转换配置已更新",
		"enabled="+strconv.FormatBool(body.Enabled)+
			",ai="+strconv.FormatBool(body.AIEnabled)+
			",auto_publish_t4="+strconv.FormatBool(body.AutoPublishT4))
	utils.SuccessWithMessage(c, "已保存", body)
}
