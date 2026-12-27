package api

import (
	"strconv"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// AuditHandler 审计日志查询。写入口在中间件与各域自动动作，这里只读。
type AuditHandler struct {
	audits *service.AuditService
}

func NewAuditHandler() *AuditHandler {
	return &AuditHandler{audits: service.NewAuditService()}
}

// parseAuditTime 解析 start/end 查询参数：RFC3339 或 YYYY-MM-DD（按 UTC 日界）。
// 非法值直接 400——静默忽略会让用户以为筛选生效了，实际查的是全量。
// endOfDay 表示该值是区间终点：date-only 按「含当天」解释，回滚到
// T23:59:59.999999（仓储是 created_at <= end 的闭区间，repo/audit_repo.go，
// 按零点解释会让整天的记录被静默排除）；start 保持当天零点（含首）。
func parseAuditTime(c *gin.Context, key string, endOfDay bool) (*time.Time, bool) {
	raw := c.Query(key)
	if raw == "" {
		return nil, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return &t, true
	}
	if t, err := time.ParseInLocation("2006-01-02", raw, time.UTC); err == nil {
		if endOfDay {
			t = time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999999000, time.UTC)
		}
		return &t, true
	}
	utils.BadRequest(c, key+" 参数需为 RFC3339 时间或 YYYY-MM-DD 日期")
	return nil, false
}

// ListAudit GET /api/audit?username=&action=&module=&status=&start=&end=&page=&page_size=
// start/end 过滤 created_at（含首尾）；date-only 的 end 表示截至当天最后一刻。
// page_size 默认 50、上限 100，与全站列表口径一致。
// MCP 中心的调用审计页签是同一接口的过滤视图（module=MCP ＋ action=mcp: 前缀），
// 不另设端点。
func (h *AuditHandler) ListAudit(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 50
	}

	var status *int
	if raw := c.Query("status"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && (v == 0 || v == 1) {
			status = &v
		}
	}

	start, ok := parseAuditTime(c, "start", false)
	if !ok {
		return
	}
	end, ok := parseAuditTime(c, "end", true)
	if !ok {
		return
	}

	logs, total, err := h.audits.List(c.Request.Context(), repo.AuditFilter{
		Username: c.Query("username"),
		Action:   c.Query("action"),
		Module:   c.Query("module"),
		Status:   status,
		Start:    start,
		End:      end,
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, logs, total, page, pageSize)
}
