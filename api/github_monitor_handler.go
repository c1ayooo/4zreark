package api

import (
	"errors"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/internal/githubleak"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// GitHubMonitorHandler 项目 GitHub 泄露监控（迁移自 4zreco/internal/githubleak）。
// 规则按项目绑定，规则名落库即带项目名前缀，findings 溯源到项目。
type GitHubMonitorHandler struct{}

func NewGitHubMonitorHandler() *GitHubMonitorHandler { return &GitHubMonitorHandler{} }

func (h *GitHubMonitorHandler) projectID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "资产组 ID 不合法")
		return 0, false
	}
	return id, true
}

// Overview 设置 + 规则 + 统计 + 运行态。
func (h *GitHubMonitorHandler) Overview(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	r := repo.Default().GitHubMonitor()
	settings, err := r.GetSettings(c.Request.Context(), projectID)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	rules, err := r.ListRules(c.Request.Context(), projectID)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	// effective_enabled 与 ListAllEnabledRules 的 coalesce(s.enabled, true) 同口径：
	// 没保存过设置的资产组默认参与监控（GetSettings 对缺行返回 Enabled=false，
	// 直接用会让面板显示「已暂停」而实际关键词在跑）。
	hasSettings, herr := r.HasSettings(c.Request.Context(), projectID)
	if herr != nil {
		utils.InternalError(c, herr.Error())
		return
	}
	effective := true
	if hasSettings {
		effective = settings.Enabled
	}

	var stats githubleak.Stats
	var latest githubleak.RunRecord
	_, merr := service.GetGitHubMonitor()
	if merr == nil {
		if store := service.GitHubMonitorStore(); store != nil {
			stats, _ = store.Stats(c.Request.Context(), nil)
			latest, _ = store.LatestRun(c.Request.Context())
		}
	}

	utils.Success(c, gin.H{
		"settings":          settings,
		"rules":             rules,
		"stats":             stats,
		"latest_run":        latest,
		"monitor_ready":     merr == nil,
		"monitor_error":     errString(merr),
		"token_pool":        poolSummary(c),
		"effective_enabled": effective,
	})
}

// poolSummary 检索 Token 池可用号数（面板只读展示，配置入口在系统设置）。
// 池未就绪（无库/建表失败）按未配置处理。
func poolSummary(c *gin.Context) gin.H {
	n := 0
	if store := service.GitHubTokenStore(); store != nil {
		tokens, err := store.List(c.Request.Context())
		if err == nil {
			for _, t := range tokens {
				if t.Enabled {
					n++
				}
			}
		}
	}
	return gin.H{"configured": n > 0, "enabled": n}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// SaveSettings 启用开关。token 输入已删（出网取号统一走 service.ResolveGitHubToken），
// 轮询间隔与误报治理等全局运行参数也已上收 app_settings 键 github.monitor.runtime；
// 开关在这里就是「本资产组的关键词是否参与全局监控」的暂停开关。
func (h *GitHubMonitorHandler) SaveSettings(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "请求体不合法")
		return
	}
	r := repo.Default().GitHubMonitor()
	name, err := r.ProjectName(c.Request.Context(), projectID)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	if err := r.UpsertSettings(c.Request.Context(), &repo.GitHubMonitorSettings{
		ProjectID: projectID,
		Enabled:   req.Enabled,
	}); err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	// 首次启用且没有任何规则：从项目名自动生成一条关键词规则
	rules, _ := r.ListRules(c.Request.Context(), projectID)
	if req.Enabled && len(rules) == 0 && strings.TrimSpace(name) != "" {
		if _, err := r.CreateRule(c.Request.Context(), &repo.GitHubMonitorRule{
			ProjectID: projectID,
			Name:      name,
			Keywords:  []string{name},
			Enabled:   true,
		}); err != nil {
			utils.InternalError(c, "自动建规则失败: "+err.Error())
			return
		}
	}
	utils.SuccessWithMessage(c, "已保存，监控循环 2 分钟内生效", gin.H{"saved": true})
}

// ListRules 规则列表。
func (h *GitHubMonitorHandler) ListRules(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	rules, err := repo.Default().GitHubMonitor().ListRules(c.Request.Context(), projectID)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.Success(c, rules)
}

// CreateRule 新增规则；规则名缺省用项目名。
func (h *GitHubMonitorHandler) CreateRule(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	var req struct {
		Name     string   `json:"name"`
		Keywords []string `json:"keywords"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "请求体不合法")
		return
	}
	cleaned := make([]string, 0, len(req.Keywords))
	for _, k := range req.Keywords {
		if k = strings.TrimSpace(k); k != "" {
			cleaned = append(cleaned, k)
		}
	}
	if len(cleaned) == 0 {
		utils.BadRequest(c, "至少一个关键词")
		return
	}
	r := repo.Default().GitHubMonitor()
	if strings.TrimSpace(req.Name) == "" {
		name, nerr := r.ProjectName(c.Request.Context(), projectID)
		if nerr != nil {
			utils.InternalError(c, nerr.Error())
			return
		}
		req.Name = name
	}
	rule, err := r.CreateRule(c.Request.Context(), &repo.GitHubMonitorRule{
		ProjectID: projectID,
		Name:      req.Name,
		Keywords:  cleaned,
		Enabled:   true,
	})
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "规则已添加，监控循环 2 分钟内生效", rule)
}

// DeleteRule 删除规则。
func (h *GitHubMonitorHandler) DeleteRule(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	ruleID, err := strconv.ParseInt(c.Param("rid"), 10, 64)
	if err != nil || ruleID <= 0 {
		utils.BadRequest(c, "规则 ID 不合法")
		return
	}
	if err := repo.Default().GitHubMonitor().DeleteRule(c.Request.Context(), projectID, ruleID); err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "规则已删除", nil)
}

// ListFindings 本项目的命中列表（按规则名圈定）。
func (h *GitHubMonitorHandler) ListFindings(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	store := service.GitHubMonitorStore()
	if store == nil {
		utils.InternalError(c, "监控服务未就绪")
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	// 项目隔离以 findings.project_id 为准；不再依赖“项目名: 规则名”前缀，
	// 规则改名/删除后历史命中仍归属原项目。
	filter := githubleak.ListFilter{
		ProjectID: projectID,
		Status:    c.Query("status"),
		Keyword:   c.Query("keyword"),
		Query:     c.Query("q"),
		Page:      page,
		PageSize:  pageSize,
	}
	result, err := store.List(c.Request.Context(), filter)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.Success(c, result)
}

// UpdateFindingStatus 处置命中（状态机：待研判 → 已确认/误报/已处置，处置态可
// 回退待研判；流转合法性由 githubleak.ValidateStatusTransition 校验，持久层
// CAS 条件更新防迟到覆盖终态；reason 记入处置审计，changed_by 取会话用户）。
// 标记误报时自动建指纹前缀抑制规则（迁移自 4zreco 的副作用设计）：
// 同一密钥值再被扫到会直接静默，省去逐条标记。
func (h *GitHubMonitorHandler) UpdateFindingStatus(c *gin.Context) {
	var req struct {
		Status string `json:"status" binding:"required"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "请求体不合法")
		return
	}
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	leakSvc := service.GitHubLeakService()
	store := service.GitHubMonitorStore()
	if store == nil || leakSvc == nil {
		utils.InternalError(c, "监控服务未就绪")
		return
	}
	current, err := store.Get(c.Request.Context(), c.Param("fid"))
	if err != nil {
		if errors.Is(err, githubleak.ErrNotFound) {
			utils.BadRequest(c, "命中不存在或不属于当前资产组")
			return
		}
		utils.InternalError(c, err.Error())
		return
	}
	if err := githubleak.ValidateStatusTransition(current.Status, req.Status); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	finding, err := store.UpdateFindingStatusForProject(c.Request.Context(), c.Param("fid"), req.Status, sessionUser(c), req.Reason, projectID)
	if err != nil {
		if errors.Is(err, githubleak.ErrNotFound) {
			utils.BadRequest(c, "命中不存在或不属于当前资产组")
			return
		}
		if errors.Is(err, githubleak.ErrStatusConflict) {
			utils.Conflict(c, "该命中刚被其他处置更新（防迟到覆盖），请刷新后重试")
			return
		}
		utils.InternalError(c, err.Error())
		return
	}
	if req.Status == githubleak.StatusFalsePositive {
		silenceFalsePositive(c, leakSvc, finding)
	}
	utils.SuccessWithMessage(c, "已更新", finding)
}
