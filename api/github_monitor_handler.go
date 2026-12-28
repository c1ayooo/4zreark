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
		"settings":      settings,
		"rules":         rules,
		"stats":         stats,
		"latest_run":    latest,
		"monitor_ready": merr == nil,
		"monitor_error": errString(merr),
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// SaveSettings 启用开关 / token / 间隔。
func (h *GitHubMonitorHandler) SaveSettings(c *gin.Context) {
	projectID, ok := h.projectID(c)
	if !ok {
		return
	}
	var req struct {
		Enabled         bool   `json:"enabled"`
		Token           string `json:"token"`
		IntervalSeconds int    `json:"interval_seconds"`
		// 高级误报治理与动态规则（迁移自 4zreco 的 PatchSettings/PatchAdvancedSettings）；
		// 指针 nil = 不变更，零值语义由 repo 层 excluded case 处理。
		RepoMaxAgeDays        *int    `json:"repo_max_age_days,omitempty"`
		LookbackDays          *int    `json:"lookback_days,omitempty"`
		BoilerplateRepos      *int    `json:"boilerplate_repos,omitempty"`
		BlobRescan            *bool   `json:"blob_rescan,omitempty"`
		MaxBlobRescansPerRule *int    `json:"max_blob_rescans_per_rule,omitempty"`
		ExtraRulesPath        *string `json:"extra_rules_path,omitempty"`
		NotifyEnabled         *bool   `json:"notify_enabled,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "请求体不合法")
		return
	}
	if req.Enabled && strings.TrimSpace(req.Token) == "" {
		// 已配过 token 才允许只开开关
		old, err := repo.Default().GitHubMonitor().GetSettings(c.Request.Context(), projectID)
		if err != nil || (old != nil && !old.TokenConfigured) {
			utils.BadRequest(c, "请先配置 GitHub Token（settings → tokens(classic) 需 repo 与 code search 权限）")
			return
		}
	}
	// 轮询间隔下限 300s：GitHub search 桶 30 次/分钟，低于 5 分钟一轮纯属烧配额。
	if req.IntervalSeconds != 0 && req.IntervalSeconds < 300 {
		utils.BadRequest(c, "轮询间隔不能小于 300 秒（5 分钟）")
		return
	}
	r := repo.Default().GitHubMonitor()
	name, err := r.ProjectName(c.Request.Context(), projectID)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	settings := &repo.GitHubMonitorSettings{
		ProjectID:       projectID,
		Enabled:         req.Enabled,
		Token:           req.Token,
		IntervalSeconds: req.IntervalSeconds,
		// bool 字段缺省按开（与包层 Resolve 默认一致）：未传时不改库（nil → true 兜底）
		BlobRescan:    true,
		NotifyEnabled: true,
	}
	if req.RepoMaxAgeDays != nil {
		settings.RepoMaxAgeDays = *req.RepoMaxAgeDays
	}
	if req.LookbackDays != nil {
		settings.LookbackDays = *req.LookbackDays
	}
	if req.BoilerplateRepos != nil {
		settings.BoilerplateRepos = *req.BoilerplateRepos
	}
	if req.BlobRescan != nil {
		settings.BlobRescan = *req.BlobRescan
	}
	if req.MaxBlobRescansPerRule != nil {
		settings.MaxBlobRescansPerRule = *req.MaxBlobRescansPerRule
	}
	if req.ExtraRulesPath != nil {
		settings.ExtraRulesPath = *req.ExtraRulesPath
	}
	if req.NotifyEnabled != nil {
		settings.NotifyEnabled = *req.NotifyEnabled
	}
	// 高级参数边界校验（与包层上限一致，防止把配额打爆）
	if settings.LookbackDays != 0 && (settings.LookbackDays < 1 || settings.LookbackDays > 3650) {
		utils.BadRequest(c, "lookback_days 取值范围 1~3650")
		return
	}
	if settings.RepoMaxAgeDays != 0 && (settings.RepoMaxAgeDays < 0 || settings.RepoMaxAgeDays > 36500) {
		utils.BadRequest(c, "repo_max_age_days 取值范围 0~36500")
		return
	}
	if err := r.UpsertSettings(c.Request.Context(), settings); err != nil {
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
