package api

// WatchHandler 关注清单与订阅告警（P07/P08）的 REST 面：
// 内置产品库（只读）、个人清单 CRUD 与生效模式、命中列表与手动重算、
// 订阅规则 CRUD、投递额度与记录、个人推送渠道。
//
// 用户隔离（契约 §0.2-3）：user_id 取 JWT（middleware/auth.go:57 写入的
// "user_id"）；业务编排全部走 service 层（WatchService / WatchMatchService /
// SubRuleService / NotifyManager 的 user 作用域变体），跨用户一律 404。
// 路由契约：docs/contracts/intel-module.md §D.4/§D.5/§D.6（scope 语义）。

import (
	"errors"
	"log"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/service/notify"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// WatchHandler 关注与订阅的处理器。
type WatchHandler struct {
	watch  *service.WatchService
	match  *service.WatchMatchService
	sub    *service.SubRuleService
	notify *notify.NotifyManager
}

// NewWatchHandler 构造：通知管理器用全局单例（与 NotifyHandler 一致，
// 渠道内存态与运行中的通知器一一对应）。
func NewWatchHandler() *WatchHandler {
	return &WatchHandler{
		watch:  service.NewWatchService(),
		match:  service.NewWatchMatchService(),
		sub:    service.NewSubRuleService(),
		notify: notify.GetGlobalManager(),
	}
}

// watchChannelScopes 渠道列表的 scope 语义（契约 §D.6）。
var watchChannelScopes = map[string]bool{"personal": true, "system": true, "both": true}

// watchUserID 取当前登录用户 id；缺失时 401（protected 组内不应出现，防御性兜底）。
func watchUserID(c *gin.Context) (string, bool) {
	uid := c.GetString("user_id")
	if uid == "" {
		utils.Unauthorized(c, "缺少用户身份")
		return "", false
	}
	return uid, true
}

// mapWatchErr 服务/仓储错误 → HTTP：NotFound 404（跨用户/不存在一律 404，
// 契约 §0.2-3），其余按 400 返回（服务层错误消息已是中文业务文案）。
// requestMatch 关注清单的配置变更成功后登记一次全量重算并排队。命中要跟着配置变：
// 此前改完模式 / 启停 / 词条只刷新页面，命中要等下一轮有新情报入库才跟着变，
// 看起来就像「配了没用」。排队失败不影响已保存的配置（下一轮同步会兜底重算）。
func (h *WatchHandler) requestMatch(c *gin.Context, uid string) {
	if err := h.match.Invalidate(c.Request.Context(), uid); err != nil {
		log.Printf("[watch] 登记命中重算失败 (user=%s): %v", uid, err)
	}
}

func mapWatchErr(c *gin.Context, prefix string, err error) {
	if errors.Is(err, repo.ErrNotFound) {
		utils.NotFound(c, "记录不存在")
		return
	}
	utils.BadRequest(c, prefix+": "+err.Error())
}

// ---------------------------------------------------------------- 内置产品库

// ListProducts 内置产品库分组列表（分类/分组/词条 ＋ 命中计数）。
// @Summary 内置产品库列表
// @Tags watch
// @Produce json
// @Param category query string false "按分类筛选"
// @Param q query string false "按名称/slug 模糊"
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/products [get]
func (h *WatchHandler) ListProducts(c *gin.Context) {
	page, pageSize := pageParams(c)
	groups, total, err := h.watch.ListProducts(c.Request.Context(), repo.WatchGroupFilter{
		Category: c.Query("category"),
		Keyword:  c.Query("q"),
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		utils.InternalError(c, "查询内置产品库失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(groups))
	for _, g := range groups {
		out = append(out, watchBuiltinGroupJSON(g, true))
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// watchBuiltinGroupJSON 内置分组行（契约 §E.2 WatchProductGroup）。
func watchBuiltinGroupJSON(g *repo.WatchGroupRow, enabled bool) gin.H {
	words := make([]gin.H, 0, len(g.Words))
	for _, w := range g.Words {
		words = append(words, gin.H{"word": w.Word, "word_type": w.WordType})
	}
	return gin.H{
		"slug":       g.Slug,
		"name":       g.Name,
		"category":   g.Category,
		"path_label": g.PathLabel,
		"core":       g.Core,
		"words":      words,
		"enabled":    enabled,
		"hit_count":  g.HitCount,
	}
}

// ---------------------------------------------------------------- 我的清单

// Overview P07 清单状态卡一次取全：生效模式、内置分组（含启用态/命中数）、
// 自定义分组、分类芯片、统计（契约 §D.4；服务层 WatchService.Overview）。
// @Summary 关注清单总览
// @Tags watch
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/overview [get]
func (h *WatchHandler) Overview(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	ov, err := h.watch.Overview(c.Request.Context(), uid)
	if err != nil {
		utils.InternalError(c, "查询关注清单失败: "+err.Error())
		return
	}
	utils.Success(c, ov)
}

// SetGroupEnabled 内置分组启停（body {enabled}）。
// @Summary 内置分组启停
// @Tags watch
// @Accept json
// @Produce json
// @Param slug path string true "内置分组 slug"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/groups/{slug}/enabled [put]
func (h *WatchHandler) SetGroupEnabled(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		utils.BadRequest(c, "请求体需要 {\"enabled\": true|false}")
		return
	}
	if err := h.watch.SetGroupEnabled(c.Request.Context(), uid, c.Param("slug"), *body.Enabled); err != nil {
		mapWatchErr(c, "设置分组启停失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, gin.H{"slug": c.Param("slug"), "enabled": *body.Enabled})
}

// CreateCustomGroup 新增自定义分组（body 带 words；slug 由服务层生成）。
// @Summary 新增自定义分组
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/custom [post]
func (h *WatchHandler) CreateCustomGroup(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var in service.WatchCustomGroupInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	slug, err := h.watch.CreateCustomGroup(c.Request.Context(), uid, in)
	if err != nil {
		mapWatchErr(c, "创建自定义分组失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, gin.H{"slug": slug})
}

// UpdateCustomGroup 更新自定义分组（仅限自己的 usr- 组；未传 enabled 保持现状）。
// @Summary 更新自定义分组
// @Tags watch
// @Accept json
// @Produce json
// @Param slug path string true "自定义分组 slug（usr- 前缀）"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/custom/{slug} [put]
func (h *WatchHandler) UpdateCustomGroup(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var in service.WatchCustomGroupInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	if err := h.watch.UpdateCustomGroup(c.Request.Context(), uid, c.Param("slug"), in); err != nil {
		mapWatchErr(c, "更新自定义分组失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, gin.H{"slug": c.Param("slug")})
}

// DeleteCustomGroup 删除自定义分组（前端走 useConfirm）。
// @Summary 删除自定义分组
// @Tags watch
// @Produce json
// @Param slug path string true "自定义分组 slug（usr- 前缀）"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/custom/{slug} [delete]
func (h *WatchHandler) DeleteCustomGroup(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	if err := h.watch.DeleteCustomGroup(c.Request.Context(), uid, c.Param("slug")); err != nil {
		mapWatchErr(c, "删除自定义分组失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, nil)
}

// CopyBuiltinGroup 「复制为自定义」：取内置组词条生成 usr- 前缀自定义组
// （契约 §C.8 CopyBuiltinAsCustom）。
// @Summary 复制内置分组为自定义
// @Tags watch
// @Produce json
// @Param slug path string true "内置分组 slug"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/custom/{slug}/copy [post]
func (h *WatchHandler) CopyBuiltinGroup(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	slug, err := h.watch.CopyBuiltinAsCustom(c.Request.Context(), uid, c.Param("slug"))
	if err != nil {
		mapWatchErr(c, "复制内置分组失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, gin.H{"slug": slug})
}

// GetSettings 生效模式（builtin/custom/both）。
// @Summary 读取关注生效模式
// @Tags watch
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/settings [get]
func (h *WatchHandler) GetSettings(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	mode, err := h.watch.GetSettings(c.Request.Context(), uid)
	if err != nil {
		utils.InternalError(c, "读取关注设置失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{"mode": mode})
}

// UpdateSettings 修改生效模式（body {mode}）。
// @Summary 修改关注生效模式
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/settings [put]
func (h *WatchHandler) UpdateSettings(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	if err := h.watch.UpdateMode(c.Request.Context(), uid, body.Mode); err != nil {
		mapWatchErr(c, "保存生效模式失败", err)
		return
	}
	h.requestMatch(c, uid)
	utils.Success(c, gin.H{"mode": body.Mode})
}

// RunMatch 手动重算：登记一次全量重算并交给队列，立刻返回。服务层带 60s 节流
// （契约 §C.8 / §C.12 intel.match.throttle_seconds），节流内返回 throttled=true
// 而不是报错。词库级全量要扫完整个实体表，不能挂在 HTTP 请求上等结果；资产级
// 由同一队列的全量作业顺带重算。
// @Summary 手动重算命中
// @Tags watch
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/match/run [post]
func (h *WatchHandler) RunMatch(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	queued, retryAfter, err := h.match.RequestRecompute(c.Request.Context(), uid)
	if err != nil {
		mapWatchErr(c, "命中重算失败", err)
		return
	}
	// 资产级与用户无关：手动重算时顺带把系统级资产命中也刷一遍。
	if queued {
		if aerr := service.EnqueueWatchMatch(c.Request.Context(), ""); aerr != nil {
			log.Printf("[watch] 资产级重算入队失败: %v", aerr)
		}
	}
	utils.Success(c, gin.H{"queued": queued, "throttled": !queued, "retry_after": retryAfter})
}

// MatchStatus 「命中我方」状态卡：两个来源（关注词库 / 站点指纹）各自就绪到
// 什么程度，给情报列表的空状态与关注清单的提示用。
// @Summary 命中来源状态
// @Tags watch
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/match/status [get]
func (h *WatchHandler) MatchStatus(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	st, err := h.match.Status(c.Request.Context(), uid)
	if err != nil {
		utils.InternalError(c, "读取命中状态失败: "+err.Error())
		return
	}
	utils.Success(c, st)
}

// ListHits 我的命中列表：个人词库命中 ＋ 系统级资产命中统一返回，并带上反查
// 出来的情报标题 / 编号 / 严重度与站点 host / 项目名（命中行本身只存 intel_id、
// site_id，契约 §E.2 的展示字段由 service.WatchMatchService.ListHits 补齐）。
// match_type 可筛。
// @Summary 命中漏洞列表
// @Tags watch
// @Produce json
// @Param match_type query string false "word/asset"
// @Param slug query string false "按分组筛选"
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/hits [get]
func (h *WatchHandler) ListHits(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	matchType := c.Query("match_type")
	if matchType != "" && matchType != "word" && matchType != "asset" {
		utils.BadRequest(c, "match_type 只能是 word/asset")
		return
	}
	page, pageSize := pageParams(c)
	hits, total, err := h.match.ListHits(c.Request.Context(), uid, repo.WatchHitFilter{
		MatchType: matchType, Slug: c.Query("slug"), Page: page, PageSize: pageSize,
	})
	if err != nil {
		utils.InternalError(c, "查询命中失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(hits))
	for _, hit := range hits {
		row := gin.H{
			"id":         hit.ID,
			"intel_id":   hit.IntelID,
			"match_type": hit.MatchType,
			"slug":       hit.Slug,
			"word":       hit.Word,
			"evidence":   hit.Evidence,
			"matched_at": hit.MatchedAt,
			"vp_id":      hit.VPID,
			"title":      hit.Title,
			"cve":        hit.CVE,
			"severity":   hit.Severity,
			"maturity":   hit.Maturity,
			"urgency":    hit.Urgency,
		}
		if hit.SiteID > 0 {
			row["site_id"] = hit.SiteID
		}
		if hit.ProjectID > 0 {
			row["project_id"] = hit.ProjectID
		}
		if hit.Host != "" {
			row["host"] = hit.Host
			row["project_name"] = hit.ProjectName
		}
		out = append(out, row)
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// ---------------------------------------------------------------- 订阅规则

// ListRules 我的订阅规则列表。
// @Summary 订阅规则列表
// @Tags sub
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/rules [get]
func (h *WatchHandler) ListRules(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	rules, err := h.sub.ListRules(c.Request.Context(), uid)
	if err != nil {
		utils.InternalError(c, "查询订阅规则失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(rules))
	for _, rule := range rules {
		out = append(out, subRuleJSON(rule))
	}
	utils.Success(c, gin.H{"rules": out})
}

// CreateRule 新建订阅规则（枚举白名单、关键词与渠道校验在服务层，契约 §C.9）。
// @Summary 新建订阅规则
// @Tags sub
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/rules [post]
func (h *WatchHandler) CreateRule(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var in service.SubRuleInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	id, err := h.sub.CreateRule(c.Request.Context(), uid, in)
	if err != nil {
		mapWatchErr(c, "创建订阅规则失败", err)
		return
	}
	utils.Success(c, gin.H{"id": id})
}

// UpdateRule 更新订阅规则（跨用户一律 404）。
// @Summary 更新订阅规则
// @Tags sub
// @Accept json
// @Produce json
// @Param id path int true "规则 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/rules/{id} [put]
func (h *WatchHandler) UpdateRule(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "规则 id 不合法")
		return
	}
	var in service.SubRuleInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	if err := h.sub.UpdateRule(c.Request.Context(), uid, id, in); err != nil {
		mapWatchErr(c, "更新订阅规则失败", err)
		return
	}
	utils.Success(c, nil)
}

// DeleteRule 软删订阅规则（前端走 useConfirm）。
// @Summary 删除订阅规则
// @Tags sub
// @Produce json
// @Param id path int true "规则 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/rules/{id} [delete]
func (h *WatchHandler) DeleteRule(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "规则 id 不合法")
		return
	}
	if err := h.sub.DeleteRule(c.Request.Context(), uid, id); err != nil {
		mapWatchErr(c, "删除订阅规则失败", err)
		return
	}
	utils.Success(c, nil)
}

// SetRuleEnabled 规则启停（body {enabled}）。
// @Summary 订阅规则启停
// @Tags sub
// @Accept json
// @Produce json
// @Param id path int true "规则 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/rules/{id}/enabled [put]
func (h *WatchHandler) SetRuleEnabled(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "规则 id 不合法")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		utils.BadRequest(c, "请求体需要 {\"enabled\": true|false}")
		return
	}
	if err := h.sub.SetRuleEnabled(c.Request.Context(), uid, id, *body.Enabled); err != nil {
		mapWatchErr(c, "设置规则启停失败", err)
		return
	}
	utils.Success(c, gin.H{"id": id, "enabled": *body.Enabled})
}

// Quota 投递额度（P08 右上「额度 N / 20」，契约 §C.9/§C.10）。
// @Summary 投递额度
// @Tags sub
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/quota [get]
func (h *WatchHandler) Quota(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	delivered, quota, err := h.sub.Quota(c.Request.Context(), uid)
	if err != nil {
		utils.InternalError(c, "统计投递额度失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{"delivered": delivered, "quota": quota})
}

// ListDeliveries 我的投递记录（status 可筛；归属经 sub_rules JOIN 用户过滤）。
// @Summary 投递记录列表
// @Tags sub
// @Produce json
// @Param status query string false "pending/sent/failed/skipped_dedup/skipped_quota/skipped_off"
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/sub/deliveries [get]
func (h *WatchHandler) ListDeliveries(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	status := c.Query("status")
	if status != "" &&
		status != "pending" && status != "sent" && status != "failed" &&
		status != "skipped_dedup" && status != "skipped_quota" && status != "skipped_off" {
		utils.BadRequest(c, "status 不在白名单内")
		return
	}
	page, pageSize := pageParams(c)
	rows, total, err := h.sub.ListDeliveries(c.Request.Context(), uid, repo.DeliveryFilter{
		Status: status, Page: page, PageSize: pageSize,
	})
	if err != nil {
		utils.InternalError(c, "查询投递记录失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(rows))
	for _, d := range rows {
		row := gin.H{
			"id":         d.ID,
			"rule_id":    d.RuleID,
			"rule_name":  d.RuleName,
			"intel_id":   d.IntelID,
			"status":     d.Status,
			"error":      d.Error,
			"created_at": d.CreatedAt,
		}
		if d.ConfigID > 0 {
			row["config_id"] = d.ConfigID
		}
		if !d.DeliveredAt.IsZero() {
			row["delivered_at"] = d.DeliveredAt
		}
		out = append(out, row)
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// subRuleJSON 一行订阅规则 → 响应体（契约 §E.3 SubRule）。
func subRuleJSON(rule *repo.SubRuleRow) gin.H {
	keywords := rule.Keywords
	if keywords == nil {
		keywords = []string{}
	}
	channels := rule.Channels
	if channels == nil {
		channels = []string{}
	}
	out := gin.H{
		"id":           rule.ID,
		"name":         rule.Name,
		"match_source": rule.MatchSource,
		"min_maturity": rule.MinMaturity,
		"min_severity": rule.MinSeverity,
		"keywords":     keywords,
		"channels":     channels,
		"enabled":      rule.Enabled,
		"created_at":   rule.CreatedAt,
		"updated_at":   rule.UpdatedAt,
	}
	if !rule.LastDeliveredAt.IsZero() {
		out["last_delivered_at"] = rule.LastDeliveredAt
	}
	return out
}

// ---------------------------------------------------------------- 个人推送渠道

// 个人渠道走 NotifyManager 的 user 作用域变体（契约 §C.10）：内存态与库内
// 配置、运行中的通知器由 manager 统一维护；密钥在回显前统一掩码
//（UserConfigs 内部已掩码；更新时 AddConfigScoped 按 mergeMaskedSecrets
// 合并掩码字段，前端回传掩码串不会覆盖真实密钥）。

// watchChannelScope 行归属口径：UserID 空＝系统级，非空＝个人。
func watchChannelScope(userID string) string {
	if userID == "" {
		return "system"
	}
	return "personal"
}

// ListChannels 我的渠道列表（?scope=personal|system|both，缺省 both；
// 掩码回显由 UserConfigs 完成）。
// @Summary 个人渠道列表
// @Tags watch
// @Produce json
// @Param scope query string false "personal/system/both（缺省 both）"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels [get]
func (h *WatchHandler) ListChannels(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	scope := c.DefaultQuery("scope", "both")
	if !watchChannelScopes[scope] {
		utils.BadRequest(c, "scope 只能是 personal/system/both")
		return
	}
	configs := h.notify.UserConfigs(c.Request.Context(), uid)
	out := make([]gin.H, 0, len(configs))
	for _, cfg := range configs {
		rowScope := watchChannelScope(cfg.UserID)
		if scope != "both" && rowScope != scope {
			continue
		}
		out = append(out, gin.H{
			"name":       cfg.Name,
			"type":       string(cfg.Type),
			"enabled":    cfg.Enabled,
			"min_level":  string(cfg.MinLevel),
			"scope":      rowScope,
			"user_id":    cfg.UserID,
			"has_config": true,
		})
	}
	utils.Success(c, gin.H{"configs": out})
}

// CreateChannel 新增个人渠道（登录即可；user_id 取 JWT，body 里的归属字段被忽略）。
// @Summary 新增个人渠道
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels [post]
func (h *WatchHandler) CreateChannel(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	cfg, ok := parseWatchChannel(c)
	if !ok {
		return
	}
	h.notify.AddConfigScoped(cfg, uid)
	utils.SuccessWithMessage(c, "渠道已保存", gin.H{"name": cfg.Name, "type": string(cfg.Type)})
}

// UpdateChannel 更新个人渠道（与新增同参；AddConfigScoped 按 (name,type,user)
// 幂等覆盖，掩码密钥由 manager 合并，不覆盖真实值）。
// @Summary 更新个人渠道
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels [put]
func (h *WatchHandler) UpdateChannel(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	cfg, ok := parseWatchChannel(c)
	if !ok {
		return
	}
	h.notify.AddConfigScoped(cfg, uid)
	utils.SuccessWithMessage(c, "渠道已保存", gin.H{"name": cfg.Name, "type": string(cfg.Type)})
}

// parseWatchChannel 绑定渠道请求体并做校验（复用 notify_handler 的校验；
// 归属一律取 JWT 用户，忽略 body 里的 user_id）。
func parseWatchChannel(c *gin.Context) (notify.NotifyConfig, bool) {
	var cfg notify.NotifyConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return cfg, false
	}
	if strings.TrimSpace(cfg.Name) == "" {
		utils.BadRequest(c, "渠道名称为空")
		return cfg, false
	}
	if err := validateNotifyConfig(cfg); err != nil {
		utils.BadRequest(c, err.Error())
		return cfg, false
	}
	return cfg, true
}

// DeleteChannel 删除个人渠道（query: name & type；跨用户/不存在静默成功——
// manager 的删除语义是不存在只记日志，这里保持一致）。
// @Summary 删除个人渠道
// @Tags watch
// @Produce json
// @Param name query string true "渠道名称"
// @Param type query string true "渠道类型"
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels [delete]
func (h *WatchHandler) DeleteChannel(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	name := c.Query("name")
	typ := c.Query("type")
	if name == "" || typ == "" {
		utils.BadRequest(c, "需要 name 与 type 参数")
		return
	}
	h.notify.RemoveConfigScoped(name, notify.NotifyType(typ), uid)
	utils.Success(c, nil)
}

// EnableChannel 个人渠道启停（body {name,type,enabled}）。
// @Summary 个人渠道启停
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels/enable [post]
func (h *WatchHandler) EnableChannel(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	var body struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Enabled *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		utils.BadRequest(c, "请求体需要 {\"name\",\"type\",\"enabled\"}")
		return
	}
	if strings.TrimSpace(body.Name) == "" || body.Type == "" {
		utils.BadRequest(c, "渠道名称与类型为空")
		return
	}
	h.notify.EnableConfigScoped(body.Name, notify.NotifyType(body.Type), uid, *body.Enabled)
	utils.Success(c, nil)
}

// TestChannel 测试发送个人渠道：先按 (name,type,user) 合并掩码密钥再发测试
// 消息（个人渠道登录即可，契约 §D.6）。
// @Summary 测试个人渠道
// @Tags watch
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/watch/channels/test [post]
func (h *WatchHandler) TestChannel(c *gin.Context) {
	uid, ok := watchUserID(c)
	if !ok {
		return
	}
	cfg, ok := parseWatchChannel(c)
	if !ok {
		return
	}
	merged := h.notify.MergeConfigSecretsScoped(cfg, uid)
	if err := h.notify.TestNotifier(merged); err != nil {
		utils.BadRequest(c, "测试发送失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, "测试消息已发送", nil)
}
