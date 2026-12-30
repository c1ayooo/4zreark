package api

// IntelV2Handler 统一情报实体（vp_id）的 REST 面：实体列表 / 详情 / 多编号 /
// 载体（列表、详情、快照、源码）/ HTTP 报文 / 审计结果 / AI 研判 / 排查语句 /
// 离线案件导出 / 态势统计 / 归并与载体管道手动触发。
//
// 与既有 IntelHandler（/vuln-intel，9 个公开漏洞源的轮询面）并存，旧路由不动。
// 路由契约：docs/contracts/intel-module.md §D.1/§D.2；态势指标口径：UI-DESIGN §6.1；
// 严重度/成熟度/载体类型等枚举白名单：契约 §0.2-11。
//
// 分层说明：纯读取端点直接走 repo.Default()（契约 §C 只为写侧与流水线定义了
// 服务方法，没有为读取定义服务；api 直读 repo 的先例见 api/github_monitor_handler.go
// 与 api/notify_handler.go:470）。写侧与流水线触发端点走契约 §C 的服务入口
// （IntelMergeService / IntelPocService / PocAuditService / IntelReportService /
// IntelCaseService / IntelPublishService，契约 §C 全部已接线；pendingService
// 只留给后端能力确实缺位的兜底）。

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// IntelV2Handler 统一情报实体的处理器。仓储经 repo.Default() 按请求解析，
// 与 github_monitor_handler 同款，便于数据库未就绪时给出统一错误。
type IntelV2Handler struct{}

// NewIntelV2Handler 构造（契约 §D：构造名固定）。
func NewIntelV2Handler() *IntelV2Handler { return &IntelV2Handler{} }

// intelV2Severities 与统一实体的严重度口径同套（契约 §0.2-11：info 不再写入）。
var intelV2Severities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "unknown": true,
}

// intelV2Maturities 成熟度 T0–T4（契约 §0.2-11）。
var intelV2Maturities = map[string]bool{
	"T0": true, "T1": true, "T2": true, "T3": true, "T4": true,
}

// intelV2Sorts 排序白名单（repo 内插，绝不放用户输入进 SQL，契约 §B.1）。
// 空 = 默认 cve（编号新→旧，AGENTS §4.6 2026-12-25 修订）。
var intelV2Sorts = map[string]bool{"": true, "cve": true, "urgency": true, "first_seen": true, "created": true}

// intelV2Kinds 载体类型白名单（契约 §0.2-11）。
var intelV2Kinds = map[string]bool{"nuclei_yaml": true, "script": true, "http_pair": true, "advisory": true}

// intelV2Purposes 载体用途白名单（契约 §0.2-11）。
var intelV2Purposes = map[string]bool{"": true, "attack": true, "verify": true}

// intelV2AuditStates 载体审计状态白名单（契约 §A.4）。
var intelV2AuditStates = map[string]bool{"": true, "pending": true, "pass": true, "suspicious": true, "dangerous": true}

// intelV2FeedKinds 态势 Feed 的两种口径（UI-DESIGN §6.1：最新收录 / 高价值发现）。
var intelV2FeedKinds = map[string]bool{"latest": true, "high_value": true}

// intelV2Tiers 分层芯片白名单（契约 §B.1 IntelFilter.Tier）。
var intelV2Tiers = map[string]bool{"all": true, "t4": true, "t2t4": true, "hunting": true, "t0": true}

// intelV2YearPattern 年份下拉的格式校验（契约 §B.1：正则校验后才使用）。
var intelV2YearPattern = regexp.MustCompile(`^\d{4}$`)

// intelArchiveRoot 归档快照的本地根目录（契约 §A.4：快照 storage_path 是该目录
// 下的相对路径；归档写入方 service/intel_archive.go 共用同一约定）。
const intelArchiveRoot = "data/intel/archives"

// intelSnapshotMaxBytes 单个快照文件的读取上限：源码阅读足够，超大文件走
// 离线案件导出（GET /entities/:vpId/case）。
const intelSnapshotMaxBytes = 2 << 20 // 2MB

// intelSnapshotMaxFiles 快照目录列举的条目上限，防超大归档拖垮列表。
const intelSnapshotMaxFiles = 500

// intelV2Repo 解析默认仓储；数据库未就绪时统一 500。
func intelV2Repo(c *gin.Context) (*repo.Repo, bool) {
	r := repo.Default()
	if r == nil {
		utils.InternalError(c, "数据库未就绪")
		return nil, false
	}
	return r, true
}

// pageParams 解析分页参数：默认 10、上限 100（契约 §D；repo 层另有 500 兜底）。
func pageParams(c *gin.Context) (page, pageSize int) {
	page, _ = strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ = strconv.Atoi(c.DefaultQuery("page_size", "10"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	return page, pageSize
}

// tierToMaturity 把 P02 分层芯片（tier=all/t4/t2t4/hunting/t0）翻译成
// maturity/min_maturity 条件与 hunting 分流（契约 §B.1：repo 不消费 Tier，
// 翻译放调用侧，避免两处漂移）。hunting=true 时走 ListHunting。
func tierToMaturity(tier string) (maturity, minMaturity string, hunting bool) {
	switch tier {
	case "t4":
		return "T4", "", false
	case "t2t4":
		return "", "T2", false
	case "t0":
		return "T0", "", false
	case "hunting":
		return "", "", true
	default:
		return "", "", false
	}
}

// mapIntelErr 仓储错误 → HTTP：NotFound 404（契约 §0.2-2：未找到用真实状态码），
// 其余 500 带中文前缀。
func mapIntelErr(c *gin.Context, err error) {
	if errors.Is(err, repo.ErrNotFound) {
		utils.NotFound(c, "情报实体不存在")
		return
	}
	utils.InternalError(c, "查询失败: "+err.Error())
}

// intelEntityByRef 按 vpId 取实体；vp_id 未命中时按源 unique_key 兜底
// （契约 §B.1：无 VP 的旧行走 GetByUniqueKey——旧通知/旧列表点进来带的是
// unique_key，不兜底会误 404）。
func intelEntityByRef(c *gin.Context, r *repo.Repo, ref string) (*repo.IntelRow, error) {
	ctx := c.Request.Context()
	it, err := r.Intels().GetByVPID(ctx, ref)
	if err == nil {
		return it, nil
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, err
	}
	return r.Intels().GetByUniqueKey(ctx, ref)
}

// List 统一情报实体列表（P02）。
// @Summary 统一情报实体列表
// @Tags intel
// @Produce json
// @Param severity query string false "critical/high/medium/low/unknown"
// @Param maturity query string false "T0..T4"
// @Param tier query string false "分层芯片 all/t4/t2t4/hunting/t0"
// @Param mine query string false "true=只看命中我方资产"
// @Param without_cve query string false "true=只看无 CVE 编号"
// @Param sort query string false "cve（默认，编号新→旧）/urgency/first_seen/created"
// @Param year query string false "first_seen 年份 YYYY"
// @Param q query string false "关键字"
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel [get]
func (h *IntelV2Handler) List(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	page, pageSize := pageParams(c)

	severity := c.Query("severity")
	if severity != "" && !intelV2Severities[severity] {
		utils.BadRequest(c, "severity 只能是 critical/high/medium/low/unknown")
		return
	}
	maturity := c.Query("maturity")
	if maturity != "" && !intelV2Maturities[maturity] {
		utils.BadRequest(c, "maturity 只能是 T0..T4")
		return
	}
	sort := c.Query("sort")
	if !intelV2Sorts[sort] {
		utils.BadRequest(c, "sort 只能是 urgency/first_seen/created")
		return
	}
	year := c.Query("year")
	if year != "" && !intelV2YearPattern.MatchString(year) {
		utils.BadRequest(c, "year 只能是四位年份")
		return
	}

	// 分层芯片翻译（契约 §B.1）：显式 maturity 优先于 tier 翻译结果。
	if tr := strings.TrimSpace(c.Query("tier")); tr != "" && !intelV2Tiers[tr] {
		utils.BadRequest(c, "tier 只能是 all/t4/t2t4/hunting/t0")
		return
	}
	tierMaturity, tierMinMaturity, hunting := tierToMaturity(c.Query("tier"))
	if maturity == "" {
		maturity = tierMaturity
	}

	f := repo.IntelFilter{
		Severity:   severity,
		SourceName: c.Query("source_name"),
		CVE:        c.Query("cve"),
		Keyword:    c.Query("q"),
		Maturity:   maturity,
		MinMaturity: func() string {
			if maturity == "" {
				return tierMinMaturity
			}
			return ""
		}(),
		WithoutCVE:   c.Query("without_cve") == "true",
		EntitiesOnly: true,
		Sort:         sort,
		Year:         year,
		Page:         page,
		PageSize:     pageSize,
	}
	if uid := c.GetString("user_id"); uid != "" && wantsMine(c.Query("mine")) {
		f.MineOfUser = uid
	}

	ctx := c.Request.Context()
	if hunting {
		// 高危待捕走专用查询（契约 §B.1：hunting 芯片分流到 ListHunting，
		// 与 intel_hunting_idx 部分索引同口径）。
		items, total, err := r.Intels().ListHunting(ctx, pageSize, (page-1)*pageSize)
		if err != nil {
			utils.InternalError(c, "查询高危待捕失败: "+err.Error())
			return
		}
		out, err := h.entityRows(c, r, items)
		if err != nil {
			utils.InternalError(c, "组装响应失败: "+err.Error())
			return
		}
		utils.SuccessWithPagination(c, out, total, page, pageSize)
		return
	}

	items, total, err := r.Intels().List(ctx, f)
	if err != nil {
		utils.InternalError(c, "查询情报实体失败: "+err.Error())
		return
	}
	out, err := h.entityRows(c, r, items)
	if err != nil {
		utils.InternalError(c, "组装响应失败: "+err.Error())
		return
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// Hunting 高危待捕追踪队列：critical/high 且 maturity<T2，按紧迫度降序
// （AGENTS §4.6 口径）。
// @Summary 高危待捕追踪队列
// @Tags intel
// @Produce json
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/hunting [get]
func (h *IntelV2Handler) Hunting(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	page, pageSize := pageParams(c)
	items, total, err := r.Intels().ListHunting(c.Request.Context(), pageSize, (page-1)*pageSize)
	if err != nil {
		utils.InternalError(c, "查询高危待捕失败: "+err.Error())
		return
	}
	out, err := h.entityRows(c, r, items)
	if err != nil {
		utils.InternalError(c, "组装响应失败: "+err.Error())
		return
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// entityRows 组装实体列表行：补 mine_hit（词库/资产命中任一）与 alias_ids。
// 命中与编号的统计失败按整体失败处理，不用空值冒充（AGENTS §6.2）。
func (h *IntelV2Handler) entityRows(c *gin.Context, r *repo.Repo, items []*repo.IntelRow) ([]gin.H, error) {
	ctx := c.Request.Context()
	ids := make([]int64, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	mine, err := r.WatchHits().CountByIntelIDsForUser(ctx, c.GetString("user_id"), ids)
	if err != nil {
		return nil, err
	}
	aliases, err := r.IntelAliases().ListByIntelIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	pocCounts, err := r.IntelPocs().CountByIntelIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]gin.H, 0, len(items))
	for _, it := range items {
		out = append(out, intelEntityJSON(it, mine[it.ID] > 0, aliases[it.ID], pocCounts[it.ID]))
	}
	return out, nil
}

// intelEntityJSON 一行统一实体 → 响应体（契约 §E.1 IntelItem 扩展字段）。
func intelEntityJSON(it *repo.IntelRow, mineHit bool, aliases []repo.IntelAlias, pocCounts repo.IntelPocCounts) gin.H {
	tags := it.Tags
	if tags == nil {
		tags = []string{}
	}
	references := it.References
	if references == nil {
		references = []string{}
	}
	out := gin.H{
		"id":          it.ID,
		"unique_key":  it.UniqueKey,
		"title":       it.Title,
		"description": it.Description,
		"severity":    it.Severity,
		"cve":         it.CVE,
		"disclosure":  it.Disclosure,
		"solutions":   it.Solutions,
		"source":      it.Source,
		"source_name": it.SourceName,
		"source_url":  it.SourceURL,
		"tags":        tags,
		"references":  references,
		"created_at":  it.CreatedAt,
		"updated_at":  it.UpdatedAt,
		"lab_only":    it.LabOnly,
		// 统一实体扩展列（migration_intel_entity.sql）
		"maturity":    it.Maturity,
		"urgency":     it.Urgency,
		"kev":         it.Kev,
		"summary_zh":  it.SummaryZh,
		"verify_form": it.VerifyForm,
		"poison_risk": it.PoisonRisk,
		"mine_hit":    mineHit,
	}
	if it.VPID != "" {
		out["vp_id"] = it.VPID
	}
	if !it.KevDateAdded.IsZero() {
		out["kev_date_added"] = it.KevDateAdded
	}
	if it.EpssSet {
		out["epss"] = it.Epss
	}
	if it.EpssPercentile > 0 {
		out["epss_percentile"] = it.EpssPercentile
	}
	if !it.FirstSeenAt.IsZero() {
		out["first_seen_at"] = it.FirstSeenAt
	}
	if it.AiQualityScore >= 0 {
		out["ai_quality_score"] = it.AiQualityScore
	}
	if len(aliases) > 0 {
		out["alias_ids"] = intelAliasesJSON(aliases)
	}
	// 载体计数（§6.2 行结构第 4 行「本地归档 N 份」）。
	out["artifact_counts"] = gin.H{
		"nuclei_yaml": pocCounts.NucleiYAML, "script": pocCounts.Script,
		"http_pair": pocCounts.HTTPPair, "advisory": pocCounts.Advisory,
		"archived": pocCounts.Archived,
	}
	// 富化列：githubpoc 富化产物跟着 enriched_at；CVSS / CWE / affected 内核归并
	// 也会写（NVD / KEV 行自带），只要非零就输出——锁在 enriched_at 后面会让
	// KEV 实体的 CVSS 9.8 显示成「—」。
	if !it.EnrichedAt.IsZero() {
		out["enriched_at"] = it.EnrichedAt
		out["has_poc"] = len(it.GithubPoc) > 0
		out["github_poc"] = it.GithubPoc
	}
	if it.CVSSScore > 0 {
		out["cvss_score"] = it.CVSSScore
		if it.CVSSVector != "" {
			out["cvss_vector"] = it.CVSSVector
		}
	}
	if len(it.CWEs) > 0 {
		out["cwes"] = it.CWEs
	}
	if len(it.Affected) > 0 {
		out["affected"] = it.Affected
	}
	return out
}

// intelAliasesJSON 多编号列表（契约 §E.1 IntelAliasRef）。
func intelAliasesJSON(aliases []repo.IntelAlias) []gin.H {
	out := make([]gin.H, 0, len(aliases))
	for _, a := range aliases {
		out = append(out, gin.H{"id_type": a.IDType, "id_value": a.IDValue, "source": a.Source})
	}
	return out
}

// intelKvJSON 详情页 KvPanel 数据（UI-DESIGN §5.8 的字段集合）。
func intelKvJSON(it *repo.IntelRow) gin.H {
	kv := gin.H{
		"source_name": it.SourceName,
		"source_url":  it.SourceURL,
		"verify_form": it.VerifyForm,
		"kev":         it.Kev,
		"severity":    it.Severity,
		"maturity":    it.Maturity,
		"urgency":     it.Urgency,
		"poison_risk": it.PoisonRisk,
		"disclosure":  it.Disclosure,
		"tags":        it.Tags,
		"references":  it.References,
		"affected":    it.Affected,
		"cwes":        it.CWEs,
	}
	if it.EpssSet {
		kv["epss"] = it.Epss
	}
	if it.EpssPercentile > 0 {
		kv["epss_percentile"] = it.EpssPercentile
	}
	if !it.KevDateAdded.IsZero() {
		kv["kev_date_added"] = it.KevDateAdded
	}
	if !it.FirstSeenAt.IsZero() {
		kv["first_seen_at"] = it.FirstSeenAt
	}
	if it.CVSSScore > 0 {
		kv["cvss_score"] = it.CVSSScore
		kv["cvss_vector"] = it.CVSSVector
	}
	return kv
}

// SetMaturityOverride PUT /api/intel/entities/:vpId/maturity/override
// 人工成熟度降级（AGENTS §4.6：人工只能降级并记录理由，不能手动升档）：
// body {"reason": "..."}；reason 为空 = 撤销覆盖。管理员专用（路由层闸），
// 请求由全局 OperationLogMiddleware 记审计。
func (h *IntelV2Handler) SetMaturityOverride(c *gin.Context) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	if err := service.SetMaturityOverride(c.Request.Context(), c.Param("vpId"), body.Reason); err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		utils.SuccessWithMessage(c, "已撤销人工降级，归并器恢复按证据放行", nil)
		return
	}
	utils.SuccessWithMessage(c, "已记录降级理由，归并器不再抬档", nil)
}

// GetEntity 实体详情：详情头 ＋ 摘要 ＋ 多编号 ＋ KvPanel ＋ 载体计数
// （契约 §D.1，P03）。
// @Summary 统一情报实体详情
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId} [get]
func (h *IntelV2Handler) GetEntity(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	ctx := c.Request.Context()

	aliases, err := r.IntelAliases().ListByIntelID(ctx, it.ID)
	if err != nil {
		utils.InternalError(c, "查询多编号失败: "+err.Error())
		return
	}

	// 载体分类型计数（契约 §E.1 artifact_counts）：每类一次 count 查询，
	// 实体详情页单点访问，可接受。
	counts := gin.H{}
	for kind := range intelV2Kinds {
		_, n, kerr := r.IntelPocs().ListPocs(ctx, it.ID, repo.IntelPocFilter{Kind: kind, Page: 1, PageSize: 1})
		if kerr != nil {
			utils.InternalError(c, "统计载体失败: "+kerr.Error())
			return
		}
		counts[kind] = n
	}
	archived, err := r.IntelPocs().CountArchivedByIntel(ctx, []int64{it.ID})
	if err != nil {
		utils.InternalError(c, "统计已归档载体失败: "+err.Error())
		return
	}

	mineIDs, err := r.WatchHits().CountByIntelIDsForUser(ctx, c.GetString("user_id"), []int64{it.ID})
	if err != nil {
		utils.InternalError(c, "统计命中失败: "+err.Error())
		return
	}

	utils.Success(c, gin.H{
		// artifact_counts 在响应顶层（counts）；嵌套 entity 里给零值，不重复查。
		"entity":          intelEntityJSON(it, mineIDs[it.ID] > 0, aliases, repo.IntelPocCounts{}),
		"kv":              intelKvJSON(it),
		"artifact_counts": counts,
		"archived":        archived[it.ID],
	})
}

// ListAliases 实体的多编号列表（CVE/GHSA/CNVD/…，契约 §D.1 的「多编号」）。
// @Summary 实体多编号列表
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/aliases [get]
func (h *IntelV2Handler) ListAliases(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	aliases, err := r.IntelAliases().ListByIntelID(c.Request.Context(), it.ID)
	if err != nil {
		utils.InternalError(c, "查询多编号失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{
		"intel_id": it.ID,
		"vp_id":    it.VPID,
		"aliases":  intelAliasesJSON(aliases),
	})
}

// ListArtifacts 载体列表（P05 左栏，契约 §D.1）。
// @Summary 载体列表
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Param kind query string false "nuclei_yaml/script/http_pair/advisory"
// @Param purpose query string false "attack/verify"
// @Param audit_state query string false "pending/pass/suspicious/dangerous"
// @Param page query int false "页码"
// @Param page_size query int false "每页条数（上限 100）"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/artifacts [get]
func (h *IntelV2Handler) ListArtifacts(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	kind := c.Query("kind")
	if kind != "" && !intelV2Kinds[kind] {
		utils.BadRequest(c, "kind 只能是 nuclei_yaml/script/http_pair/advisory")
		return
	}
	purpose := c.Query("purpose")
	if purpose != "" && !intelV2Purposes[purpose] {
		utils.BadRequest(c, "purpose 只能是 attack/verify")
		return
	}
	auditState := c.Query("audit_state")
	if auditState != "" && !intelV2AuditStates[auditState] {
		utils.BadRequest(c, "audit_state 只能是 pending/pass/suspicious/dangerous")
		return
	}
	page, pageSize := pageParams(c)
	pocs, total, err := r.IntelPocs().ListPocs(c.Request.Context(), it.ID, repo.IntelPocFilter{
		Kind: kind, Purpose: purpose, AuditState: auditState, Page: page, PageSize: pageSize,
	})
	if err != nil {
		utils.InternalError(c, "查询载体失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(pocs))
	for _, p := range pocs {
		out = append(out, intelPocJSON(p))
	}
	utils.SuccessWithPagination(c, out, total, page, pageSize)
}

// intelPocJSON 一行载体 → 响应体（契约 §E.1 IntelArtifact）。
func intelPocJSON(p *repo.IntelPocRow) gin.H {
	out := gin.H{
		"id":             p.ID,
		"intel_id":       p.IntelID,
		"kind":           p.Kind,
		"purpose":        p.Purpose,
		"origin":         p.Origin,
		"external_key":   p.ExternalKey,
		"title":          p.Title,
		"repo_full_name": p.RepoFullName,
		"repo_path":      p.RepoPath,
		"url":            p.URL,
		"stars":          p.Stars,
		"verdict":        p.Verdict,
		"triage_score":   p.TriageScore,
		"audit_state":    p.AuditState,
		"verified":       p.Verified,
		"lang":           p.Lang,
		"best":           p.Best,
		"created_at":     p.CreatedAt,
		"updated_at":     p.UpdatedAt,
	}
	if !p.VerifiedAt.IsZero() {
		out["verified_at"] = p.VerifiedAt
	}
	return out
}

// GetArtifact 载体详情：基础列 ＋ 最新审计 ＋ 全部审计 ＋ 快照计数（P05/P06）。
// @Summary 载体详情
// @Tags intel
// @Produce json
// @Param id path int true "载体 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/artifacts/{id} [get]
func (h *IntelV2Handler) GetArtifact(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "载体 id 不合法")
		return
	}
	ctx := c.Request.Context()
	poc, err := r.IntelPocs().GetPoc(ctx, id)
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	audits, err := r.IntelAudits().ListByPoc(ctx, id)
	if err != nil {
		utils.InternalError(c, "查询审计结果失败: "+err.Error())
		return
	}
	snapshots, err := r.IntelPocs().ListSnapshots(ctx, id)
	if err != nil {
		utils.InternalError(c, "查询归档快照失败: "+err.Error())
		return
	}
	auditOut := make([]gin.H, 0, len(audits))
	for _, a := range audits {
		auditOut = append(auditOut, intelAuditJSON(a))
	}
	snapOut := make([]gin.H, 0, len(snapshots))
	for _, s := range snapshots {
		snapOut = append(snapOut, intelSnapshotJSON(s))
	}
	utils.Success(c, gin.H{
		"artifact":       intelPocJSON(poc),
		"audits":         auditOut,
		"snapshots":      snapOut,
		"snapshot_count": len(snapshots),
	})
}

// ListSnapshots 载体的归档版本历史（P06 版本下拉，契约 §D.1）。
// @Summary 归档快照列表
// @Tags intel
// @Produce json
// @Param id path int true "载体 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/artifacts/{id}/snapshots [get]
func (h *IntelV2Handler) ListSnapshots(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "载体 id 不合法")
		return
	}
	snapshots, err := r.IntelPocs().ListSnapshots(c.Request.Context(), id)
	if err != nil {
		utils.InternalError(c, "查询归档快照失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(snapshots))
	for _, s := range snapshots {
		out = append(out, intelSnapshotJSON(s))
	}
	utils.Success(c, gin.H{"snapshots": out})
}

// intelSnapshotJSON 一行快照 → 响应体（契约 §E.1 IntelArtifactSnapshot）。
func intelSnapshotJSON(s *repo.IntelPocSnapshotRow) gin.H {
	return gin.H{
		"id":           s.ID,
		"poc_id":       s.PocID,
		"repo":         s.Repo,
		"commit_sha":   s.CommitSHA,
		"version":      s.Version,
		"size_bytes":   s.SizeBytes,
		"sha256":       s.SHA256,
		"storage_path": s.StoragePath,
		"file_count":   s.FileCount,
		"created_at":   s.CreatedAt,
	}
}

// ArtifactContent 快照文件文本内容（只读渲染，契约 §D.1；?list=1 返回文件清单）。
// 只读本地归档，不发任何请求；路径白名单校验拒绝 .. 与绝对路径（硬规则 2）。
// @Summary 快照文件内容
// @Tags intel
// @Produce json
// @Param id path int true "载体 id"
// @Param snapshot_id query int false "快照 id（缺省取最新）"
// @Param path query string false "快照内相对路径；?list=1 时忽略"
// @Param list query string false "1=返回文件清单"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/artifacts/{id}/content [get]
func (h *IntelV2Handler) ArtifactContent(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "载体 id 不合法")
		return
	}
	ctx := c.Request.Context()
	if _, err := r.IntelPocs().GetPoc(ctx, id); err != nil {
		mapIntelErr(c, err)
		return
	}
	snapshots, err := r.IntelPocs().ListSnapshots(ctx, id)
	if err != nil {
		utils.InternalError(c, "查询归档快照失败: "+err.Error())
		return
	}
	if len(snapshots) == 0 {
		utils.NotFound(c, "载体尚未归档，没有可读的快照")
		return
	}
	snap := snapshots[0] // ListSnapshots 按 created_at DESC，首行即最新
	if raw := c.Query("snapshot_id"); raw != "" {
		want, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil {
			utils.BadRequest(c, "snapshot_id 不合法")
			return
		}
		found := false
		for _, s := range snapshots {
			if s.ID == want {
				snap = s
				found = true
				break
			}
		}
		if !found {
			utils.NotFound(c, "快照不存在")
			return
		}
	}

	// storage_path 是相对进程工作目录的路径，不再拼归档根目录；解析时校验它
	// 落在根目录内（路径穿越拒绝，硬规则 2）。
	root, err := filepath.Abs(intelArchiveRoot)
	if err != nil {
		utils.InternalError(c, "解析归档根目录失败: "+err.Error())
		return
	}
	base, err := service.ResolveSnapshotPath(snap.StoragePath, root)
	if err != nil {
		utils.BadRequest(c, "归档快照路径不合法")
		return
	}
	info, err := os.Stat(base)
	if err != nil {
		utils.NotFound(c, "归档快照文件缺失（可能已被清理）")
		return
	}

	if c.Query("list") == "1" {
		files, lerr := listArchiveFiles(base, info.IsDir())
		if lerr != nil {
			utils.InternalError(c, "读取归档目录失败: "+lerr.Error())
			return
		}
		utils.Success(c, gin.H{"snapshot": intelSnapshotJSON(snap), "files": files})
		return
	}

	// 读内容：目录型快照需要 path；单文件快照直接读该文件。
	name := c.Query("path")
	target := base
	if info.IsDir() {
		if name == "" {
			utils.BadRequest(c, "缺少 path 参数（快照是目录，可用 ?list=1 先取清单）")
			return
		}
		target = resolveArchivePath(base, name)
		if target == "" {
			utils.BadRequest(c, "path 不合法")
			return
		}
	}
	data, rerr := os.ReadFile(target)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			utils.NotFound(c, "文件不存在")
			return
		}
		utils.InternalError(c, "读取文件失败: "+rerr.Error())
		return
	}
	truncated := false
	if len(data) > intelSnapshotMaxBytes {
		data = data[:intelSnapshotMaxBytes]
		truncated = true
	}
	utils.Success(c, gin.H{
		"snapshot_id": snap.ID,
		"path":        name,
		"size_bytes":  len(data),
		"truncated":   truncated,
		"content":     string(data),
	})
}

// resolveArchivePath 把请求的 name 限制在 base 目录内：拒绝 ..、绝对路径与
// 反斜杠（Windows 语义的分隔符，防跨平台语义歧义，硬规则 2），返回 base
// 内的绝对路径；不合法返回空串。
func resolveArchivePath(base, name string) string {
	if name == "" || strings.Contains(name, "..") || strings.Contains(name, "\\") ||
		strings.HasPrefix(name, "/") ||
		filepath.IsAbs(name) {
		return ""
	}
	full := filepath.Join(base, filepath.FromSlash(path.Clean(name)))
	if full == base {
		return "" // "."：指向目录本身，不是可读文件
	}
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return full
}

// listArchiveFiles 列举快照内的文件（相对路径用 / 分隔，条目数有上限）。
func listArchiveFiles(base string, isDir bool) ([]gin.H, error) {
	out := make([]gin.H, 0, 8)
	if !isDir {
		info, err := os.Stat(base)
		if err != nil {
			return nil, err
		}
		return append(out, gin.H{"path": filepath.Base(base), "size_bytes": info.Size()}), nil
	}
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if len(out) >= intelSnapshotMaxFiles {
			return filepath.SkipAll
		}
		info, serr := d.Info()
		if serr != nil {
			return serr
		}
		rel, rerr := filepath.Rel(base, p)
		if rerr != nil {
			return rerr
		}
		out = append(out, gin.H{"path": filepath.ToSlash(rel), "size_bytes": info.Size()})
		return nil
	})
	return out, err
}

// ListHTTPPairs 实体的 HTTP 报文列表（P04，静态推演结果，不发包）。
// @Summary HTTP 报文列表
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/http-pairs [get]
func (h *IntelV2Handler) ListHTTPPairs(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	pairs, err := r.IntelHTTPPairs().ListPairs(c.Request.Context(), it.ID)
	if err != nil {
		utils.InternalError(c, "查询 HTTP 报文失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(pairs))
	for _, p := range pairs {
		variables := p.Variables
		if len(variables) == 0 {
			variables = []byte("{}")
		}
		rules := p.MatchRules
		if rules == nil {
			rules = []string{}
		}
		out = append(out, gin.H{
			"id":                p.ID,
			"poc_id":            p.PocID,
			"title":             p.Title,
			"variables":         variables,
			"raw_request":       p.RawRequest,
			"expected_response": p.ExpectedResponse,
			"match_rules":       rules,
			"curl":              p.Curl,
			"created_at":        p.CreatedAt,
			"updated_at":        p.UpdatedAt,
		})
	}
	utils.Success(c, gin.H{"pairs": out})
}

// DeriveHTTPPairs 从已归档 nuclei 模板静态推演 HTTP 报文（不发包）。
// 服务入口：IntelPocService.DeriveHTTPPairs（契约 §C.4，S1 落在 intel_poc_service.go）。
// @Summary 静态推演 HTTP 报文
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/http-pairs/derive [post]
func (h *IntelV2Handler) DeriveHTTPPairs(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	vpID, ok := intelEntityVPID(c, r, c.Param("vpId"))
	if !ok {
		return
	}
	n, err := service.NewIntelPocService().DeriveHTTPPairs(c.Request.Context(), vpID)
	if err != nil {
		utils.InternalError(c, "HTTP 报文推演失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{"derived": n})
}

// intelEntityVPID 解析路由上的 vpId（或旧 unique_key）为实体的 VP 编号。
// 服务层（AuditEntity / Analyze / DeriveHTTPPairs / RunPipeline）只认 vp_id；
// 未归并的旧行没有 VP 编号，给出明确指引而不是让服务层报「实体不存在」。
func intelEntityVPID(c *gin.Context, r *repo.Repo, ref string) (string, bool) {
	it, err := intelEntityByRef(c, r, ref)
	if err != nil {
		mapIntelErr(c, err)
		return "", false
	}
	if it.VPID == "" {
		utils.BadRequest(c, "该情报尚未归并成统一实体（没有 VP 编号），请先运行归并")
		return "", false
	}
	return it.VPID, true
}

// ListAudits 实体全部载体的最新审计结果（P03 报告卡；P06 行号标记走
// GET /artifacts/:id 的全量审计）。
// @Summary 实体审计结果
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/audits [get]
func (h *IntelV2Handler) ListAudits(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	ctx := c.Request.Context()
	pocs, _, err := r.IntelPocs().ListPocs(ctx, it.ID, repo.IntelPocFilter{Page: 1, PageSize: 100})
	if err != nil {
		utils.InternalError(c, "查询载体失败: "+err.Error())
		return
	}
	ids := make([]int64, 0, len(pocs))
	for _, p := range pocs {
		ids = append(ids, p.ID)
	}
	latest, err := r.IntelAudits().LatestByPoc(ctx, ids)
	if err != nil {
		utils.InternalError(c, "查询审计结果失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(pocs))
	for _, p := range pocs {
		a, ok := latest[p.ID]
		if !ok {
			continue
		}
		row := intelAuditJSON(a)
		row["poc_title"] = p.Title
		row["poc_kind"] = p.Kind
		out = append(out, row)
	}
	utils.Success(c, gin.H{"audits": out})
}

// intelAuditJSON 一行审计 → 响应体（契约 §E.1 IntelAudit）。
func intelAuditJSON(a *repo.IntelAuditRow) gin.H {
	hits := make([]gin.H, 0, len(a.Hits))
	for _, hit := range a.Hits {
		hits = append(hits, gin.H{
			"file":    hit.File,
			"line":    hit.Line,
			"rule":    hit.Rule,
			"snippet": hit.Snippet,
		})
	}
	return gin.H{
		"id":            a.ID,
		"poc_id":        a.PocID,
		"level":         a.Level,
		"risk_level":    a.RiskLevel,
		"poison_risk":   a.PoisonRisk,
		"quality_score": a.QualityScore,
		"quality_grade": a.QualityGrade,
		"hits":          hits,
		"model":         a.Model,
		"reason":        a.Reason,
		"created_at":    a.CreatedAt,
	}
}

// RunAudit 对实体全部载体跑 L1/L2 审计（L2 计 AI 用量，管理员显式触发）。
// 服务入口：PocAuditService.AuditEntity（契约 §C.3）。
// @Summary 实体防投毒审计
// @Tags intel
// @Accept json
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/audit [post]
func (h *IntelV2Handler) RunAudit(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	vpID, ok := intelEntityVPID(c, r, c.Param("vpId"))
	if !ok {
		return
	}
	var body struct {
		WithL2 bool `json:"with_l2"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选：L2 开关缺省 false（L2 还受 intel.audit.l2_enabled 总闸）
	res, err := service.NewPocAuditService().AuditEntity(c.Request.Context(), vpID, body.WithL2)
	if err != nil {
		utils.InternalError(c, "防投毒审计失败: "+err.Error())
		return
	}
	utils.Success(c, gin.H{"results": res})
}

// GetAnalysis AI 研判报告（vuln_intel_analysis 读路径）。没做过研判时
// data 为 null（不是错误）：前端据此渲染「尚未研判」而不是报错重试。
// @Summary AI 研判报告
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/analysis [get]
func (h *IntelV2Handler) GetAnalysis(c *gin.Context) {
	report, err := service.NewIntelReportService().GetReport(c.Request.Context(), c.Param("vpId"))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			utils.Success(c, nil)
			return
		}
		mapIntelErr(c, err)
		return
	}
	utils.Success(c, report)
}

// Analyze 同步跑一次 AI 研判（120s 超时，计用量，管理员显式触发）。
// 服务入口：IntelReportService.Analyze（契约 §C.2，S1 落在 intel_report_service.go）。
// @Summary 手动触发 AI 研判
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/analyze [post]
func (h *IntelV2Handler) Analyze(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	vpID, ok := intelEntityVPID(c, r, c.Param("vpId"))
	if !ok {
		return
	}
	res, err := service.NewIntelAnalysisService().Analyze(c.Request.Context(), vpID)
	if err != nil {
		// 「研判未开启」是业务拒绝，不是服务端故障。
		msg := err.Error()
		if strings.Contains(msg, "未开启") || strings.Contains(msg, "未配置") {
			utils.BadRequest(c, msg)
			return
		}
		utils.InternalError(c, "AI 研判失败: "+msg)
		return
	}
	utils.Success(c, gin.H{
		"vp_id":         res.VPID,
		"report_md":     res.ReportMD,
		"quality_score": res.QualityScore,
		"poison_risk":   res.PoisonRisk,
		"summary_zh":    res.SummaryZh,
		"evidence":      res.Evidence,
		"usage":         res.Usage,
		"ai_generated":  true,
	})
}

// ListExposureQueries 实体的排查指纹（FOFA/鹰图），仅返回语法校验通过的
// 语句（UI-DESIGN §6.3.1）。
// @Summary 排查语句列表
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/exposure-queries [get]
func (h *IntelV2Handler) ListExposureQueries(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	it, err := intelEntityByRef(c, r, c.Param("vpId"))
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	queries, err := r.IntelExposures().ListQueries(c.Request.Context(), it.ID, true)
	if err != nil {
		utils.InternalError(c, "查询排查语句失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(queries))
	for _, q := range queries {
		row := gin.H{
			"id":     q.ID,
			"engine": q.Engine,
			"query":  q.Query,
		}
		if !q.ValidatedAt.IsZero() {
			row["validated_at"] = q.ValidatedAt
		}
		out = append(out, row)
	}
	utils.Success(c, gin.H{"queries": out})
}

// GenerateExposureQueries AI 生成排查语句并做本地语法校验（非法语句不入库可展示，
// 管理员显式触发）。服务入口：IntelReportService.GenerateExposureQueries（契约 §C.2）。
// @Summary 生成排查语句
// @Tags intel
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/exposure-queries [post]
func (h *IntelV2Handler) GenerateExposureQueries(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	vpID, ok := intelEntityVPID(c, r, c.Param("vpId"))
	if !ok {
		return
	}
	queries, err := service.NewIntelAnalysisService().GenerateExposureQueries(c.Request.Context(), vpID)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "未开启") || strings.Contains(msg, "未配置") {
			utils.BadRequest(c, msg)
			return
		}
		utils.InternalError(c, "排查语句生成失败: "+msg)
		return
	}
	out := make([]gin.H, 0, len(queries))
	for _, q := range queries {
		row := gin.H{"engine": q.Engine, "query": q.Query, "syntax_valid": q.SyntaxValid}
		if !q.ValidatedAt.IsZero() {
			row["validated_at"] = q.ValidatedAt
		}
		out = append(out, row)
	}
	utils.Success(c, gin.H{"queries": out})
}

// ArchiveArtifact 归档单载体（真实出网抓取，管理员显式触发）。
// 服务入口：IntelPocService.ArchiveArtifact（契约 §C.4，S1 落在 intel_poc_service.go）。
// @Summary 归档单载体
// @Tags intel
// @Produce json
// @Param id path int true "载体 id"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/artifacts/{id}/archive [post]
func (h *IntelV2Handler) ArchiveArtifact(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "载体 id 不合法")
		return
	}
	snap, err := service.NewIntelPocService().ArchiveArtifact(c.Request.Context(), id)
	if err != nil {
		mapIntelErr(c, err)
		return
	}
	utils.Success(c, gin.H{"snapshot": intelSnapshotJSON(snap)})
}

// ArchiveEntity 批量归档实体载体（body {max} ≤50，缺省 5）。真实出网抓取，
// 管理员显式触发；只处理还没有快照的 GitHub 仓库载体。
// @Summary 批量归档实体载体
// @Tags intel
// @Accept json
// @Produce json
// @Param vpId path string true "VP 编号"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/archive [post]
func (h *IntelV2Handler) ArchiveEntity(c *gin.Context) {
	var body struct {
		Max int `json:"max"`
	}
	_ = c.ShouldBindJSON(&body) // body 可选：max 缺省由服务层取默认值
	res, err := service.NewIntelPocService().ArchiveEntity(c.Request.Context(), c.Param("vpId"), body.Max)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) || strings.Contains(err.Error(), "不存在") {
			utils.NotFound(c, "情报实体不存在")
			return
		}
		utils.InternalError(c, "批量归档失败: "+err.Error())
		return
	}
	utils.Success(c, res)
}

// ExportCase 离线案件 zip 导出（Content-Disposition 附件，契约 §C.5）。
// @Summary 离线案件导出
// @Tags intel
// @Produce application/zip
// @Param vpId path string true "VP 编号"
// @Success 200 {file} binary
// @Router /api/intel/entities/{vpId}/case [get]
func (h *IntelV2Handler) ExportCase(c *gin.Context) {
	filename, body, err := service.NewIntelCaseService().ExportCase(c.Request.Context(), c.Param("vpId"))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) || strings.Contains(err.Error(), "不存在") {
			utils.NotFound(c, "情报实体不存在")
			return
		}
		utils.InternalError(c, "导出失败: "+err.Error())
		return
	}
	// 文件名只含安全字符（服务层已收窄），仍按 RFC 6266 加引号；禁止内联渲染。
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "application/zip", body)
}

// Publish 把已归档、审计通过的 nuclei 载体发布到模板仓（危险能力默认关，
// 管理员显式触发）。服务入口：IntelPublishService.PublishArtifact（契约 §C.6，
// S1 落在 template_publisher.go）。
// @Summary 发布载体到模板仓
// @Tags intel
// @Accept json
// @Produce json
// @Param vpId path string true "VP 编号或源 unique_key"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/entities/{vpId}/publish [post]
func (h *IntelV2Handler) Publish(c *gin.Context) {
	var body struct {
		PocID int64 `json:"poc_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.PocID <= 0 {
		utils.BadRequest(c, "请求体需要 {\"poc_id\": 载体id}")
		return
	}
	res, err := service.NewIntelPublishService().PublishArtifact(c.Request.Context(), body.PocID)
	if err != nil {
		utils.InternalError(c, "发布失败: "+err.Error())
		return
	}
	utils.Success(c, res)
}

// OverviewKpis 态势总览 4 张 KPI ＋ 覆盖条数据（P01，UI-DESIGN §6.1）。只算
// 统一实体；统计失败整体报错，绝不拿 0 冒充（AGENTS §6.2）。
// @Summary 态势总览 KPI
// @Tags intel
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/stats/overview [get]
func (h *IntelV2Handler) OverviewKpis(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	_, total, err := r.Intels().List(ctx, repo.IntelFilter{Page: 1, PageSize: 1, EntitiesOnly: true})
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	sev, err := r.IntelStats().SeverityDist(ctx)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	_, hunting, err := r.Intels().ListHunting(ctx, 1, 0)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	st, err := r.IntelStats().Overview(ctx)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	// 投毒预警 & 噪音拦截：预警 = poison_risk≥40 的实体；拦截 = 最新审计结论为
	// suspicious / dangerous 的载体数（AGENTS §4.6 投毒风险口径）。
	var intercepted int64
	if latest, err := r.IntelStats().LatestAudits(ctx, 0); err == nil {
		for _, a := range latest {
			if a.RiskLevel == "suspicious" || a.RiskLevel == "dangerous" {
				intercepted++
			}
		}
	}
	bySev := make([]gin.H, 0, len(sev))
	for _, s := range sev {
		bySev = append(bySev, gin.H{"severity": s.Severity, "count": s.Count})
	}
	utils.Success(c, gin.H{
		"total":          total,
		"by_severity":    bySev,
		"hunting":        hunting,
		"archived_valid": st.ArchivedValid,
		"archived_t4":    st.MaturityT4,
		"archived_t3":    st.MaturityT3,
		// 归档占用：字节 → MiB，保留两位小数。
		"archive_mb":        math.Round(float64(st.ArchiveBytes)/(1<<20)*100) / 100,
		"kev":               st.KEV,
		"poison_warning":    st.PoisonWarning,
		"noise_intercepted": intercepted,
		// CoverageStrip：覆盖数与基数
		"cvss_covered":   st.CVSSCovered,
		"epss_covered":   st.EPSSCovered,
		"no_cve_sources": st.NoCVESources,
	})
}

// Trends 态势趋势（近 N 天，days 白名单 7/14/30，UI-DESIGN §6.1）：
// metric=severity（默认）按天统计新收录统一实体的严重度堆叠；metric=poison 按天
// 统计审计结论（passed / l1_blocked / l2_blocked）。只算统一实体。
// @Summary 态势趋势
// @Tags intel
// @Produce json
// @Param days query int false "7/14/30（默认 14）"
// @Param metric query string false "severity（默认）/poison"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/stats/trends [get]
func (h *IntelV2Handler) Trends(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	days := 14
	if raw := strings.TrimSpace(c.Query("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || (n != 7 && n != 14 && n != 30) {
			utils.BadRequest(c, "days 只能是 7/14/30")
			return
		}
		days = n
	}
	metric := strings.TrimSpace(c.Query("metric"))
	if metric == "" {
		metric = "severity"
	}
	if metric != "severity" && metric != "poison" {
		utils.BadRequest(c, "metric 只能是 severity/poison")
		return
	}
	ctx := c.Request.Context()
	// 以 UTC 日为桶：date_trunc 的结果再转成 YYYY-MM-DD，与前端按日对齐。
	today := time.Now().UTC().Truncate(24 * time.Hour)
	since := today.AddDate(0, 0, -(days - 1))
	out := make([]gin.H, 0, days)
	if metric == "poison" {
		audits, err := r.IntelStats().DailyAudits(ctx, since)
		if err != nil {
			utils.InternalError(c, "统计失败: "+err.Error())
			return
		}
		idx := map[string]int{}
		for i := 0; i < days; i++ {
			d := since.AddDate(0, 0, i).Format("2006-01-02")
			idx[d] = i
			out = append(out, gin.H{"date": d, "passed": 0, "l1_blocked": 0, "l2_blocked": 0})
		}
		for _, a := range audits {
			i, ok := idx[a.Day.UTC().Format("2006-01-02")]
			if !ok {
				continue
			}
			switch {
			case a.RiskLevel == "safe":
				bumpTrend(out[i], "passed", a.Count)
			case a.Level == "L2":
				bumpTrend(out[i], "l2_blocked", a.Count)
			default:
				bumpTrend(out[i], "l1_blocked", a.Count)
			}
		}
		utils.Success(c, out)
		return
	}
	rows, err := r.IntelStats().DailyNew(ctx, since)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	idx := map[string]int{}
	for i := 0; i < days; i++ {
		d := since.AddDate(0, 0, i).Format("2006-01-02")
		idx[d] = i
		out = append(out, gin.H{"date": d, "critical": 0, "high": 0, "medium": 0, "low": 0})
	}
	for _, rn := range rows {
		i, ok := idx[rn.Day.UTC().Format("2006-01-02")]
		if !ok {
			continue
		}
		if _, exists := out[i][rn.Severity]; !exists {
			continue // unknown / info 等不进堆叠柱（前端只有四档）
		}
		bumpTrend(out[i], rn.Severity, rn.Count)
	}
	utils.Success(c, out)
}

func bumpTrend(point gin.H, key string, n int64) {
	cur, _ := point[key].(int)
	point[key] = cur + int(n)
}

// Distribution 结构与风险分布（UI-DESIGN §6.1）：metric=severity → 严重度占比 ＋
// T 级五格；metric=poison → S/A/B/C 评级分布 ＋ 载体投毒三档（干净 / 可疑 / 拦截），
// 均取每个载体最新一次审计的结论。
// @Summary 结构与风险分布
// @Tags intel
// @Produce json
// @Param metric query string false "severity（默认）/poison"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/stats/distribution [get]
func (h *IntelV2Handler) Distribution(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	metric := c.DefaultQuery("metric", "severity")
	if metric == "poison" {
		ctx := c.Request.Context()
		latest, err := r.IntelStats().LatestAudits(ctx, 0)
		if err != nil {
			utils.InternalError(c, "统计失败: "+err.Error())
			return
		}
		grades := map[string]int64{"S": 0, "A": 0, "B": 0, "C": 0}
		poison := gin.H{"clean": 0, "suspicious": 0, "blocked": 0}
		for _, a := range latest {
			switch a.RiskLevel {
			case "dangerous":
				bumpTrend(poison, "blocked", 1)
			case "suspicious":
				bumpTrend(poison, "suspicious", 1)
			default:
				bumpTrend(poison, "clean", 1)
			}
			if _, ok := grades[a.QualityGrade]; ok {
				grades[a.QualityGrade]++
			}
		}
		gradeOut := make([]gin.H, 0, 4)
		for _, g := range []string{"S", "A", "B", "C"} {
			gradeOut = append(gradeOut, gin.H{"grade": g, "count": grades[g]})
		}
		utils.Success(c, gin.H{"metric": "poison", "grades": gradeOut, "poison": poison})
		return
	}
	if metric != "severity" {
		utils.BadRequest(c, "metric 只能是 severity/poison")
		return
	}
	ctx := c.Request.Context()
	sev, err := r.IntelStats().SeverityDist(ctx)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	var total int64
	severityOut := make([]gin.H, 0, len(sev))
	for _, s := range sev {
		total += s.Count
	}
	for _, s := range sev {
		pct := 0.0
		if total > 0 {
			pct = float64(s.Count) / float64(total) * 100
		}
		severityOut = append(severityOut, gin.H{
			"key":   s.Severity,
			"count": s.Count,
			"pct":   float64(int(pct*10+0.5)) / 10, // 一位小数
		})
	}
	// T 级五格（T4–T0，UI-DESIGN §6.1 底行）：一次聚合查询。
	dist, err := r.IntelStats().MaturityDist(ctx)
	if err != nil {
		utils.InternalError(c, "统计失败: "+err.Error())
		return
	}
	tiers := make([]gin.H, 0, 5)
	for _, tier := range []string{"T4", "T3", "T2", "T1", "T0"} {
		tiers = append(tiers, gin.H{"tier": tier, "count": dist[tier]})
	}
	utils.Success(c, gin.H{"metric": "severity", "severity": severityOut, "tiers": tiers})
}

// Feeds 态势 Feed：latest=最新收录（按 first_seen），high_value=高价值发现
// （按紧迫度降序逼近 UI-DESIGN §6.1 的 KEV/T4 口径）。
// @Summary 态势 Feed
// @Tags intel
// @Produce json
// @Param kind query string false "latest（默认）/high_value"
// @Param limit query int false "条数（1–20，默认 5）"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/stats/feeds [get]
func (h *IntelV2Handler) Feeds(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	kind := c.DefaultQuery("kind", "latest")
	if !intelV2FeedKinds[kind] {
		utils.BadRequest(c, "kind 只能是 latest/high_value")
		return
	}
	limit := 5
	if raw := c.Query("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 20 {
			utils.BadRequest(c, "limit 只能是 1–20")
			return
		}
		limit = n
	}
	sort := "first_seen"
	if kind == "high_value" {
		sort = "urgency"
	}
	items, _, err := r.Intels().List(c.Request.Context(), repo.IntelFilter{Sort: sort, Page: 1, PageSize: limit, EntitiesOnly: true})
	if err != nil {
		utils.InternalError(c, "查询失败: "+err.Error())
		return
	}
	out := make([]gin.H, 0, len(items))
	for _, it := range items {
		row := gin.H{
			"title":      it.Title,
			"severity":   it.Severity,
			"maturity":   it.Maturity,
			"kev":        it.Kev,
			"source_url": it.SourceURL,
		}
		if it.VPID != "" {
			row["vp_id"] = it.VPID
		}
		if !it.FirstSeenAt.IsZero() {
			row["published_at"] = it.FirstSeenAt
		} else {
			row["published_at"] = it.CreatedAt
		}
		if len(it.Affected) > 0 {
			row["product"] = it.Affected[0]
		}
		out = append(out, row)
	}
	utils.Success(c, gin.H{"kind": kind, "items": out})
}

// PoisonIntercept 投毒预警 & 噪音拦截计数。
// 服务入口：PocAuditService.InterceptCount（契约 §C.3：L1 dangerous 数 / 审计总数）。
// @Summary 投毒预警与噪音拦截
// @Tags intel
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/stats/poison [get]
func (h *IntelV2Handler) PoisonIntercept(c *gin.Context) {
	r, ok := intelV2Repo(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	// 预警 = poison_risk≥40 的统一实体数；拦截 / 总数 = 载体最新审计结论里
	// suspicious+dangerous 的载体数与已审计载体总数（单条聚合，不再逐实体翻页）。
	st, err := r.IntelStats().Overview(ctx)
	if err != nil {
		utils.InternalError(c, "统计投毒预警失败: "+err.Error())
		return
	}
	latest, err := r.IntelStats().LatestAudits(ctx, 0)
	if err != nil {
		utils.InternalError(c, "统计投毒预警失败: "+err.Error())
		return
	}
	var intercepted int64
	for _, a := range latest {
		if a.RiskLevel == "suspicious" || a.RiskLevel == "dangerous" {
			intercepted++
		}
	}
	utils.Success(c, gin.H{
		"intercepted":       intercepted,
		"total":             len(latest),
		"poison_warning":    st.PoisonWarning,
		"noise_intercepted": intercepted,
	})
}

// RunMerge 手动触发一轮归并（内核 vuln_cves 增量 ＋ 未归并旧行 → 统一实体 →
// 载体线索，幂等）。平时由 intel_ingest 队列在内核同步 / 轮询落库后自动跑，
// 这里是运维兜底入口；limit 缺省 500、上限 2000（单请求有 120s 预算）。
// @Summary 手动触发一轮归并
// @Tags intel
// @Produce json
// @Param limit query int false "本轮最多归并的内核 CVE 行数（默认 500）"
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/merge/run [post]
func (h *IntelV2Handler) RunMerge(c *gin.Context) {
	limit := 500
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			utils.BadRequest(c, "limit 必须是正整数")
			return
		}
		limit = n
	}
	if limit > 2000 {
		limit = 2000
	}
	res, err := service.NewIntelMergeService().MergeAll(c.Request.Context(), limit)
	if err != nil {
		utils.InternalError(c, "归并失败: "+err.Error())
		return
	}
	// 手动归并产出了新实体：同样触发关注匹配与研判（与队列路径一致）。
	if res.Created+res.Merged > 0 {
		_ = service.EnqueueWatchMatch(c.Request.Context(), "")
		_ = service.EnqueueIntelReport(c.Request.Context())
	}
	utils.Success(c, res)
}

// RunPipeline 手动触发单实体的载体管道：候选检索 → 载体线索入库 → 归档 →
// HTTP 报文推演 → 审计 → 成熟度晋级（服务入口：IntelPocService.RunPipeline，
// 契约 §C.4 系列，S1 落在 intel_poc_service.go）。
// @Summary 手动触发载体管道
// @Tags intel
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/intel/pipeline/run [post]
func (h *IntelV2Handler) RunPipeline(c *gin.Context) {
	var body struct {
		VPID string `json:"vp_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.VPID) == "" {
		utils.BadRequest(c, "请求体需要 {\"vp_id\": \"VP-YYYY-NNNNNN\"}")
		return
	}
	res, err := service.NewIntelPocService().RunPipeline(c.Request.Context(), strings.TrimSpace(body.VPID))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) || strings.Contains(err.Error(), "不存在") {
			utils.NotFound(c, "情报实体不存在")
			return
		}
		utils.InternalError(c, "载体管道执行失败: "+err.Error())
		return
	}
	utils.Success(c, res)
}

// wantsMine 认「命中我方」开关的两种写法 mine=true 与 mine=1：页面深链与 AGENTS.md 的
// 入口说明写的是 ?mine=1，接口此前只认 true，Agent 照文档直连拿不到过滤结果。
func wantsMine(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1":
		return true
	}
	return false
}

// PublishCarrier 把实体的已验真载体发布到模板仓（威胁情报模块的发布入口）。
// 需要 entity 有 verified=true 的载体；调用 TriggerPublish 同步推（走写入令牌，
// 不碰检索池）。
func (h *IntelV2Handler) PublishCarrier(c *gin.Context) {
	vpID := c.Param("vpId")
	if vpID == "" {
		utils.BadRequest(c, "缺少 vpId")
		return
	}
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		utils.InternalError(c, "数据层未初始化")
		return
	}
	// 找实体的 verified=true 载体
	var carrierID int64
	err := r.Pool().QueryRow(c.Request.Context(),
		`select id from vuln_intel_pocs where intel_id = (select id from vuln_intel where vp_id = $1) and verified = true limit 1`,
		vpID).Scan(&carrierID)
	if err != nil {
		utils.BadRequest(c, "该实体没有已验真的载体，无法发布")
		return
	}
	// 实体的 vp_id 就是 vpID 参数
	res, err := service.TriggerPublish(c.Request.Context(), carrierID, vpID)
	if err != nil {
		utils.InternalError(c, "发布失败: "+err.Error())
		return
	}
	if res.Skipped != "" {
		utils.BadRequest(c, "发布跳过: "+res.Skipped)
		return
	}
	utils.Success(c, gin.H{
		"commit":     res.Commit,
		"path":       res.Path,
		"validated":  res.Validated,
		"carrier_id": carrierID,
	})
}
