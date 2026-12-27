package api

import (
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// AssetDimensionHandler 资产 12 维视图（ARL-Next 基线，docs/contracts/arl-baseline.md §2）
// 补充维度的读入口：服务 / 证书 / 文件泄露 / WIH / C 段 / 指纹统计。
// 与 dashboard_handler 同款：只做参数绑定与错误映射，SQL 全在 repo 层。
// 六个端点都以 project_id 为必带过滤（维度口径默认不跨项目），分页 page 默认 1、
// page_size 默认 10、上限 100。
type AssetDimensionHandler struct {
	dims repo.AssetDimensionsRepo
}

func NewAssetDimensionHandler() *AssetDimensionHandler {
	if repo.Default() == nil {
		return &AssetDimensionHandler{}
	}
	return &AssetDimensionHandler{dims: repo.Default().AssetDimensions()}
}

// dimensionQuery 解析公共参数：project_id（必带）+ q + 分页。
func dimensionQuery(c *gin.Context) (repo.DimensionQuery, bool) {
	projectID, err := strconv.ParseInt(c.Query("project_id"), 10, 64)
	if err != nil || projectID <= 0 {
		utils.BadRequest(c, "project_id 必填（维度口径不跨资产组）")
		return repo.DimensionQuery{}, false
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	return repo.DimensionQuery{
		ProjectID: projectID,
		Q:         c.Query("q"),
		Page:      page,
		PageSize:  pageSize,
	}, true
}

// tristateParam 三态开关：1/true → true，0/false → false，空 → nil（不过滤）。
func tristateParam(v string) *bool {
	if v == "" {
		return nil
	}
	t := v == "1" || v == "true"
	return &t
}

func (h *AssetDimensionHandler) ready(c *gin.Context) bool {
	if h.dims == nil {
		utils.InternalError(c, "数据层未初始化")
		return false
	}
	return true
}

// ListServices 服务维度。
// GET /api/assets/dimensions/service?project_id=&service=&product=&version=&q=&page=&page_size=
func (h *AssetDimensionHandler) ListServices(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.Service = c.Query("service")
	q.Product = c.Query("product")
	q.Version = c.Query("version")
	items, total, err := h.dims.ListServices(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}

// ListCerts 证书维度。数据源是 sites 的证书富集列（cert_org / cert_sha256 / cert_not_after）。
// GET /api/assets/dimensions/cert?project_id=&org=&expiring_days=&q=&page=&page_size=
func (h *AssetDimensionHandler) ListCerts(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.Org = c.Query("org")
	q.ExpiringDays, _ = strconv.Atoi(c.Query("expiring_days"))
	items, total, err := h.dims.ListCerts(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}

// ListFileLeaks 文件泄露维度。
// GET /api/assets/dimensions/fileleak?project_id=&severity=&kind=&q=&page=&page_size=
func (h *AssetDimensionHandler) ListFileLeaks(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.Severity = c.Query("severity")
	q.Kind = c.Query("kind")
	items, total, err := h.dims.ListFileLeaks(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}

// ListWIH WIH 维度（JS 接口候选探测结论）。
// GET /api/assets/dimensions/wih?project_id=&verified=1&q=&page=&page_size=
func (h *AssetDimensionHandler) ListWIH(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.Verified = tristateParam(c.Query("verified"))
	items, total, err := h.dims.ListWIH(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}

// ListCIP C 段维度（/24 聚合视图）。
// GET /api/assets/dimensions/cip?project_id=&cidr=&q=&page=&page_size=
func (h *AssetDimensionHandler) ListCIP(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.CIDR = c.Query("cidr")
	items, total, err := h.dims.ListCIP(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}

// ListFingerprintStats 指纹统计维度（规则 × 命中聚合视图）。
// GET /api/assets/dimensions/statfinger?project_id=&category=&enabled=1&q=&page=&page_size=
func (h *AssetDimensionHandler) ListFingerprintStats(c *gin.Context) {
	if !h.ready(c) {
		return
	}
	q, ok := dimensionQuery(c)
	if !ok {
		return
	}
	q.Category = c.Query("category")
	q.Enabled = tristateParam(c.Query("enabled"))
	items, total, err := h.dims.ListFingerprintStats(c.Request.Context(), q)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithPagination(c, items, total, q.Page, q.PageSize)
}
