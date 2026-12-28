package api

import (
	"errors"
	"strconv"

	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

// 代理节点池接口（P4 出口分域）。凭据红线（AGENTS.md 硬规则 6）：本文件只透传
// service 的掩码视图（用户名 u***、密码仅 has_password 布尔位），请求体里的
// 明文凭据进 service 即加密，响应与日志不含明文。管理面 admin only（router
// 装配处挂 middleware.AdminMiddleware()，与 /api/network/proxy 既有档位一致）。
//
// 工作区约束：workspace_id 取 query 参数，空值回退零 oid（遗留单租户默认工作区）；
// 仓储每条 SQL 带 workspace_id，跨工作区读写一律 404。三域策略 KV 为系统级。

// ProxyPoolHandler 代理节点池与三域出口策略处理器。
type ProxyPoolHandler struct {
	svc *service.ProxyPoolService
}

func NewProxyPoolHandler() *ProxyPoolHandler {
	return &ProxyPoolHandler{svc: service.NewProxyPoolService()}
}

// proxyNodeIDParam 解析路径参数 :id。
func proxyNodeIDParam(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		utils.BadRequest(c, "无效的节点 id")
		return 0, false
	}
	return id, true
}

// proxyPoolErr 映射代理池域错误：哨兵错误转真实状态码，其余落到业务码 1007。
// 返回 true 表示已写响应。
func proxyPoolErr(c *gin.Context, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, service.ErrProxyNodeNotFound):
		utils.NotFound(c, err.Error())
	case errors.Is(err, service.ErrProxyNodeDuplicate):
		utils.Error(c, utils.ErrCodeDuplicate, err.Error())
	case errors.Is(err, service.ErrProxyNodeInput):
		utils.BadRequest(c, err.Error())
	default:
		utils.InternalError(c, err.Error())
	}
	return true
}

func proxyPoolActor(c *gin.Context) string {
	v, _ := c.Get("username")
	name, _ := v.(string)
	return name
}

// ListNodes 节点列表（分页；凭据只出掩码）。
// GET /api/network/proxy/nodes?workspace_id=&page=&page_size=
func (h *ProxyPoolHandler) ListNodes(c *gin.Context) {
	page, pageSize := pageParams(c)
	items, total, err := h.svc.List(c.Request.Context(), c.Query("workspace_id"), page, pageSize)
	if proxyPoolErr(c, err) {
		return
	}
	utils.SuccessWithPagination(c, items, total, page, pageSize)
}

// CreateNode 建节点（写时加密凭据；host 过 SSRF 守卫）。
// POST /api/network/proxy/nodes　body: {name,type,host,port,username?,password?,region?,remark?,enabled?}
// 响应为掩码视图：username 形如 u***，密码只有 has_password 布尔位。
func (h *ProxyPoolHandler) CreateNode(c *gin.Context) {
	var in service.ProxyNodeInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	v, err := h.svc.Create(c.Request.Context(), c.Query("workspace_id"), &in, proxyPoolActor(c))
	if proxyPoolErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "节点已创建", v)
}

// UpdateNode 更新节点。username/password 缺省（null）= 凭据不变；空串 = 清除；
// 非空 = 覆盖（重新加密）。前端拿不到旧凭据（响应只有掩码），以缺省语义实现
// 「不回显也能改其他字段」。
// PUT /api/network/proxy/nodes/:id
func (h *ProxyPoolHandler) UpdateNode(c *gin.Context) {
	id, ok := proxyNodeIDParam(c)
	if !ok {
		return
	}
	var in service.ProxyNodeInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	v, err := h.svc.Update(c.Request.Context(), c.Query("workspace_id"), id, &in, proxyPoolActor(c))
	if proxyPoolErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "节点已更新", v)
}

// DeleteNode 删节点（策略中按 id 引用的节点由出口解析跳过，不连带改策略）。
// DELETE /api/network/proxy/nodes/:id
func (h *ProxyPoolHandler) DeleteNode(c *gin.Context) {
	id, ok := proxyNodeIDParam(c)
	if !ok {
		return
	}
	if err := h.svc.Delete(c.Request.Context(), c.Query("workspace_id"), id, proxyPoolActor(c)); proxyPoolErr(c, err) {
		return
	}
	utils.SuccessWithMessage(c, "节点已删除", nil)
}

// ProbeNode 探活单节点：TCP 建连 + 经代理回显（出口 IP best-effort，结果如实标注）。
// POST /api/network/proxy/nodes/:id/probe
// 响应: {ok, tcp_ms, latency_ms, status, exit_ip, exit_ip_source, exit_ip_note, error, probed_at}
func (h *ProxyPoolHandler) ProbeNode(c *gin.Context) {
	id, ok := proxyNodeIDParam(c)
	if !ok {
		return
	}
	res, err := h.svc.ProbeNode(c.Request.Context(), c.Query("workspace_id"), id, proxyPoolActor(c))
	if err != nil {
		if res != nil {
			// 探活本身完成、只是结论落库失败：结果照样返回，落库问题随消息说明。
			utils.SuccessWithMessage(c, "探活完成，但结论落库失败："+err.Error(), res)
			return
		}
		proxyPoolErr(c, err)
		return
	}
	utils.Success(c, res)
}

// ProbeAll 批量探活当前工作区全部启用节点（有界并发，逐节点落库）。
// POST /api/network/proxy/probe-all
// 响应: [{id, name, ok, latency_ms, error}]
func (h *ProxyPoolHandler) ProbeAll(c *gin.Context) {
	items, err := h.svc.ProbeAll(c.Request.Context(), c.Query("workspace_id"), proxyPoolActor(c))
	if proxyPoolErr(c, err) {
		return
	}
	utils.Success(c, items)
}

// GetPolicies 读三域出口策略与节点清单（未配置返回全空结构）。
// GET /api/network/proxy/policies?workspace_id=
// 响应: {policies: {scan:{mode,node_ids[]}, osint:{...}, intel:{...}, bypass_no_proxy[]}, nodes: [...]}
func (h *ProxyPoolHandler) GetPolicies(c *gin.Context) {
	v, err := h.svc.GetPolicies(c.Request.Context(), c.Query("workspace_id"))
	if proxyPoolErr(c, err) {
		return
	}
	utils.Success(c, gin.H{"policies": v.Policies, "nodes": v.Nodes, "domains": outbound.Domains()})
}

// UpdatePolicies 保存三域出口策略（保存后立即生效，无需重启）。
// PUT /api/network/proxy/policies　body 同 policies 结构；mode 可选
// direct/node/rotate，node/rotate 需给至少一个存在的节点 id。
func (h *ProxyPoolHandler) UpdatePolicies(c *gin.Context) {
	var cfg outbound.PolicyConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		utils.BadRequest(c, "请求体不是合法 JSON")
		return
	}
	v, err := h.svc.UpdatePolicies(c.Request.Context(), c.Query("workspace_id"), cfg, proxyPoolActor(c))
	if proxyPoolErr(c, err) {
		return
	}
	utils.Success(c, gin.H{"policies": v.Policies, "nodes": v.Nodes, "domains": outbound.Domains()})
}
