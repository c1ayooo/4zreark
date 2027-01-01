package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// NodeGatewayHandler 是 worker 专用 API：token 鉴权，不经过用户 JWT。
// worker 只拿得到任务数据、结果上报和 POC，不接触数据库连接串。
type NodeGatewayHandler struct {
	hub   *NodeHub
	nodes *service.NodeService
	tasks *service.TaskService
	pocs  *service.POCService
}

func NewNodeGatewayHandler(hub *NodeHub) *NodeGatewayHandler {
	return &NodeGatewayHandler{
		hub:   hub,
		nodes: service.NewNodeService(),
		tasks: service.NewTaskService(),
		pocs:  service.NewPOCService(),
	}
}

// NodeAuthMiddleware 校验 Bearer token；吊销/删除后的节点在这里直接 401。
func NodeAuthMiddleware(nodes *service.NodeService) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if token == "" || token == header {
			utils.Unauthorized(c, "缺少节点密钥")
			c.Abort()
			return
		}
		node, err := nodes.GetNodeByToken(token)
		if err != nil {
			utils.Unauthorized(c, "节点密钥无效或已吊销")
			c.Abort()
			return
		}
		c.Set("node", node)
		c.Next()
	}
}

func nodeFromContext(c *gin.Context) *models.ScannerNode {
	v, _ := c.Get("node")
	node, _ := v.(*models.ScannerNode)
	return node
}

// nodeTaskEpochAllowed 判断 worker 写入是否属于任务当前执行代际。
// RunEpoch=0 是升级前创建的历史任务：保持兼容不校验（下一次派单会推进到 1）。
func nodeTaskEpochAllowed(task *models.Task, header string) bool {
	if task == nil {
		return false
	}
	if task.RunEpoch <= 0 {
		return true
	}
	raw := strings.TrimSpace(header)
	if raw == "" {
		return false
	}
	epoch, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return false
	}
	return epoch == task.RunEpoch
}

// rejectStaleTaskWrite 在节点写接口统一拦旧代际请求。返回 true 表示已写 409，
// 调用方必须立即 return。旧 worker 的迟到结果、心跳、认领、日志全部拒收。
func (h *NodeGatewayHandler) rejectStaleTaskWrite(c *gin.Context, task *models.Task) bool {
	if nodeTaskEpochAllowed(task, c.GetHeader("X-ZRE-Task-Epoch")) {
		return false
	}
	utils.Conflict(c, "任务执行代际已变更，旧执行器的写入已拒收")
	return true
}

var nodeUpgrader = websocket.Upgrader{
	ReadBufferSize:  16 * 1024,
	WriteBufferSize: 16 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// WS 是节点主动连上来的控制通道；平台通过它下发 scan 指令。
func (h *NodeGatewayHandler) WS(c *gin.Context) {
	node := nodeFromContext(c)
	if node == nil {
		utils.Unauthorized(c, "缺少节点身份")
		return
	}
	conn, err := nodeUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	h.hub.Serve(c, node, conn)
}

// GetTask 返回任务详情；节点只能读分配给自己的任务。
func (h *NodeGatewayHandler) GetTask(c *gin.Context) {
	node := nodeFromContext(c)
	task, err := h.tasks.GetTaskByID(c.Param("id"))
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	// 旧执行器在代际推进后即使只是重新拉取任务，也会拿到 409 并停止，
	// 不必让它继续空跑到第一次写入才被拒。
	if h.rejectStaleTaskWrite(c, task) {
		return
	}
	// 测绘引擎 key 在下发响应里现场盖章（worker 不连库，key 必须随任务走；
	// 不在建任务时落库，tasks.config 里不留平台解析出的明文 key）。
	service.StampEngineKeysForDelivery(c.Request.Context(), &task.Config)
	utils.Success(c, task)
}

// ClaimTask POST /api/node/tasks/:id/claim — 执行认领（跨执行器分配凭证）。
// executor_id 非空：原子抢占（未被认领才成功，同时把任务归属落到本节点）；
// executor_id 为空：释放本节点已认领的任务（完成/失败收尾）。
func (h *NodeGatewayHandler) ClaimTask(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	var body struct {
		ExecutorID  string `json:"executor_id"`
		ClaimNodeID string `json:"claim_node_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 归属校验：只能操作派给本节点的任务，或认领尚未归属的任务
	if task.NodeID != "" && task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}
	claimed, err := h.tasks.ClaimExecution(c.Request.Context(), taskID, body.ExecutorID, node.NodeID)
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	utils.Success(c, gin.H{"claimed": claimed})
}

// AddTaskLog POST /api/node/tasks/:id/logs — 节点上报动作日志（worker 侧无库）。
func (h *NodeGatewayHandler) AddTaskLog(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}
	var body struct {
		Category string `json:"category"`
		Level    string `json:"level"`
		Message  string `json:"message"`
		Detail   string `json:"detail"`
		Logs     []struct {
			Category string `json:"category"`
			Level    string `json:"level"`
			Message  string `json:"message"`
		} `json:"logs"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}
	if len(body.Logs) > 0 {
		// 批量：worker 的运行明细日志批量上报
		for _, l := range body.Logs {
			if strings.TrimSpace(l.Message) == "" {
				continue
			}
			cat, lv := l.Category, l.Level
			if cat == "" {
				cat = "system"
			}
			if lv == "" {
				lv = "info"
			}
			if err := h.tasks.AddLogCategory(c.Request.Context(), taskID, cat, lv, l.Message, ""); err != nil {
				utils.Error(c, utils.ErrCodeInternalError, err.Error())
				return
			}
		}
		utils.Success(c, gin.H{"ok": true, "count": len(body.Logs)})
		return
	}
	if strings.TrimSpace(body.Message) == "" {
		utils.BadRequest(c, "message 必填")
		return
	}
	if body.Category == "" {
		body.Category = "system"
	}
	if body.Level == "" {
		body.Level = "info"
	}
	if err := h.tasks.AddLogCategory(c.Request.Context(), taskID, body.Category, body.Level, body.Message, body.Detail); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	utils.Success(c, gin.H{"ok": true})
}

// UpdateTask 更新任务进度/状态。只允许执行过程中的字段，防止节点改目标/归属。
func (h *NodeGatewayHandler) UpdateTask(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}

	var raw map[string]interface{}
	if err := c.ShouldBindJSON(&raw); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}
	allowed := map[string]bool{
		"status": true, "progress": true, "progress_details": true,
		"started_at": true, "completed_at": true, "last_error": true,
		"discovered_assets": true, "discovered_ports": true, "discovered_vulns": true,
		"total_targets": true, "scanned_targets": true, "last_scanned_index": true,
		"completed_stages": true,
		// "node_id" 已移除（审计 M14）：节点不能改派/清空/认领任务归属，
		// 归属只能由控制面派单逻辑修改。
	}
	updates := make(map[string]interface{}, len(raw))
	for k, v := range raw {
		if !allowed[k] {
			continue
		}
		switch k {
		case "started_at", "completed_at":
			if t, err := parseNodeTime(v); err == nil {
				updates[k] = t
			}
		case "progress", "discovered_assets", "discovered_ports", "discovered_vulns",
			"total_targets", "scanned_targets", "last_scanned_index":
			updates[k] = intFromJSON(v)
		default:
			updates[k] = v
		}
	}
	if err := h.tasks.UpdateTask(taskID, updates); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	if st, _ := updates["status"].(string); st == string(models.TaskStatusCompleted) {
		fctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
		n, ferr := service.FinalizeVulnCoverageForTask(fctx, taskID)
		cancel()
		if ferr != nil {
			log.Printf("[gateway] 漏洞复测自动关闭部分失败 task=%s: %v", taskID, ferr)
		} else if n > 0 {
			log.Printf("[gateway] 漏洞复测自动关闭 task=%s: %d 条旧漏洞转 fixed（完整覆盖未复现）", taskID, n)
		}
	}
	utils.SuccessWithMessage(c, "更新成功", nil)
}

// TouchTask 节点活性心跳：只推进任务的 updated_at，防止安静的大扫描被
// StaleReaper 误判为无进展而回收。
// PUT /api/node/tasks/:id/touch
func (h *NodeGatewayHandler) TouchTask(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}
	if err := h.tasks.TouchTask(taskID); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	utils.Success(c, nil)
}

// PostResults 接收一批扫描结果，由平台去重后写 scan_results。
func (h *NodeGatewayHandler) PostResults(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}

	var body struct {
		Results []*models.ScanResult `json:"results"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	rs := service.NewResultService()
	results := make([]*models.ScanResult, 0, len(body.Results))
	for _, r := range body.Results {
		if r == nil {
			continue
		}
		r.TaskID = task.ID
		r.WorkspaceID = task.WorkspaceID
		if r.CreatedAt.IsZero() {
			r.CreatedAt = time.Now().UTC()
		}
		results = append(results, r)
	}
	inserted, updated, err := rs.BatchCreateResultPtrsWithDedup(results)
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, "结果写入失败: "+err.Error())
		return
	}
	// 漏洞命中同步进 vulnerabilities 复核队列（漏洞页数据源），
	// 否则节点扫描的发现只在 scan_results 里、前端不可见。
	if n, ierr := service.IngestVulnerabilitiesFromResults(task, results); ierr != nil {
		log.Printf("[gateway] 漏洞流转部分失败 task=%s: %v", taskID, ierr)
	} else if n > 0 {
		log.Printf("[gateway] 漏洞流转 task=%s: %d 条入复核队列", taskID, n)
	}
	// 漏洞扫描覆盖账本：worker 不连库，必须由结果行搭回 master 落库；
	// 自动关闭只在 UpdateTask 收到 completed 后由 FinalizeVulnCoverageForTask 执行。
	if n, cerr := service.IngestVulnCoverageFromResults(task, results); cerr != nil {
		log.Printf("[gateway] 漏洞扫描覆盖账本部分失败 task=%s: %v", taskID, cerr)
	} else if n > 0 {
		log.Printf("[gateway] 漏洞扫描覆盖账本 task=%s: %d 条", taskID, n)
	}
	// 历史解析记录同步进 dns_history：子域结果行的 data.dns_history 搭结果
	// 上传到 master（worker 不连库，这是它到库的唯一通路）。幂等，分批
	// 重复回放无副作用。
	if n, herr := service.IngestDNSHistoryFromResults(task, results); herr != nil {
		log.Printf("[gateway] 历史解析入库部分失败 task=%s: %v", taskID, herr)
	} else if n > 0 {
		log.Printf("[gateway] 历史解析入库 task=%s: %d 条", taskID, n)
	}
	// 站点抗扫形态判定回流到 sites.soft404_verdict：worker 不连库，站点级
	// 字段只能靠结果行搭回 master 落库。幂等，后到的判定覆盖先到的。
	if n, verr := service.IngestSiteVerdictsFromResults(task, results); verr != nil {
		log.Printf("[gateway] 站点抗扫判定入库部分失败 task=%s: %v", taskID, verr)
	} else if n > 0 {
		log.Printf("[gateway] 站点抗扫判定入库 task=%s: %d 条", taskID, n)
	}
	// JS 残留环境域名回流到候选池（pending，人工确认后才建种子/入资产），
	// 与直跑执行器同口径（IngestEnvHostCandidatesFromResults）。
	if n, cerr := service.IngestEnvHostCandidatesFromResults(task, results); cerr != nil {
		log.Printf("[gateway] JS 环境域名进候选失败 task=%s: %v", taskID, cerr)
	} else if n > 0 {
		log.Printf("[gateway] JS 环境域名进候选 task=%s: %d 条", taskID, n)
	}
	// C 端→B 端权限线索里推导出的同根 B 端子域候选回流候选池（pending，人工确认），
	// 与直跑执行器同口径（IngestAuthHintCandidatesFromResults）。
	if n, aerr := service.IngestAuthHintCandidatesFromResults(task, results); aerr != nil {
		log.Printf("[gateway] B 端候选进候选池失败 task=%s: %v", taskID, aerr)
	} else if n > 0 {
		log.Printf("[gateway] B 端候选进候选池 task=%s: %d 条", taskID, n)
	}
	utils.Success(c, gin.H{"saved": inserted + updated, "inserted": inserted, "updated": updated})
}

// PostAssets 接收节点侧归并好的资产和路由，由平台写 sites/raw_records/site_routes。
func (h *NodeGatewayHandler) PostAssets(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}

	var body struct {
		Records []repo.RawRecord          `json:"records"`
		Routes  []service.CrawledEndpoint `json:"routes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	assetSvc := service.NewAssetService()
	if task.ProjectID > 0 && len(body.Records) > 0 {
		// 归因兜底：旧版 worker 不带 task_id，以网关路径参数为准回填。
		for i := range body.Records {
			if body.Records[i].TaskID == "" {
				body.Records[i].TaskID = taskID
			}
		}
		const chunk = 5000
		for start := 0; start < len(body.Records); start += chunk {
			end := start + chunk
			if end > len(body.Records) {
				end = len(body.Records)
			}
			if _, err := assetSvc.Ingest(ctx, task.ProjectID, "scan", body.Records[start:end]); err != nil {
				utils.Error(c, utils.ErrCodeInternalError, "资产写入失败: "+err.Error())
				return
			}
		}
	}
	if len(body.Routes) > 0 {
		if _, _, err := assetSvc.SaveCrawledRoutes("pipeline", body.Routes, task.ProjectID); err != nil {
			utils.Error(c, utils.ErrCodeInternalError, "路由写入失败: "+err.Error())
			return
		}
	}
	utils.Success(c, gin.H{"records": len(body.Records), "routes": len(body.Routes)})
}

// PostCDN 接收节点侧发现的子域名 CDN 信息。
func (h *NodeGatewayHandler) PostCDN(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}

	var body struct {
		Domain string `json:"domain"`
		CDN    string `json:"cdn"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Domain == "" {
		utils.BadRequest(c, "参数错误")
		return
	}
	if err := service.NewResultService().UpdateSubdomainCDN(taskID, body.Domain, body.CDN); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "更新成功", nil)
}

// PostDictLearning 接收节点侧的字典学习观测（子域首标签/归一路径），平台侧计频晋升。
func (h *NodeGatewayHandler) PostDictLearning(c *gin.Context) {
	node := nodeFromContext(c)
	taskID := c.Param("id")
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}
	// 审计 M14：空归属任务对节点一律拒绝，控制面显式派单后节点才能访问；
	if task.NodeID == "" || task.NodeID != node.NodeID {
		utils.Forbidden(c, "任务未分配给该节点")
		return
	}
	if h.rejectStaleTaskWrite(c, task) {
		return
	}

	var body struct {
		SubLabels []string            `json:"sub_labels"`
		SubObs    []map[string]string `json:"sub_obs"`
		Paths     []string            `json:"paths"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	// 新节点带 sub_obs（标签×根域对，子域词表反哺的独立根域数事实源）；
	// 旧节点只有 sub_labels，回落兼容。
	subs := make([]service.DictSubObs, 0, len(body.SubObs))
	seen := map[string]bool{}
	for _, o := range body.SubObs {
		lbl := strings.TrimSpace(o["label"])
		if lbl == "" || seen[lbl] && o["root"] == "" {
			continue
		}
		seen[lbl] = true
		subs = append(subs, service.DictSubObs{Label: lbl, RootDomain: strings.TrimSpace(o["root"])})
	}
	if len(subs) == 0 {
		for _, l := range body.SubLabels {
			if l == "" {
				continue
			}
			subs = append(subs, service.DictSubObs{Label: l})
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	service.RecordDictObservationsWithRoots(ctx, task.ProjectID, subs, body.Paths)
	utils.Success(c, gin.H{"sub_labels": len(body.SubLabels), "paths": len(body.Paths)})
}

// ListPOCs 把启用中的 nuclei POC 下发给节点；节点本地缓存后执行漏洞扫描。
func (h *NodeGatewayHandler) ListPOCs(c *gin.Context) {
	enabled := true
	const pageSize = 500
	out := make([]models.POC, 0, 1024)
	for page := int64(1); ; page++ {
		res, err := h.pocs.List(service.POCListParams{
			Page: page, PageSize: pageSize, Type: "nuclei", Enabled: &enabled,
		})
		if err != nil {
			utils.Error(c, utils.ErrCodeInternalError, err.Error())
			return
		}
		out = append(out, res.POCs...)
		if len(res.POCs) < pageSize || int64(len(out)) >= res.Total {
			break
		}
	}
	utils.Success(c, out)
}

func parseNodeTime(v interface{}) (time.Time, error) {
	switch x := v.(type) {
	case time.Time:
		return x, nil
	case string:
		return time.Parse(time.RFC3339Nano, x)
	case float64:
		return time.Unix(int64(x), 0), nil
	default:
		return time.Time{}, errors.New("unsupported time")
	}
}

func intFromJSON(v interface{}) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	default:
		return 0
	}
}
