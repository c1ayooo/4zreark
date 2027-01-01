package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/service"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// NodeHub 维护 worker 主动连上来的 WebSocket 控制通道。
// 平台不再需要节点开放入站端口，也不需要保存节点密钥原文（库里只有 hash）。
type NodeHub struct {
	mu      sync.RWMutex
	conns   map[string]*nodeConn
	pending map[string]map[string]chan scanReply
	// taskConns 记录 task_id → 当前执行的节点连接，用于暂停/取消时发 cancel 指令。
	taskConns map[string]*nodeConn

	nodes *service.NodeService
	tasks *service.TaskService

	// binaryVersion 返回平台托管的 worker 二进制版本；为空表示不提供自更新。
	binaryVersion func() string
	// toolsHash 返回托管工具清单哈希；为空表示不提供工具分发。
	toolsHash func() string
	// engineUsageSink 接收 worker 上报的引擎查询量（main 注入预算服务）。
	engineUsageSink func(map[string]int)
}

// SetBinaryVersionFn 注入 worker 二进制版本来源，供心跳回包下发给节点比对。
func (h *NodeHub) SetBinaryVersionFn(fn func() string) {
	h.mu.Lock()
	h.binaryVersion = fn
	h.mu.Unlock()
}

// SetToolsHashFn 注入托管工具清单哈希来源，供心跳回包下发给节点同步工具。
func (h *NodeHub) SetToolsHashFn(fn func() string) {
	h.mu.Lock()
	h.toolsHash = fn
	h.mu.Unlock()
}

// SetEngineUsageSink 注入引擎用量落账函数（worker scan_done 上报的消费端）。
func (h *NodeHub) SetEngineUsageSink(fn func(map[string]int)) {
	h.mu.Lock()
	h.engineUsageSink = fn
	h.mu.Unlock()
}

// workerBinaryVersion 读取当前托管的 worker 版本，未配置时返回空串。
func (h *NodeHub) workerBinaryVersion() string {
	h.mu.RLock()
	fn := h.binaryVersion
	h.mu.RUnlock()
	if fn == nil {
		return ""
	}
	return fn()
}

// managedToolsHash 读取托管工具清单哈希，未配置时返回空串。
func (h *NodeHub) managedToolsHash() string {
	h.mu.RLock()
	fn := h.toolsHash
	h.mu.RUnlock()
	if fn == nil {
		return ""
	}
	return fn()
}

type nodeConn struct {
	nodeID       string
	ws           *websocket.Conn
	send         chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	mu           sync.Mutex
	active       int
	max          int
	capabilities []string
	// systemInfo 缓存节点最近一次 hello/heartbeat 上报的硬件与负载，
	// 供派单时推导扫描力度画像，避免每次选节点都查库。
	systemInfo models.NodeSystemInfo
	// lastSeen 是最近一次收到节点消息的时间；连接读超时之外再兜底一层，
	// 防止半开连接仍被派单。
	lastSeen time.Time
}

type scanReply struct {
	ok  bool
	err string
}

type wsCommand struct {
	Type          string `json:"type"`
	RequestID     string `json:"request_id,omitempty"`
	TaskID        string `json:"task_id,omitempty"`
	Status        string `json:"status,omitempty"`
	NodeID        string `json:"node_id,omitempty"`
	ServerVersion string `json:"server_version,omitempty"`
	BinaryURL     string `json:"binary_url,omitempty"`
	ToolsHash     string `json:"tools_hash,omitempty"`
	ToolsURL      string `json:"tools_url,omitempty"`
	// Egress 是任务出口 URL（c 代理型节点：任务带 egress_id 时由 master 解析后随 scan
	// 指令下发；worker 不连库，这是唯一通道）。含 SOCKS 凭据：只进 worker 内存里的
	// 任务 ctx，绝不落盘、不进日志。
	Egress string `json:"egress,omitempty"`
	// MaxTasks 在 hello_ack/heartbeat_ack 里回显 DB 里的管理端配置（节点管理页可改），
	// 让远程 agent 与平台保持同一并发上限。
	MaxTasks int `json:"max_tasks,omitempty"`
	// RunEpoch 是本次派单对应的任务执行代际。worker 的 HTTP 写入必须携带
	// X-ZRE-Task-Epoch 头，值不等于 master 当前代际的写入会被拒收（409）。
	RunEpoch int64 `json:"run_epoch,omitempty"`
}

type wsNodeMessage struct {
	Type         string                `json:"type"`
	RequestID    string                `json:"request_id,omitempty"`
	OK           bool                  `json:"ok,omitempty"`
	Error        string                `json:"error,omitempty"`
	Name         string                `json:"name,omitempty"`
	Version      string                `json:"version,omitempty"`
	MaxTasks     int                   `json:"max_tasks,omitempty"`
	CurrentTasks int                   `json:"current_tasks,omitempty"`
	Capabilities []string              `json:"capabilities,omitempty"`
	Tags         []string              `json:"tags,omitempty"`
	SystemInfo   models.NodeSystemInfo `json:"system_info,omitempty"`
	EngineUsage  map[string]int        `json:"engine_usage,omitempty"`
}

func NewNodeHub() *NodeHub {
	return &NodeHub{
		conns:     make(map[string]*nodeConn),
		pending:   make(map[string]map[string]chan scanReply),
		taskConns: make(map[string]*nodeConn),
		nodes:     service.NewNodeService(),
		tasks:     service.NewTaskService(),
	}
}

// CloseNode 在密钥吊销后立刻踢掉节点；读循环退出时也会做同样的清理。
func (h *NodeHub) CloseNode(nodeID string) {
	h.mu.RLock()
	c := h.conns[nodeID]
	h.mu.RUnlock()
	if c != nil {
		c.close()
	}
}

// CancelTask 通知正在执行该任务的 worker 取消扫描 context。
// 节点不在本进程或任务已经结束时返回 false，不影响控制面状态回收。
func (h *NodeHub) CancelTask(taskID string) bool {
	h.mu.RLock()
	c := h.taskConns[taskID]
	h.mu.RUnlock()
	if c == nil {
		return false
	}
	if err := c.sendJSON(wsCommand{Type: "cancel", TaskID: taskID}); err != nil {
		log.Printf("[NodeHub] 发送取消指令失败 task=%s node=%s: %v", taskID, c.nodeID, err)
		return false
	}
	log.Printf("[NodeHub] 已发送取消指令 task=%s node=%s", taskID, c.nodeID)
	return true
}

// Dispatch 选一个在线且有容量的节点，把任务 id 发过去并等待 scan_done。
func (h *NodeHub) Dispatch(ctx context.Context, taskID string) error {
	task, err := h.tasks.GetTaskByID(taskID)
	if err != nil {
		return err
	}
	capability := capabilityForTask(task.Type)

	// 任务带 node_id 时优先派给指定节点：用户在前端选过执行节点，就该按选择走，
	// 不能被「负载最低」抢走（曾出现指定自有节点、结果落到第三方节点的情况）。
	c, err := h.pick(capability, task.NodeID)
	if err != nil {
		return err
	}

	// 每次真正派发都推进执行代际：旧节点/旧连接上同一任务的迟到结果，
	// 即使任务被重试后再次派给同一节点，也因代际落后被网关拒绝。
	epoch, err := h.tasks.BumpRunEpoch(taskID)
	if err != nil {
		return err
	}
	task.RunEpoch = epoch

	// 先落 node_id 再发指令：worker 抓取任务时会校验「任务是否分配给自己」。
	// 上一次执行节点崩溃后重试到新节点时，这里会覆盖旧 node_id。
	updates := map[string]interface{}{"node_id": c.nodeID}
	// 节点硬件画像：按该连接最近上报的 CPU/内存/负载与当前占用推导扫描力度，
	// 随 task.Config.NodeProfile 落库后由拿到任务的 worker 消费（worker 不连库，
	// 看不到执行节点上采集的信息，只能靠 master 盖章）。
	if service.AutoProfileEnabled() {
		info := c.systemInfoSnapshot()
		if info.CPUCores == 0 {
			if node, nerr := h.nodes.GetNodeByID(c.nodeID); nerr == nil && node != nil {
				info = node.SystemInfo
			}
		}
		profile := service.DeriveScanProfile(info, c.load(), c.maxTasks(), nil)
		profile.NodeID = c.nodeID
		cfg := task.Config
		cfg.NodeProfile = &profile
		updates["config"] = cfg
	}
	if err := h.tasks.UpdateTask(taskID, updates); err != nil {
		return err
	}

	// 任务出口（c 代理型节点）：解析好的出口 URL 只随这条指令下发。解析不到就不派——
	// 把任务落成失败、写一条运行日志，让 River 作业取消，而不是让它反复重试。
	var egress string
	if task.EgressID > 0 {
		raw, eerr := egressForDispatch(ctx, task.EgressID)
		if eerr != nil {
			msg := eerr.Error()
			_ = h.tasks.AddLogCategory(ctx, taskID, "system", "error", msg, "")
			_ = h.tasks.UpdateTask(taskID, map[string]interface{}{
				"status": models.TaskStatusFailed, "last_error": msg,
				"completed_at": time.Now(),
			})
			return eerr
		}
		egress = raw
	}

	h.mu.Lock()
	reqID := uuid.NewString()
	if h.pending[c.nodeID] == nil {
		h.pending[c.nodeID] = make(map[string]chan scanReply)
	}
	replyCh := make(chan scanReply, 1)
	h.pending[c.nodeID][reqID] = replyCh
	h.taskConns[taskID] = c
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pending[c.nodeID], reqID)
		if h.taskConns[taskID] == c {
			delete(h.taskConns, taskID)
		}
		h.mu.Unlock()
	}()

	if !c.reserve() {
		return service.ErrNoNodeAvailable
	}
	defer c.release()

	if err := c.sendJSON(wsCommand{Type: "scan", RequestID: reqID, TaskID: taskID, NodeID: c.nodeID, Egress: egress, RunEpoch: task.RunEpoch}); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return errors.New("节点连接已断开")
	case reply := <-replyCh:
		if !reply.ok {
			return errors.New(reply.err)
		}
		return nil
	}
}

func (h *NodeHub) pick(capability string, preferNodeID string) (*nodeConn, error) {
	// 锁内只做内存快照：GetNodeByID 是数据库查询，放在读锁里会让 Dispatch /
	// register / unregister 全部排队，节点越多锁持有时间越长。
	h.mu.RLock()
	candidates := make([]*nodeConn, 0, len(h.conns))
	for _, c := range h.conns {
		if !c.available() || !c.fresh(90*time.Second) {
			continue
		}
		if capability != "" && len(c.capabilities) > 0 && !contains(c.capabilities, capability) {
			continue
		}
		candidates = append(candidates, c)
	}
	h.mu.RUnlock()

	// 指定节点优先：调用方给了 node_id，就只在这台节点上跑。
	// 它不在线/满载时直接返回「无可用节点」，任务留在队列里等，不再悄悄换到别的节点
	// —— 换到未授权节点会把流量打到第三方主机上。
	if preferNodeID != "" {
		for _, c := range candidates {
			if c.nodeID != preferNodeID {
				continue
			}
			if h.nodeUsable(c.nodeID) {
				return c, nil
			}
		}
		return nil, service.ErrNoNodeAvailable
	}
	// 优先派给负载最低的节点；数据库里被停用/吊销的节点跳过，继续看下一台。
	// 不能因为排序第一的节点不可用就整体报「无节点」，否则本机节点一停用整套派单就瘫痪。
	// 负载最低：先看槽位占用率，再叠加 load1/核数 因子，避免把任务堆到
	// 「槽位空但 CPU 已打满」的节点。
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].dispatchScore() < candidates[j].dispatchScore()
	})
	for _, c := range candidates {
		if h.nodeUsable(c.nodeID) {
			return c, nil
		}
	}
	return nil, service.ErrNoNodeAvailable
}

// nodeUsable 校验节点在库里仍处于可派单状态（未停用、未离线、密钥有效且未吊销）。
// 该函数会在锁外调用，内部只做数据库查询，不访问 Hub 的内存状态。
func (h *NodeHub) nodeUsable(nodeID string) bool {
	node, err := h.nodes.GetNodeByID(nodeID)
	if err != nil || node == nil {
		return false
	}
	return node.Status != models.NodeStatusDisabled &&
		node.Status != models.NodeStatusOffline &&
		node.TokenHash != "" &&
		node.RevokedAt == nil
}

// Serve 接管一条已通过 token 鉴权的节点连接。
func (h *NodeHub) Serve(c *gin.Context, node *models.ScannerNode, ws *websocket.Conn) {
	nc := &nodeConn{
		nodeID:       node.NodeID,
		ws:           ws,
		send:         make(chan []byte, 32),
		done:         make(chan struct{}),
		max:          node.MaxTasks,
		capabilities: node.Capabilities,
		systemInfo:   node.SystemInfo,
		lastSeen:     time.Now(),
	}
	h.register(nc)
	defer h.unregister(nc)

	go nc.writePump()
	nc.readPump(h)

	if c.Request.Context().Err() != nil {
		return
	}
}

func (h *NodeHub) register(c *nodeConn) {
	h.mu.Lock()
	if old := h.conns[c.nodeID]; old != nil {
		old.close()
	}
	h.conns[c.nodeID] = c
	h.mu.Unlock()
	log.Printf("[NodeHub] 节点 %s 已连接", c.nodeID)
}

func (h *NodeHub) unregister(c *nodeConn) {
	h.mu.Lock()
	isCurrent := h.conns[c.nodeID] == c
	if isCurrent {
		delete(h.conns, c.nodeID)
	}
	pending := h.pending[c.nodeID]
	if isCurrent {
		delete(h.pending, c.nodeID)
	}
	h.mu.Unlock()

	if isCurrent {
		for _, ch := range pending {
			select {
			case ch <- scanReply{ok: false, err: "节点连接已断开"}:
			default:
			}
		}
	}
	c.close()

	// 只有当前连接仍是它时才标离线，避免重连被旧连接误标。
	if isCurrent {
		_ = h.nodes.UpdateNode(c.nodeID, map[string]interface{}{
			"status": models.NodeStatusOffline,
		})
	}
	log.Printf("[NodeHub] 节点 %s 已断开", c.nodeID)
}

func (c *nodeConn) readPump(h *NodeHub) {
	defer c.close()
	_ = c.ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	c.ws.SetPongHandler(func(string) error {
		return c.ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	})
	c.ws.SetReadLimit(1 << 20)

	for {
		_, data, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		var msg wsNodeMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		c.touch()
		switch msg.Type {
		case "hello":
			existing, _ := h.nodes.GetNodeByID(c.nodeID)
			updates := map[string]interface{}{
				"status":         models.NodeStatusOnline,
				"last_heartbeat": time.Now(),
				"current_tasks":  msg.CurrentTasks,
				"system_info":    msg.SystemInfo,
			}
			if msg.Name != "" {
				updates["name"] = msg.Name
			}
			if msg.Version != "" {
				updates["version"] = msg.Version
			}
			effectiveMax := msg.MaxTasks
			if existing != nil && existing.MaxTasks > 0 {
				// 管理端在节点管理页改过并发上限时以 DB 为准，不被 agent 本地配置覆盖。
				effectiveMax = existing.MaxTasks
			} else if msg.MaxTasks > 0 {
				updates["max_tasks"] = msg.MaxTasks
			}
			if msg.Capabilities != nil {
				updates["capabilities"] = msg.Capabilities
			}
			if msg.Tags != nil {
				updates["tags"] = msg.Tags
			}
			_ = h.nodes.UpdateNode(c.nodeID, updates)
			c.setSystemInfo(msg.SystemInfo)
			c.setCapacity(effectiveMax, msg.Capabilities)
			helloAck := wsCommand{Type: "hello_ack", NodeID: c.nodeID, Status: string(models.NodeStatusOnline), MaxTasks: effectiveMax}
			if v := h.workerBinaryVersion(); v != "" {
				helloAck.ServerVersion = v
				helloAck.BinaryURL = "/api/node/binary"
			}
			if v := h.managedToolsHash(); v != "" {
				helloAck.ToolsHash = v
				helloAck.ToolsURL = "/api/node/tools"
			}
			_ = c.sendJSON(helloAck)
			log.Printf("[NodeHub] 节点 %s hello: max_tasks=%d caps=%v", c.nodeID, msg.MaxTasks, msg.Capabilities)

		case "heartbeat":
			existing, err := h.nodes.GetNodeByID(c.nodeID)
			if err != nil || existing.TokenHash == "" || existing.RevokedAt != nil {
				// 密钥在连接期间被吊销：立刻断开，节点无法继续上报。
				log.Printf("[NodeHub] 节点 %s 密钥已失效，断开连接", c.nodeID)
				c.close()
				return
			}
			status := models.NodeStatusOnline
			if existing.Status == models.NodeStatusDisabled {
				status = models.NodeStatusDisabled
			}
			_ = h.nodes.UpdateNode(c.nodeID, map[string]interface{}{
				"status":         status,
				"current_tasks":  msg.CurrentTasks,
				"system_info":    msg.SystemInfo,
				"last_heartbeat": time.Now(),
			})
			c.setSystemInfo(msg.SystemInfo)
			effectiveMax := existing.MaxTasks
			if effectiveMax > 0 {
				c.setCapacity(effectiveMax, nil)
			} else {
				effectiveMax = c.maxTasks()
			}
			ack := wsCommand{Type: "heartbeat_ack", Status: string(status), MaxTasks: effectiveMax}
			if v := h.workerBinaryVersion(); v != "" {
				ack.ServerVersion = v
				ack.BinaryURL = "/api/node/binary"
			}
			if v := h.managedToolsHash(); v != "" {
				ack.ToolsHash = v
				ack.ToolsURL = "/api/node/tools"
			}
			_ = c.sendJSON(ack)

		case "scan_done":
			// worker 上报的引擎查询量按天落账（异步，不阻塞回包）
			if len(msg.EngineUsage) > 0 && h.engineUsageSink != nil {
				usage := msg.EngineUsage
				service.GoSafe("engine-usage-sink", func() { h.engineUsageSink(usage) })
			}
			h.mu.RLock()
			ch := h.pending[c.nodeID][msg.RequestID]
			h.mu.RUnlock()
			if ch != nil {
				select {
				case ch <- scanReply{ok: msg.OK, err: msg.Error}:
				default:
				}
			}

		case "log":
			log.Printf("[node:%s] %s", c.nodeID, msg.Error)
		}
	}
}

func (c *nodeConn) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		c.close()
	}()
	for {
		select {
		case <-c.done:
			return
		case data := <-c.send:
			_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.ws.WriteMessage(websocket.TextMessage, data); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.ws.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (c *nodeConn) sendJSON(v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	select {
	case c.send <- data:
		return nil
	case <-c.done:
		return errors.New("节点连接已断开")
	case <-time.After(10 * time.Second):
		return errors.New("节点发送队列已满")
	}
}

func (c *nodeConn) load() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *nodeConn) maxTasks() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max
}

// touch 记录最近一次收到节点消息的时间。
func (c *nodeConn) touch() {
	c.mu.Lock()
	c.lastSeen = time.Now()
	c.mu.Unlock()
}

// fresh 判断连接在给定窗口内是否仍活跃（兜底半开连接）。
func (c *nodeConn) fresh(window time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Since(c.lastSeen) <= window
}

func (c *nodeConn) setSystemInfo(info models.NodeSystemInfo) {
	if info.CPUCores == 0 && info.MemoryTotal == 0 && len(info.OS) == 0 {
		return
	}
	c.mu.Lock()
	c.systemInfo = info
	c.mu.Unlock()
}

func (c *nodeConn) systemInfoSnapshot() models.NodeSystemInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.systemInfo
}

// dispatchScore 越小越优先：槽位占用率为主，load1/核数 为次。
func (c *nodeConn) dispatchScore() float64 {
	c.mu.Lock()
	active, max := c.active, c.max
	info := c.systemInfo
	c.mu.Unlock()
	util := 1.0
	if max > 0 {
		util = float64(active+1) / float64(max)
	}
	loadRatio := 0.0
	if info.CPUCores > 0 && info.Load1 > 0 {
		loadRatio = info.Load1 / float64(info.CPUCores)
	}
	return util + 0.25*loadRatio
}

func (c *nodeConn) available() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max > 0 && c.active < c.max
}

func (c *nodeConn) reserve() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 || c.active >= c.max {
		return false
	}
	c.active++
	return true
}

func (c *nodeConn) release() {
	c.mu.Lock()
	if c.active > 0 {
		c.active--
	}
	c.mu.Unlock()
}

func (c *nodeConn) setCapacity(max int, caps []string) {
	c.mu.Lock()
	c.max = max
	if caps != nil {
		c.capabilities = caps
	}
	c.mu.Unlock()
}

func (c *nodeConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.ws.Close()
	})
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func capabilityForTask(t models.TaskType) string {
	switch t {
	case models.TaskTypeSubdomain, models.TaskTypeTakeover:
		return "subdomain"
	case models.TaskTypePortScan, models.TaskTypeAssetDiscovery:
		return "port_scan"
	case models.TaskTypeFingerprint:
		return "fingerprint"
	case models.TaskTypeVulnScan:
		return "vuln_scan"
	case models.TaskTypeDirScan:
		return "dir_scan"
	case models.TaskTypeCrawler:
		return "crawler"
	default:
		return ""
	}
}
