package service

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/toolruntime"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/scanner/subdomain"

	"github.com/gorilla/websocket"
)

type agentCommand struct {
	Type          string         `json:"type"`
	RequestID     string         `json:"request_id,omitempty"`
	TaskID        string         `json:"task_id,omitempty"`
	Status        string         `json:"status,omitempty"`
	NodeID        string         `json:"node_id,omitempty"`
	ServerVersion string         `json:"server_version,omitempty"`
	BinaryURL     string         `json:"binary_url,omitempty"`
	ToolsHash     string         `json:"tools_hash,omitempty"`
	ToolsURL      string         `json:"tools_url,omitempty"`
	EngineUsage   map[string]int `json:"engine_usage,omitempty"`
	// Egress 是任务出口 URL（c 代理型节点：任务带 egress_id 时由 master 解析后随 scan
	// 指令下发；worker 不连库，这是唯一通道）。含 SOCKS 凭据：只进内存里的任务 ctx，
	// 绝不落盘、不进日志。
	Egress string `json:"egress,omitempty"`
	// MaxTasks 只在 hello_ack/heartbeat_ack 出现：平台节点管理页维护的并发上限。
	MaxTasks int `json:"max_tasks,omitempty"`
	// RunEpoch 是 scan 指令对应的任务执行代际，worker 的所有任务 HTTP 请求自动带上。
	RunEpoch int64 `json:"run_epoch,omitempty"`
}

type agentMessage struct {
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

// RemoteAgent 是 worker 侧的长连接客户端：主动连平台，收 scan 指令，回报心跳。
// 它只使用 node.token，不需要 PostgreSQL 连接。
type RemoteAgent struct {
	cfg      *config.NodeConfig
	client   *RemoteClient
	executor *TaskExecutor

	mu          sync.Mutex
	ws          *websocket.Conn
	cancels     map[string]context.CancelFunc // request_id → cancel
	taskCancels map[string]context.CancelFunc // task_id → cancel（平台 pause/cancel 用）
	taskDone    map[string]chan struct{}      // task_id → 当前执行的退出信号（换代会等旧执行退出）

	toolsMu       sync.Mutex // TryLock：同步工具时阻止并发同步
	lastToolsHash string
}

func NewRemoteAgent(cfg *config.NodeConfig, client *RemoteClient, executor *TaskExecutor) *RemoteAgent {
	return &RemoteAgent{
		cfg:         cfg,
		client:      client,
		executor:    executor,
		cancels:     make(map[string]context.CancelFunc),
		taskCancels: make(map[string]context.CancelFunc),
		taskDone:    make(map[string]chan struct{}),
	}
}

func (a *RemoteAgent) wsURL() string {
	base := strings.TrimRight(a.cfg.PlatformURL, "/")
	base = strings.Replace(base, "https://", "wss://", 1)
	base = strings.Replace(base, "http://", "ws://", 1)
	return base + "/api/node/ws"
}

// Run 阻塞运行，断线自动重连；密钥被吊销时直接退出，不再重试。
func (a *RemoteAgent) Run(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := a.connectAndServe(ctx)
		if errors.Is(err, ErrNodeRevoked) {
			log.Printf("[RemoteAgent] 节点密钥已吊销，停止连接平台")
			return
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("[RemoteAgent] 连接平台失败/断开: %v，%s 后重连", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (a *RemoteAgent) connectAndServe(ctx context.Context) error {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+a.cfg.Token)
	ws, resp, err := a.client.WebSocketDialer().DialContext(ctx, a.wsURL(), header)
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return ErrNodeRevoked
		}
		return err
	}
	defer ws.Close()

	a.mu.Lock()
	a.ws = ws
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.ws == ws {
			a.ws = nil
		}
		a.mu.Unlock()
		// 不在这里 cancelAll：ws 只是心跳与指令通道，任务结果走 HTTP 上报。
		// 网络一抖就取消正在跑的长任务，会让限速后的慢扫描永远跑不完；
		// 进程退出时 parent ctx 会传播取消，不需要连接层兜底。
	}()

	log.Printf("[RemoteAgent] 已连接平台 %s（node=%s）", a.cfg.PlatformURL, a.cfg.Name)
	a.send(agentMessage{
		Type:         "hello",
		Name:         a.cfg.Name,
		Version:      SelfVersion(),
		MaxTasks:     a.cfg.MaxTasks,
		CurrentTasks: a.executor.Running(),
		Capabilities: a.cfg.Capabilities,
		Tags:         a.cfg.Tags,
		SystemInfo:   collectNodeSystemInfo(),
	})

	done := make(chan struct{})
	go a.heartbeatLoop(ctx, ws, done)
	defer close(done)

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		var msg agentCommand
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "scan":
			if msg.NodeID != "" {
				a.executor.SetIdentity(msg.NodeID, a.cfg.Name)
			}
			// 同一任务再次派发（暂停后恢复/重试/重派）时，先取消并等待旧执行退出，
			// 再绑定新代际。否则旧 goroutine 会继续用共享 client 上的新代际头写入，
			// 绕过代际栅栏。
			a.cancelTaskAndWait(msg.TaskID)
			// 必须在启动任务前绑定代际：GetTask/Claim/Touch/Result/Assets 等
			// 所有该任务的 HTTP 请求都会带 X-ZRE-Task-Epoch。
			a.client.SetTaskEpoch(msg.TaskID, msg.RunEpoch)
			a.startScan(ctx, ws, msg)
		case "cancel":
			if msg.TaskID != "" {
				a.mu.Lock()
				cancel := a.taskCancels[msg.TaskID]
				a.mu.Unlock()
				if cancel != nil {
					cancel()
					log.Printf("[RemoteAgent] 收到平台取消指令 task=%s，已取消本地扫描 context", msg.TaskID)
				}
			}
		case "hello_ack":
			if msg.NodeID != "" {
				a.executor.SetIdentity(msg.NodeID, a.cfg.Name)
				log.Printf("[RemoteAgent] 平台节点 ID=%s", msg.NodeID)
			}
			if msg.MaxTasks > 0 {
				a.executor.SetMaxTasks(msg.MaxTasks)
			}
			a.maybeSyncTools(msg.ToolsHash)
		case "heartbeat_ack":
			// 节点管理页改的并发上限随心跳回显，agent 侧执行器在线生效。
			if msg.MaxTasks > 0 {
				a.executor.SetMaxTasks(msg.MaxTasks)
			}
			if msg.Status == string(models.NodeStatusDisabled) {
				a.executor.SetPaused(true)
			} else {
				a.executor.SetPaused(false)
			}
			// 平台下发的版本号就是 worker 二进制的 sha256 前 12 位；
			// 与本地不一致就拉新版替换后 exec 重启，配置原文仍在内存里。
			if msg.ServerVersion != "" && msg.ServerVersion != SelfVersion() {
				go func(version, url string) {
					if err := TrySelfUpdate(a.cfg.PlatformURL, a.cfg.Token, url, version, a.cfg.PlatformCA); err != nil {
						log.Printf("[RemoteAgent] 自更新失败: %v", err)
					}
				}(msg.ServerVersion, msg.BinaryURL)
			}
			a.maybeSyncTools(msg.ToolsHash)
		}
	}
}

// maybeSyncTools 平台工具清单哈希变化时拉清单，缺的/过期的工具按 sha256
// 比对后下载替换。下载失败不重试等待下次心跳；本地已有旧版时继续用旧版
// （「更新永不阻断扫描」），本地完全没有的工具任务会走原生兜底或明确报缺。
func (a *RemoteAgent) maybeSyncTools(hash string) {
	if hash == "" {
		return
	}
	a.mu.Lock()
	unchanged := hash == a.lastToolsHash
	a.mu.Unlock()
	if unchanged {
		return
	}
	if !a.toolsMu.TryLock() {
		return
	}
	go func() {
		defer a.toolsMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		manifest, err := a.client.FetchToolsManifest(ctx)
		if err != nil {
			log.Printf("[RemoteAgent] 拉取工具清单失败: %v", err)
			return
		}
		mgr := toolruntime.Default()
		for _, e := range manifest.Tools {
			if e.GOOS != runtime.GOOS || e.GOARCH != runtime.GOARCH {
				continue
			}
			if mgr.LocalSHA256(e.Name) == e.SHA256 {
				continue
			}
			data, sha, err := a.client.DownloadTool(ctx, e.Name)
			if err != nil {
				log.Printf("[RemoteAgent] 下载工具 %s 失败（继续用本地版本）: %v", e.Name, err)
				continue
			}
			if sha == "" {
				sha = e.SHA256
			}
			if err := mgr.InstallFromBytes(e.Name, sha, data); err != nil {
				log.Printf("[RemoteAgent] 安装工具 %s 失败: %v", e.Name, err)
				continue
			}
			log.Printf("[RemoteAgent] 工具 %s 已同步到 %s", e.Name, e.Version)
		}
		a.mu.Lock()
		a.lastToolsHash = hash
		a.mu.Unlock()
	}()
}

func (a *RemoteAgent) heartbeatLoop(ctx context.Context, ws *websocket.Conn, done <-chan struct{}) {
	interval := time.Duration(a.cfg.HeartbeatInterval) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			a.send(agentMessage{
				Type:         "heartbeat",
				CurrentTasks: a.executor.Running(),
				SystemInfo:   collectNodeSystemInfo(),
			})
		}
	}
}

func (a *RemoteAgent) startScan(parent context.Context, ws *websocket.Conn, msg agentCommand) {
	if msg.TaskID == "" {
		return
	}
	taskCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.mu.Lock()
	a.cancels[msg.RequestID] = cancel
	if msg.TaskID != "" {
		a.taskCancels[msg.TaskID] = cancel
		a.taskDone[msg.TaskID] = done
	}
	a.mu.Unlock()

	// 派发指令带来的任务出口只留在内存里，任务结束（下面的 defer）即清。
	a.executor.SetTaskEgress(msg.TaskID, msg.Egress)

	go func() {
		defer func() {
			cancel()
			close(done)
			a.executor.ClearTaskEgress(msg.TaskID)
			// 仅当当前绑定仍是本次代际时才清除，避免旧 scan_done 把新派单的代际清掉。
			a.client.ClearTaskEpoch(msg.TaskID, msg.RunEpoch)
			a.mu.Lock()
			delete(a.cancels, msg.RequestID)
			// 只清理仍属于本次执行的映射：旧 goroutine 退出不能删掉新派单的
			// cancel/done，否则后续重派无法等待或取消。
			if msg.TaskID != "" && a.taskDone[msg.TaskID] == done {
				delete(a.taskCancels, msg.TaskID)
				delete(a.taskDone, msg.TaskID)
			}
			a.mu.Unlock()
		}()

		err := a.executor.RunScanJob(taskCtx, msg.TaskID, 0)
		reply := agentMessage{Type: "scan_done", RequestID: msg.RequestID, OK: err == nil}
		if err != nil {
			reply.Error = err.Error()
		}
		// 本任务实际消耗的引擎查询随完成上报，master 按天落账。
		// master 本地执行路径在 runLocalScan 里直接落账，不会走到这里。
		reply.EngineUsage = subdomain.TakeEngineUsage()
		a.sendTo(ws, reply)
	}()
}

// cancelTaskAndWait 取消同一任务的旧执行并等待其退出（最多 10 秒）。
// 新代际必须等旧执行不再发请求后才能绑定到共享 client。
func (a *RemoteAgent) cancelTaskAndWait(taskID string) {
	if taskID == "" {
		return
	}
	a.mu.Lock()
	cancel := a.taskCancels[taskID]
	done := a.taskDone[taskID]
	a.mu.Unlock()
	if cancel == nil || done == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		log.Printf("[RemoteAgent] 任务 %s 的旧执行 10s 内未退出，仍继续绑定新代际", taskID)
	}
}

func (a *RemoteAgent) cancelAll() {
	a.mu.Lock()
	for id, cancel := range a.cancels {
		cancel()
		delete(a.cancels, id)
	}
	for id, cancel := range a.taskCancels {
		cancel()
		delete(a.taskCancels, id)
	}
	a.mu.Unlock()
}

func (a *RemoteAgent) send(msg agentMessage) {
	a.mu.Lock()
	ws := a.ws
	a.mu.Unlock()
	if ws != nil {
		a.sendTo(ws, msg)
	}
}

func (a *RemoteAgent) sendTo(ws *websocket.Conn, msg agentMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws != ws {
		return
	}
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = ws.WriteMessage(websocket.TextMessage, data)
}
