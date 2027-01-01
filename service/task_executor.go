package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/scope"
	"github.com/c1ayooo/4zreark/scanner/subdomain"
	"github.com/c1ayooo/4zreark/service/notify"
	"github.com/c1ayooo/4zreark/service/pipeline"

	"github.com/riverqueue/river"
)

// ErrNoNodeAvailable 表示当前没有已连接且有容量的 worker；调用方应 snooze 而不是判失败。
var ErrNoNodeAvailable = errors.New("没有可用的扫描节点")

// NodeDispatcher 由平台侧的 WS 节点网关实现，把任务推给远程 worker。
type NodeDispatcher interface {
	Dispatch(ctx context.Context, taskID string) error
}

// taskStore 是执行器需要的任务读写能力：本地是 *TaskService，远程 worker 用 HTTP 实现。
type taskStore interface {
	GetTaskByID(taskID string) (*models.Task, error)
	UpdateTask(taskID string, updates map[string]interface{}) error
	TouchTask(taskID string) error
	// AddLogCategory 动作日志：本地 taskRepo 直写，worker 远程代理经网关落库。
	AddLogCategory(ctx context.Context, taskID, category, level, message, detail string) error
	// ClaimExecution 执行认领（跨执行器分配凭证）：false = 已被认领，本执行放弃。
	ClaimExecution(ctx context.Context, taskID, executorID, claimNodeID string) (bool, error)
	// BumpRunEpoch 推进任务代际（仅控制面可调用）。远程 worker 执行时由派单指令带回。
	BumpRunEpoch(taskID string) (int64, error)
	// AddLogsBatch 批量写运行明细日志。
	AddLogsBatch(ctx context.Context, taskID string, rows []repo.TaskLogInsert) error
	// ReleaseExecution 释放认领（完成/失败时）。
	ReleaseExecution(ctx context.Context, taskID string) error
}

// resultStore 是执行器需要的结果落库能力：本地是 *ResultService，远程 worker 走 HTTP。
type resultStore interface {
	CreateResult(result *models.ScanResult) error
	CreateResultWithDedup(result *models.ScanResult) error
	BatchCreateResultPtrsWithDedup(results []*models.ScanResult) (int, int, error)
	UpdateSubdomainCDN(taskID, domain, cdnProvider string) error
	UpdateSubdomainCDNBatch(taskID string, entries map[string]string) error
}

// resultFlusher 由远程结果实现：批量上传，任务结束前必须 Flush。
type resultFlusher interface {
	Flush(ctx context.Context, taskID string) error
}

// assetStore 把扫描结果里的资产/路由写回平台：本地直接走 AssetService，远程走 HTTP。
type assetStore interface {
	Ingest(ctx context.Context, task *models.Task, records []repo.RawRecord) error
	SaveRoutes(ctx context.Context, task *models.Task, routes []CrawledEndpoint) error
	// ReportLearning 上报字典学习观测（子域标签×根域/归一路径）；本地直接计频，
	// 远程 POST 给平台，让 worker 节点的观测也能进学习闭环。
	ReportLearning(ctx context.Context, task *models.Task, subs []DictSubObs, paths []string) error
}

type localAssetStore struct{}

func (localAssetStore) Ingest(ctx context.Context, task *models.Task, records []repo.RawRecord) error {
	if task.ProjectID <= 0 || len(records) == 0 {
		if task.ProjectID <= 0 && len(records) > 0 {
			log.Printf("[TaskExecutor] 跳过资产并入: task=%v 缺少 project_id（%d 条记录未落库）", task.ID, len(records))
		}
		return nil
	}
	assetSvc := NewAssetService()
	// 收尾刷盘时任务 ctx 可能已经被取消；资产写入改用独立超时 ctx，与
	// SaveCrawledRoutes 的后台 ctx 对齐，避免「路由进库了、资产整批失败」。
	writeCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const importChunk = 5000
	var totalRecords, newSites, newEndpoints, fpSites, fpRules, fpMissed, fpWriteErrs int
	for start := 0; start < len(records); start += importChunk {
		end := start + importChunk
		if end > len(records) {
			end = len(records)
		}
		batch := records[start:end]
		res, err := assetSvc.Ingest(writeCtx, task.ProjectID, "scan", batch)
		if err != nil {
			// 分块逐块提交：本块失败时前面的块已经落库，最终状态是「一半成功」。
			// 任务仍按失败处理（语义不变），但错误要带出失败前已提交多少，
			// 否则排查时对不上账：库里为什么只有一半数据、丢了多少。
			chunk := start/importChunk + 1
			return fmt.Errorf("导入第 %d 块失败（前 %d 块已提交，含 %d 条记录）: %w",
				chunk, chunk-1, totalRecords, err)
		}
		totalRecords += res.Records
		newSites += res.NewSites
		newEndpoints += res.NewEndpoints
		fpRules += res.FingerprintHits
		fpMissed += res.UnmatchedRules
		fpWriteErrs += res.FingerprintWriteErrors
		for i := range batch {
			if len(batch[i].Fingerprints) > 0 || len(batch[i].Tech) > 0 {
				fpSites++
			}
		}
	}
	// 命中数进任务摘要：技术栈写着 Nginx、命中表却一行没有，这类"看着成功其实
	// 没落库"的问题只有把数字打进任务日志才可能被发现。
	// 指纹写入失败是降级后的次数：资产保住了、指纹丢了，同样要可核对。
	log.Printf("[TaskExecutor] 扫描结果并入资产: 记录 %d，新站点 %d，新入口 %d，指纹命中 %d 行（覆盖 %d 条记录，未收录规则名 %d 个，指纹写入失败 %d；project=%d）",
		totalRecords, newSites, newEndpoints, fpRules, fpSites, fpMissed, fpWriteErrs, task.ProjectID)
	return nil
}

func (localAssetStore) SaveRoutes(ctx context.Context, task *models.Task, routes []CrawledEndpoint) error {
	if len(routes) == 0 {
		return nil
	}
	sites, saved, err := NewAssetService().SaveCrawledRoutes("pipeline", routes, task.ProjectID)
	if err != nil {
		return err
	}
	if saved > 0 {
		log.Printf("[TaskExecutor] 路由入库: 站点 %d 个，路由 %d 条", sites, saved)
	}
	return nil
}

func (localAssetStore) ReportLearning(ctx context.Context, task *models.Task, subs []DictSubObs, paths []string) error {
	RecordDictObservationsWithRoots(ctx, task.ProjectID, subs, paths)
	return nil
}

type remoteAssetStore struct{ client *RemoteClient }

func (s remoteAssetStore) Ingest(ctx context.Context, task *models.Task, records []repo.RawRecord) error {
	if len(records) == 0 {
		return nil
	}
	return s.client.PostAssets(ctx, task.ID.Hex(), records, nil)
}

func (s remoteAssetStore) SaveRoutes(ctx context.Context, task *models.Task, routes []CrawledEndpoint) error {
	if len(routes) == 0 {
		return nil
	}
	return s.client.PostAssets(ctx, task.ID.Hex(), nil, routes)
}

func (s remoteAssetStore) ReportLearning(ctx context.Context, task *models.Task, subs []DictSubObs, paths []string) error {
	if len(subs) == 0 && len(paths) == 0 {
		return nil
	}
	return s.client.PostDictLearning(ctx, task.ID.Hex(), subs, paths)
}

// runningTask 正在运行的任务信息
type runningTask struct {
	cancelFunc context.CancelFunc
	pipeline   *pipeline.StreamingPipeline
	// done 由执行 goroutine 退出时（unregisterRunningTask）关闭：
	// watchdog 恢复前等它，避免旧执行还活着就重入队、新旧两套流水线并存。
	done chan struct{}
	// watchdog 活动检测：模块 processed/output/overall 任一变化都算活动。
	lastSignature string
	lastActivity  time.Time
	stallWarned   bool
	recovering    bool
}

// MaxNodeWorkers 是节点并发上限的硬上限，防止误配把单机拖垮。
const MaxNodeWorkers = 64

// TaskExecutor 负责任务状态推进、流水线执行与本地取消。
// 扫描作业的领取/租约/重试由 River 负责；本结构不再自己轮询 task_jobs。
type TaskExecutor struct {
	taskService   taskStore
	resultService resultStore
	assets        assetStore
	jobs          repo.JobRepo
	// dispatcher 非空时，本执行器是控制面：River Work 先把任务推给远程 worker。
	dispatcher NodeDispatcher
	// localFallback=true 时（控制面且 node.local_scan 开启），没有可用远程节点就退回本机执行。
	localFallback bool
	remote        bool
	// workers 是当前并发容量上限（River scan 队列 MaxWorkers 的镜像）。启动时
	// 固定；QueueCapacityManager 热调 scan 队列后同步抬高。跨 goroutine 访问
	// （节点心跳 vs HTTP handler），走 atomic。
	workers atomic.Int64
	// capacityRaiser 由 QueueCapacityManager 注入：SetMaxTasks 收到超过当前容量
	// 的值时经它热调 River scan 队列，返回 River 接受的容量（0=不可用，夹回旧值）。
	capacityRaiser func(n int) int
	stopCh         chan struct{}
	wg             sync.WaitGroup
	// nodeID/nodeName 标识扫描作业属于哪个节点，写入 tasks.node_id。
	nodeID   string
	nodeName string
	// running 是本进程正在执行的任务数，心跳上报给节点管理页。
	running int64
	// maxTasks 是当前允许的并发上限，可由节点页在线调低。
	maxTasks atomic.Int64
	// paused=true 时不再执行新作业（管理员在节点页停用）。
	paused atomic.Bool
	// noNodeFailures 记录各任务连续「无可用节点派单」的轮数（master 派单模式），
	// 用于首轮可见化与放慢重试；派单成功/本地兜底即清除。
	noNodeFailures sync.Map
	// taskEgress 是派发指令下发的任务出口（task_id → 出口 URL，含凭据，只在内存里；
	// 见 task_egress.go），任务结束即清。
	taskEgress sync.Map
	// 正在运行的任务，用于取消
	runningTasks map[string]*runningTask
	runningMutex sync.RWMutex
	// processStart 是本进程启动时间；用于识别服务重启后遗留的 running 任务。
	processStart time.Time
}

// NewTaskExecutor 创建任务执行器。workers=0 表示只跑状态监控/租约回收（role=master）。
func NewTaskExecutor(workers int) *TaskExecutor {
	if workers < 0 {
		workers = 0
	}
	if workers > MaxNodeWorkers {
		workers = MaxNodeWorkers
	}
	e := &TaskExecutor{
		taskService:   NewTaskService(),
		resultService: NewResultService(),
		assets:        localAssetStore{},
		stopCh:        make(chan struct{}),
		runningTasks:  make(map[string]*runningTask),
		processStart:  time.Now(),
	}
	e.workers.Store(int64(workers))
	e.maxTasks.Store(int64(workers))
	return e
}

// SetIdentity 设置节点身份。worker_id 会带上节点名，队列页能直接看出作业被谁领走。
func (e *TaskExecutor) SetIdentity(nodeID, nodeName string) {
	e.nodeID = nodeID
	e.nodeName = nodeName
}

// SetDispatcher 让执行器改为「只调度、不本地执行」：River Work 把任务推给远程 worker。
func (e *TaskExecutor) SetDispatcher(d NodeDispatcher) {
	e.dispatcher = d
}

// SetLocalFallback 在控制面且 node.local_scan 开启时启用：没有可用远程节点时退回本机扫描。
func (e *TaskExecutor) SetLocalFallback(enabled bool) {
	e.localFallback = enabled
}

// NewRemoteTaskExecutor 创建远程 worker 的执行器：任务/结果都走平台 HTTP，
// 不使用 repo / River / 本地任务表。
func NewRemoteTaskExecutor(workers int, remote *RemoteClient) *TaskExecutor {
	if workers <= 0 {
		workers = 5
	}
	if workers > MaxNodeWorkers {
		workers = MaxNodeWorkers
	}
	e := &TaskExecutor{
		taskService:   &remoteTaskStore{client: remote},
		resultService: newRemoteResultStore(remote),
		assets:        remoteAssetStore{client: remote},
		remote:        true,
		stopCh:        make(chan struct{}),
		runningTasks:  make(map[string]*runningTask),
		processStart:  time.Now(),
	}
	e.workers.Store(int64(workers))
	e.maxTasks.Store(int64(workers))
	return e
}

// Running 返回本进程当前正在执行的任务数。
func (e *TaskExecutor) Running() int {
	return int(atomic.LoadInt64(&e.running))
}

// SetPaused 控制是否接受新作业；已在执行的任务不受影响。
func (e *TaskExecutor) SetPaused(paused bool) {
	e.paused.Store(paused)
}

// SetMaxTasks 在线调整并发上限并返回实际接受的值。调低即时生效（正在执行的
// 任务继续完成，新作业由 River Work 返回 snooze 让出）；调大时 River scan 队列
// 的 MaxWorkers 是并发硬闸，须经 QueueCapacityManager 热调（有在跑作业时新容量
// 在空窗/作业收尾后生效，这里返回的是已被 River 接受的目标值）。管理器不可用
// （未装配 / worker 远程模式）时超过容量的值被夹回 workers——即旧行为
// 「节点页调大被夹回」。
func (e *TaskExecutor) SetMaxTasks(n int) int {
	if n < 0 {
		n = 0
	}
	if n > MaxNodeWorkers {
		n = MaxNodeWorkers
	}
	if cur := int(e.workers.Load()); n > cur {
		if raised := e.raiseCapacity(n); raised > cur {
			e.workers.Store(int64(raised))
		}
		if n > int(e.workers.Load()) {
			n = int(e.workers.Load())
		}
	}
	e.maxTasks.Store(int64(n))
	return n
}

// SetCapacityRaiser 注入 River scan 队列热调回调（main 装配管理器时调用）。
func (e *TaskExecutor) SetCapacityRaiser(f func(n int) int) {
	e.capacityRaiser = f
}

func (e *TaskExecutor) raiseCapacity(n int) int {
	if e.capacityRaiser == nil {
		return 0
	}
	return e.capacityRaiser(n)
}

// RaiseCapacityCeiling 抬高执行器容量上限（scan 队列热调生效后同步）。上限未被
// 管理员手动调低（maxTasks==workers）时跟随抬高实际允许并发；被手动调低过的
// 保持不动，节点页把 max_tasks 调大即可吃到新容量。
func (e *TaskExecutor) RaiseCapacityCeiling(n int) {
	for {
		cur := e.workers.Load()
		if int(cur) >= n {
			return
		}
		if e.workers.CompareAndSwap(cur, int64(n)) {
			if e.maxTasks.Load() == cur {
				e.maxTasks.Store(int64(n))
			}
			return
		}
	}
}

// acquireSlot 占一个并发槽。CAS 保证多 worker 同时执行时不会超过上限。
func (e *TaskExecutor) acquireSlot() bool {
	for {
		max := e.maxTasks.Load()
		if max <= 0 {
			return false
		}
		cur := atomic.LoadInt64(&e.running)
		if cur >= max {
			return false
		}
		if atomic.CompareAndSwapInt64(&e.running, cur, cur+1) {
			return true
		}
	}
}

func (e *TaskExecutor) releaseSlot() {
	atomic.AddInt64(&e.running, -1)
}

// flushResults 把远程 worker 缓存的结果上传完再结束任务。
func (e *TaskExecutor) flushResults(ctx context.Context, taskID string) error {
	if f, ok := e.resultService.(resultFlusher); ok {
		return f.Flush(ctx, taskID)
	}
	return nil
}

// Start 启动任务状态监控与租约回收。
// 远程 worker 不接 PostgreSQL，只保留状态监控（状态来自平台 HTTP）。
func (e *TaskExecutor) Start() {
	DefaultAutoThrottle().Start()
	if e.remote {
		e.wg.Add(1)
		go e.taskStatusMonitor()
		log.Printf("[TaskExecutor] 远程 worker 执行器已启动（max_tasks=%d）", e.workers.Load())
		return
	}
	if e.jobs == nil {
		if r := repo.Default(); r != nil {
			e.jobs = r.Jobs()
		}
	}
	if e.jobs == nil {
		log.Println("[TaskExecutor] 数据层未初始化，执行器不会启动")
		return
	}

	// 启动任务状态监控
	e.wg.Add(1)
	go e.taskStatusMonitor()

	// 租约回收只处理通用队列（task_jobs kind='job'）与去重表清理；
	// 扫描作业的租约/重试已交给 River。
	e.wg.Add(1)
	go e.reaper()

	// 任务级 watchdog：进度/模块产生量连续无变化时，先告警再取消。
	e.wg.Add(1)
	go e.watchdog()

	log.Printf("[TaskExecutor] 维护循环已启动（node=%q, river max_workers=%d）", e.nodeName, e.workers.Load())
}

// Stop 停止执行器。
// 先取消正在跑的任务：否则 worker 会一直等扫描上下文（最长 30 分钟），
// 进程收到 SIGTERM 后卡在优雅退出里。
func (e *TaskExecutor) Stop() {
	e.runningMutex.Lock()
	for _, rt := range e.runningTasks {
		if rt.cancelFunc != nil {
			rt.cancelFunc()
		}
	}
	e.runningMutex.Unlock()

	close(e.stopCh)
	e.wg.Wait()
	DefaultAutoThrottle().Stop()
	log.Println("[TaskExecutor] Stopped")
}

// registerRunningTask 注册正在运行的任务；taskID 已注册时返回 false——
// master 的 River 重试与 worker 推送可能并发下发同一任务，重复执行会双倍
// 消耗扫描配额并互相覆盖状态，后来者直接拒绝。
func (e *TaskExecutor) registerRunningTask(taskID string, cancelFunc context.CancelFunc, pipe *pipeline.StreamingPipeline) bool {
	e.runningMutex.Lock()
	defer e.runningMutex.Unlock()
	if _, exists := e.runningTasks[taskID]; exists {
		return false
	}
	e.runningTasks[taskID] = &runningTask{
		cancelFunc:   cancelFunc,
		pipeline:     pipe,
		done:         make(chan struct{}),
		lastActivity: time.Now(),
	}
	return true
}

// unregisterRunningTask 取消注册运行中的任务；同时关闭 done 通知等待方
// （执行 goroutine 的 defer 在这里收口，done 关闭即旧执行已退出）。
func (e *TaskExecutor) unregisterRunningTask(taskID string) {
	e.runningMutex.Lock()
	rt, exists := e.runningTasks[taskID]
	if exists {
		delete(e.runningTasks, taskID)
	}
	e.runningMutex.Unlock()
	if exists && rt != nil && rt.done != nil {
		close(rt.done)
	}
}

// cancelRunningTask 取消正在运行的任务
func (e *TaskExecutor) cancelRunningTask(taskID string) bool {
	e.runningMutex.RLock()
	rt, exists := e.runningTasks[taskID]
	e.runningMutex.RUnlock()

	if exists && rt != nil {
		log.Printf("[TaskExecutor] Cancelling running task: %s", taskID)
		if rt.pipeline != nil {
			rt.pipeline.Stop()
		}
		if rt.cancelFunc != nil {
			rt.cancelFunc()
		}
		return true
	}
	return false
}

// taskStatusMonitor 监控任务状态，取消被删除或取消的任务
func (e *TaskExecutor) taskStatusMonitor() {
	defer e.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.checkRunningTasks()
		}
	}
}

// watchdog 每 30 秒检查一次运行中任务的模块活动。
// 任务心跳只能证明执行器还活着，不能证明流水线还在推进；这里用
// overall + 各模块 processed/output 的稳定签名判断是否真的卡住。
func (e *TaskExecutor) watchdog() {
	defer e.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.checkTaskActivity()
		}
	}
}

func (e *TaskExecutor) checkTaskActivity() {
	e.runningMutex.RLock()
	items := make([]struct {
		id string
		rt *runningTask
	}, 0, len(e.runningTasks))
	for id, rt := range e.runningTasks {
		items = append(items, struct {
			id string
			rt *runningTask
		}{id, rt})
	}
	e.runningMutex.RUnlock()

	now := time.Now()
	for _, item := range items {
		if item.rt == nil || item.rt.pipeline == nil {
			continue
		}
		tracker := item.rt.pipeline.GetProgressTracker()
		if tracker == nil {
			continue
		}
		sig := progressActivitySignature(tracker.GetReport())

		e.runningMutex.Lock()
		if item.rt.lastSignature != sig {
			item.rt.lastSignature = sig
			item.rt.lastActivity = now
			item.rt.stallWarned = false
		}
		idle := now.Sub(item.rt.lastActivity)
		warned := item.rt.stallWarned
		shouldRecover := false
		if idle > 10*time.Minute && !warned {
			item.rt.stallWarned = true
		}
		if idle > 20*time.Minute && !item.rt.recovering {
			item.rt.recovering = true
			shouldRecover = true
		}
		e.runningMutex.Unlock()

		if idle > 10*time.Minute && !warned {
			log.Printf("[TaskExecutor] 任务 %s 已 %s 无模块进展，标记疑似僵死", item.id, idle.Round(time.Second))
		}
		if shouldRecover {
			log.Printf("[TaskExecutor] 任务 %s 连续 %s 无进展，取消当前执行并尝试恢复", item.id, idle.Round(time.Second))
			e.cancelRunningTask(item.id)
			// 等旧执行真正退出再重入队（done 由 unregister 关闭）：旧 goroutine
			// 可能卡在不响应 ctx 的 channel send 上，不等就重入队会出现新旧
			// 两套流水线并存、互写结果。最多等 8 秒，超时照样恢复并留日志。
			if item.rt != nil && item.rt.done != nil {
				select {
				case <-item.rt.done:
				case <-time.After(8 * time.Second):
					log.Printf("[TaskExecutor] 任务 %s 的旧执行 8s 内未退出，强制恢复（可能有残留写入）", item.id)
				}
			}
			if ts, ok := e.taskService.(*TaskService); ok {
				revives, err := ts.RequeueStalledTask(context.Background(), item.id,
					fmt.Sprintf("连续 %s 无模块进展，自动重启恢复", idle.Round(time.Second)))
				if err != nil {
					log.Printf("[TaskExecutor] watchdog 恢复任务 %s 失败: %v", item.id, err)
				} else {
					// 旧 goroutine 可能卡在不响应 ctx 的 channel send；先移除注册，
					// 否则新 River 作业会因“任务已注册”被拒绝，恢复不了。
					e.unregisterRunningTask(item.id)
					log.Printf("[TaskExecutor] watchdog 已恢复任务 %s（第 %d 次）", item.id, revives)
				}
			}
		}
	}
}

// progressActivitySignature 只取能代表“有新产出”的字段，不包含 elapsed，
// 否则时间流逝会让签名一直变化，掩盖真正的卡死。
func progressActivitySignature(report *pipeline.ProgressReport) string {
	if report == nil {
		return ""
	}
	b, err := json.Marshal(report.ModuleProgresses)
	if err != nil {
		return fmt.Sprintf("%d|%d|%s", report.OverallProgress, report.TotalResults, report.CurrentModule)
	}
	return fmt.Sprintf("%d|%d|%s|%s", report.OverallProgress, report.TotalResults, report.CurrentModule, string(b))
}

// checkRunningTasks 检查正在运行的任务状态
func (e *TaskExecutor) checkRunningTasks() {
	e.runningMutex.RLock()
	taskIDs := make([]string, 0, len(e.runningTasks))
	for taskID := range e.runningTasks {
		taskIDs = append(taskIDs, taskID)
	}
	e.runningMutex.RUnlock()

	for _, taskID := range taskIDs {
		task, err := e.taskService.GetTaskByID(taskID)
		switch {
		case err == nil && task != nil:
			if task.Status == models.TaskStatusCancelled || task.Status == models.TaskStatusPaused {
				log.Printf("[TaskExecutor] Task %s status changed to %s, cancelling", taskID, task.Status)
				e.cancelRunningTask(taskID)
			}
		case errors.Is(err, repo.ErrNotFound) || (err == nil && task == nil):
			// 任务确实已被删除，取消执行
			log.Printf("[TaskExecutor] Task %s deleted, cancelling", taskID)
			e.cancelRunningTask(taskID)
		default:
			// 查询失败 ≠ 任务已删除：DB/HTTP 瞬时抖动时跳过本轮检查，
			// 误取消会让 River 整个扫描从头重跑。
			log.Printf("[TaskExecutor] checkRunningTasks: query task %s failed, skip this round: %v", taskID, err)
		}
	}
}

// noNodeSlowRetryAfter / noNodeSlowRetry 是「无可用节点」的可见化阈值：前几轮每
// 3 秒快速重试（抓住刚接入的节点）；连续 noNodeSlowRetryAfter 轮仍在等节点，就在
// 任务运行日志与 last_error 里留一条可见的「等待节点」记录，并放慢到
// noNodeSlowRetry 重试一次——此前是无上限的静默 snooze，任务在界面上永远
// 「等待中」且零日志（2026-12-28 美团实测）。接入节点后下一轮派单成功即恢复。
const (
	noNodeSlowRetryAfter = 10
	noNodeSlowRetry      = 30 * time.Second
)

// 「暂无可用扫描节点」只在两种走不通的情况下可见（文案与 docs/backend/guide/nodes.md 同笔）：
//  1. 本机节点被管理员停用且没有可用远程节点（本地回退开启、执行器被置暂停）；
//  2. 本机扫描被配置显式关闭（node.local_scan=false），只能等远程节点。
//
// 派单失败但本机兜底可用时直接回退本地执行——不提示、不计数（本机自动节点后这是常态路径）。
const (
	waitNodeLocalDisabled = "暂无可用扫描节点：本机节点已停用且没有可用的远程节点，任务将持续等待；" +
		"在节点管理页启用本机节点，或接入可用远程节点后自动执行"
	waitNodeRemoteOnly = "暂无可用扫描节点：本机扫描已关闭（node.local_scan=false），任务将持续等待派发，" +
		"接入可用远程节点后自动执行"
)

// shouldFallbackLocal 判定派单失败时本机兜底是否真的可用：
// localFallback 开启且本机节点未被停用（节点页停用本机节点会把执行器置 paused）。
func (e *TaskExecutor) shouldFallbackLocal() bool {
	return e.localFallback && !e.paused.Load()
}

// noNodeWaitMessage 返回派单失败时的用户可见提示文案。走到这里说明本机兜底不可用，
// 文案区分「本机被停用」与「本机扫描被配置关闭」两种原因。
func (e *TaskExecutor) noNodeWaitMessage() string {
	if e.localFallback {
		return waitNodeLocalDisabled
	}
	return waitNodeRemoteOnly
}

// noteNoNodeFailure 记录某任务连续派单失败的轮数（成功派单或本机兜底执行即清除）。
func (e *TaskExecutor) noteNoNodeFailure(taskID string) int64 {
	if v, ok := e.noNodeFailures.Load(taskID); ok {
		n := v.(int64) + 1
		e.noNodeFailures.Store(taskID, n)
		return n
	}
	e.noNodeFailures.Store(taskID, int64(1))
	return 1
}

// warnWaitingForNode 把「等待节点」写成用户可见的状态：任务运行日志一条 +
// last_error 字段（任务详情可见）+ 服务端日志一条。只在首轮调用，不刷屏。
func (e *TaskExecutor) warnWaitingForNode(taskID, msg string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.taskService.AddLogCategory(ctx, taskID, "system", "warn", msg, ""); err != nil {
		log.Printf("[TaskExecutor] 任务 %s 等待节点日志写入失败: %v", taskID, err)
	}
	if err := e.taskService.UpdateTask(taskID, map[string]interface{}{"last_error": msg}); err != nil {
		log.Printf("[TaskExecutor] 任务 %s 等待节点状态写入失败: %v", taskID, err)
	}
	log.Printf("[TaskExecutor] 任务 %s 无可用节点派发，已转入等待节点状态（每 %s 重试）", taskID, noNodeSlowRetry)
}

// RunScanJob 是 River 扫描作业的入口。
// 作业的领取、租约、重试由 River 管理；这里只负责把任务状态推进到 running，
// 执行流水线，并根据落库后的任务状态决定 River 作业是完成、取消还是稍后重试。
func (e *TaskExecutor) RunScanJob(ctx context.Context, taskID string, riverJobID int64) error {
	if ctx.Err() != nil {
		// 节点正在退出：把作业立即放回队列，交给其他节点。
		return river.JobSnooze(0)
	}
	if e.dispatcher != nil {
		err := e.runDispatch(ctx, taskID, riverJobID)
		if errors.Is(err, ErrNoNodeAvailable) {
			if e.shouldFallbackLocal() {
				// 本机兜底可用：直接本地执行，不算「无节点」。
				e.noNodeFailures.Delete(taskID)
				return e.runLocalScan(ctx, taskID, riverJobID)
			}
			// 本机兜底不可用（被停用或配置关闭）且没有可用远程节点：
			// 首轮写可见提示，之后放慢重试，接入节点或启用本机后自动恢复。
			n := e.noteNoNodeFailure(taskID)
			if n == 1 {
				e.warnWaitingForNode(taskID, e.noNodeWaitMessage())
			}
			if n >= noNodeSlowRetryAfter {
				return river.JobSnooze(noNodeSlowRetry)
			}
			return river.JobSnooze(3 * time.Second)
		}
		e.noNodeFailures.Delete(taskID)
		return err
	}
	return e.runLocalScan(ctx, taskID, riverJobID)
}

// isResumedTask 判断 running 任务是否是本进程启动前遗留的。
func isResumedTask(task *models.Task, processStart time.Time) bool {
	return task != nil &&
		task.Status == models.TaskStatusRunning &&
		!task.StartedAt.IsZero() &&
		task.StartedAt.Before(processStart)
}

// runLocalScan 在本进程执行流水线（单机模式，或 all 模式下没有远程节点时的回退）。
func (e *TaskExecutor) runLocalScan(ctx context.Context, taskID string, riverJobID int64) error {
	task, err := e.taskService.GetTaskByID(taskID)
	if err != nil {
		log.Printf("[TaskExecutor] River job %d: task %s is gone: %v", riverJobID, taskID, err)
		return river.JobCancel(fmt.Errorf("任务不存在: %w", err))
	}

	switch task.Status {
	case models.TaskStatusCompleted, models.TaskStatusFailed,
		models.TaskStatusCancelled, models.TaskStatusPaused:
		log.Printf("[TaskExecutor] River job %d dropped: task %s status=%s", riverJobID, taskID, task.Status)
		return nil
	}

	// 服务重启后 River 会把 running job 重新拉起。先清理本任务上次未完成的结果，
	// 避免端口/指纹/URL 重复写入；sites 是聚合资产，保留并由 upsert 去重。
	if isResumedTask(task, e.processStart) {
		// 旧进程崩溃后 executor_id 仍占着，Cloud 新进程 claim 会永远失败。
		// 这里的任务启动时间早于本进程，说明旧执行器已经不在了，先释放认领；
		// 已有结果保留，靠 result_dedup/upsert 续跑，避免每次重启都从头清空。
		if err := e.taskService.ReleaseExecution(ctx, taskID); err != nil {
			log.Printf("[TaskExecutor] 释放重启任务 %s 旧执行认领失败: %v", taskID, err)
		}
		log.Printf("[TaskExecutor] 检测到服务重启后的任务 %s（进度 %d%%），释放旧认领、保留已有结果继续执行", taskID, task.Progress)
		e.logAction(task, "system", "warn", fmt.Sprintf("检测到服务重启（进度 %d%%），释放旧执行认领并保留已有结果继续执行", task.Progress))
	}

	// 本机真正开始执行时再推进一次代际：若上一轮远程 worker 仍在线（断线重连、
	// 消息延迟等），它之后上报的结果/心跳都因代际不匹配被节点网关拒绝。
	// 远程 worker 自身不推进代际——它在派单指令里拿到 master 已经推进的值。
	if !e.remote {
		epoch, eerr := e.taskService.BumpRunEpoch(taskID)
		if eerr != nil {
			return fmt.Errorf("推进任务执行代际失败: %w", eerr)
		}
		task.RunEpoch = epoch
	}

	// 节点被管理员停用或并发已满：把作业 snooze 回队列，不占用也不丢失。
	// 派单失败＋本机被停用的场景在 RunScanJob 里已提前拦下并写可见提示；
	// 这里只剩竞态窗口内的静默兜底（暂停状态在检查后才生效）。
	if e.paused.Load() {
		return river.JobSnooze(2 * time.Second)
	}
	if !e.acquireSlot() {
		return river.JobSnooze(2 * time.Second)
	}
	defer e.releaseSlot()

	if task.Status == models.TaskStatusPending {
		updates := map[string]interface{}{
			"status":     models.TaskStatusRunning,
			"started_at": time.Now(),
		}
		if e.nodeID != "" {
			updates["node_id"] = e.nodeID
		}
		if err := e.taskService.UpdateTask(task.ID.Hex(), updates); err != nil {
			return fmt.Errorf("启动任务失败: %w", err)
		}
		task.Status = models.TaskStatusRunning
		task.NodeID = e.nodeID
	} else if e.nodeID != "" && task.NodeID == "" {
		// 续跑的历史任务没有 node_id 时补上，方便在任务列表里定位执行节点。
		_ = e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{"node_id": e.nodeID})
		task.NodeID = e.nodeID
	}

	log.Printf("[%s] Processing task %s (river job %d)", e.nodeName, task.ID.Hex(), riverJobID)
	e.processTask(ctx, task, 0)

	// 本地执行（master/all）的引擎用量直接落账；worker 进程 sink 未注入，
	// 量留给 scan_done 上报，两边互不重复。
	ReportLocalEngineUsage(subdomain.TakeEngineUsage())

	updated, err := e.taskService.GetTaskByID(taskID)
	if err != nil || updated == nil {
		return nil
	}
	switch updated.Status {
	case models.TaskStatusFailed:
		// 任务已落库为失败，避免 River 反复重跑；人工重试会重新入队。
		return river.JobCancel(fmt.Errorf("任务失败: %s", updated.LastError))
	case models.TaskStatusCompleted, models.TaskStatusCancelled, models.TaskStatusPaused:
		return nil
	}

	if ctx.Err() != nil {
		return river.JobSnooze(0)
	}
	return fmt.Errorf("任务未正常结束，状态=%s", updated.Status)
}

// runDispatch 是 master 的 River Work：把任务推给已连接的 worker，并等它完成。
func (e *TaskExecutor) runDispatch(ctx context.Context, taskID string, riverJobID int64) error {
	task, err := e.taskService.GetTaskByID(taskID)
	if err != nil {
		return river.JobCancel(fmt.Errorf("任务不存在: %w", err))
	}
	switch task.Status {
	case models.TaskStatusCompleted, models.TaskStatusFailed,
		models.TaskStatusCancelled, models.TaskStatusPaused:
		return nil
	}

	// 节点不连数据库：任务级字典必须在这里物化成词表随任务下发，
	// 否则节点侧 loadTaskDictionary 会报「数据层未初始化」直接失败。
	if err := e.materializeTaskWordlists(ctx, task); err != nil {
		return river.JobCancel(fmt.Errorf("准备任务词表失败: %w", err))
	}

	if err := e.dispatcher.Dispatch(ctx, taskID); err != nil {
		if errors.Is(err, ErrNoNodeAvailable) {
			return ErrNoNodeAvailable
		}
		// 任务出口不可用：任务已落成失败，作业取消而不是反复重试（见 task_egress.go）
		if errors.Is(err, ErrTaskEgressUnavailable) {
			return river.JobCancel(err)
		}
		return fmt.Errorf("分发任务失败: %w", err)
	}

	updated, err := e.taskService.GetTaskByID(taskID)
	if err != nil || updated == nil {
		return nil
	}
	switch updated.Status {
	case models.TaskStatusFailed:
		return river.JobCancel(fmt.Errorf("任务失败: %s", updated.LastError))
	case models.TaskStatusCompleted, models.TaskStatusCancelled, models.TaskStatusPaused:
		return nil
	}
	if ctx.Err() != nil {
		return river.JobSnooze(0)
	}
	log.Printf("[TaskExecutor] River job %d dispatched task %s finished with status=%s", riverJobID, taskID, updated.Status)
	return nil
}

// materializeTaskWordlists 把任务引用的字典展开成词表，写回任务 config。
// 远端节点没有数据库连接，只能消费随任务下发的词表。
func (e *TaskExecutor) materializeTaskWordlists(ctx context.Context, task *models.Task) error {
	changed, err := materializeTaskConfigDictionaries(ctx, task)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{"config": task.Config})
}

// reaper 回收租约过期的作业：worker 被 kill -9 时由它把作业放回队列，
// 顺带清理过期的 token 黑名单和 7 天前的去重键。
func (e *TaskExecutor) reaper() {
	defer e.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			// 服务重启后 River 的 running 作业不会被新进程自动领回；
			// 任务心跳超过 3 分钟未更新时，把对应作业重置为 available 再消费。
			if ts, ok := e.taskService.(*TaskService); ok {
				if n, err := ts.RequeueOrphanedScanJobs(context.Background(), 3*time.Minute); err != nil {
					log.Printf("[TaskExecutor] 重新入队孤儿扫描作业失败: %v", err)
				} else if n > 0 {
					log.Printf("[TaskExecutor] 重新入队 %d 个孤儿扫描作业", n)
				}
			}
			n, err := e.jobs.Reap(context.Background(), 50)
			if err != nil {
				log.Printf("[TaskExecutor] Reap error: %v", err)
				continue
			}
			if n > 0 {
				log.Printf("[TaskExecutor] Reaped %d expired jobs", n)
			}
		}
	}
}

// finishJob 收尾旧 task_jobs 作业（历史兼容）。River 扫描作业不使用这个路径。
func (e *TaskExecutor) finishJob(jobID int64, errMsg string) {
	if jobID <= 0 || e.jobs == nil {
		return
	}
	ctx := context.Background()
	if errMsg == "" {
		if err := e.jobs.Complete(ctx, jobID, nil); err != nil {
			log.Printf("[TaskExecutor] Complete job %d error: %v", jobID, err)
		}
		return
	}
	status, err := e.jobs.Retry(ctx, jobID, errMsg, 30*time.Second)
	if err != nil {
		log.Printf("[TaskExecutor] Retry job %d error: %v", jobID, err)
		return
	}
	log.Printf("[TaskExecutor] Job %d failed -> %s: %s", jobID, status, errMsg)
}

// processTask 处理任务。ctx 来自 River，节点退出/作业超时时会取消流水线。
func (e *TaskExecutor) processTask(ctx context.Context, task *models.Task, jobID int64) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[TaskExecutor] Panic in task %s: %v", task.ID.Hex(), r)
			e.failTask(task, jobID, "内部错误")
		}
	}()

	// 子域枚举可用的第三方测绘引擎：任务级 key > sources 表/全局配置，
	// 只启用真正配了 key 的源（没配的引擎查了也白查，还烧配额）。
	engineAPI, engineSources, engineKeys := e.engineSourcesForTask(ctx, task)

	// 使用 StreamingPipeline 处理所有扫描任务
	switch task.Type {
	case models.TaskTypeFull:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan:          true,
			SubdomainMaxEnumTime:   15,
			SubdomainResolveIP:     true,
			SubdomainCheckTakeover: true,
			SubdomainHTTPProbe:     true, // 启用 HTTP 探测
			PortScan:               true,
			PortScanMode:           "top1000",
			SubdomainEnableAPI:     engineAPI,
			SubdomainAPISources:    engineSources,
			SubdomainEngineKeys:    engineKeys,
			SkipCDN:                true,
			Fingerprint:            true,
			VulnScan:               true,
			WebCrawler:             true,
			DirScan:                true,
			SensitiveScan:          true,
			ApiProbe:               true,
		})

	case models.TaskTypeCollection:
		e.executeStreamingPipeline(ctx, task, jobID,
			buildCollectionConfig(task, engineAPI, engineSources, engineKeys))

	case models.TaskTypeSubdomain:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan:          true,
			SubdomainMaxEnumTime:   10,
			SubdomainResolveIP:     true,
			SubdomainCheckTakeover: false,
			SubdomainHTTPProbe:     true, // 启用 HTTP 探测获取标题、状态码等
			PortScan:               false,
			SubdomainEnableAPI:     engineAPI,
			SubdomainAPISources:    engineSources,
			SubdomainEngineKeys:    engineKeys,
		})

	case models.TaskTypeAssetDiscovery:
		// 资产发现 = 无漏洞扫描的信息收集组合：子域枚举 → 存活验证 → 端口 → 指纹 → 爬虫。
		// 前端任务类型里有这一项，此前执行器没有对应分支，任务创建即失败。
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan:          true,
			SubdomainMaxEnumTime:   15,
			SubdomainResolveIP:     true,
			SubdomainCheckTakeover: false,
			SubdomainHTTPProbe:     true,
			PortScan:               true,
			PortScanMode:           "top1000",
			SubdomainEnableAPI:     engineAPI,
			SubdomainAPISources:    engineSources,
			SubdomainEngineKeys:    engineKeys,
			SkipCDN:                true,
			Fingerprint:            true,
			WebCrawler:             true,
			ApiProbe:               true,
		})

	case models.TaskTypeTakeover:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan:          true,
			SubdomainMaxEnumTime:   10,
			SubdomainResolveIP:     true,
			SubdomainCheckTakeover: true,
			SubdomainHTTPProbe:     true, // 启用 HTTP 探测
			PortScan:               false,
		})

	case models.TaskTypePortScan:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan: false,
			PortScan:      true,
			PortScanMode:  "top1000",
			SkipCDN:       true,
			Fingerprint:   true,
		})

	case models.TaskTypeFingerprint:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan: false,
			PortScan:      true,
			PortScanMode:  "quick",
			SkipCDN:       true,
			Fingerprint:   true,
		})

	case models.TaskTypeVulnScan:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan: false,
			PortScan:      true,
			PortScanMode:  "quick",
			SkipCDN:       true,
			Fingerprint:   true,
			VulnScan:      true,
		})

	case models.TaskTypeDirScan:
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan: false,
			PortScan:      true,
			PortScanMode:  "quick",
			SkipCDN:       true,
			Fingerprint:   true,
			DirScan:       true,
		})

	case models.TaskTypeCrawler:
		if task.Config.WatchCrawl {
			// 站点巡检的「变更慢爬」：只爬不改，最轻配置——
			// 不带端口扫描/指纹，速率与页数在任务配置里已是保守值。
			e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
				SubdomainScan: false,
				PortScan:      false,
				Fingerprint:   false,
				WebCrawler:    true,
			})
			break
		}
		e.executeStreamingPipeline(ctx, task, jobID, &pipeline.PipelineConfig{
			SubdomainScan: false,
			PortScan:      true,
			PortScanMode:  "quick",
			SkipCDN:       true,
			Fingerprint:   true,
			WebCrawler:    true,
		})

	case models.TaskTypeServiceID, models.TaskTypeServiceDetect:
		e.executeServiceIdentify(ctx, task, jobID)

	case models.TaskTypeExposure:
		e.executeExposureScan(ctx, task, jobID)

	case models.TaskTypeClueHunt:
		e.executeClueHunt(ctx, task, jobID)

	case models.TaskTypeCustom:
		// 根据用户选择的 scanTypes 构建配置
		config := e.buildCustomConfig(task)
		e.executeStreamingPipeline(ctx, task, jobID, config)

	default:
		e.failTask(task, jobID, "未知的任务类型: "+string(task.Type))
	}
}

// buildCustomConfig 根据用户选择的 scanTypes 构建 PipelineConfig
func (e *TaskExecutor) buildCustomConfig(task *models.Task) *pipeline.PipelineConfig {
	scanTypes := make(map[string]bool)
	for _, t := range task.Config.ScanTypes {
		scanTypes[t] = true
	}

	config := &pipeline.PipelineConfig{
		// 基础配置
		SkipCDN:      true,
		PortScanMode: "top1000",
	}

	// 根据选择的扫描类型启用对应模块
	if scanTypes["subdomain"] {
		config.SubdomainScan = true
		config.SubdomainMaxEnumTime = 15
		config.SubdomainResolveIP = true
		config.SubdomainHTTPProbe = true // 启用 HTTP 探测获取标题、状态码等
	}

	if scanTypes["takeover"] {
		config.SubdomainScan = true // 接管检测需要先扫描子域名
		config.SubdomainCheckTakeover = true
	}

	if scanTypes["port_scan"] {
		config.PortScan = true
	}

	if scanTypes["fingerprint"] || scanTypes["service_detect"] {
		config.PortScan = true // 指纹识别需要先扫描端口
		config.Fingerprint = true
	}

	if scanTypes["crawler"] {
		config.WebCrawler = true
		// 爬虫需要先有 HTTP 服务，确保端口扫描和指纹识别启用
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
		config.Fingerprint = true
	}

	if scanTypes["dir_scan"] {
		config.DirScan = true
		// 目录扫描需要先有 HTTP 服务
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
		config.Fingerprint = true
	}

	if scanTypes["vuln_scan"] {
		config.VulnScan = true
		// 漏洞扫描需要先有服务信息
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
		config.Fingerprint = true
	}

	if scanTypes["sensitive"] {
		config.SensitiveScan = true
	}

	if scanTypes["vhost"] || scanTypes["findvhost"] {
		config.Vhost = true
		// vhost 吃 PortAlive，必须有端口和 HTTP 端点做基线。
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
		config.Fingerprint = true
	}

	if scanTypes["file_leak"] || scanTypes["fileleak"] {
		config.FileLeak = true
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
		config.Fingerprint = true
	}

	if scanTypes["api_probe"] || scanTypes["wih"] {
		config.ApiProbe = true
	}

	// 弱口令验证（硬规则 4：默认关，显式勾选才开）。吃端口扫描产出的
	// SSH/MySQL/Redis 服务端口，需要端口扫描但不需要指纹。
	if scanTypes["weak_pwd"] || scanTypes["bruteforce"] || scanTypes["weakpwd"] || scanTypes["weak_cred"] {
		config.WeakCred = true
		if !config.PortScan {
			config.PortScan = true
			config.PortScanMode = "quick"
		}
	}

	// JS 审计依赖爬虫产出的 JS URL，单勾它没有输入
	if scanTypes["js_audit"] || scanTypes["js_secret"] {
		config.JsAudit = true
		if !config.WebCrawler {
			config.WebCrawler = true
		}
	}

	log.Printf("[TaskExecutor] Built custom config for task %s: subdomain=%v, port=%v, fingerprint=%v, crawler=%v, dirscan=%v, vuln=%v, sensitive=%v",
		task.ID.Hex(), config.SubdomainScan, config.PortScan, config.Fingerprint, config.WebCrawler, config.DirScan, config.VulnScan, config.SensitiveScan)

	return config
}

// buildCollectionConfig 构造「信息收集」预设：除漏洞验证外默认全跑。
// 用户显式给的 scan_types 仍会在 executeStreamingPipeline 里覆盖本预设
// （高级自定义场景）；空列表则保留这里的全集。
// 测绘引擎三件套由调用方传入（engineSourcesForTask 已按「配了 key 才启用」
// 过滤），与 full/subdomain 分支同源，避免信息收集任务白跑引擎枚举。
func buildCollectionConfig(task *models.Task, engineAPI bool, engineSources []string, engineKeys map[string]string) *pipeline.PipelineConfig {
	collectionMaxPorts := config.GetConfig().Collection.MaxPortsPerHost
	config := pipeline.DefaultPipelineConfig()
	pipeline.CollectionModuleSet().ApplyTo(config)
	// 端口统一走 gogo（缺失时纯 Go TCP 兜底），不再使用 naabu。
	config.PortBackend = "gogo"
	config.MaxPortsPerHost = collectionMaxPorts
	config.PortScanMode = "quick"
	config.PortRange = "1-1000"
	// 爬虫可以慢，但要覆盖全部站点：总页数预算给到 20 万页、时间 12 小时，
	// 足够 482 站 × 100 页，同时防止异常站点无限膨胀。
	config.CrawlTotalPages = 200000
	config.CrawlDeadlineMinutes = 720
	config.SkipCDN = true
	config.SubdomainMaxEnumTime = 15
	config.SubdomainResolveIP = true
	config.SubdomainEnableAPI = engineAPI
	config.SubdomainAPISources = engineSources
	config.SubdomainEngineKeys = engineKeys
	log.Printf("[TaskExecutor] Built collection config for task %s: subdomain=%v takeover=%v probe=%v port=%v fingerprint=%v crawler=%v js=%v api=%v dir=%v sensitive=%v vuln=%v engine=%v",
		task.ID.Hex(), config.SubdomainScan, config.SubdomainCheckTakeover, config.SubdomainHTTPProbe,
		config.PortScan, config.Fingerprint, config.WebCrawler, config.JsAudit, config.ApiProbe,
		config.DirScan, config.SensitiveScan, config.VulnScan, config.SubdomainAPISources)
	return config
}

// executeStreamingPipeline 使用 StreamingPipeline 执行任务
// applyScanTypes 用任务配置里的模块列表覆盖流水线模块开关。
// 只描述「扫什么」；模块之间的依赖在这里补齐，模板不用承担链路知识。
func applyScanTypes(cfg *pipeline.PipelineConfig, scanTypes []string) {
	if len(scanTypes) == 0 {
		return
	}

	// 模块选择收敛到 ModuleSet：映射、依赖补齐、写回三步都由 pipeline 包负责。
	// 这里不再手工清零布尔值，避免新增模块时漏掉某个开关（takeover/api_probe
	// 此前就是这样被静默丢掉的）。
	ms := pipeline.ModuleSetFromScanTypes(scanTypes)
	ms.ApplyTo(cfg)

	if cfg.SubdomainScan {
		if cfg.SubdomainMaxEnumTime <= 0 {
			cfg.SubdomainMaxEnumTime = 10
		}
		cfg.SubdomainResolveIP = true
	}
	if cfg.PortScan {
		if cfg.PortScanMode == "" {
			cfg.PortScanMode = "quick"
		}
		cfg.SkipCDN = true
	}
}

// pipelinePortMode 解析任务配置里用户显式选择的端口扫描档位。
// 返回空串表示任务未选择（沿用调用方各分支的预设档）；
// custom 档必须带端口范围，否则视为未选择。
func pipelinePortMode(task *models.Task) (mode, portRange string) {
	mode = strings.TrimSpace(task.Config.PortScanMode)
	switch mode {
	case "quick", "top1000", "top2000", "top5000", "full":
		return mode, ""
	case "custom":
		if pr := strings.TrimSpace(task.Config.PortRange); pr != "" {
			return mode, pr
		}
	}
	return "", ""
}

func (e *TaskExecutor) executeStreamingPipeline(parent context.Context, task *models.Task, jobID int64, config *pipeline.PipelineConfig) {
	ctx, cancel, cleanup, err := prepareStreamConfig(e, parent, task, config)
	if err != nil {
		cancel()
		cleanup()
		e.failTask(task, jobID, err.Error())
		return
	}
	defer cleanup()
	taskID := task.ID.Hex()

	if config.FixedModuleConcurrency > 0 {
		log.Printf("[TaskExecutor] Starting StreamingPipeline for task %s, type: %s, rate=%d/s delay=%dms concurrency=%d (task threads)",
			taskID, task.Type, config.Rate(), config.TargetDelayMs, config.FixedModuleConcurrency)
	} else {
		log.Printf("[TaskExecutor] Starting StreamingPipeline for task %s, type: %s, rate=%d/s delay=%dms",
			taskID, task.Type, config.Rate(), config.TargetDelayMs)
	}

	e.logAction(task, string(task.Type), "info", fmt.Sprintf("开始执行：%d 个目标", len(task.Targets)))
	run := &streamRun{
		e:                e,
		ctx:              ctx,
		cancel:           cancel,
		task:             task,
		config:           config,
		taskScope:        scope.New(task.Targets),
		cdnInfo:          make(map[string]string),
		crawledRoutes:    make([]CrawledEndpoint, 0, 256),
		assetRecords:     make([]repo.RawRecord, 0, 256),
		learningSubRoots: make(map[string]map[string]bool, 64),
		learningPaths:    make(map[string]struct{}, 64),
		resultBatch:      make([]*models.ScanResult, 0, 64),
		lastFlushAt:      time.Now(),
		prevStatus:       map[string]string{},
	}

	progressCallback := func(report *pipeline.ProgressReport) {
		run.e.updateProgressWithDetails(task, report)
	}
	// 模块运行明细进任务日志缓冲（随下方 10 秒 ticker 与收尾 flushLogs 批量落库）。
	// 要在构造流水线之前接：见 attachModuleLogSink。
	run.attachModuleLogSink(config)
	run.scanPipe = pipeline.NewStreamingPipelineWithProgress(ctx, task, config, len(task.Targets), progressCallback)
	// 纯端口扫描流（无子域阶段）没有上游来设分母：目标数就是端口扫描的分母。
	if config.PortScan && !config.SubdomainScan && len(task.Targets) > 0 {
		if tracker := run.scanPipe.GetProgressTracker(); tracker != nil {
			tracker.UpdateModuleTotal("PortScan", len(task.Targets))
		}
	}

	// 进度落库与结果数解耦：每 10 秒持久化一次分子分母快照。
	// 之前只在产出结果且 resultCount%50==0 时写库，产出少的阶段进度条永远不动。
	progressStop := make(chan struct{})
	defer close(progressStop)
	GoSafe("task-log-flush", func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-progressStop:
				return
			case <-ticker.C:
				run.flushLogs()
				tracker := run.scanPipe.GetProgressTracker()
				if tracker == nil {
					continue
				}
				report := tracker.GetReport()
				run.e.updateProgressWithDetails(task, report)
				// 颗粒度埋点：模块启动/完成的动作日志（完成时带分子分母总结）
				for name, mp := range report.ModuleProgresses {
					prev, seen := run.prevStatus[name]
					if seen && prev == mp.Status {
						continue
					}
					run.prevStatus[name] = mp.Status
					if !seen && mp.Status == "running" {
						run.pushLog(moduleCategory(name), "info", "进入 "+stageLabel(name)+" 阶段")
					}
					if mp.Status == "completed" {
						run.pushLog(moduleCategory(name), "success",
							fmt.Sprintf("%s阶段完成：处理 %d 项 · 产出 %d 项", stageLabel(name), mp.ProcessedItems, mp.OutputItems))
					}
				}
			}
		}
	})

	// 执行认领（跨执行器分配凭证）：双跑在这里被拒绝，认领失败的执行直接收尾
	if !e.claimExecution(task) {
		cancel()
		e.finishJob(jobID, "")
		return
	}
	defer e.releaseExecution(task)

	// 注册正在运行的任务；已有同 ID 任务在跑（River 重试/重复推送）则本执行放弃
	if !e.registerRunningTask(taskID, cancel, run.scanPipe) {
		log.Printf("[TaskExecutor] 任务 %s 已在本节点执行中，跳过重复启动", taskID)
		cancel()
		return
	}
	defer func() {
		e.unregisterRunningTask(taskID)
		cancel()
	}()

	// 启动流水线
	if err := run.scanPipe.Start(task.Targets); err != nil {
		e.failTask(task, jobID, fmt.Sprintf("流水线启动失败: %v", err))
		return
	}

	// 任务活性心跳：安静的大网段扫描可能几小时无任何产出事件，StaleReaper
	// 以 updated_at 判 6 小时无推进即回收。定期 touch updated_at 防误杀。
	touchStop := make(chan struct{})
	defer close(touchStop)
	GoSafe("task-touch", func() {
		touch := time.NewTicker(time.Minute)
		defer touch.Stop()
		for {
			select {
			case <-touchStop:
				return
			case <-touch.C:
				if err := e.taskService.TouchTask(taskID); err != nil {
					log.Printf("[TaskExecutor] Task %s heartbeat: %v", taskID, err)
					// 平台已推进任务代际：本 worker 是旧执行器，立即停掉本地
					// 流水线，避免继续空耗资源；其迟到结果也已被网关拒收。
					if errors.Is(err, ErrTaskEpochStale) {
						log.Printf("[TaskExecutor] Task %s 执行代际已过期，停止旧执行", taskID)
						e.cancelRunningTask(taskID)
						return
					}
				}
			}
		}
	})

	for result := range run.scanPipe.Results() {
		// 检查上下文是否被取消
		select {
		case <-ctx.Done():
			log.Printf("[TaskExecutor] Task %s cancelled during result collection", taskID)
			// 取消前把攒批中的结果与资产写完，避免尾部数据丢在缓冲里。
			run.flushResults(true)
			run.flushAssets(true)
			run.flushLearning(true)
			run.flushLogs()
			e.finishJob(jobID, "")
			return
		default:
		}

		// 定时落库：与满批阈值并列的第二个触发条件（见 lastFlushAt 注释）。
		// 检查放在结果循环内——上游每产出一条都会走到这里，静默期（爆破/枚举
		// 无产出）循环阻塞在 range 上，但彼时缓冲也没有新数据，无需落库。
		// 全部内存缓冲在此统一按时落库：资产 / 结果页 / 字典学习 / 服务结论。
		if time.Since(run.lastFlushAt) >= 10*time.Second {
			run.lastFlushAt = time.Now()
			run.flushAssets(true)
			run.flushResults(true)
			run.flushLearning(true)
			if len(run.svcFindings) > 0 {
				e.saveEndpointServices(task, run.svcFindings)
				run.svcFindings = run.svcFindings[:0]
			}
		}

		run.resultCount++

		scanResult, skip := run.handleResult(result)
		if skip {
			continue
		}

		// 资产/路由发现到一小批就落库，任务列表和资产页不用等全量结束。
		run.flushAssets(false)
		run.flushLearning(false)
		// 进度落库由 10s ticker 统一负责（函数入口处启动），不再按结果数门控。

		// 保存结果
		if scanResult != nil {
			// 站点抗扫形态判定要落到 sites.soft404_verdict，供后续模块/研判读取，
			// 不能只当一条结果躺在 scan_results 里。控制面直跑时即时写库；
			// 远程 worker 不走库，由 master 的 PostResults 统一回流。
			if scanResult.Type == models.ResultTypeSiteVerdict && !run.e.remote {
				if n, ierr := IngestSiteVerdictsFromResults(run.task, []*models.ScanResult{scanResult}); ierr != nil {
					log.Printf("[TaskExecutor] 站点抗扫判定落库失败 task=%s: %v", taskID, ierr)
				} else if n > 0 {
					log.Printf("[TaskExecutor] 站点抗扫判定 task=%s: %s class=%v", taskID, scanResult.Data["host"], scanResult.Data["class"])
				}
			}
			run.resultBatch = append(run.resultBatch, scanResult)
			run.flushResults(false)
		}
	}

	// 扫描结束：把最后不足一批的资产/路由与结果补写。
	run.flushAssets(true)
	run.flushResults(true)
	run.flushLearning(true)
	run.flushLogs()
	// 服务识别结论并进资产维度（saveEndpointServices 自带独立超时与日志；
	// 站点不存在的结论 repo 层静默跳过，不建站点）
	if len(run.svcFindings) > 0 {
		e.saveEndpointServices(task, run.svcFindings)
	}

	// 批量更新子域名的 CDN 信息：一条 UPDATE ... FROM unnest 写完整个映射，
	// 逐条循环在大任务（数千子域）下是数千次 DB 往返。
	if len(run.cdnInfo) > 0 {
		log.Printf("[TaskExecutor] Updating CDN info for %d subdomains", len(run.cdnInfo))
		if err := e.resultService.UpdateSubdomainCDNBatch(task.ID.Hex(), run.cdnInfo); err != nil {
			log.Printf("[TaskExecutor] Failed to update CDN info: %v", err)
		}
	}

	// 检查任务是否被取消或删除
	currentTask, err := e.taskService.GetTaskByID(taskID)
	if err != nil || currentTask == nil {
		log.Printf("[TaskExecutor] Task %s was deleted during execution", taskID)
		e.finishJob(jobID, "")
		return
	}
	if currentTask.Status == models.TaskStatusCancelled {
		log.Printf("[TaskExecutor] Task %s was cancelled during execution", taskID)
		e.finishJob(jobID, "")
		return
	}
	// 节点退出或作业超时：不能把半截扫描标成 completed，留给 River 重新调度。
	if ctx.Err() != nil {
		log.Printf("[TaskExecutor] Task %s interrupted (%v), leaving status=%s", taskID, ctx.Err(), currentTask.Status)
		e.finishJob(jobID, "")
		return
	}

	// 任务完成：结果计数一并写回，任务列表/巡航依赖这几个字段做统计。
	// discovered_assets 的口径 = 子域 + 端口 + URL（漏洞单独计）。
	if e.taskService != nil {
		_ = e.taskService.UpdateTask(taskID, map[string]interface{}{
			"discovered_assets": run.subdomainCount + run.portCount + run.urlCount,
			"discovered_ports":  run.portCount,
			"discovered_vulns":  run.vulnCount,
			"scanned_targets":   len(task.Targets),
		})
	}
	log.Printf("[TaskExecutor] Task %s completed: subdomains=%d, ports=%d, vulns=%d, urls=%d, takeovers=%d",
		taskID, run.subdomainCount, run.portCount, run.vulnCount, run.urlCount, run.takeoverCount)
	if err := e.flushResults(ctx, taskID); err != nil {
		e.failTask(task, jobID, "扫描结果上传失败: "+err.Error())
		return
	}
	// 风险评分写时重算：任务见过的主机批量重算落库，sort=risk 与资产页
	// 读存储列（repo/assets_risk.go）。异步执行不阻塞完成上报；失败只记
	// 日志，下次任务或读时惰性补算再补。
	if hosts := run.riskHosts(); len(hosts) > 0 {
		GoSafe("risk-recompute", func() {
			bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer bcancel()
			n, err := repo.NewAssetRepo().RecomputeSiteRiskByHosts(bctx, hosts)
			if err != nil {
				log.Printf("[TaskExecutor] 风险重算失败（%d 主机）: %v", len(hosts), err)
				return
			}
			log.Printf("[TaskExecutor] 风险重算完成：%d 站点 / %d 主机", n, len(hosts))
		})
	}
	e.completeTask(task, jobID, run.resultCount)
}

// riskHosts 任务见过的主机集合（任务目标 + 爬虫 URL + 原始记录），
// 供风险评分写时重算圈定范围。host 统一小写；URL 取 hostname；
// 带端口的目标剥掉端口。解析不出主机形态的原始串原样小写保留
// （查询按 lower(host) 匹配，未命中自然跳过，无害）。
func (s *streamRun) riskHosts() []string {
	set := make(map[string]struct{}, 64)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		h := strings.ToLower(raw)
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			h = strings.ToLower(u.Hostname())
		} else if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
			h = strings.ToLower(host)
		}
		if h == "" {
			return
		}
		set[h] = struct{}{}
	}
	for _, t := range s.task.Targets {
		add(t)
	}
	for _, r := range s.crawledRoutes {
		add(r.URL)
	}
	for _, r := range s.assetRecords {
		add(r.Host)
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	return out
}

// prepareStreamConfig 归一化任务配置并构造执行 ctx（P1-1 拆分：原
// executeStreamingPipeline 的配置归一段）。返回的 cancel 在执行结束后必须
// 调用；cleanup 负责删除任务目录词表的临时文件（词表在任务执行期间要读，
// 不能在 prepare 返回时就删）。err 非空时调用方 cancel 并 failTask。
func prepareStreamConfig(e *TaskExecutor, parent context.Context, task *models.Task, config *pipeline.PipelineConfig) (context.Context, context.CancelFunc, func(), error) {
	cleanup := func() {}
	// 任务下发的引擎查询上限（master 建任务时按当日余额收紧）
	if task.Config.EngineQueryMaxPerEngine > 0 {
		config.SubdomainEngineQueryMax = task.Config.EngineQueryMaxPerEngine
	}
	// nuclei 误报黑名单：master 创建任务时把平台生效值盖章进 task.Config，
	// worker 只消费下发的清单，不读平台设置。
	if len(task.Config.DenyTemplateIDs) > 0 {
		config.VulnDenyTemplateIDs = task.Config.DenyTemplateIDs
	}
	ctx, cancel := context.WithTimeout(parent, 24*time.Hour)
	// 任务级 UA seed：下游所有 HTTP 请求按 URL host 自动派生同站一致的 UA。
	// worker 不持库，seed 已由 master 物化在 task.Config 里随任务下发。
	ctx = useragent.WithSeed(ctx, task.Config.UASeed)
	// 任务出口（c 代理型节点）：任务带 egress_id 时端口扫描 / 目录扫描 / 爬虫经该出口
	// 出网。出口 URL 只放进 ctx（内存态）；指定了却解析不到就带着明确原因失败。
	ctx, egressErr := e.applyTaskEgress(ctx, task)
	if egressErr != nil {
		return nil, cancel, func() {}, egressErr
	}

	// 任务级节奏控制：调用方给的模块配置只决定「扫什么」，
	// 「扫多快」统一由任务配置决定，避免各类型任务里散落硬编码速率。
	// 节点硬件画像（NodeProfile）：远程 worker 收到 master 派单时盖章的画像；
	// 本机执行（或下发缺失）时按本机 CPU/内存/负载与任务槽位现场推导。
	// 优先级：运行期 Throttle > 任务显式字段 > NodeProfile > 各任务分支预设。
	profile := task.Config.NodeProfile
	if profile == nil && config.NodeProfile != nil {
		profile = config.NodeProfile
	}
	if profile == nil && AutoProfileEnabled() {
		local := DeriveScanProfile(collectNodeSystemInfo(), 0, localMaxTasks(), nil)
		profile = &local
	}
	if profile != nil {
		task.Config.NodeProfile = profile
		config.NodeProfile = profile
		if task.Config.RatePerSec <= 0 && profile.RatePerSec > 0 {
			config.RatePerSec = profile.RatePerSec
		}
		if task.Config.TargetDelayMs <= 0 && profile.TargetDelayMs > 0 {
			config.TargetDelayMs = profile.TargetDelayMs
		}
		if task.Config.Threads <= 0 && profile.ModuleConcurrency > 0 {
			config.FixedModuleConcurrency = profile.ModuleConcurrency
		}
	}
	if task.Config.RatePerSec > 0 {
		config.RatePerSec = task.Config.RatePerSec
	}
	if task.Config.TargetDelayMs > 0 {
		config.TargetDelayMs = task.Config.TargetDelayMs
	}
	// 任务级「并发」（创建页的并发输入框）：>0 时覆盖各模块并发的速率推导
	// 值——用户显式设置的线程数优先于 rate/divisor 自动推导；rate 令牌桶
	// 仍照常限 QPS，并发槽拉大不会放大对目标的实际请求速率。
	if task.Config.Threads > 0 {
		config.FixedModuleConcurrency = task.Config.Threads
	}
	// 运行期节奏：默认值也经过资源预算，防止多任务各自合规、合计打满机器。
	config.Throttle = pipeline.NewRuntimeThrottle(pipelineTaskThrottle(task, config), DefaultResourceBudget())
	DefaultAutoThrottle().Register(task.ID.Hex(), config.Throttle)
	previousCleanup := cleanup
	cleanup = func() {
		DefaultAutoThrottle().Unregister(task.ID.Hex())
		previousCleanup()
	}
	watchTaskThrottle(ctx, e, task.ID.Hex(), config)

	config.UASeed = task.Config.UASeed

	// 模块组合：任务配置里显式勾选 scan_types 时以其为准，
	// 让「信息收集（不含漏洞）」「全量扫描」这类模板能自由组合模块，
	// 而不是被任务类型对应的硬编码开关锁死。
	applyScanTypes(config, task.Config.ScanTypes)

	// 端口扫描档位：用户建任务时选择的模式/范围优先，
	// 覆盖各任务类型分支与 buildCustomConfig 的预设档。
	if mode, portRange := pipelinePortMode(task); mode != "" {
		config.PortScanMode = mode
		config.PortRange = portRange
	}
	// 端口档位：用户未显式选择 PortScanMode 时，按节点画像裁剪力度
	// （small → quick；medium/large → top1000），full/custom 永不自动开启。
	if task.Config.PortScanMode == "" && config.PortScan && profile != nil && profile.PortMode != "" {
		config.PortScanMode = profile.PortMode
		config.PortRange = ""
	}

	// 任务级「跳过 CDN」：放在 applyScanTypes 之后，让显式配置赢过模块装配
	// 里「有端口扫描就默认跳过 CDN」的兜底（UI-DESIGN §6.6：策略页深度全量档
	// 确认 CDN 放大后写 false）。nil = 未配置，保留调用方分支的预设值。
	if task.Config.SkipCDN != nil {
		config.SkipCDN = *task.Config.SkipCDN
	}

	// 爬虫深度/页数上限：此前从未从任务配置传进流水线，一直是摆设
	//（站点巡检慢爬的 depth2/30页 口径也依赖这里生效）。
	if config.WebCrawler {
		if task.Config.MaxDepth > 0 {
			config.MaxDepth = task.Config.MaxDepth
		}
		if task.Config.MaxPages > 0 {
			config.MaxPages = task.Config.MaxPages
		}
	}

	// 任务级字典：master 派单前已把条目物化进 config；节点侧直接用，
	// 只有 master 本地执行（没物化）时才回落到数据库读取。
	// 凭据词表只在弱口令验证开启时消费（默认关，不读不载）。
	if config.WeakCred {
		if len(task.Config.UserWordlist) > 0 {
			config.WeakUserDict = task.Config.UserWordlist
		} else if strings.TrimSpace(task.Config.UserDict) != "" {
			if values, derr := loadTaskDictionary(ctx, task.Config.UserDict, "username", 2000); derr == nil {
				config.WeakUserDict = values
			} else {
				log.Printf("[TaskExecutor] 加载用户名字典失败（弱口令验证用默认词表）: %v", derr)
			}
		}
		if len(task.Config.PassWordlist) > 0 {
			config.WeakPassDict = task.Config.PassWordlist
		} else if strings.TrimSpace(task.Config.PassDict) != "" {
			if values, derr := loadTaskDictionary(ctx, task.Config.PassDict, "password", 2000); derr == nil {
				config.WeakPassDict = values
			} else {
				log.Printf("[TaskExecutor] 加载口令字典失败（弱口令验证用默认词表）: %v", derr)
			}
		}
	}
	if config.SubdomainScan && len(config.SubdomainWordlist) == 0 {
		if len(task.Config.SubdomainWordlist) > 0 {
			config.SubdomainWordlist = task.Config.SubdomainWordlist
			log.Printf("[TaskExecutor] 使用随任务下发的子域词表 %d 条", len(task.Config.SubdomainWordlist))
		} else if strings.TrimSpace(task.Config.SubdomainDictID) != "" {
			values, derr := loadTaskDictionary(ctx, task.Config.SubdomainDictID, "subdomain", 5000)
			if derr != nil {
				cancel()
				return nil, nil, cleanup, fmt.Errorf("加载子域字典失败: %w", derr)
			}
			config.SubdomainWordlist = values
			log.Printf("[TaskExecutor] 使用任务字典 %s，子域词表 %d 条", task.Config.SubdomainDictID, len(values))
		}
	}
	if config.DirScan && len(config.DirWordlist) == 0 {
		values := task.Config.DirWordlist
		if len(values) == 0 && strings.TrimSpace(task.Config.DirDictID) != "" {
			loaded, derr := loadTaskDictionary(ctx, task.Config.DirDictID, "directory", 20000)
			if derr != nil {
				cancel()
				return nil, nil, cleanup, fmt.Errorf("加载目录字典失败: %w", derr)
			}
			values = loaded
		}
		if len(values) > 0 {
			path, werr := writeTempWordlist(values)
			if werr != nil {
				cancel()
				return nil, nil, cleanup, fmt.Errorf("写入目录字典失败: %w", werr)
			}
			deferCleanup := cleanup
			cleanup = func() { os.Remove(path); deferCleanup() }
			config.DirWordlist = []string{path}
			log.Printf("[TaskExecutor] 目录词表 %d 条已写入临时文件", len(values))
		}
	}

	// 字典自学习热词随任务下发（worker 无库，只能消费 config）。
	config.LearnedSubdomainWords = task.Config.LearnedSubdomainWords
	config.LearnedPaths = task.Config.LearnedPaths
	return ctx, cancel, cleanup, nil
}

// ingestAssetRecords 说明扫描执行器往资产域（assetRecords → assets.Ingest）里带什么、不带什么。
//
// 带的是资产本身与指纹：子域（DNS 证据）、HTTP 站点（状态 / 标题 / 证书 / Cookie / 框架），
// 以及流水线指纹模块识别出的技术栈与规则名（RawRecord.Tech / Fingerprints，2026-12-28 起）。
// 下面两类刻意不带，各自有专门的去处：
//   - 开放端口与非 HTTP 服务：只落任务结果。资产域的入口来自 HTTP 资产与服务识别
//     （UpsertEndpointService）；需要把历史端口的存量补进资产域走「结果回灌」
//     （POST /api/governance/replay-results）。
//   - 爬虫 / 目录扫描的 URL：进 site_routes（SaveRoutes），不逐条写 raw_records。
//   - 图标：由探活复核（IconService.Save）写 asset_icons。
//
// 指纹为什么必须从这条记录带：此前这里把 Tech 显式剥空（rec.Tech = nil），注释声称由
// 探活复核（VerifyService.ApplyToSite）补写 fingerprint_hits / sites.tech。但探活侧的
// 规则加载器只取条件树规则，库内规则全部是 expression-only，Match 恒 0 命中——两条写入链
// 各断一环，叠加成 fingerprint_hits 恒 0 行、sites.tech 恒空、tech_status 恒 pending。
// 两条路径现在幂等并存：ImportRecords 按 (site_id, rule_id) upsert，探活侧的 PruneHits
// 只清本轮评估过且由探测侧自己写的行（FingerprintRepo.PruneHits 的 source 边界），不会抹掉扫描侧结论。
//
// 这里曾有四个从未赋值的布尔开关（ingestPorts / ingestURLs / ingestFingerprints / ingestIcons），
// 读起来像可以打开，实际从基座起就是关的。不能直接打开：ImportRecords 按「站点记录」
// 合并——非 HTTP 端口会先于 HTTP 资产建出协议为 tcp 的站点，之后 HTTP 资产到了也不改
//（合并规则只在 https 时覆盖协议），HTTP 站点地址会停在 host:port；爬虫的每条 https
// 深链接都会把站点地址与状态码覆盖成最后一条 URL 的值；tcp 站点还会进探活复核被标成失联。
// 要让端口 / URL 实时进资产域，得先给这两类记录单独的入库路径。模型层的
// TaskConfig.WantsPorts / WantsURLs / WantsFingerprints 因此只对结果回灌生效。

// streamRun 是一次流式流水线执行的全部共享状态（P1-1 拆分）：原
// executeStreamingPipeline 的 700+ 行里，这些变量被 5 个 flush 闭包、结果
// switch 与两个 ticker 协程共同捕获，函数无法拆分。收拢后各阶段是普通方法。
// 生命周期 = executeStreamingPipeline 一次调用；同任务并发由 River 去重与
// registerRunningTask 双保险排除。
type streamRun struct {
	e      *TaskExecutor
	ctx    context.Context
	cancel context.CancelFunc
	task   *models.Task
	config *pipeline.PipelineConfig

	scanPipe  *pipeline.StreamingPipeline
	taskScope *scope.Scope

	cdnInfo       map[string]string
	crawledRoutes []CrawledEndpoint
	assetRecords  []repo.RawRecord

	// learningSubRoots 标签 → 本任务观测到的根域集合（子域词表反哺的独立根域
	// 数事实源；批内按标签去重计频，根域按对全记）。
	learningSubRoots map[string]map[string]bool
	learningPaths    map[string]struct{}

	// svcFindings 流水线产出的非 HTTP 服务识别结论（AssetOther banner）：
	// 任务收尾统一并进资产域 site_endpoints（服务/产品/版本），喂「服务」维度。
	// 此前只有测绘任务走 saveEndpointServices，常规流水线只落结果页，
	// 服务维度对流水线任务恒为空（2026-12-30 用户报告）。
	svcFindings []svcFinding

	resultBatch []*models.ScanResult

	// lastFlushAt 上次定时落库时刻：小产出任务（如只发现个位数子域）整阶段凑不齐
	// 满批阈值（资产 20 条 / 结果 50 条），没有时间触发就只能等阶段收尾 force——
	// 用户在页面上全程看不到已发现的数据。与「满批」并列加「满 10 秒」触发
	// （2026-12-30 用户拍板），发现到页面可见的最大延迟收敛到一个节拍。
	lastFlushAt time.Time

	resultCount    int
	subdomainCount int
	portCount      int
	vulnCount      int
	urlCount       int
	takeoverCount  int

	logMu      sync.Mutex
	logRows    []repo.TaskLogInsert
	prevStatus map[string]string
}

// attachModuleLogSink 把流水线模块的运行明细接进任务日志。
//
// 必须在 NewStreamingPipelineWithProgress 之前调用：流水线在 Start() 里构建完模块链才接线
// （StreamingPipeline.wireModuleLogSink 读的是 config.ModuleLogSink），构造后再赋值一条都接不到。
// 此前全仓没有任何赋值——模块 Logf（端口扫描每主机一条完成明细、指纹每 25 站一条累计、
// 各模块的 warn）全部静默丢弃，任务日志页只剩执行器自己写的阶段进出两行。
func (s *streamRun) attachModuleLogSink(config *pipeline.PipelineConfig) {
	if config == nil {
		return
	}
	config.ModuleLogSink = func(module, level, message string) {
		s.pushLog(moduleCategory(module), level, message)
	}
}

func (s *streamRun) pushLog(category, level, message string) {
	s.logMu.Lock()
	s.logRows = append(s.logRows, repo.TaskLogInsert{Category: category, Level: level, Message: message})
	s.logMu.Unlock()
}
func (s *streamRun) flushLogs() {
	s.logMu.Lock()
	pending := s.logRows
	s.logRows = nil
	s.logMu.Unlock()
	if len(pending) > 0 {
		if err := s.e.taskService.AddLogsBatch(context.Background(), s.task.ID.Hex(), pending); err != nil {
			log.Printf("[TaskExecutor] 运行明细落库失败: %v", err)
		}
	}
}

// flushLearning 字典学习计频落库：满 100 条或 10 秒定时触发（force），
// 学习词表不再压到任务收尾。
func (s *streamRun) flushLearning(force bool) {
	obs := 0
	for _, roots := range s.learningSubRoots {
		obs += maxInt(len(roots), 1)
	}
	total := obs + len(s.learningPaths)
	if total == 0 || (!force && total < 100) {
		return
	}
	subs := make([]DictSubObs, 0, obs)
	for lbl, roots := range s.learningSubRoots {
		if len(roots) == 0 {
			subs = append(subs, DictSubObs{Label: lbl})
			continue
		}
		for root := range roots {
			subs = append(subs, DictSubObs{Label: lbl, RootDomain: root})
		}
	}
	paths := make([]string, 0, len(s.learningPaths))
	for v := range s.learningPaths {
		paths = append(paths, v)
	}
	if err := s.e.assets.ReportLearning(s.ctx, s.task, subs, paths); err != nil {
		// 失败保留观测待下一批重试；连续失败时丢弃防内存无限累积。
		log.Printf("[TaskExecutor] 字典学习上报失败（保留重试）: %v", err)
		if total > 20000 {
			s.learningSubRoots = make(map[string]map[string]bool)
			s.learningPaths = make(map[string]struct{})
		}
		return
	}
	s.learningSubRoots = make(map[string]map[string]bool)
	s.learningPaths = make(map[string]struct{})
}

func (s *streamRun) flushAssets(force bool) {
	if len(s.assetRecords) == 0 && len(s.crawledRoutes) == 0 {
		return
	}
	if !force && len(s.assetRecords) < 20 && len(s.crawledRoutes) < 50 {
		return
	}
	if len(s.assetRecords) > 0 {
		// 资产归因到任务：local/remote 两条入库路都消费这个字段。
		for i := range s.assetRecords {
			if s.assetRecords[i].TaskID == "" {
				s.assetRecords[i].TaskID = s.task.ID.Hex()
			}
		}
		if err := s.e.assets.Ingest(s.ctx, s.task, s.assetRecords); err != nil {
			log.Printf("[TaskExecutor] 扫描结果增量并入资产失败: %v", err)
			// 入库失败此前只有一行 stderr：任务照旧标 completed，用户在界面上
			// 只看到"执行完成，产出 0 条结果"，根因无处可查。这里显式记进任务日志。
			s.e.logAction(s.task, "ingest", "error", "扫描结果并入资产失败："+err.Error())
		} else {
			s.assetRecords = s.assetRecords[:0]
		}
	}
	if len(s.crawledRoutes) > 0 {
		if err := s.e.assets.SaveRoutes(s.ctx, s.task, s.crawledRoutes); err != nil {
			log.Printf("[TaskExecutor] 增量保存路由失败: %v", err)
		} else {
			s.crawledRoutes = s.crawledRoutes[:0]
		}
	}
}

func (s *streamRun) flushResults(force bool) {
	if len(s.resultBatch) == 0 {
		return
	}
	if !force && len(s.resultBatch) < 50 {
		return
	}
	if _, _, err := s.e.resultService.BatchCreateResultPtrsWithDedup(s.resultBatch); err != nil {
		log.Printf("[TaskExecutor] 批量保存扫描结果失败，退回逐条写入: %v", err)
		for _, res := range s.resultBatch {
			if err := s.e.resultService.CreateResult(res); err != nil {
				log.Printf("[TaskExecutor] Failed to save result: %v", err)
			}
		}
	}
	// 候选回流（仅控制面直跑；远程 worker 由 master 的 PostResults 统一回流）：
	// 统一在批落库后从整批结果里抽取，覆盖 WihResult 这类在 handleResult 内
	// 直接追加多条结果、不走外层单条结果分支的处理路径。
	if !s.e.remote && s.task != nil {
		if n, err := IngestEnvHostCandidatesFromResults(s.task, s.resultBatch); err != nil {
			log.Printf("[TaskExecutor] JS 环境域名进候选失败 task=%s: %v", s.task.ID.Hex(), err)
		} else if n > 0 {
			log.Printf("[TaskExecutor] JS 环境域名进候选 task=%s 新增=%d", s.task.ID.Hex(), n)
		}
		if n, err := IngestAuthHintCandidatesFromResults(s.task, s.resultBatch); err != nil {
			log.Printf("[TaskExecutor] B 端候选进候选池失败 task=%s: %v", s.task.ID.Hex(), err)
		} else if n > 0 {
			log.Printf("[TaskExecutor] B 端候选进候选池 task=%s 新增=%d", s.task.ID.Hex(), n)
		}
		// 本地直跑同口径流转漏洞命中与漏洞扫描覆盖账本：此前只在远程网关
		// PostResults 调用，控制面直跑的命中只躺 scan_results，漏洞页看不到。
		if n, err := IngestVulnerabilitiesFromResults(s.task, s.resultBatch); err != nil {
			log.Printf("[TaskExecutor] 漏洞命中流转部分失败 task=%s: %v", s.task.ID.Hex(), err)
		} else if n > 0 {
			log.Printf("[TaskExecutor] 漏洞命中流转 task=%s: %d 条入复核队列/更新", s.task.ID.Hex(), n)
		}
		if n, err := IngestVulnCoverageFromResults(s.task, s.resultBatch); err != nil {
			log.Printf("[TaskExecutor] 漏洞扫描覆盖账本部分失败 task=%s: %v", s.task.ID.Hex(), err)
		} else if n > 0 {
			log.Printf("[TaskExecutor] 漏洞扫描覆盖账本 task=%s: %d 条", s.task.ID.Hex(), n)
		}
	}
	s.resultBatch = s.resultBatch[:0]
}

// svcFindingFromAssetOther 把流水线的非 HTTP 服务结论（banner 识别）折算成
// 服务维度落库形态；端口非法（非数字 / 越界）返回错误由调用方跳过。
func svcFindingFromAssetOther(r pipeline.AssetOther) (svcFinding, error) {
	port, err := strconv.Atoi(strings.TrimSpace(r.Port))
	if err != nil || port <= 0 || port > 65535 {
		return svcFinding{}, fmt.Errorf("端口非法: %q", r.Port)
	}
	tls := port == 443 || port == 8443
	return svcFinding{Host: r.Host, Port: port, Protocol: r.Service, TLS: tls, Version: r.Version}, nil
}

// handleResult 把一条流水线结果归并为「结果页记录 + 资产域记录 + 计数」，
// 返回要落 scan_results 的记录；skip=true 表示该结果无需继续（越界/无信息量）。
func (s *streamRun) handleResult(result interface{}) (*models.ScanResult, bool) {
	var scanResult *models.ScanResult
	switch r := result.(type) {
	case pipeline.SubdomainResult:
		s.subdomainCount++
		if s.subdomainCount%25 == 0 {
			s.pushLog("subdomain", "info", fmt.Sprintf("子域名收集：累计发现 %d 个子域名", s.subdomainCount))
		}
		// 字典学习：相对根域的首标签（爆破词位置），任务内去重后计频，
		// 根域按 (标签, 根域) 对全记（子域词表反哺的独立根域数事实源）。
		if lbl := ExtractSubdomainLabel(r.Host, r.RootDomain); lbl != "" {
			if s.learningSubRoots[lbl] == nil {
				s.learningSubRoots[lbl] = map[string]bool{}
			}
			if root := strings.ToLower(strings.TrimSpace(r.RootDomain)); root != "" {
				s.learningSubRoots[lbl][root] = true
			}
		}
		if r.URL != "" && s.taskScope.AllowsURL(r.URL) {
			s.crawledRoutes = append(s.crawledRoutes, CrawledEndpoint{URL: r.URL, Method: "GET", StatusCode: r.StatusCode})
		}
		rec, ok := rawRecordFromScan(r.URL, r.Host, "https", r.StatusCode, r.Title, firstIP(r.IPs), r.Technologies)
		if !ok {
			// 子域本身就是站点：URL/状态码缺失（DNS-only、未探活）或 URL 非法时，
			// 用 host 兜底建 DNS-only 资产，避免"结果页有子域、资产页没有"。
			h := strings.TrimSpace(r.Host)
			if h == "" {
				rec = repo.RawRecord{}
			} else {
				rec = repo.RawRecord{
					Source:   "scan",
					Host:     h,
					Protocol: "https",
					Value:    "https://" + h,
					IP:       firstIP(r.IPs),
					Evidence: map[string]any{
						"dns_only": true, "verified": false, "subdomain": true,
					},
				}
				ok = true
			}
		}
		if ok && s.taskScope.AllowsHost(rec.Host) {
			rec.Server = r.WebServer
			if rec.Evidence == nil {
				rec.Evidence = map[string]any{}
			}
			// 标记「这是子域发现」供本机/远程统一资产链自动入种子；与 rawRecordFromScan 的
			// HTTP 资产形态无关，新根域仍由 autoSeedCandidates 拦在人工候选侧。
			rec.Evidence["subdomain"] = true
			if r.Source != "" {
				if rec.Evidence == nil {
					rec.Evidence = map[string]any{}
				}
				// 发现来源进证据不改 rec.Source：dedup_key 含 source，
				// 改了会让同一 URL 被多引擎发现时裂成多行证据。
				rec.Evidence["discovered_by"] = r.Source
			}
			// 技术栈随记录进资产域（见 ingestAssetRecords）：ImportRecords 按规则名写
			// fingerprint_hits、合并 sites.tech 并置 tech_status='done'。
			s.assetRecords = append(s.assetRecords, rec)
		}
		// 更新进度追踪器
		if tracker := s.scanPipe.GetProgressTracker(); tracker != nil {
			tracker.IncrementModuleOutput("SubdomainScan", 1)
		}
		scanResult = subdomainScanResult(s.task, r)
		// 历史解析记录：随结果行上传（节点网关回放进 dns_history），有库的
		// 角色（all-in-one）当场直写。带超时，库慢不拖流水线。
		if recs := dnsHistoryInputsFromData(scanResult.Data); len(recs) > 0 {
			ictx, icancel := context.WithTimeout(s.ctx, 15*time.Second)
			if _, err := IngestDNSHistory(ictx, s.task.ProjectID, recs); err != nil {
				log.Printf("[TaskExecutor] 历史解析入库失败（留给网关回放）: %v", err)
			}
			icancel()
		}

	case pipeline.DomainSkip:
		// 记录 CDN 信息，稍后更新子域名结果
		if r.IsCDN && r.CDN != "" {
			s.cdnInfo[r.Domain] = r.CDN
		}
		// DomainSkip 不需要单独存储，它的信息会合并到子域名结果中

	case pipeline.PortAlive:
		if r.Port != "" {
			s.portCount++
			if s.portCount%50 == 0 {
				s.pushLog("port_scan", "info", fmt.Sprintf("端口扫描：累计发现 %d 个开放端口", s.portCount))
			}
			scanResult = &models.ScanResult{
				TaskID:      s.task.ID,
				WorkspaceID: s.task.WorkspaceID,
				Type:        models.ResultTypePort,
				Source:      "gogo",
				Data: map[string]interface{}{
					"host":    r.Host,
					"ip":      r.IP,
					"port":    r.Port,
					"service": r.Service,
				},
				CreatedAt: time.Now(),
			}
			// 开放端口只落任务结果，不进资产域（见 ingestAssetRecords）。
		}

	case pipeline.AssetHttp:
		if rec, ok := rawRecordFromScan(r.URL, r.Host, "https", r.StatusCode, r.Title, r.IP, r.Technologies); ok && s.taskScope.AllowsHost(rec.Host) {
			rec.Server = r.Server
			rec.BodyHash = r.BodyHash
			rec.CertOrg = r.CertOrg
			rec.CertNotAfter = r.CertNotAfter
			rec.CookieNames = r.CookieNames
			rec.JSFrameworks = r.JSFrameworks
			rec.APIHosts = r.APIHosts
			// 指纹随记录进资产域（见 ingestAssetRecords）：Fingerprints 是命中的规则名，
			// ImportRecords 据此按 name 映射 rule_id 写 fingerprint_hits；Tech 是技术栈画像，
			// 合并进 sites.tech 并置 tech_status='done'。图标仍由探活复核
			//（IconService.Save）按 sha256 去重写 asset_icons。
			rec.Fingerprints = r.Fingerprints
			s.assetRecords = append(s.assetRecords, rec)
		}
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeService,
			Source:      "fingerprint",
			Data: map[string]interface{}{
				"url":          r.URL,
				"host":         r.Host,
				"ip":           r.IP,
				"port":         r.Port,
				"title":        r.Title,
				"status_code":  r.StatusCode,
				"server":       r.Server,
				"technologies": r.Technologies,
				"fingerprints": r.Fingerprints,
				"dev_findings": r.DevFindings,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.AssetOther:
		// 非 HTTP 服务指纹（SSH/FTP/MySQL 等 banner）：此前没有消费方，
		// 识别结果被整体丢弃。落结果页供端口/服务视图查看。
		if f, ferr := svcFindingFromAssetOther(r); ferr == nil {
			s.svcFindings = append(s.svcFindings, f)
		}
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeService,
			Source:      "fingerprint",
			Data: map[string]interface{}{
				"host":    r.Host,
				"ip":      r.IP,
				"port":    r.Port,
				"service": r.Service,
				"banner":  r.Banner,
				"version": r.Version,
				"type":    "other",
			},
			CreatedAt: time.Now(),
		}

	case pipeline.VulnResult:
		s.vulnCount++
		// 漏洞发现即时入日志：按严重度定级别（严重/高危=错误，中危=警告）
		switch strings.ToLower(r.Severity) {
		case "critical", "high":
			s.pushLog("vuln_scan", "error", fmt.Sprintf("发现%s漏洞 %s @ %s", sevCN(r.Severity), r.Name, r.Target))
		case "medium":
			s.pushLog("vuln_scan", "warn", fmt.Sprintf("发现中危漏洞 %s @ %s", r.Name, r.Target))
		default:
			s.pushLog("vuln_scan", "info", fmt.Sprintf("发现漏洞 %s @ %s", r.Name, r.Target))
		}
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeVuln,
			Source:      r.Source,
			Data: map[string]interface{}{
				"vuln_id":     r.VulnID,
				"name":        r.Name,
				"target":      r.Target,
				"severity":    r.Severity,
				"description": r.Description,
				"evidence":    r.Evidence,
				"remediation": r.Remediation,
				"reference":   r.Reference,
				"matched_at":  r.MatchedAt,
				"request":     r.Request,
				"response":    r.Response,
				"vuln_type":   r.VulnType,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.VulnCoverageResult:
		// 覆盖回执只作为账本/审计结果，不是漏洞命中，不计入 vulnCount，也不触发
		// 高危通知。模板执行是否完整由 pocengine 明确上报，不能从“无命中”推断。
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeVulnCoverage,
			Source:      "neutron",
			Data: map[string]interface{}{
				"target":         r.Target,
				"templates":      r.Templates,
				"pairs_total":    r.PairsTotal,
				"pairs_matched":  r.PairsMatched,
				"pairs_clean":    r.PairsClean,
				"pairs_executed": r.PairsExecuted,
				"pairs_failed":   r.PairsFailed,
				"complete":       r.Complete,
				"reason":         r.Reason,
				"warnings":       r.Warnings,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.UrlResult:
		if !s.taskScope.AllowsURL(r.Output) {
			return nil, true
		}
		// 静态资源即使绕过爬虫侧过滤也不入库：这是最后一道闸。
		if scope.IsStaticAsset(r.Output) || scope.IsNoisyCrawlerURL(r.Output) {
			return nil, true
		}
		s.urlCount++
		if s.urlCount%100 == 0 {
			s.pushLog("crawler", "info", fmt.Sprintf("Web 爬虫：累计发现 %d 个 URL", s.urlCount))
		}
		// 字典学习：目录扫描/爬虫发现的路径归一后计频（去 ID 段与文件名）。
		if p := ExtractLearnedPath(r.Output); p != "" {
			s.learningPaths[p] = struct{}{}
		}
		s.crawledRoutes = append(s.crawledRoutes, CrawledEndpoint{
			URL: r.Output, Method: r.Method, StatusCode: r.StatusCode,
		})
		// 爬虫 / 目录扫描发现的 URL 只进 site_routes（上方 crawledRoutes → SaveRoutes），
		// 不逐条写 raw_records（见 ingestAssetRecords）。
		// 根据 Source 区分结果类型
		var resultType models.ResultType
		switch r.Source {
		case "dirscan":
			resultType = models.ResultTypeDirScan
		case "katana":
			resultType = models.ResultTypeCrawler
		default:
			resultType = models.ResultTypeURL
		}
		// 规范化 URL（移除默认端口）
		normalizedURL := normalizeURL(r.Output)
		normalizedInput := normalizeURL(r.Input)
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        resultType,
			Source:      r.Source,
			Data: map[string]interface{}{
				"url":          normalizedURL,
				"input":        normalizedInput,
				"target":       normalizedInput, // 同时存储 target 字段供前端显示
				"method":       r.Method,
				"source":       r.Source,
				"crawler":      r.Source, // 爬虫来源
				"status_code":  r.StatusCode,
				"status":       r.StatusCode, // 兼容前端
				"content_type": r.ContentType,
				"length":       r.Length,
				"size":         r.Length, // 兼容前端
				"tag":          r.Tag,
				"attribute":    r.Attribute,
				"referrer":     r.Referrer,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.SensitiveInfoResult:
		sensitiveData := map[string]interface{}{
			"target":     r.Target,
			"url":        r.URL,
			"type":       r.Type,
			"pattern":    r.Pattern,
			"matches":    r.Matches,
			"location":   r.Location,
			"severity":   r.Severity,
			"confidence": r.Confidence,
		}
		// 命中原文/上下文回查字段（受限）：只在有值时追加，历史结果保持旧形状。
		// 这些字段属于敏感数据，仅经治理权限接口 /api/sensitive-results/:id/body 回查。
		if r.Context != "" {
			sensitiveData["context"] = r.Context
		}
		if r.Line > 0 {
			sensitiveData["line"] = r.Line
		}
		if r.BodyExcerpt != "" {
			sensitiveData["body_excerpt"] = r.BodyExcerpt
			sensitiveData["body_truncated"] = r.BodyTruncated
			sensitiveData["body_size"] = r.BodySize
		}
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeSensitive,
			Source:      r.Source,
			Data:        sensitiveData,
			CreatedAt:   time.Now(),
		}

	case pipeline.VhostResult:
		// vhost 绑定发现：只落结果页供人工确认，不自动建站点
		//（"响应不同形"是弱证据，进资产域要走指纹/爬虫的正式链路）。
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeVhost,
			Source:      r.Source,
			Data: map[string]interface{}{
				"ip":          r.IP,
				"port":        r.Port,
				"domain":      r.Domain,
				"host":        r.Domain,
				"url":         r.URL,
				"target":      r.Domain,
				"title":       r.Title,
				"status_code": r.StatusCode,
				"status":      r.StatusCode,
				"length":      r.Length,
				"source":      r.Source,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.FileLeakResult:
		// 文件泄露检测：强特征命中的备份/敏感文件，直接落结果页。
		normalizedTarget := normalizeURL(r.Target)
		normalizedURL := normalizeURL(r.URL)
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeFileLeak,
			Source:      r.Source,
			Data: map[string]interface{}{
				"target":      normalizedTarget,
				"url":         normalizedURL,
				"input":       normalizedTarget,
				"kind":        r.Kind,
				"name":        r.Name,
				"evidence":    r.Evidence,
				"severity":    r.Severity,
				"status_code": r.StatusCode,
				"status":      r.StatusCode,
				"length":      r.Length,
				"size":        r.Length,
				"source":      r.Source,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.SiteVerdictResult:
		// 站点抗扫形态判定（DirScan 前置探测）：作为站点级字段落 sites.soft404_verdict，
		// 这里只生成结果行；不入目录扫描产出计数，也不重复走资产归并。
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeSiteVerdict,
			Source:      "dirscan",
			Data: map[string]interface{}{
				"origin":       r.Origin,
				"host":         r.Host,
				"class":        r.Class,
				"status":       r.Status,
				"title":        r.Title,
				"content_type": r.ContentType,
				"body_len":     r.BodyLen,
				"reason":       r.Reason,
				"scannable":    r.Scannable,
				"probes":       r.Probes,
				"owner":        r.Owner,
				"layer":        r.Layer,
				"server":       r.Server,
			},
			CreatedAt: time.Now(),
		}

	case pipeline.WihResult:
		// WIH 接口候选探测：结论落 URL 结果（source=wih），只有验证过的
		// （ep.Verified）才并入站点路由并回灌字典学习；unverified 的只进
		// 结果页供人工甄别，不污染资产域（与结果页注释口径一致）。
		// JS 中残留的环境域名（source=js_env_host）登记为结果并回流候选池
		// （IngestEnvHostCandidatesFromResults），不自动探测，人工确认后才作为
		// 新目标/种子进入授权范围。
		for _, origin := range r.EnvHosts {
			envHost := origin
			if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
				envHost = u.Hostname()
			}
			s.resultBatch = append(s.resultBatch, &models.ScanResult{
				TaskID:      s.task.ID,
				WorkspaceID: s.task.WorkspaceID,
				Type:        models.ResultTypeURL,
				Source:      "js_env_host",
				Data: map[string]interface{}{
					"url":     origin,
					"origin":  origin,
					"host":    envHost,
					"input":   normalizeURL(r.Target),
					"target":  normalizeURL(r.Target),
					"source":  "js_env_host",
					"env_tag": true,
				},
				CreatedAt: time.Now(),
			})
		}
		for _, ep := range r.Endpoints {
			if !s.taskScope.AllowsURL(ep.URL) {
				continue
			}
			if scope.IsStaticAsset(ep.URL) || scope.IsNoisyCrawlerURL(ep.URL) {
				continue
			}
			epURL := normalizeURL(ep.URL)
			targetURL := normalizeURL(s.task.Targets[0])
			_ = targetURL
			s.urlCount++
			if ep.Verified {
				s.crawledRoutes = append(s.crawledRoutes, CrawledEndpoint{
					URL: epURL, Method: ep.Method, StatusCode: ep.StatusCode,
				})
				// 反馈闭环：实测可达的接口路径进入字典学习热词，后续任务
				// 的目录扫描/爬虫会优先带上这批路径。
				if p := ExtractLearnedPath(epURL); p != "" {
					s.learningPaths[p] = struct{}{}
				}
			}
			s.resultBatch = append(s.resultBatch, &models.ScanResult{
				TaskID:      s.task.ID,
				WorkspaceID: s.task.WorkspaceID,
				Type:        models.ResultTypeURL,
				Source:      "wih",
				Data: map[string]interface{}{
					"url":          epURL,
					"input":        normalizeURL(r.Target),
					"target":       normalizeURL(r.Target),
					"method":       ep.Method,
					"source":       "wih",
					"status_code":  ep.StatusCode,
					"status":       ep.StatusCode,
					"content_type": ep.ContentType,
					"length":       ep.ContentLength,
					"size":         ep.ContentLength,
					"verified":     ep.Verified,
					"server":       ep.Server,
					"allow":        ep.Allow,
				},
				CreatedAt: time.Now(),
			})
		}
		s.flushResults(false)

	case pipeline.JSAuthHintResult:
		// C 端→B 端权限线索（js_auth_hint）：只登记为结果页线索（verified=false），
		// 其中 admin_host 类线索由 flushResults（控制面直跑）/ PostResults（远程）
		// 回流候选池，人工确认后才进入授权范围；这里不发起任何探测。
		target := normalizeURL(r.Target)
		for _, h := range r.Hints {
			value := strings.TrimSpace(h.Value)
			if value == "" {
				continue
			}
			s.resultBatch = append(s.resultBatch, &models.ScanResult{
				TaskID:      s.task.ID,
				WorkspaceID: s.task.WorkspaceID,
				Type:        models.ResultTypeURL,
				Source:      jsAuthHintResultSource,
				Data: map[string]interface{}{
					"url":        target,
					"input":      target,
					"target":     target,
					"source":     jsAuthHintResultSource,
					"hint_kind":  h.Kind,
					"hint_value": value,
					"value":      value,
					"evidence":   h.Evidence,
					"verified":   false,
				},
				CreatedAt: time.Now(),
			})
		}
		s.flushResults(false)

	case pipeline.TakeoverResult:
		// 接管检测结果：只处理 vulnerable。安全的域名不落结果——
		// 接管检测的语义是"发现可接管"，不是"全部扫过"，
		// 全量落库会让结果表被无信息量的条目占满。
		if !r.Vulnerable {
			return nil, true
		}
		s.takeoverCount++
		scanResult = &models.ScanResult{
			TaskID:      s.task.ID,
			WorkspaceID: s.task.WorkspaceID,
			Type:        models.ResultTypeTakeover,
			Source:      "takeover_scanner",
			Data: map[string]interface{}{
				"subdomain":    r.Domain,
				"cname":        r.CNAME,
				"provider":     r.Service,
				"vulnerable":   true,
				"fingerprints": r.Fingerprints,
				"reason":       r.Reason,
				"severity":     "high",
			},
			CreatedAt: time.Now(),
		}
		// 接管资产写一条变更事件，并沉淀为待复核漏洞：
		// 变更时间线要能回答"什么时候发现它能被接管"，
		// 漏洞域要能让复核流处理这个结论。
		IngestTakeover(s.ctx, s.task, r)
	}
	return scanResult, false
}

// claimExecution 执行认领：false = 已被其他执行器认领（River 重试/重复投递），本执行放弃。
// 认领成功的执行在完成/失败时释放；进程重启残留的 running 认领由 StaleReaper 回收。
func (e *TaskExecutor) claimExecution(task *models.Task) bool {
	if e.taskService == nil {
		return true // 单测/无库场景：跳过认领
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	claimed, err := e.taskService.ClaimExecution(ctx, task.ID.Hex(), e.executorID(), "")
	if err != nil {
		log.Printf("[TaskExecutor] 执行认领失败（保守放弃）: %v", err)
		return false
	}
	if !claimed {
		log.Printf("[TaskExecutor] 任务 %s 已被其他执行器认领，本执行放弃", task.ID.Hex())
	}
	return claimed
}

// releaseExecution 释放执行认领。
func (e *TaskExecutor) releaseExecution(task *models.Task) {
	if e.taskService == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.taskService.ReleaseExecution(ctx, task.ID.Hex()); err != nil {
		log.Printf("[TaskExecutor] 释放执行认领失败: %v", err)
	}
}

// executorID 本执行器的分配凭证身份。
func (e *TaskExecutor) executorID() string {
	if e.nodeName != "" {
		return e.nodeName
	}
	if e.nodeID != "" {
		return e.nodeID
	}
	return "master"
}

// logAction 任务动作日志：master 直接落库；worker 经网关上报（无库）。
func (e *TaskExecutor) logAction(task *models.Task, category, level, message string) {
	if e.taskService == nil {
		return
	}
	// master=taskRepo 直写；worker=remoteTaskStore 经网关上报（无库）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.taskService.AddLogCategory(ctx, task.ID.Hex(), category, level, message, ""); err != nil {
		log.Printf("[TaskExecutor] 动作日志写入失败: %v", err)
	}
}

// sevCN 严重度中文（报告包里已有同款映射，executor 侧独立小写比较）。
func sevCN(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	}
	return s
}

// updateProgress 更新任务进度（简单版本）
func (e *TaskExecutor) updateProgress(task *models.Task, progress int) {
	// 执行器的纯扫描逻辑允许被单测直接调用（没有 taskService 时不落库）
	if e.taskService == nil {
		return
	}
	e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{
		"progress": progress,
	})
}

// updateProgressWithDetails 更新任务进度（详细版本）
func (e *TaskExecutor) updateProgressWithDetails(task *models.Task, report *pipeline.ProgressReport) {
	if report == nil {
		return
	}

	// 构建进度详情
	progressDetails := map[string]interface{}{
		"current_module":      report.CurrentModule,
		"elapsed_time":        report.ElapsedTime,
		"estimated_time_left": report.EstimatedTimeLeft,
		"total_results":       report.TotalResults,
	}

	// 模块进度
	moduleProgress := make(map[string]interface{})
	for name, mp := range report.ModuleProgresses {
		entry := map[string]interface{}{
			"status":    mp.Status,
			"progress":  mp.Progress,
			"total":     mp.TotalItems,
			"processed": mp.ProcessedItems,
			"output":    mp.OutputItems,
		}
		// failed 态附失败原因（FailModule 写入；completed/pending 无此键）
		if mp.Error != "" {
			entry["error"] = mp.Error
		}
		moduleProgress[name] = entry
	}
	progressDetails["modules"] = moduleProgress

	e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{
		"progress":         report.OverallProgress,
		"progress_details": progressDetails,
	})
}

// saveResults 保存扫描结果
func (e *TaskExecutor) saveResults(task *models.Task, results []models.ScanResult) {
	for i := range results {
		r := &results[i]
		r.TaskID = task.ID
		r.WorkspaceID = task.WorkspaceID
		if err := e.resultService.CreateResult(r); err != nil {
			log.Printf("[TaskExecutor] Failed to save result: %v", err)
		}
	}
}

// completeTask 完成任务
func (e *TaskExecutor) completeTask(task *models.Task, jobID int64, resultCount int) {
	e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{
		"status":       models.TaskStatusCompleted,
		"progress":     100,
		"completed_at": time.Now(),
		"result_count": resultCount,
	})
	e.logAction(task, string(task.Type), "success", fmt.Sprintf("执行完成，产出 %d 条结果", resultCount))
	log.Printf("[TaskExecutor] Task %s completed with %d results", task.ID.Hex(), resultCount)
	e.finishJob(jobID, "")

	// 任务完成即节流重建关系图谱（与探活批次结案共用节流；失败只记日志）
	RebuildRelationsIfDue(task.ProjectID)

	// 阶段子任务完成 → 推进信息收集计划。remote worker 不持库，跳过；
	// master 派单模式由 30s reconciler 兜底。
	if !e.remote {
		// 漏洞安全复测收尾：只有任务确实已完成才允许按完整覆盖账本关闭旧漏洞。
		fctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if n, err := FinalizeVulnCoverageForTask(fctx, task.ID.Hex()); err != nil {
			log.Printf("[TaskExecutor] 漏洞复测自动关闭部分失败 task=%s: %v", task.ID.Hex(), err)
		} else if n > 0 {
			log.Printf("[TaskExecutor] 漏洞复测自动关闭 task=%s: %d 条旧漏洞转 fixed（完整覆盖未复现）", task.ID.Hex(), n)
		}
		cancel()

		GetCollectionPlanService().OnStageDone(task, string(models.TaskStatusCompleted))

		// 原文快照 + Gate 影子入队：异步、独立超时，失败不影响任务完成。
		// gate_mode=off 时 IngestTaskRaw 会立即返回，不产生额外 IO。
		taskCopy := *task
		GoSafe("ingest-task-raw", func() {
			ingestCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			IngestTaskRaw(ingestCtx, &taskCopy)
		})
	}

	// 远程 worker 只负责执行，通知由平台在派单完成时统一发。
	if e.remote {
		return
	}
	// 发送通知
	summary := fmt.Sprintf("扫描任务已完成\n目标: %v\n结果数量: %d", task.Targets, resultCount)
	stats := map[string]interface{}{
		"result_count": resultCount,
		"targets":      task.Targets,
		"type":         task.Type,
	}
	notify.GetGlobalManager().NotifyTaskComplete(task.Name, task.ID.Hex(), true, summary, stats)
}

// failTask 任务失败
func (e *TaskExecutor) failTask(task *models.Task, jobID int64, errMsg string) {
	e.taskService.UpdateTask(task.ID.Hex(), map[string]interface{}{
		"status":       models.TaskStatusFailed,
		"completed_at": time.Now(),
		"last_error":   errMsg,
	})
	e.logAction(task, string(task.Type), "error", "执行失败："+errMsg)
	log.Printf("[TaskExecutor] Task %s failed: %s", task.ID.Hex(), errMsg)
	e.finishJob(jobID, errMsg)

	// 部分失败继续：当前阶段记 failed，由编排服务决定是否推进下一阶段。
	if !e.remote {
		GetCollectionPlanService().OnStageDone(task, string(models.TaskStatusFailed))
	}

	if e.remote {
		return
	}
	// 发送通知
	summary := fmt.Sprintf("扫描任务失败\n目标: %v\n错误: %s", task.Targets, errMsg)
	stats := map[string]interface{}{
		"error":   errMsg,
		"targets": task.Targets,
		"type":    task.Type,
	}
	notify.GetGlobalManager().NotifyTaskComplete(task.Name, task.ID.Hex(), false, summary, stats)
}

// executorIsIPAddress 判断是否为 IP 地址 (executor专用)
func executorIsIPAddress(s string) bool {
	return net.ParseIP(s) != nil
}

// normalizeURL 规范化 URL（移除默认端口）
func normalizeURL(rawURL string) string {
	if rawURL == "" {
		return rawURL
	}

	// 移除 :443 (HTTPS 默认端口)
	if len(rawURL) > 4 {
		// https://example.com:443/path -> https://example.com/path
		rawURL = strings.Replace(rawURL, ":443/", "/", 1)
		// https://example.com:443 -> https://example.com
		if strings.HasSuffix(rawURL, ":443") {
			rawURL = rawURL[:len(rawURL)-4]
		}
	}

	// 移除 :80 (HTTP 默认端口)
	if len(rawURL) > 3 {
		// http://example.com:80/path -> http://example.com/path
		rawURL = strings.Replace(rawURL, ":80/", "/", 1)
		// http://example.com:80 -> http://example.com
		if strings.HasSuffix(rawURL, ":80") {
			rawURL = rawURL[:len(rawURL)-3]
		}
	}

	return rawURL
}

// subdomainScanResult 把流水线子域结果映射成结果行。
// 原始发现和 HTTP 探测后的增强回写共用同一份结构，去重键都是 subdomain。
func subdomainScanResult(task *models.Task, r pipeline.SubdomainResult) *models.ScanResult {
	data := map[string]interface{}{
		"subdomain":    r.Host,
		"domain":       r.Domain,
		"root_domain":  r.RootDomain,
		"ips":          r.IPs,
		"cnames":       r.CNAMEs,
		"title":        r.Title,
		"status_code":  r.StatusCode,
		"web_server":   r.WebServer,
		"technologies": r.Technologies,
		"cdn":          r.CDN,
		"cdn_name":     r.CDNName,
		"url":          r.URL,
		"alive":        r.StatusCode > 0,
	}
	// 被动源附带的历史解析：worker 不连库，记录只能搭结果上传这条路
	// 到 master，由节点网关回放进 dns_history（service/dns_history_ingest.go）。
	if h := dnsHistoryData(r.History); len(h) > 0 {
		data[dnsHistoryKey] = h
	}
	return &models.ScanResult{
		TaskID:      task.ID,
		WorkspaceID: task.WorkspaceID,
		Type:        models.ResultTypeSubdomain,
		Source:      r.Source,
		Data:        data,
		CreatedAt:   time.Now(),
	}
}

// rawRecordFromScan 把一条扫描结果转成资产原始记录。
// URL 优先；S1/domain_only 阶段的纯 DNS 子域没有 URL/状态码，用 host 兜底建站点，
// 在证据里标 dns_only，避免「结果页有、资产页没有」，也避免和已探活站点混淆。
func rawRecordFromScan(rawURL, host, defaultProto string, status int, title, ip string, tech []string) (repo.RawRecord, bool) {
	rawURL = strings.TrimSpace(rawURL)
	host = strings.TrimSpace(host)
	dnsOnly := false
	if rawURL == "" {
		if host == "" {
			return repo.RawRecord{}, false
		}
		proto := defaultProto
		if proto == "" {
			proto = "https"
		}
		rawURL = proto + "://" + host
		dnsOnly = status == 0
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return repo.RawRecord{}, false
	}
	h := u.Hostname()
	proto := u.Scheme
	if proto == "" {
		proto = defaultProto
	}
	if proto == "" {
		proto = "https"
	}
	port := 0
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}

	evidence := map[string]any{}
	if len(tech) > 0 {
		evidence["tech"] = tech
	}
	if dnsOnly {
		evidence["dns_only"] = true
		evidence["verified"] = false
	}
	return repo.RawRecord{
		Source:     "scan",
		Host:       h,
		Port:       port,
		Protocol:   proto,
		Value:      rawURL,
		StatusCode: status,
		Title:      title,
		IP:         ip,
		Tech:       tech,
		Evidence:   evidence,
	}, true
}

// rawRecordFromPort 把开放端口转成资产原始记录。
// HTTP/HTTPS 之外的服务用服务名做 scheme（ssh/ftp/...），无法识别时记 tcp；
// 站点仍按 host 归并，这些端口最终进 site_endpoints。
func rawRecordFromPort(host string, port int, service, ip string) (repo.RawRecord, bool) {
	host = strings.TrimSpace(host)
	if host == "" || port <= 0 || port > 65535 {
		return repo.RawRecord{}, false
	}
	svc := strings.ToLower(strings.TrimSpace(service))
	// site_endpoints 的 scheme 只收 http/https/tcp；具体服务名留在 evidence。
	proto := "tcp"
	switch {
	case strings.Contains(svc, "https"):
		proto = "https"
	case strings.Contains(svc, "http"):
		proto = "http"
	case svc != "" && svc != "unknown":
		proto = "tcp"
	case port == 443 || port == 8443:
		proto = "https"
	case port == 80 || port == 8080 || port == 8000 || port == 8008 || port == 3000 || port == 5000:
		proto = "http"
	}
	evidence := map[string]any{}
	if svc != "" {
		evidence["service"] = svc
	}
	return repo.RawRecord{
		Source:   "scan",
		Host:     host,
		Port:     port,
		Protocol: proto,
		Value:    net.JoinHostPort(host, strconv.Itoa(port)),
		IP:       strings.TrimSpace(ip),
		Evidence: evidence,
	}, true
}

func firstIP(ips []string) string {
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}
