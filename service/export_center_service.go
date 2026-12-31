package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// 导出中心（异步导出任务）服务。
//
// 设计要点：
//   - 全局单 worker 顺序消费队列，避免低配服务器上并发构建多个大 xlsx 占满内存；
//     每个作业的构建受 jobTimeout 限制（默认 10 分钟），超时记 failed。
//   - 状态机：queued →(进度 20) running →(构建完成 进度 80) → succeeded(100) / failed。
//     状态推进全部走条件 UPDATE（MarkRunning/MarkSucceeded/MarkFailed），并与删除接口
//     的 `status <> 'running'` 条件配合，避免 worker 与 HTTP 操作互相踩踏。
//   - 文件只保存在导出目录（默认 <数据根目录>/exports，0700 目录 / 0644 文件，写临时
//     文件后 rename 原子落盘）；文件名由服务生成且只含安全字符，下载只按 DB 记录定位
//     并校验文件确实位于导出目录内（拒绝软链接与路径穿越）。
//   - 成功作业保留 ExportJobTTL（7 天）后由定时清理（默认每 10 分钟）或列表/启动时顺便
//     清理；失败作业保留 ExportFailedRetention；清理失败不会删除记录，下轮重试。
//   - 每用户 queued+running 上限 ExportMaxPendingPerUser（默认 3），超限返回
//     ErrExportTooMany（HTTP 200 + 业务码 1012）。
//   - 启动恢复（ResumeExportJobs）：上次进程遗留的 running 统一标 failed（新作业可重试），
//     queued 重新入队；随后启动 worker 与清理协程（协程经 GoSafe 启动并由 Stop 取消）。

const (
	// ExportJobTimeout 单个导出作业的构建超时。
	ExportJobTimeout = 10 * time.Minute
	// ExportJobTTL 成功导出文件的可下载保留期。
	ExportJobTTL = 7 * 24 * time.Hour
	// ExportMaxPendingPerUser 每个用户允许同时处于 queued/running 的导出任务数。
	ExportMaxPendingPerUser = 3
	// ExportQueueCapacity 进程内待处理队列容量（远大于单用户积压上限）。
	ExportQueueCapacity = 64

	exportCleanupInterval = 10 * time.Minute
	exportCleanupBatch    = 200
	exportProgressStarted = 20
	exportProgressBuilt   = 80
	exportMaxErrorRunes   = 500

	exportInterruptedMessage = "服务重启导致导出中断，请重试"
	exportQueueFullMessage   = "导出队列已满，请稍后重试"
	exportFileNameLayout     = "20060102-150405"
	exportDirMode            = 0o700
	exportFileMode           = 0o644
)

// 服务层错误。HTTP 层映射：
// ErrExportInvalidParams→400，ErrExportForbidden→403，ErrExportNotFound→404，
// ErrExportConflict/ErrExportNotReady/ErrExportFailed→409，ErrExportExpired→410，
// ErrExportTooMany→HTTP 200 + 业务码 1012。
var (
	ErrExportInvalidParams = errors.New("导出参数无效")
	ErrExportForbidden     = errors.New("无权执行该导出操作")
	ErrExportNotFound      = errors.New("导出任务不存在")
	ErrExportConflict      = errors.New("导出任务当前状态不允许该操作")
	ErrExportNotReady      = errors.New("导出任务尚未完成")
	ErrExportFailed        = errors.New("导出任务失败，没有可下载的文件")
	ErrExportExpired       = errors.New("导出文件已过期")
	ErrExportTooMany       = errors.New("待处理导出任务过多")
)

// ExportBuilder 导出构建器（*MultiExportService 实现；测试可注入返回固定数据/错误的 mock）。
type ExportBuilder interface {
	BuildTaskWorkbook(ctx context.Context, taskID string) (*MultiExportResult, error)
	BuildAssetsWorkbook(ctx context.Context, q repo.AssetQuery) (*MultiExportResult, error)
}

// ExportJobStore 导出任务存储（*repo.ExportJobRepo 实现；测试可注入内存 fake）。
type ExportJobStore interface {
	EnsureExportJobsSchema(ctx context.Context) error
	Create(ctx context.Context, job *repo.ExportJob) error
	Get(ctx context.Context, id string) (*repo.ExportJob, error)
	List(ctx context.Context, f repo.ExportJobFilter) ([]*repo.ExportJob, int64, error)
	MarkRunning(ctx context.Context, id string, progress int) (bool, error)
	UpdateProgress(ctx context.Context, id string, progress int) (bool, error)
	MarkSucceeded(ctx context.Context, id, fileName, filePath string, fileSize int64, expiresAt time.Time) (bool, error)
	MarkFailed(ctx context.Context, id, msg string) (bool, error)
	Delete(ctx context.Context, id string) (bool, error)
	CountPendingByUser(ctx context.Context, createdBy string) (int64, error)
	ListByStatus(ctx context.Context, status string, limit int) ([]*repo.ExportJob, error)
	ListExpired(ctx context.Context, now time.Time, limit int) ([]*repo.ExportJob, error)
}

// exportInterruptedRecoverer 可选能力：真正仓储能把所有 running 任务标 failed。
type exportInterruptedRecoverer interface {
	RecoverInterrupted(ctx context.Context, errMsg string) (int64, error)
}

// ExportActor 执行导出操作的用户上下文。
// AllScope 为 true（admin / operator）时可访问所有用户的导出任务；否则只能看到并操作
// created_by == UserID 的作业。对越权访问他人作业统一返回 ErrExportNotFound（404），
// 不暴露任务是否存在。
type ExportActor struct {
	UserID   string
	Role     string
	AllScope bool
}

// taskExportParams 任务导出参数（job.params JSON）。
type taskExportParams struct {
	TaskID string `json:"task_id"`
}

// ExportCenterService 是导出中心的核心服务，可安全地被多个 HTTP goroutine 并发调用。
type ExportCenterService struct {
	store      ExportJobStore
	builder    ExportBuilder
	dir        string
	now        func() time.Time
	jobTimeout time.Duration
	ttl        time.Duration
	maxPending int
	queue      chan string

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewExportCenterService 构造服务。builder 为 nil 时作业构建必失败（仅测试/降级场景）；
// store 为 nil 时使用 repo.NewExportJobRepo()；dir 为空时使用默认导出目录。
// 构造不会建立数据库连接，也不会启动任何 goroutine；需要 Start/ResumeExportJobs 启动。
func NewExportCenterService(builder ExportBuilder, store ExportJobStore, dir string) *ExportCenterService {
	if store == nil {
		store = repo.NewExportJobRepo()
	}
	return &ExportCenterService{
		store:      store,
		builder:    builder,
		dir:        strings.TrimSpace(dir),
		now:        time.Now,
		jobTimeout: ExportJobTimeout,
		ttl:        ExportJobTTL,
		maxPending: ExportMaxPendingPerUser,
		queue:      make(chan string, ExportQueueCapacity),
	}
}

var (
	defaultExportCenterMu sync.Mutex
	defaultExportCenter   *ExportCenterService
)

// DefaultExportCenter 进程级默认服务（延迟构造，不启动 goroutine / 不连库）。
func DefaultExportCenter() *ExportCenterService {
	defaultExportCenterMu.Lock()
	defer defaultExportCenterMu.Unlock()
	if defaultExportCenter == nil {
		defaultExportCenter = NewExportCenterService(NewMultiExportService(), nil, "")
	}
	return defaultExportCenter
}

// ResumeExportJobs 包级入口：由 router/启动流程调用。对默认服务执行
// EnsureExportJobsSchema → 启动 worker/清理协程 → 恢复 queued 作业 → 清理过期文件。
// ctx 应传长生命周期上下文（如 context.Background() 或应用根 ctx），worker 生命周期绑定于它；
// 重复调用是幂等的（已启动时只重新入队 queued 并清理一次）。
func ResumeExportJobs(ctx context.Context) error {
	return DefaultExportCenter().ResumeExportJobs(ctx)
}

// Start 幂等启动后台 worker 与过期清理协程，并确保表结构存在。不恢复队列（恢复用
// ResumeExportJobs；测试/嵌入式场景可先 Start 再创建作业）。ctx 为 nil 时使用 Background。
func (s *ExportCenterService) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.EnsureExportJobsSchema(ctx); err != nil {
		return err
	}
	if s.started {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.started = true
	s.wg.Add(2)
	GoSafe("export-center-worker", func() {
		defer s.wg.Done()
		s.workerLoop(runCtx)
	})
	GoSafe("export-center-cleaner", func() {
		defer s.wg.Done()
		s.cleanerLoop(runCtx)
	})
	return nil
}

// Stop 通知后台 worker 与清理协程退出（不等待当前构建结束；需要等待请调用 Wait）。
func (s *ExportCenterService) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.started = false
}

// Wait 等待后台 goroutine 全部退出（当前正在构建的作业会先被 timeout/ctx 取消）。
func (s *ExportCenterService) Wait() { s.wg.Wait() }

func (s *ExportCenterService) isStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// ResumeExportJobs 启动恢复：确保表结构、把上次进程遗留的 running 标 failed（新作业
// 可重试）、启动 worker/清理协程、把仍为 queued 的作业重新入队、清理过期文件。
func (s *ExportCenterService) ResumeExportJobs(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.store.EnsureExportJobsSchema(ctx); err != nil {
		return err
	}
	// 1) 中断的 running → failed。单进程内单 worker，running 记录只可能是上次进程遗留。
	if rec, ok := s.store.(exportInterruptedRecoverer); ok {
		if n, err := rec.RecoverInterrupted(ctx, exportInterruptedMessage); err != nil {
			log.Printf("export-center: 恢复中断作业失败: %v", err)
		} else if n > 0 {
			log.Printf("export-center: 已将 %d 个中断的导出任务标记为失败", n)
		}
	} else {
		for {
			jobs, err := s.store.ListByStatus(ctx, repo.ExportStatusRunning, 500)
			if err != nil {
				log.Printf("export-center: 查询中断作业失败: %v", err)
				break
			}
			n := 0
			for _, job := range jobs {
				if job == nil {
					continue
				}
				ok, err := s.store.MarkFailed(ctx, job.ID, exportInterruptedMessage)
				if err != nil {
					log.Printf("export-center: 标记中断作业 %s 失败: %v", job.ID, err)
					continue
				}
				if ok {
					n++
				}
			}
			if len(jobs) < 500 || n == 0 {
				break
			}
		}
	}
	// 2) 启动后台协程（幂等）。
	if err := s.Start(ctx); err != nil {
		return err
	}
	// 3) queued 重新入队。
	s.requeueQueued(ctx)
	// 4) 顺手清理过期文件；失败只记日志，不影响启动。
	if _, err := s.CleanupExpired(ctx); err != nil && ctx.Err() == nil {
		log.Printf("export-center: 启动清理过期导出失败: %v", err)
	}
	return nil
}

func (s *ExportCenterService) requeueQueued(ctx context.Context) {
	for {
		jobs, err := s.store.ListByStatus(ctx, repo.ExportStatusQueued, 500)
		if err != nil {
			log.Printf("export-center: 查询待处理导出任务失败: %v", err)
			return
		}
		added := 0
		for _, job := range jobs {
			if job == nil {
				continue
			}
			if s.enqueue(job.ID) {
				added++
			}
		}
		// 不足一批，或队列已满（worker 起来后会被消费，不在此死循环）。
		if len(jobs) < 500 || added == 0 {
			return
		}
	}
}

// enqueue 非阻塞入队。队列满（极端积压）返回 false，由调用方决定标记失败。
func (s *ExportCenterService) enqueue(id string) bool {
	select {
	case s.queue <- id:
		return true
	default:
		return false
	}
}

func (s *ExportCenterService) workerLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.queue:
			if ctx.Err() != nil {
				return
			}
			s.processJob(ctx, id)
		}
	}
}

func (s *ExportCenterService) cleanerLoop(ctx context.Context) {
	if _, err := s.CleanupExpired(ctx); err != nil && ctx.Err() == nil {
		log.Printf("export-center: 清理过期导出失败: %v", err)
	}
	ticker := time.NewTicker(exportCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.CleanupExpired(ctx); err != nil && ctx.Err() == nil {
				log.Printf("export-center: 清理过期导出失败: %v", err)
			}
		}
	}
}

// processJob 由单 worker 串行调用：queued→running(20)→构建→80→落盘→succeeded(100)，
// 任一步失败记 failed（error 截断到 exportMaxErrorRunes 个字符）。
func (s *ExportCenterService) processJob(ctx context.Context, id string) {
	if id == "" {
		return
	}
	if err := s.store.EnsureExportJobsSchema(ctx); err != nil {
		log.Printf("export-center: 作业 %s 初始化表结构失败: %v", id, err)
		return
	}
	ok, err := s.store.MarkRunning(ctx, id, exportProgressStarted)
	if err != nil {
		log.Printf("export-center: 作业 %s 置 running 失败: %v", id, err)
		return
	}
	if !ok {
		// 已被删除或不在 queued（重复入队/已处理）：跳过，不做任何状态回写。
		return
	}
	job, err := s.store.Get(ctx, id)
	if err != nil || job == nil {
		if err == nil {
			err = repo.ErrNotFound
		}
		s.failJob(ctx, id, "读取导出任务失败: "+err.Error())
		return
	}
	jobCtx, cancel := context.WithTimeout(ctx, s.jobTimeout)
	defer cancel()

	result, fileName, err := s.build(jobCtx, job)
	if err != nil {
		s.failJob(ctx, id, exportUserFacingError(err))
		return
	}
	if _, err := s.store.UpdateProgress(ctx, id, exportProgressBuilt); err != nil {
		// 进度更新失败不阻断构建结果落盘（终态由 MarkSucceeded 条件更新保证）。
		log.Printf("export-center: 作业 %s 更新进度失败: %v", id, err)
	}
	if ctx.Err() != nil {
		// 服务正在停止：不落盘，作业保持 running，下次启动恢复时统一标 failed。
		return
	}
	path, err := s.saveFile(fileName, result.Data)
	if err != nil {
		s.failJob(ctx, id, "保存导出文件失败: "+err.Error())
		return
	}
	ok, err = s.store.MarkSucceeded(ctx, id, fileName, path, int64(len(result.Data)), s.now().Add(s.ttl))
	if err != nil {
		// 状态落库失败：删除刚写入的文件，避免产生无主文件。
		_ = os.Remove(path)
		log.Printf("export-center: 作业 %s 落成功状态失败: %v", id, err)
		return
	}
	if !ok {
		// 期间被删除（或状态被外部改动）：回收文件。
		_ = os.Remove(path)
	}
}

func (s *ExportCenterService) failJob(ctx context.Context, id, msg string) {
	msg = truncateExportError(msg)
	if _, err := s.store.MarkFailed(ctx, id, msg); err != nil {
		log.Printf("export-center: 作业 %s 落失败状态失败: %v", id, err)
	}
}

func (s *ExportCenterService) build(ctx context.Context, job *repo.ExportJob) (*MultiExportResult, string, error) {
	if job == nil {
		return nil, "", ErrExportInvalidParams
	}
	if s.builder == nil {
		return nil, "", errors.New("导出构建器未配置")
	}
	switch job.Kind {
	case repo.ExportKindTask:
		var p taskExportParams
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, "", ErrExportInvalidParams
		}
		if !validExportObjectID(strings.TrimSpace(p.TaskID)) {
			return nil, "", ErrExportInvalidParams
		}
		p.TaskID = strings.TrimSpace(p.TaskID)
		res, err := s.builder.BuildTaskWorkbook(ctx, p.TaskID)
		if err != nil {
			return nil, "", err
		}
		if res == nil || len(res.Data) == 0 {
			return nil, "", errors.New("导出内容为空")
		}
		name, err := exportJobFileName(repo.ExportKindTask, job.ID, p.TaskID, s.now())
		if err != nil {
			return nil, "", err
		}
		return res, name, nil
	case repo.ExportKindAssets:
		q, err := decodeAssetQuery(job.Params)
		if err != nil {
			return nil, "", ErrExportInvalidParams
		}
		res, err := s.builder.BuildAssetsWorkbook(ctx, q)
		if err != nil {
			return nil, "", err
		}
		if res == nil || len(res.Data) == 0 {
			return nil, "", errors.New("导出内容为空")
		}
		name, err := exportJobFileName(repo.ExportKindAssets, job.ID, "", s.now())
		if err != nil {
			return nil, "", err
		}
		return res, name, nil
	default:
		return nil, "", ErrExportInvalidParams
	}
}

// CreateTaskExport 创建任务导出作业并立即入队（queued）。taskID 必须是 24 位十六进制。
func (s *ExportCenterService) CreateTaskExport(ctx context.Context, actor ExportActor, taskID string) (*repo.ExportJob, error) {
	taskID = strings.TrimSpace(taskID)
	if !validExportObjectID(taskID) {
		return nil, ErrExportInvalidParams
	}
	params, err := json.Marshal(taskExportParams{TaskID: taskID})
	if err != nil {
		return nil, ErrExportInvalidParams
	}
	return s.createJob(ctx, actor, repo.ExportKindTask, taskID, 0, params)
}

// CreateAssetsExport 创建资产导出作业。params 与同步 /exports/assets.xlsx 的查询参数
// 一一对应（后端字段名兼容 repo.AssetQuery；未知字段忽略）。scope_tier=all 需要 actor.AllScope。
func (s *ExportCenterService) CreateAssetsExport(ctx context.Context, actor ExportActor, params json.RawMessage) (*repo.ExportJob, error) {
	q, err := decodeAssetQuery(params)
	if err != nil {
		return nil, ErrExportInvalidParams
	}
	if q.ScopeTier == "all" && !actor.AllScope {
		return nil, ErrExportForbidden
	}
	stored, err := json.Marshal(q)
	if err != nil {
		return nil, ErrExportInvalidParams
	}
	return s.createJob(ctx, actor, repo.ExportKindAssets, "", q.ProjectID, stored)
}

func (s *ExportCenterService) createJob(ctx context.Context, actor ExportActor, kind, taskID string, projectID int64, params json.RawMessage) (*repo.ExportJob, error) {
	actor.UserID = strings.TrimSpace(actor.UserID)
	if actor.UserID == "" {
		return nil, ErrExportForbidden
	}
	if err := s.store.EnsureExportJobsSchema(ctx); err != nil {
		return nil, err
	}
	// 每用户积压上限：checked-then-insert 在极端并发下可能略超，但作为保守保护足够。
	if s.maxPending > 0 {
		n, err := s.store.CountPendingByUser(ctx, actor.UserID)
		if err != nil {
			return nil, err
		}
		if n >= int64(s.maxPending) {
			return nil, ErrExportTooMany
		}
	}
	now := s.now()
	id := oid.NewObjectID().Hex()
	fileName, err := exportJobFileName(kind, id, taskID, now)
	if err != nil {
		return nil, ErrExportInvalidParams
	}
	job := &repo.ExportJob{
		ID:        id,
		ProjectID: projectID,
		Kind:      kind,
		Params:    append(json.RawMessage(nil), params...),
		Status:    repo.ExportStatusQueued,
		Progress:  0,
		FileName:  fileName,
		CreatedBy: actor.UserID,
		CreatedAt: now.UTC(),
	}
	if err := s.store.Create(ctx, job); err != nil {
		return nil, err
	}
	if !s.enqueue(id) {
		// 队列满：把刚创建的作业标失败并原样返回（状态 failed + error），不返回 5xx，
		// 客户端可按失败作业语义重试。
		s.failJob(ctx, id, exportQueueFullMessage)
		job.Status = repo.ExportStatusFailed
		job.Error = exportQueueFullMessage
		return job, nil
	}
	return job, nil
}

// ApplyActorScope 把用户隔离条件写入过滤条件（非 AllScope 一律按 created_by 过滤，
// 忽略调用方传入的 CreatedBy）。
func (s *ExportCenterService) ApplyActorScope(f *repo.ExportJobFilter, actor ExportActor) {
	if f == nil {
		return
	}
	if actor.AllScope {
		return
	}
	f.CreatedBy = strings.TrimSpace(actor.UserID)
}

// List 列表查询（最新在前）。非 AllScope 用户只能看到自己创建的作业。
// worker 未启动时顺手做一次过期清理；清理失败不影响列表结果。
func (s *ExportCenterService) List(ctx context.Context, actor ExportActor, filter repo.ExportJobFilter) ([]*repo.ExportJob, int64, error) {
	s.ApplyActorScope(&filter, actor)
	// 先清理过期作业再查询，避免把刚删掉的过期行仍返回给调用方。
	if !s.isStarted() {
		if _, cerr := s.CleanupExpired(ctx); cerr != nil && ctx.Err() == nil {
			log.Printf("export-center: 列表时清理过期导出失败: %v", cerr)
		}
	}
	jobs, total, err := s.store.List(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	return jobs, total, nil
}

// Get 取单条作业。访问他人作业（非 AllScope 且 created_by 不匹配）返回 ErrExportNotFound。
func (s *ExportCenterService) Get(ctx context.Context, actor ExportActor, id string) (*repo.ExportJob, error) {
	id = strings.TrimSpace(id)
	if !validExportObjectID(id) {
		return nil, ErrExportNotFound
	}
	job, err := s.store.Get(ctx, id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrExportNotFound
		}
		return nil, err
	}
	if job == nil {
		return nil, ErrExportNotFound
	}
	if !actor.AllScope && job.CreatedBy != strings.TrimSpace(actor.UserID) {
		return nil, ErrExportNotFound
	}
	return job, nil
}

// Retry 仅 failed/succeeded 可重试：新建一条作业（新 id、新的文件名与保留期）并返回。
// 重试不删除原作业/原文件；queued/running 返回 ErrExportConflict。
func (s *ExportCenterService) Retry(ctx context.Context, actor ExportActor, id string) (*repo.ExportJob, error) {
	job, err := s.Get(ctx, actor, id)
	if err != nil {
		return nil, err
	}
	return s.RetryJob(ctx, actor, job)
}

// RetryJob 对已取出的作业（调用方已做权限/可见性校验）发起重试，返回新作业。
func (s *ExportCenterService) RetryJob(ctx context.Context, actor ExportActor, job *repo.ExportJob) (*repo.ExportJob, error) {
	if job == nil {
		return nil, ErrExportNotFound
	}
	if job.Status != repo.ExportStatusFailed && job.Status != repo.ExportStatusSucceeded {
		return nil, ErrExportConflict
	}
	switch job.Kind {
	case repo.ExportKindTask:
		var p taskExportParams
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, ErrExportInvalidParams
		}
		return s.CreateTaskExport(ctx, actor, p.TaskID)
	case repo.ExportKindAssets:
		q, err := decodeAssetQuery(job.Params)
		if err != nil {
			return nil, ErrExportInvalidParams
		}
		if q.ScopeTier == "all" && !actor.AllScope {
			return nil, ErrExportForbidden
		}
		stored, err := json.Marshal(q)
		if err != nil {
			return nil, ErrExportInvalidParams
		}
		return s.createJob(ctx, actor, repo.ExportKindAssets, "", q.ProjectID, stored)
	default:
		return nil, ErrExportInvalidParams
	}
}

// DeleteForActor 删除作业记录及其导出文件。running 禁止删除（ErrExportConflict）；
// 条件删除失败（如检查后被 worker 推进为 running）同样返回 ErrExportConflict。
func (s *ExportCenterService) DeleteForActor(ctx context.Context, actor ExportActor, id string) error {
	job, err := s.Get(ctx, actor, id)
	if err != nil {
		return err
	}
	if job.Status == repo.ExportStatusRunning {
		return ErrExportConflict
	}
	ok, err := s.store.Delete(ctx, job.ID)
	if err != nil {
		return err
	}
	if !ok {
		// 记录可能已被并发删除，或状态刚变为 running：重新读取区分。
		if _, gerr := s.store.Get(ctx, job.ID); errors.Is(gerr, repo.ErrNotFound) {
			return ErrExportNotFound
		}
		return ErrExportConflict
	}
	if job.Status == repo.ExportStatusSucceeded {
		s.removeOwnedFile(job)
	}
	return nil
}

// DownloadPath 校验作业可下载并返回导出目录内文件的绝对路径（供 HTTP 层 c.File 使用）。
//   - queued/running → ErrExportNotReady（409）
//   - failed → ErrExportFailed（409）
//   - 已过期（expires_at <= now）→ ErrExportExpired（410）
//   - 文件缺失/非普通文件/文件名或路径不安全/软链接 → ErrExportNotFound（404）
//
// 文件定位规则：只取 DB 记录的 file_name（缺失时取 file_path 的 basename）并要求其通过
// 安全文件名校验且等于 file_path 的 basename，然后在当前导出目录下拼路径；不直接信任
// DB 中的目录部分，不拼接任何用户输入。
func (s *ExportCenterService) DownloadPath(ctx context.Context, job *repo.ExportJob) (string, error) {
	if job == nil {
		return "", ErrExportNotFound
	}
	switch job.Status {
	case repo.ExportStatusSucceeded:
	case repo.ExportStatusFailed:
		return "", ErrExportFailed
	case repo.ExportStatusQueued, repo.ExportStatusRunning:
		return "", ErrExportNotReady
	default:
		return "", ErrExportFailed
	}
	if job.ExpiresAt != nil && !s.now().Before(*job.ExpiresAt) {
		return "", ErrExportExpired
	}
	return s.resolveExportFilePath(job)
}

// resolveExportFilePath 仅做路径/存在性/类型校验（不看过期与状态），供下载和清理共用。
func (s *ExportCenterService) resolveExportFilePath(job *repo.ExportJob) (string, error) {
	if job == nil || job.FilePath == "" {
		return "", ErrExportNotFound
	}
	fileName := job.FileName
	if fileName == "" {
		fileName = filepath.Base(job.FilePath)
	}
	if err := validateExportFileName(fileName); err != nil {
		return "", ErrExportNotFound
	}
	if filepath.Base(job.FilePath) != fileName {
		return "", ErrExportNotFound
	}
	dir, err := s.exportDir()
	if err != nil {
		return "", err
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", ErrExportNotFound
	}
	candidate := filepath.Join(realDir, fileName)
	if !isPathWithinDir(realDir, candidate) {
		return "", ErrExportNotFound
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return "", ErrExportNotFound
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", ErrExportNotFound
	}
	realPath, err := filepath.EvalSymlinks(candidate)
	if err != nil || !isPathWithinDir(realDir, realPath) {
		return "", ErrExportNotFound
	}
	return candidate, nil
}

func (s *ExportCenterService) removeOwnedFile(job *repo.ExportJob) {
	path, err := s.resolveExportFilePath(job)
	if err != nil {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("export-center: 删除导出文件失败: %v", err)
	}
}

// exportDir 返回导出目录的绝对路径：优先构造时注入的 dir；否则 <datadir.DataRoot()>/exports
// （DataRoot 为空表示数据目录被显式禁用时退回 os.TempDir()/zreark-exports）。
func (s *ExportCenterService) exportDir() (string, error) {
	dir := s.dir
	if dir == "" {
		if root := strings.TrimSpace(datadir.DataRoot()); root != "" {
			dir = filepath.Join(root, "exports")
		} else {
			dir = filepath.Join(os.TempDir(), "zreark-exports")
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("解析导出目录失败: %w", err)
	}
	return abs, nil
}

// ExportDir 返回当前生效的导出目录绝对路径（诊断/测试用）。
func (s *ExportCenterService) ExportDir() (string, error) { return s.exportDir() }

// saveFile 把数据原子写入导出目录：目录 0700、文件 0644；先写同目录临时文件再 rename，
// 避免下载到半截文件。文件名必须通过 validateExportFileName；已存在同名文件时拒绝覆盖。
func (s *ExportCenterService) saveFile(fileName string, data []byte) (string, error) {
	if err := validateExportFileName(fileName); err != nil {
		return "", err
	}
	dir, err := s.exportDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, exportDirMode); err != nil {
		return "", fmt.Errorf("创建导出目录失败: %w", err)
	}
	// 目录本身可能是软链接（如数据目录挂载），解析后以真实目录为边界。
	if realDir, err := filepath.EvalSymlinks(dir); err == nil {
		dir = realDir
	}
	target := filepath.Join(dir, fileName)
	if !isPathWithinDir(dir, target) {
		return "", errors.New("导出文件路径越界")
	}
	if _, err := os.Lstat(target); err == nil {
		return "", errors.New("导出文件已存在")
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("检查导出文件失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".export-*.tmp")
	if err != nil {
		return "", fmt.Errorf("创建导出临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(exportFileMode); err != nil {
		cleanup()
		return "", fmt.Errorf("设置导出文件权限失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return "", fmt.Errorf("写入导出文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("同步导出文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("关闭导出文件失败: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("落盘导出文件失败: %w", err)
	}
	return target, nil
}

// CleanupExpired 清理过期作业：succeeded 且已过期的先删文件（仅当文件确实位于导出目录
// 且通过校验）再删记录；failed 超过保留期的只删记录。文件删除失败则保留记录下轮重试；
// 文件不存在/不安全（不在导出目录内）时直接删记录。返回清理的记录数。
func (s *ExportCenterService) CleanupExpired(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.store.EnsureExportJobsSchema(ctx); err != nil {
		return 0, err
	}
	removed := 0
	for {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		jobs, err := s.store.ListExpired(ctx, s.now(), exportCleanupBatch)
		if err != nil {
			return removed, err
		}
		if len(jobs) == 0 {
			return removed, nil
		}
		progressed := 0
		for _, job := range jobs {
			if job == nil {
				continue
			}
			if job.Status != repo.ExportStatusSucceeded && job.Status != repo.ExportStatusFailed {
				continue
			}
			fileGone := true
			if job.Status == repo.ExportStatusSucceeded {
				path, err := s.resolveExportFilePath(job)
				switch {
				case err == nil:
					if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
						log.Printf("export-center: 清理过期文件失败，保留记录下轮重试: %v", rerr)
						fileGone = false
					}
				case errors.Is(err, ErrExportNotFound):
					// 文件已不存在或不在导出目录内：无需删除文件，直接回收记录。
				default:
					log.Printf("export-center: 解析过期文件路径失败，保留记录下轮重试: %v", err)
					fileGone = false
				}
			}
			if !fileGone {
				continue
			}
			ok, err := s.store.Delete(ctx, job.ID)
			if err != nil {
				log.Printf("export-center: 删除过期导出记录 %s 失败: %v", job.ID, err)
				continue
			}
			if ok {
				removed++
				progressed++
			}
		}
		if len(jobs) < exportCleanupBatch || progressed == 0 {
			return removed, nil
		}
	}
}

// validExportObjectID 校验 24 位十六进制对象 ID。注意 repo.ValidID("") 对空串也会
// 返回 true（oid.ObjectIDFromHex("") 返回零值且不报错），所以这里必须同时校验长度。
func validExportObjectID(id string) bool {
	return len(id) == 24 && repo.ValidID(id)
}

// decodeAssetQuery 解析并校验资产导出参数（必须为 JSON 对象）。repo.AssetQuery 的
// 字段没有 JSON tag，直接反序列化不会识别蛇形的 project_id/group_id/scope_tier/
// workspace_id，因此这里按白名单逐字段显式映射：优先 HTTP 查询参数同名（蛇形），
// 同时兼容后端 repo.AssetQuery 的字段名（PascalCase）；未知字段忽略，不落库。
// 基础校验：project_id/group_id 非负；scope_tier 仅允许 ""/project/group/managed/all
// （与同步接口 normalizeScopeParam 的取值一致，空值归一到 project）；group 必须带
// group_id；all 由调用方结合角色判断（managed 是项目内纳管资产档，不是全库档）。
func decodeAssetQuery(raw json.RawMessage) (repo.AssetQuery, error) {
	var q repo.AssetQuery
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return q, errors.New("资产导出参数必须是 JSON 对象")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return q, errors.New("资产导出参数必须是 JSON 对象")
	}
	pick := func(names ...string) (json.RawMessage, bool) {
		for _, name := range names {
			v, ok := fields[name]
			if !ok {
				continue
			}
			if string(bytes.TrimSpace(v)) == "null" {
				continue
			}
			return v, true
		}
		return nil, false
	}
	decodeInto := func(dst any, names ...string) error {
		v, ok := pick(names...)
		if !ok {
			return nil
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return errors.New("资产导出参数 " + names[0] + " 类型不正确")
		}
		return nil
	}
	if err := decodeInto(&q.ProjectID, "project_id", "ProjectID"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.GroupID, "group_id", "GroupID"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.ScopeTier, "scope_tier", "ScopeTier"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.GroupWorkspaceID, "workspace_id", "GroupWorkspaceID"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.Q, "q", "Q"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.Catalog, "catalog", "Catalog"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.View, "view", "View"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.Sort, "sort", "Sort"); err != nil {
		return q, err
	}
	if err := decodeInto(&q.Tag, "tag", "Tag"); err != nil {
		return q, err
	}
	if v, ok := pick("starred", "Starred"); ok {
		var starred bool
		if err := json.Unmarshal(v, &starred); err != nil {
			return q, errors.New("资产导出参数 starred 类型不正确")
		}
		q.Starred = &starred
	}
	if q.ProjectID < 0 || q.GroupID < 0 {
		return q, errors.New("project_id/group_id 不能为负")
	}
	switch q.ScopeTier {
	case "":
		q.ScopeTier = "project"
	case "project", "group", "managed", "all":
	default:
		return q, errors.New("scope_tier 仅支持 project/group/managed/all")
	}
	if q.ScopeTier == "group" && q.GroupID <= 0 {
		return q, errors.New("group 范围必须提供 group_id")
	}
	return q, nil
}

// validateExportFileName 文件名白名单：仅字母数字与 . _ -，必须以 .xlsx 结尾、
// 长度 1..120+5，且不含 ".."（禁止路径分隔符与隐藏文件）。
var exportFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.xlsx$`)

func validateExportFileName(name string) error {
	if !exportFileNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return errors.New("非法导出文件名")
	}
	return nil
}

// exportJobFileName 生成安全导出文件名：
// task-<taskID>-<UTC时间>-<jobID后12位>.xlsx / assets-<UTC时间>-<jobID后12位>.xlsx。
// oid 的前 8 位是秒级时间戳，同一秒内会重复，因此后缀必须取 jobID 末尾的随机/计数
// 片段，避免并发导出撞名；生成后仍过白名单校验。
func exportJobFileName(kind, jobID, taskID string, at time.Time) (string, error) {
	suffix := jobID
	if len(suffix) > 12 {
		suffix = suffix[len(suffix)-12:]
	}
	if suffix == "" {
		suffix = "job"
	}
	for _, r := range suffix {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return "", errors.New("非法作业 ID")
		}
	}
	stamp := at.UTC().Format(exportFileNameLayout)
	var name string
	switch kind {
	case repo.ExportKindTask:
		if !validExportObjectID(taskID) {
			return "", errors.New("非法任务 ID")
		}
		name = fmt.Sprintf("task-%s-%s-%s.xlsx", taskID, stamp, suffix)
	case repo.ExportKindAssets:
		name = fmt.Sprintf("assets-%s-%s.xlsx", stamp, suffix)
	default:
		return "", errors.New("未知导出类型")
	}
	if err := validateExportFileName(name); err != nil {
		return "", err
	}
	return name, nil
}

// isPathWithinDir 判断 target 是否严格位于 dir 之下（target == dir 不算）。
func isPathWithinDir(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// truncateExportError 把错误信息压成单行并截断到 exportMaxErrorRunes 个字符（按 rune 计，
// 不会截断 UTF-8 字符）；空信息给默认文案。
func truncateExportError(msg string) string {
	msg = strings.ReplaceAll(msg, "\r\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.TrimSpace(msg)
	if msg == "" {
		msg = "导出失败，请稍后重试"
	}
	r := []rune(msg)
	if len(r) > exportMaxErrorRunes {
		return string(r[:exportMaxErrorRunes]) + "…"
	}
	return msg
}

// exportUserFacingError 把构建错误转成写入 export_jobs.error 的文案（随后仍会被截断）。
func exportUserFacingError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return "导出超时，请稍后重试"
	case errors.Is(err, context.Canceled):
		return "导出已取消"
	case errors.Is(err, ErrExportInvalidParams):
		return "导出参数无效"
	case errors.Is(err, repo.ErrDSLSyntax):
		return "导出参数错误：搜索语法无效"
	case errors.Is(err, ErrGroupInput):
		return "导出参数错误：分组参数无效"
	case errors.Is(err, ErrGroupNotFound):
		return "分组不存在或无权访问"
	default:
		return "导出生成失败：" + err.Error()
	}
}
