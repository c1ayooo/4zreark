package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/repo"

	"github.com/c1ayooo/4zreark/oid"
)

// TaskQueue 通用任务队列。
//
// 存储从 Redis 换到了 PostgreSQL 的 task_jobs 表（kind='job'），
// 对外暴露的方法与返回结构保持不变，/api/queue 那组接口因此不受影响。
// 与扫描任务的区别：扫描作业 task_id 指向 tasks 表，这里的作业不关联 tasks。
type TaskQueue struct {
	jobs     repo.JobRepo
	workers  int
	handlers map[string]TaskHandler

	handlersMu sync.RWMutex
	// workersMu 保护 workers 与 workerQuit：SetWorkers 在线改容量（队列热调），
	// 与 Start/Stop、统计读取并发。
	workersMu  sync.Mutex
	workerQuit []chan struct{}
	stopCh     chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup

	taskTimeout time.Duration
	maxRetries  int
	lease       time.Duration
}

// Task 任务定义
type Task struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Payload     map[string]interface{} `json:"payload"`
	Priority    int                    `json:"priority"`
	CreatedAt   time.Time              `json:"created_at"`
	ScheduledAt time.Time              `json:"scheduled_at,omitempty"`
	StartedAt   time.Time              `json:"started_at,omitempty"`
	CompletedAt time.Time              `json:"completed_at,omitempty"`
	Retries     int                    `json:"retries"`
	MaxRetries  int                    `json:"max_retries"`
	Status      TaskStatus             `json:"status"`
	Result      interface{}            `json:"result,omitempty"`
	Error       string                 `json:"error,omitempty"`
	WorkerID    string                 `json:"worker_id,omitempty"`
}

// TaskStatus 任务状态。取值与改造前一致，前端按这些字符串渲染。
type TaskStatus string

const (
	TaskStatusPending    TaskStatus = "pending"
	TaskStatusScheduled  TaskStatus = "scheduled"
	TaskStatusProcessing TaskStatus = "processing"
	TaskStatusCompleted  TaskStatus = "completed"
	TaskStatusFailed     TaskStatus = "failed"
	TaskStatusRetrying   TaskStatus = "retrying"
)

// TaskHandler 任务处理器
type TaskHandler func(ctx context.Context, task *Task) (interface{}, error)

// TaskResult 任务结果
type TaskResult struct {
	TaskID      string      `json:"task_id"`
	Status      TaskStatus  `json:"status"`
	Result      interface{} `json:"result,omitempty"`
	Error       string      `json:"error,omitempty"`
	CompletedAt time.Time   `json:"completed_at"`
}

// QueueConfig 队列配置
type QueueConfig struct {
	QueueName   string
	Workers     int
	TaskTimeout time.Duration
	MaxRetries  int
}

// DefaultQueueConfig 默认配置
func DefaultQueueConfig() *QueueConfig {
	return &QueueConfig{
		QueueName:   "moon-gazing-tower",
		Workers:     10,
		TaskTimeout: 30 * time.Minute,
		MaxRetries:  3,
	}
}

// NewTaskQueue 创建任务队列。数据层未就绪时返回错误。
func NewTaskQueue(config *QueueConfig) (*TaskQueue, error) {
	if config == nil {
		config = DefaultQueueConfig()
	}
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	if config.Workers <= 0 {
		config.Workers = 10
	}
	if config.TaskTimeout <= 0 {
		config.TaskTimeout = 30 * time.Minute
	}
	if config.MaxRetries <= 0 {
		config.MaxRetries = 3
	}

	return &TaskQueue{
		jobs:        r.Jobs(),
		workers:     config.Workers,
		handlers:    make(map[string]TaskHandler),
		stopCh:      make(chan struct{}),
		taskTimeout: config.TaskTimeout,
		maxRetries:  config.MaxRetries,
		// 租约给执行时长的两倍，配合 reaper 兜住进程崩溃
		lease: 2 * config.TaskTimeout,
	}, nil
}

// RegisteredTypes 返回已注册的任务类型（字典序）。
func (q *TaskQueue) RegisteredTypes() []string {
	q.handlersMu.RLock()
	defer q.handlersMu.RUnlock()
	out := make([]string, 0, len(q.handlers))
	for t := range q.handlers {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Start 启动工作者
func (q *TaskQueue) Start() {
	n := q.SetWorkers(q.workers)
	log.Printf("[TaskQueue] Started %d workers (postgres backed)", n)
}

// SetWorkers 在线调整 worker 数（队列并发热调的进程内路径）：扩容立即补起
// goroutine，缩容向多余的 worker 发退出信号——在跑的 handler 不受影响，worker
// 在当前循环检查点退出。返回调整后的 worker 数；队列已 Stop 时为 no-op。
func (q *TaskQueue) SetWorkers(n int) int {
	if n < 1 {
		n = 1
	}
	q.workersMu.Lock()
	defer q.workersMu.Unlock()

	select {
	case <-q.stopCh:
		return q.workers // 已停止：不再起新 worker
	default:
	}

	for len(q.workerQuit) < n {
		quit := make(chan struct{})
		q.workerQuit = append(q.workerQuit, quit)
		idx := len(q.workerQuit) - 1
		q.wg.Add(1)
		name := fmt.Sprintf("queue-worker-%d", idx)
		// queue 不能反向 import service 复用 GoSafe，recover 本地实现：
		// handler 的 panic 不能带倒整个控制面进程（wg.Done 由 worker 自身 defer）。
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[TaskQueue] %s panic: %v", name, r)
				}
				q.wg.Done()
			}()
			q.worker(name, quit)
		}()
	}
	for len(q.workerQuit) > n {
		last := len(q.workerQuit) - 1
		close(q.workerQuit[last])
		q.workerQuit = q.workerQuit[:last]
	}
	q.workers = n
	return n
}

// Workers 返回当前 worker 数。
func (q *TaskQueue) Workers() int {
	q.workersMu.Lock()
	defer q.workersMu.Unlock()
	return q.workers
}

// Stop 停止队列。幂等：重复调用安全；在跑的 handler 最多等到 taskTimeout。
func (q *TaskQueue) Stop() {
	q.stopOnce.Do(func() {
		close(q.stopCh)
	})
	q.wg.Wait()
	log.Println("[TaskQueue] Stopped")
}

// payloadEnvelope 是 task_jobs.payload 里存的通用队列作业结构。
type payloadEnvelope struct {
	Type    string                 `json:"type"`
	Payload map[string]interface{} `json:"payload"`
}

// checkpointEnvelope 是 task_jobs.checkpoint 里存的执行结果。
type checkpointEnvelope struct {
	Result      interface{} `json:"result"`
	LastError   string      `json:"last_error"`
	Status      string      `json:"status"`
	CompletedAt time.Time   `json:"completed_at"`
}

func (q *TaskQueue) enqueue(ctx context.Context, taskType string, payload map[string]interface{}, priority int, delay time.Duration) (*Task, error) {
	// task_id 留零值：通用队列作业不对应 tasks 表记录，只是占位满足 NOT NULL
	jobID, err := q.jobs.Enqueue(ctx, repo.EnqueueJobInput{
		TaskID:      oid.NilObjectID.Hex(),
		Kind:        repo.JobKindJob,
		Priority:    priority,
		Payload:     payloadEnvelope{Type: taskType, Payload: payload},
		MaxAttempts: q.maxRetries,
		ScheduledAt: timeOrZero(delay),
	})
	if err != nil {
		return nil, err
	}

	status := TaskStatusPending
	if delay > 0 {
		status = TaskStatusScheduled
	}

	return &Task{
		ID:          strconv.FormatInt(jobID, 10),
		Type:        taskType,
		Payload:     payload,
		Priority:    priority,
		CreatedAt:   time.Now(),
		ScheduledAt: timeOrZero(delay),
		Status:      status,
		MaxRetries:  q.maxRetries,
	}, nil
}

func timeOrZero(delay time.Duration) time.Time {
	if delay <= 0 {
		return time.Time{}
	}
	return time.Now().Add(delay)
}

// Enqueue 添加任务到队列
func (q *TaskQueue) Enqueue(ctx context.Context, taskType string, payload map[string]interface{}) (*Task, error) {
	return q.enqueue(ctx, taskType, payload, 0, 0)
}

// EnqueueWithPriority 添加带优先级的任务
func (q *TaskQueue) EnqueueWithPriority(ctx context.Context, taskType string, payload map[string]interface{}, priority int) (*Task, error) {
	return q.enqueue(ctx, taskType, payload, priority, 0)
}

// Schedule 调度延迟任务
func (q *TaskQueue) Schedule(ctx context.Context, taskType string, payload map[string]interface{}, delay time.Duration) (*Task, error) {
	return q.enqueue(ctx, taskType, payload, 0, delay)
}

func decodeEnvelope(b []byte) payloadEnvelope {
	var env payloadEnvelope
	_ = json.Unmarshal(b, &env)
	return env
}

func decodeCheckpoint(b []byte) checkpointEnvelope {
	var env checkpointEnvelope
	_ = json.Unmarshal(b, &env)
	return env
}

// taskFromJob 把库里的作业映射回对外的 Task 结构。
func taskFromJob(j *repo.Job) *Task {
	env := decodeEnvelope(j.Payload)
	cp := decodeCheckpoint(j.Checkpoint)

	var status TaskStatus
	switch j.Status {
	case repo.JobQueued:
		if j.ScheduledAt.After(time.Now()) {
			status = TaskStatusScheduled
		} else {
			status = TaskStatusPending
		}
	case repo.JobRunning:
		status = TaskStatusProcessing
	case repo.JobDone:
		status = TaskStatusCompleted
	default: // failed / dead
		status = TaskStatusFailed
	}

	t := &Task{
		ID:          strconv.FormatInt(j.ID, 10),
		Type:        env.Type,
		Payload:     env.Payload,
		Priority:    j.Priority,
		CreatedAt:   j.CreatedAt,
		ScheduledAt: j.ScheduledAt,
		Retries:     j.Attempts,
		MaxRetries:  j.MaxAttempts,
		Status:      status,
		Result:      cp.Result,
		Error:       cp.LastError,
		WorkerID:    j.WorkerID,
	}
	if j.Status == repo.JobRunning || j.Status == repo.JobDone {
		t.StartedAt = j.UpdatedAt
	}
	if j.Status == repo.JobDone || j.Status == repo.JobDead {
		t.CompletedAt = cp.CompletedAt
	}
	if j.Status == repo.JobQueued && j.Attempts > 0 {
		t.Status = TaskStatusRetrying
	}
	return t
}

// worker 工作者循环。wg.Done 由启动它的 goroutine 包装负责（SetWorkers 里）。
func (q *TaskQueue) worker(workerID string, quit <-chan struct{}) {
	backoff := 200 * time.Millisecond
	for {
		if !q.alive(quit) {
			return
		}

		// 数据层未初始化（仅测试直接构造结构体时出现）：空转等退出信号。
		if q.jobs == nil {
			if !q.sleepAware(quit, time.Second) {
				return
			}
			continue
		}

		job, err := q.jobs.ClaimGeneric(context.Background(), workerID, q.lease)
		if err != nil {
			log.Printf("[%s] Claim error: %v", workerID, err)
			if !q.sleepAware(quit, 1*time.Second) {
				return
			}
			continue
		}
		if job == nil {
			// 队列空：退避到 1s 上限，避免空转压着数据库
			if !q.sleepAware(quit, backoff) {
				return
			}
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 200 * time.Millisecond

		q.processJob(workerID, job)
	}
}

// alive 返回 worker 是否应继续：Stop（stopCh）或缩容（quit）任一信号到达即退出。
func (q *TaskQueue) alive(quit <-chan struct{}) bool {
	select {
	case <-q.stopCh:
		return false
	case <-quit:
		return false
	default:
		return true
	}
}

// sleepAware 可被 Stop / 缩容打断的睡眠；返回 false 表示 worker 应退出。
func (q *TaskQueue) sleepAware(quit <-chan struct{}, d time.Duration) bool {
	select {
	case <-q.stopCh:
		return false
	case <-quit:
		return false
	case <-time.After(d):
		return true
	}
}

// processJob 执行一条领取到的作业
func (q *TaskQueue) processJob(workerID string, job *repo.Job) {
	task := taskFromJob(job)
	task.Status = TaskStatusProcessing
	task.WorkerID = workerID

	q.handlersMu.RLock()
	handler, ok := q.handlers[task.Type]
	q.handlersMu.RUnlock()

	// handler 用完整超时执行；收尾写库（Complete/Retry）用独立短超时 ctx：
	// handler 耗尽超时刚返回时执行 ctx 已到期，复用它会让结果落不进库，
	// 作业悬在 running 直到租约过期被重跑一次。
	ctx, cancel := context.WithTimeout(context.Background(), q.taskTimeout)
	defer cancel()

	// handler 是公开扩展点，panic 不能击穿 worker（更不能击穿主进程）：
	// 转成普通错误走失败重试路径。
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[%s] Job %d (%s) handler panic: %v", workerID, job.ID, task.Type, r)
			q.failWithFreshCtx(job.ID, task, fmt.Errorf("handler panic: %v", r))
		}
	}()

	if !ok {
		q.failWithFreshCtx(job.ID, task, fmt.Errorf("no handler for task type: %s", task.Type))
		return
	}

	result, err := handler(ctx, task)
	if err != nil {
		q.failWithFreshCtx(job.ID, task, err)
		return
	}

	if err := q.completeWithFreshCtx(job.ID, checkpointEnvelope{
		Result:      result,
		Status:      string(TaskStatusCompleted),
		CompletedAt: time.Now(),
	}); err != nil {
		log.Printf("[%s] Complete job %d error: %v", workerID, job.ID, err)
	}
	log.Printf("[%s] Job %d (%s) completed", workerID, job.ID, task.Type)
}

// completeWithFreshCtx 用独立短超时写完成态，不复用可能已超时的执行 ctx。
func (q *TaskQueue) completeWithFreshCtx(jobID int64, cp checkpointEnvelope) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return q.jobs.Complete(ctx, jobID, cp)
}

// failWithFreshCtx 用独立短超时写失败/重试态。
func (q *TaskQueue) failWithFreshCtx(jobID int64, task *Task, err error) {
	backoff := time.Duration((task.Retries+1)*(task.Retries+1)) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	status, rerr := q.jobs.Retry(ctx, jobID, err.Error(), backoff)
	if rerr != nil {
		log.Printf("[TaskQueue] Retry job %d error: %v", jobID, rerr)
	}
	log.Printf("[TaskQueue] Job %d (%s) failed -> %s: %v", jobID, task.Type, status, err)
}

// GetResult 获取任务结果
func (q *TaskQueue) GetResult(ctx context.Context, taskID string) (*TaskResult, error) {
	job, err := q.jobByID(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if job.Status != repo.JobDone && job.Status != repo.JobDead {
		return nil, errors.New("任务结果不存在或已过期")
	}

	cp := decodeCheckpoint(job.Checkpoint)
	status := TaskStatusCompleted
	if job.Status == repo.JobDead {
		status = TaskStatusFailed
	}
	return &TaskResult{
		TaskID:      taskID,
		Status:      status,
		Result:      cp.Result,
		Error:       cp.LastError,
		CompletedAt: cp.CompletedAt,
	}, nil
}

func (q *TaskQueue) jobByID(ctx context.Context, taskID string) (*repo.Job, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return nil, errors.New("无效的任务ID")
	}
	job, err := q.jobs.GetByID(ctx, id)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, errors.New("任务不存在")
	}
	return job, err
}

// GetStats 获取队列统计
func (q *TaskQueue) GetStats(ctx context.Context) (map[string]interface{}, error) {
	counts, err := q.jobs.Stats(ctx, repo.JobKindJob)
	if err != nil {
		return nil, err
	}
	scheduled, err := q.jobs.CountScheduled(ctx, repo.JobKindJob)
	if err != nil {
		return nil, err
	}

	// 两次独立查询拼统计，短暂窗口内可能 counts[JobQueued] < scheduled，钳到 0。
	pending := counts[repo.JobQueued] - scheduled
	if pending < 0 {
		pending = 0
	}
	// completed / failed 给队列页的「总处理量 / 成功率」留出遗留作业那一份；
	// 现役作业在 River，由 service.QueueStatsView 叠加。
	return map[string]interface{}{
		"pending":     pending,
		"scheduled":   scheduled,
		"processing":  counts[repo.JobRunning],
		"completed":   counts[repo.JobDone],
		"failed":      counts[repo.JobFailed],
		"dead_letter": counts[repo.JobDead],
		"workers":     q.Workers(),
	}, nil
}

// GetPendingTasks 获取待处理任务
func (q *TaskQueue) GetPendingTasks(ctx context.Context, limit int64) ([]*Task, error) {
	jobs, err := q.jobs.List(ctx, repo.JobKindJob, repo.JobQueued, int(limit))
	if err != nil {
		return nil, err
	}
	return tasksFromJobs(jobs), nil
}

// GetProcessingTasks 获取处理中的任务
func (q *TaskQueue) GetProcessingTasks(ctx context.Context) ([]*Task, error) {
	jobs, err := q.jobs.List(ctx, repo.JobKindJob, repo.JobRunning, 1000)
	if err != nil {
		return nil, err
	}
	return tasksFromJobs(jobs), nil
}

// GetDeadLetterTasks 获取死信队列任务
func (q *TaskQueue) GetDeadLetterTasks(ctx context.Context, limit int64) ([]*Task, error) {
	jobs, err := q.jobs.List(ctx, repo.JobKindJob, repo.JobDead, int(limit))
	if err != nil {
		return nil, err
	}
	return tasksFromJobs(jobs), nil
}

func tasksFromJobs(jobs []*repo.Job) []*Task {
	tasks := make([]*Task, 0, len(jobs))
	for _, j := range jobs {
		tasks = append(tasks, taskFromJob(j))
	}
	return tasks
}

// RetryDeadLetter 重试死信队列任务
func (q *TaskQueue) RetryDeadLetter(ctx context.Context, taskID string) error {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return errors.New("task not found in dead letter queue")
	}
	if err := q.jobs.RetryDead(ctx, id); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return errors.New("task not found in dead letter queue")
		}
		return err
	}
	return nil
}

// ClearDeadLetter 清空死信队列
func (q *TaskQueue) ClearDeadLetter(ctx context.Context) error {
	return q.jobs.ClearDead(ctx, repo.JobKindJob)
}

// GetWorkerStatus 获取Worker状态
func (q *TaskQueue) GetWorkerStatus(ctx context.Context) (map[string]interface{}, error) {
	counts, err := q.jobs.Stats(ctx, repo.JobKindJob)
	if err != nil {
		return nil, err
	}
	workers, err := q.jobs.ActiveWorkers(ctx, repo.JobKindJob)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"active":  counts[repo.JobRunning],
		"total":   q.Workers(),
		"workers": workers,
	}, nil
}
