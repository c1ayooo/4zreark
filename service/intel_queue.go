package service

// 情报模块的 River 队列（intel-module 契约 §C.11）：六个队列共用一个 River 客户端
//（与 ScanQueue 共用 pgxpool 与 river_job 表，各自只轮询自己的队列名），优先级
// 低于 scan——它们的作业都是「等数据库 / 等模型」的轻活，单作业有内部时间预算。
//
//	 intel_ingest   intel_ingest_merge    内核同步 / vulnmonitor 轮询落库后 → 归并成统一实体
//	 intel_signal   intel_signal_sync     归并一轮后 → 把内核原地更新的 KEV / EPSS / 标题对齐到实体
//	 intel_report   intel_report_analyze  归并产出实体后 → 按触发范围（默认 manual）AI 研判
//	 poc_audit      poc_audit_artifact    归档完成后 → L1（＋L2）防投毒审计
//	 watch_match    watch_match_run       新情报落库后 → 关注清单命中（全量用户或指定用户）
//	 notify_deliver notify_deliver_hit    关注命中后 → 订阅规则评估与投递（按情报去重）
//
// 生产者一律走本文件的 EnqueueXxx：队列没装配（worker 角色、单测）时是 no-op，
// 绝不因为「队列不在」让上游失败。作业参数按参数去重：同一条情报的投递、同一份
// 载体的审计不会因为多个触发源而排重复作业。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// 队列名与 job kind（契约 §C.11 固定，不改）。
const (
	IntelIngestQueueName   = "intel_ingest"
	IntelIngestJobKind     = "intel_ingest_merge"
	IntelSignalQueueName   = "intel_signal"
	IntelSignalJobKind     = "intel_signal_sync"
	IntelReportQueueName   = "intel_report"
	IntelReportJobKind     = "intel_report_analyze"
	PocAuditQueueName      = "poc_audit"
	PocAuditJobKind        = "poc_audit_artifact"
	WatchMatchQueueName    = "watch_match"
	WatchMatchJobKind      = "watch_match_run"
	NotifyDeliverQueueName = "notify_deliver"
	NotifyDeliverJobKind   = "notify_deliver_hit"
	IntelConvertQueueName  = "intel_convert"
	IntelConvertJobKind    = "intel_convert_round"

	// intelJobTimeout 单个情报作业的墙钟上限。研判作业内部按批链式续排，
	// 不会在一个作业里跑满；归并作业自带预算（见 ingestBudget）。
	intelJobTimeout = 10 * time.Minute
	// intelConvertRunBudget 一个转换轮的时间预算：AI 调用慢（每载体一次
	// LLM 往返），预算内处置不完把剩余候选交回队列（续排）。
	intelConvertRunBudget = 6 * time.Minute
	// ingestBudget 一个归并作业的时间预算：批满仍未追平增量时把剩余工作交回
	// 队列（续排一个新作业），不在一个作业里跑完整量目录。
	ingestBudget = 4 * time.Minute
	// intelReportBatch 一个研判作业最多研判的实体数（每条一次模型调用）。
	intelReportBatch = 5
	// intelSignalRunBudget 一次信号同步的时间片：KEV 与标题回填行数少、先做；
	// EPSS 首次到位可能带着几十万行积压，时间片用完还有剩就 JobSnooze(0) 立刻
	// 续排（不计尝试次数），所以「追平」只是多续几轮的事，不占归并作业的时间。
	intelSignalRunBudget = 2 * time.Minute
)

// ---------------------------------------------------------------- 作业参数

// IntelIngestArgs 归并一轮（无参数：按水线增量，重复触发自动合并成一个作业）。
type IntelIngestArgs struct{}

func (IntelIngestArgs) Kind() string { return IntelIngestJobKind }

// IntelReportArgs 按触发范围批量研判一轮（无参数）。
type IntelReportArgs struct{}

func (IntelReportArgs) Kind() string { return IntelReportJobKind }

// IntelSignalArgs 内核信号对齐一轮（无参数：同一时刻只有一个在跑）。
type IntelSignalArgs struct{}

func (IntelSignalArgs) Kind() string { return IntelSignalJobKind }

// PocAuditArgs 审计一个载体；WithL2 为真且总闸开启时追加 L2（计 AI 用量）。
type PocAuditArgs struct {
	PocID  int64 `json:"poc_id" river:"unique"`
	WithL2 bool  `json:"with_l2"`
}

func (PocAuditArgs) Kind() string { return PocAuditJobKind }

// WatchMatchArgs 关注匹配一轮；UserID 为空表示全量用户。
type WatchMatchArgs struct {
	UserID string `json:"user_id,omitempty" river:"unique"`
}

func (WatchMatchArgs) Kind() string { return WatchMatchJobKind }

// IntelConvertArgs 跑一轮情报载体 → 模板的分级处置（开关关闭时空转返回）。
type IntelConvertArgs struct{}

func (IntelConvertArgs) Kind() string { return IntelConvertJobKind }

// intelConvertWorker 转换轮：预算 6 分钟（AI 调用慢，预算内处置不完续排）。
type intelConvertWorker struct {
	river.WorkerDefaults[IntelConvertArgs]
}

func (w *intelConvertWorker) Work(ctx context.Context, _ *river.Job[IntelConvertArgs]) error {
	scanned, acted, err := RunIntelConvertRound(ctx, intelConvertRunBudget)
	if err != nil {
		return err
	}
	log.Printf("[IntelConvert] 本轮扫描 %d 载体，处置 %d", scanned, acted)
	return nil
}

// NotifyDeliverArgs 对一条情报做订阅投递评估（全部启用规则）。
type NotifyDeliverArgs struct {
	IntelID int64 `json:"intel_id" river:"unique"`
}

func (NotifyDeliverArgs) Kind() string { return NotifyDeliverJobKind }

// ---------------------------------------------------------------- worker

type intelIngestWorker struct {
	river.WorkerDefaults[IntelIngestArgs]
}

func (w *intelIngestWorker) Work(ctx context.Context, _ *river.Job[IntelIngestArgs]) error {
	deadline := time.Now().Add(ingestBudget)
	// 一个作业在预算内可能跑很多批；对外报告作业级的累计数，而不是最后一批。
	var last *IntelMergeResult
	sum := &IntelMergeResult{}
	for {
		res, err := NewIntelMergeService().MergeAll(ctx, intelMergeKernelBatch)
		if err != nil {
			return err
		}
		last = res
		sum.Scanned += res.Scanned
		sum.Merged += res.Merged
		sum.Created += res.Created
		sum.Relinked += res.Relinked
		sum.Errors += res.Errors
		// 批没满说明增量已追平；批满且还在预算内就接着追平，不把整量目录压给队列。
		if !res.HasMore || time.Now().After(deadline) {
			break
		}
	}
	// 信号对齐（KEV / EPSS / 裸标题）每轮归并后排一次：内核在已同步的行上原地
	// 更新这些列、不动 synced_at，归并的增量扫描看不到它们。不管这轮有没有新实体
	// 都要排——EPSS 每天都在变。入队失败不影响归并结果，定时器还会兜底。
	if err := EnqueueIntelSignal(ctx); err != nil {
		log.Printf("[IntelQueue] 信号对齐入队失败: %v", err)
	}
	// 情报转换轮（载体 → 模板/归档）：开关关闭时空转，入队失败不影响归并。
	if err := EnqueueIntelConvert(ctx); err != nil {
		log.Printf("[IntelQueue] 情报转换入队失败: %v", err)
	}
	if sum.Created+sum.Merged > 0 {
		// 新实体 → 关注匹配与（按触发范围的）研判。入队失败不影响归并结果。
		if err := EnqueueWatchMatch(ctx, ""); err != nil {
			log.Printf("[IntelQueue] 关注匹配入队失败: %v", err)
		}
		if err := EnqueueIntelReport(ctx); err != nil {
			log.Printf("[IntelQueue] AI 研判入队失败: %v", err)
		}
	}
	// 高危待捕（契约 §C.1-7）：归并可能带来新的高危实体，归并完顺手触发一轮
	// 检索。真正出网的 GitHub 检索受 intel.kernel.poc_enabled 总闸控制（默认关），
	// 且 service.IntelPocService.Hunt 自带互斥与限频——5 分钟的定时器才是主节拍，
	// 这里只是「有新实体就尽早查」的补充触发。
	if _, err := NewIntelPocService().Hunt(ctx, huntingRoundSize); err != nil {
		log.Printf("[IntelQueue] 高危待捕检索失败（不影响归并）: %v", err)
	}
	if sum.Scanned > 0 || sum.Errors > 0 {
		log.Printf("[IntelQueue] 归并作业完成: scanned=%d merged=%d created=%d relinked=%d errors=%d has_more=%v",
			sum.Scanned, sum.Merged, sum.Created, sum.Relinked, sum.Errors, last.HasMore)
	}
	if last.HasMore {
		// 增量没追平：同一个作业立即重排（不计尝试次数）。不能在作业里再入队一个
		// 同参数作业——参数去重对运行中的作业也生效，会被静默吸收。
		return river.JobSnooze(0)
	}
	return nil
}

// intelSignalWorker 把内核在已同步行上原地更新的信号（KEV 标记、KEV 裸标题
// 回填、EPSS 评分）对齐到统一实体。此前它内联在每次归并批的开头——EPSS 首次
// 到位时一条整表 UPDATE 直接撞 statement_timeout，每轮归并都报错；改走队列后
// 按批做、带时间片，追不平就续排，归并作业不再被它拖住。
type intelSignalWorker struct {
	river.WorkerDefaults[IntelSignalArgs]
}

// intelSignalRepairBudget 是每轮信号作业里留给紧迫度自愈的时间片。干净时只有
// 一次全表比对（几十万行数秒）；有漂移按批修，没修完续排下一轮。
const intelSignalRepairBudget = time.Minute

func (w *intelSignalWorker) Work(ctx context.Context, _ *river.Job[IntelSignalArgs]) error {
	n, more, err := SyncKernelSignals(ctx, intelSignalRunBudget)
	if err != nil {
		return err
	}
	if n > 0 {
		log.Printf("[IntelQueue] 内核信号对齐: %d 个实体的 KEV / EPSS / 标题有更新（仍有积压=%v）", n, more)
	}
	if more {
		return river.JobSnooze(0)
	}
	// 信号追平后做紧迫度自愈：归并批尾的批量重算没有兜底（批中断即漂移，且
	// urgency 不参与任何水线，没有别的写入点会再碰这些实体），每轮在这里按公式
	// 比对修平。EPSS 积压期间先追信号，自愈留给追平后的那一轮。
	fixed, drift, err := RepairUrgency(ctx, intelSignalRepairBudget)
	if err != nil {
		log.Printf("[IntelQueue] 紧迫度自愈失败（已修 %d 行，下一轮接着追）: %v", fixed, err)
		return err
	}
	if fixed > 0 || drift {
		log.Printf("[IntelQueue] 紧迫度自愈: 修复 %d 个实体（仍有积压=%v）", fixed, drift)
	}
	if drift {
		return river.JobSnooze(0)
	}
	return nil
}

// RepairUrgency 是紧迫度自愈的服务入口（repo.IntelMatchRepo.RepairUrgency 的薄封装）。
func RepairUrgency(ctx context.Context, budget time.Duration) (n int64, more bool, err error) {
	r := repo.Default()
	if r == nil {
		return 0, false, errRepoUnavailable
	}
	return r.IntelMatch().RepairUrgency(ctx, budget)
}

// SyncKernelSignals 是信号同步的服务入口（repo.IntelMergeRepo.SyncKernelSignals
// 的薄封装）：按预算分批对齐，返回更新行数与是否还有积压。
func SyncKernelSignals(ctx context.Context, budget time.Duration) (n int64, more bool, err error) {
	r := repo.Default()
	if r == nil {
		return 0, false, errRepoUnavailable
	}
	n, more, err = r.IntelMerge().SyncKernelSignals(ctx, budget)
	if err != nil {
		log.Printf("[IntelQueue] 内核信号对齐失败（已更新 %d 行，下一轮接着追）: %v", n, err)
	}
	return n, more, err
}

type intelReportWorker struct {
	river.WorkerDefaults[IntelReportArgs]
}

func (w *intelReportWorker) Work(ctx context.Context, _ *river.Job[IntelReportArgs]) error {
	res, err := NewIntelReportService().AnalyzePending(ctx, intelReportBatch)
	if err != nil {
		return err
	}
	// 批满说明还有待研判的实体：同一个作业立即重排（scope=manual 时上面返回
	// 空，自然停止）。
	if len(res) >= intelReportBatch {
		return river.JobSnooze(0)
	}
	return nil
}

type pocAuditWorker struct {
	river.WorkerDefaults[PocAuditArgs]
}

func (w *pocAuditWorker) Work(ctx context.Context, job *river.Job[PocAuditArgs]) error {
	audit, err := NewPocAuditService().AuditArtifact(ctx, job.Args.PocID, job.Args.WithL2)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return river.JobCancel(fmt.Errorf("载体 %d 不存在", job.Args.PocID))
		}
		return err
	}
	r := repo.Default()
	if r == nil {
		return nil
	}
	poc, err := r.IntelPocs().GetPoc(ctx, job.Args.PocID)
	if err != nil {
		return nil
	}
	// 审计结论变了，成熟度按证据重算；审计通过且到 T2 的 nuclei 载体排进发布队列
	//（是否真的推送由 poc_publish worker 再按开关判定）。
	maturity, err := NewIntelPocService().RecomputeMaturity(ctx, poc.IntelID)
	if err != nil {
		log.Printf("[IntelQueue] 审计后成熟度重算失败 poc=%d: %v", job.Args.PocID, err)
		return nil
	}
	if audit != nil && audit.RiskLevel == "safe" && maturityRank(maturity) >= maturityRank("T2") {
		row, err := r.IntelMerge().GetIntelByID(ctx, poc.IntelID)
		if err == nil {
			_, _ = EnqueuePublish(ctx, job.Args.PocID, row.VPID)
		}
	}
	return nil
}

type watchMatchWorker struct {
	river.WorkerDefaults[WatchMatchArgs]
}

func (w *watchMatchWorker) Work(ctx context.Context, job *river.Job[WatchMatchArgs]) error {
	svc := NewWatchMatchService()
	var again bool
	if job.Args.UserID != "" {
		res, err := svc.RunForUser(ctx, job.Args.UserID)
		if err != nil {
			return err
		}
		again = res != nil && res.Again
	} else {
		res, err := svc.RunAll(ctx, 0)
		if err != nil {
			return err
		}
		again = res != nil && res.Again
	}
	// 增量积压没扫完：立刻续排一轮（参数去重对运行中的作业也生效，再入队同参数
	// 作业会被吸收，所以必须用 JobSnooze 让本作业自己再来）。
	if again {
		return river.JobSnooze(0)
	}
	return nil
}

type notifyDeliverWorker struct {
	river.WorkerDefaults[NotifyDeliverArgs]
}

func (w *notifyDeliverWorker) Work(ctx context.Context, job *river.Job[NotifyDeliverArgs]) error {
	return DeliverIntelJob(ctx, job.Args.IntelID)
}

// DeliverIntelJob 对一条情报做一次订阅投递评估（全部启用规则；去重、额度、冷却
// 都在 NotifyManager.DeliverIntel 里）。投递是出站动作，失败交给 River 退避重试。
func DeliverIntelJob(ctx context.Context, intelID int64) error {
	r := repo.Default()
	if r == nil {
		return errors.New("数据库未就绪")
	}
	m := notify.GetGlobalManager()
	if m == nil {
		return nil // 通知管理器未初始化（worker / 单测）：无事可做
	}
	row, err := r.IntelMerge().GetIntelByID(ctx, intelID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil
		}
		return err
	}
	vpID := row.VPID
	if vpID == "" {
		vpID = row.UniqueKey
	}
	hit := notify.IntelHit{
		IntelID:  row.ID,
		VPID:     vpID,
		Title:    row.Title,
		Severity: row.Severity,
		Maturity: row.Maturity,
		Urgency:  row.Urgency,
		// Hits 不在这里预取：watch_hits 里混着所有用户的命中，按用户过滤的
		// 汇总在 DeliverIntel 里逐规则取（硬规则 7：关注词是用户私有数据）。
		URL: "/intel/" + vpID,
	}
	report, err := m.DeliverIntel(ctx, hit)
	if err != nil {
		return err
	}
	if report != nil && (report.Sent > 0 || report.Failed > 0) {
		log.Printf("[IntelDeliver] 情报 %s 投递完成：sent=%d failed=%d dedup=%d quota=%d",
			vpID, report.Sent, report.Failed, report.SkippedDedup, report.SkippedQuota)
	}
	return nil
}

// ---------------------------------------------------------------- 客户端

// IntelQueueWorkers 是六个队列的并发（契约 §C.11 的默认 2/2/2/2/4 ＋ 信号同步 1）。
type IntelQueueWorkers struct {
	Ingest, Report, Audit, Watch, Deliver int
	// Signal 固定 1：信号同步是写重的批量 UPDATE，串行即可，不参与夹紧。
	Signal int
	// Convert 固定 1：情报转模板是 LLM 调用（贵且串行可控），不参与夹紧放大。
	Convert int
}

// DefaultIntelQueueWorkers 返回契约默认并发。
func DefaultIntelQueueWorkers() IntelQueueWorkers {
	return IntelQueueWorkers{Ingest: 2, Report: 2, Audit: 2, Watch: 2, Deliver: 4, Signal: 1, Convert: 1}
}

// Total 是六个队列的并发合计（纳入并发预算）。
func (w IntelQueueWorkers) Total() int {
	return w.Ingest + w.Report + w.Audit + w.Watch + w.Deliver + w.Signal + w.Convert
}

// IntelQueue 是情报模块六个队列共用的 River 客户端。
type IntelQueue struct {
	client     *river.Client[pgx.Tx]
	workerMode bool
}

var (
	intelQueueMu sync.RWMutex
	intelQueue   *IntelQueue
)

// SetDefaultIntelQueue 设置进程级情报队列（装配层调用）。
func SetDefaultIntelQueue(q *IntelQueue) {
	intelQueueMu.Lock()
	intelQueue = q
	intelQueueMu.Unlock()
}

// DefaultIntelQueue 返回进程级情报队列；未初始化时为 nil（EnqueueXxx 退化为 no-op）。
func DefaultIntelQueue() *IntelQueue {
	intelQueueMu.RLock()
	defer intelQueueMu.RUnlock()
	return intelQueue
}

// RiverClient 返回底层 River 客户端（队列并发热调管理器用）。
// 六个队列都在这一个客户端上，热调按队列名逐个 Remove/Add。
func (q *IntelQueue) RiverClient() *river.Client[pgx.Tx] {
	if q == nil {
		return nil
	}
	return q.client
}

// NewIntelQueue 初始化 River 客户端。workerMode=false 时只能入队；
// true 时注册六个 worker 并按 w 的并发消费。
func NewIntelQueue(ctx context.Context, pool *pgxpool.Pool, w IntelQueueWorkers, workerMode bool) (*IntelQueue, error) {
	if pool == nil {
		return nil, errors.New("情报队列缺少 PostgreSQL 连接池")
	}
	driver := riverpgxv5.New(pool)
	migrator, err := rivermigrate.New(driver, nil)
	if err != nil {
		return nil, fmt.Errorf("初始化情报 River 迁移器失败: %w", err)
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return nil, fmt.Errorf("执行情报 River 迁移失败: %w", err)
	}
	cfg := &river.Config{
		MaxAttempts:          3,
		JobTimeout:           intelJobTimeout,
		RescueStuckJobsAfter: intelJobTimeout + 10*time.Minute,
		SoftStopTimeout:      30 * time.Second,
	}
	if workerMode {
		workers := river.NewWorkers()
		river.AddWorker(workers, &intelIngestWorker{})
		river.AddWorker(workers, &intelSignalWorker{})
		river.AddWorker(workers, &intelReportWorker{})
		river.AddWorker(workers, &pocAuditWorker{})
		river.AddWorker(workers, &watchMatchWorker{})
		river.AddWorker(workers, &notifyDeliverWorker{})
		river.AddWorker(workers, &intelConvertWorker{})
		cfg.Workers = workers
		cfg.Queues = map[string]river.QueueConfig{
			IntelIngestQueueName:   {MaxWorkers: positiveOr(w.Ingest, 2)},
			IntelSignalQueueName:   {MaxWorkers: positiveOr(w.Signal, 1)},
			IntelReportQueueName:   {MaxWorkers: positiveOr(w.Report, 2)},
			PocAuditQueueName:      {MaxWorkers: positiveOr(w.Audit, 2)},
			WatchMatchQueueName:    {MaxWorkers: positiveOr(w.Watch, 2)},
			NotifyDeliverQueueName: {MaxWorkers: positiveOr(w.Deliver, 4)},
			IntelConvertQueueName:  {MaxWorkers: positiveOr(w.Convert, 1)},
		}
	}
	client, err := river.NewClient(driver, cfg)
	if err != nil {
		return nil, fmt.Errorf("创建情报 River 客户端失败: %w", err)
	}
	return &IntelQueue{client: client, workerMode: workerMode}, nil
}

func positiveOr(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

// Start 启动 Work 循环（非 worker 模式为空操作）。
func (q *IntelQueue) Start(ctx context.Context) error {
	if q == nil || !q.workerMode {
		return nil
	}
	if err := q.client.Start(ctx); err != nil {
		return fmt.Errorf("启动情报 River 客户端失败: %w", err)
	}
	log.Printf("[IntelQueue] River 已启动（ingest/signal/report/audit/watch/deliver）")
	return nil
}

// Stop 停止拉取并等待在跑作业收尾（挂进优雅停机链）。
func (q *IntelQueue) Stop(ctx context.Context) error {
	if q == nil || !q.workerMode {
		return nil
	}
	return q.client.Stop(ctx)
}

// intelActiveStates 是参数去重覆盖的作业状态。River 要求 available / pending /
// running / scheduled 四个状态必须齐全（少任何一个 Insert 直接报错），所以
// 「同一个作业还没跑完」时同参数入队会被吸收——作业内部的续排因此走
// river.JobSnooze(0)，而不是再入队一个同参数作业。
var intelActiveStates = []rivertype.JobState{
	rivertype.JobStateAvailable,
	rivertype.JobStatePending,
	rivertype.JobStateRunning,
	rivertype.JobStateScheduled,
	rivertype.JobStateRetryable,
}

// insert 把作业放进指定队列。参数去重冲突（同类作业已在排队）时 River 返回
// 空的 JobInsertResult 而不是错误——对生产者来说与成功入队等价。
func (q *IntelQueue) insert(ctx context.Context, args river.JobArgs, queue string) error {
	if q == nil || q.client == nil {
		return nil
	}
	_, err := q.client.Insert(ctx, args, &river.InsertOpts{
		Queue:       queue,
		MaxAttempts: 3,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: intelActiveStates},
	})
	return err
}

// ---------------------------------------------------------------- 生产者

// EnqueueIntelIngest 排一轮归并（内核同步完成、vulnmonitor 轮询落库后调用）。
func EnqueueIntelIngest(ctx context.Context) error {
	return DefaultIntelQueue().insert(ctx, IntelIngestArgs{}, IntelIngestQueueName)
}

// EnqueueIntelSignal 排一轮内核信号对齐（KEV / EPSS / 裸标题回填）。
func EnqueueIntelSignal(ctx context.Context) error {
	return DefaultIntelQueue().insert(ctx, IntelSignalArgs{}, IntelSignalQueueName)
}

// EnqueueIntelReport 排一轮批量研判（实际是否研判由 intel.analysis.* 开关决定）。
func EnqueueIntelReport(ctx context.Context) error {
	return DefaultIntelQueue().insert(ctx, IntelReportArgs{}, IntelReportQueueName)
}

// EnqueueWatchMatch 排一轮关注匹配；userID 为空表示全量用户。
func EnqueueWatchMatch(ctx context.Context, userID string) error {
	return DefaultIntelQueue().insert(ctx, WatchMatchArgs{UserID: userID}, WatchMatchQueueName)
}

// EnqueuePocAudit 排一个载体的防投毒审计（归档完成后调用）。
func EnqueuePocAudit(ctx context.Context, pocID int64, withL2 bool) error {
	if pocID <= 0 {
		return nil
	}
	return DefaultIntelQueue().insert(ctx, PocAuditArgs{PocID: pocID, WithL2: withL2}, PocAuditQueueName)
}

// EnqueueIntelConvert 排一轮情报载体 → 模板的分级处置（开关关闭时空转）。
func EnqueueIntelConvert(ctx context.Context) error {
	return DefaultIntelQueue().insert(ctx, IntelConvertArgs{}, IntelConvertQueueName)
}

// EnqueueNotifyDeliver 排一条情报的订阅投递评估（关注命中后调用；按情报去重）。
func EnqueueNotifyDeliver(ctx context.Context, intelID int64) error {
	if intelID <= 0 {
		return nil
	}
	return DefaultIntelQueue().insert(ctx, NotifyDeliverArgs{IntelID: intelID}, NotifyDeliverQueueName)
}

// EnqueuePublish 排一个载体的模板仓发布。返回是否真的排进了队列——队列未装配
// 时返回 false（不是错误）。是否真的推送由 poc_publish worker 按开关判定。
func EnqueuePublish(ctx context.Context, pocID int64, vpID string) (bool, error) {
	q := DefaultPocPublishQueue()
	if q == nil {
		return false, nil
	}
	// 对外推送总闸默认关闭。关闭时不要为了“让 worker 判闸”而反复排作业：
	// 每个作业都会进入 poc_publish_log 写一条无意义的「功能关闭/跳过」记录，
	// 几分钟就能把发布日志页淹没。显式手动触发仍走 TriggerPublish，
	// 那里会把跳过原因直接返回给操作者。
	if !PocPublishEnabled(ctx) {
		return false, nil
	}
	// 同一载体的发布作业已在排队时，PocPublishQueue.Enqueue 的唯一约束不会报错。
	if err := q.Enqueue(ctx, pocID, vpID); err != nil {
		return false, err
	}
	return true, nil
}
