package kernel

// 情报同步：契约 §C.0 的 RunSync / RunFastLane / MarkKEV 三个转发函数，
// 以及定时驱动 intel.Run 的 SyncScheduler（Start/Stop 供 main.go 装配，
// 集成修复工挂进调度器区与优雅停机链）。

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/c1ayooo/4zrecon/intel"
)

// KernelSyncConfig 汇总内核同步所需的外部参数。全部由调用方从 settings/env
// 解析（kernel 不读 viper、不碰 app_settings 表），每轮重新求值，改配置即
// 下一轮生效。
type KernelSyncConfig struct {
	ProxyURL     string // outbound.ProxyURLFor("intel")
	NvdAPIKey    string // env ZRE_NVD_API_KEY
	GitHubToken  string // kernel.GithubToken() 或 S1 的统一解析器
	PocEnabled   bool   // GitHub PoC 聚合（硬规则 4：默认 off，管理员显式开启）
	EPSSEnabled  bool   // FIRST EPSS 每日评分（同样默认 off）
	BackfillDays int    // 首轮回看天数；0 = 全量目录（约 40 万条，跨多轮补完）
}

// RunSync 跑一轮全量同步（KEV → NVD → EPSS → PoC）。单源失败不影响其他源：
// intel.Run 内部对每个源独立记账（vuln_sync_state.last_error）并继续，
// 最后把各源错误 errors.Join 返回；调用方打日志即可，无需自己重试单源。
func RunSync(ctx context.Context, st *intel.Store, cfg KernelSyncConfig) error {
	if err := bootstrapNVDCursor(ctx, st, cfg); err != nil {
		// 引导失败不阻断同步：最坏情况是按内核默认从 1997 年回填。
		log.Printf("[kernel] NVD 游标引导失败（按内核默认游标同步）: %v", err)
	}
	return intel.Run(ctx, st, intel.Config{
		NvdAPIKey:    cfg.NvdAPIKey,
		ProxyURL:     cfg.ProxyURL,
		GitHubToken:  cfg.GitHubToken,
		PocEnabled:   cfg.PocEnabled,
		EPSSEnabled:  cfg.EPSSEnabled,
		BackfillDays: cfg.BackfillDays,
	})
}

// nvdEpochCursor 是内核给 nvd 同步状态落的初始游标（intel.SyncState 的默认值，
// 约等于 NVD 最早记录的年代）。内核只有在游标为空时才看 BackfillDays，而状态行
// 一建出来就带着这个默认游标——于是全新库永远从 1997 年开始回填全量目录：
// 匿名限速下要跑很多天，游标一天不推过起点，近期 CVE 就一条都进不来。
const nvdEpochCursor = "1997-11-07T00:00:00Z"

// bootstrapNVDCursor 让 BackfillDays 对全新库生效：游标还停在初始值、且从未
// 成功同步过时，把游标一次性挪到 now-BackfillDays。已经推进过的游标不动
// （增量同步照常），BackfillDays=0 也不动（调用方明确要全量回填）。
func bootstrapNVDCursor(ctx context.Context, st *intel.Store, cfg KernelSyncConfig) error {
	if cfg.BackfillDays <= 0 {
		return nil
	}
	state, err := st.GetSyncState(ctx, "nvd")
	if err != nil {
		return err
	}
	if state.TotalSynced > 0 || state.LastSyncAt != nil {
		return nil
	}
	cur, err := time.Parse(time.RFC3339, state.Cursor)
	if err != nil {
		return nil
	}
	epoch, err := time.Parse(time.RFC3339, nvdEpochCursor)
	if err != nil || cur.After(epoch.Add(24*time.Hour)) {
		return nil
	}
	state.Cursor = time.Now().UTC().AddDate(0, 0, -cfg.BackfillDays).Format(time.RFC3339)
	state.PageCursor = ""
	if err := st.SaveSyncState(ctx, state); err != nil {
		return err
	}
	log.Printf("[kernel] NVD 全新库引导：游标从初始值挪到近 %d 天（ZRE_INTEL_BACKFILL_DAYS）", cfg.BackfillDays)
	return nil
}

// RunFastLane 跑一轮「近期高危快通道」（publishedDate 小窗口，只留 CVSS≥9 或
// KEV），游标独立存 vuln_sync_state 的 nvd_fastlane 行，不推主同步的游标。
func RunFastLane(ctx context.Context, st *intel.Store, cfg KernelSyncConfig) (intel.FastLaneResult, error) {
	return intel.RunFastLane(ctx, st, intel.FastLaneConfig{
		ProxyURL:  cfg.ProxyURL,
		NvdAPIKey: cfg.NvdAPIKey,
	})
}

// MarkKEV 转发 intel.Store.MarkKEV（KEV 单独回填用，如运维手工补标）。
func MarkKEV(ctx context.Context, st *intel.Store, cveID string, added time.Time) error {
	return st.MarkKEV(ctx, cveID, added)
}

// kernelSyncRetryDelays 是同步一轮失败后的重试退避谱，与 4zrecon/source.Manager
// 的自动重试同一套数字（1/2/5/10 分钟，之后每 15 分钟）——两个内核接入点保持
// 一致的失败节奏，运维不用记两份。
var kernelSyncRetryDelays = []time.Duration{
	time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute,
}

// nextSyncDelay 计算下一轮的等待时长：连续失败按退避谱取第 failures 档
// （超出取最后一档封顶），否则按基础间隔。纯函数，便于离线单测。
func nextSyncDelay(interval time.Duration, failed bool, failures int) time.Duration {
	if failed && failures > 0 {
		i := failures - 1
		if i >= len(kernelSyncRetryDelays) {
			i = len(kernelSyncRetryDelays) - 1
		}
		return kernelSyncRetryDelays[i]
	}
	return interval
}

// SyncScheduler 定时调 intel.Run（NVD/KEV/GHSA/EPSS/PoC）。间隔建议 ≥30m：
// intel.Run 自带 30 分钟 MaxRuntime 上限，更短的间隔只会让两轮排队。
type SyncScheduler struct {
	pool     PgxPool
	config   func() KernelSyncConfig
	interval time.Duration
	// initialDelay 是启动后首拍延迟：给宿主启动（队列、网关）让路。
	initialDelay time.Duration
	// round 是单轮同步的可注入缝（生产 = RunOnce；测试注入假轮，避免打真网络）。
	round func(ctx context.Context) error
	// wait 是等待缝：生产用定时器并在 ctx 取消时立即返回；测试注入即时返回
	// 并记录时长（AGENTS §6.4：不写靠 sleep 的测试）。
	wait func(ctx context.Context, d time.Duration) error

	// afterRound 每轮同步结束后回调（不论成败）：部分成功的轮次也已经写了行。
	// kernel 不能 import service（依赖方向），归并入队由装配层经 SetAfterRound 注入。
	afterRound func()

	mu       sync.Mutex
	running  bool
	failures int
	cancel   context.CancelFunc
	done     chan struct{}
}

// NewSyncScheduler 组装调度器。config 每轮重新求值；interval ≤0 时取默认 1h。
func NewSyncScheduler(pool PgxPool, config func() KernelSyncConfig, interval time.Duration) *SyncScheduler {
	if interval <= 0 {
		interval = time.Hour
	}
	s := &SyncScheduler{
		pool:         pool,
		config:       config,
		interval:     interval,
		initialDelay: 30 * time.Second,
	}
	s.round = s.RunOnce
	s.wait = sleepCtx
	return s
}

// sleepCtx 是生产等待缝：定时器 + ctx 取消，停机不用等当前间隔走完。
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RunOnce 手动跑一轮（管理接口「立即同步」也走这里）。会打 [kernel] 日志。
func (s *SyncScheduler) RunOnce(ctx context.Context) error {
	st := IntelStore(s.pool)
	err := RunSync(ctx, st, s.config())
	if err != nil {
		// 单源失败已经由 intel.Run 记进 vuln_sync_state.last_error；这里
		// 只记录整轮结果。日志绝不含 token（KernelSyncConfig 不进日志）。
		log.Printf("[kernel] intel 同步一轮失败: %v", err)
		return err
	}
	log.Printf("[kernel] intel 同步一轮完成")
	return nil
}

// Config 返回调度器的配置求值函数（快通道与主同步共用同一份 KernelSyncConfig）。
func (s *SyncScheduler) Config() func() KernelSyncConfig { return s.config }

// SetAfterRound 设置每轮同步结束后的回调（装配层用它把「内核有新行」通知给
// 下游，例如排一轮归并）。回调在调度协程里执行，应只做入队这类非阻塞动作。
func (s *SyncScheduler) SetAfterRound(fn func()) {
	s.mu.Lock()
	s.afterRound = fn
	s.mu.Unlock()
}

// Start 启动调度循环（幂等：重复 Start 忽略）。装配归集成修复工。
func (s *SyncScheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	done := make(chan struct{})
	s.done = done
	s.mu.Unlock()

	goSafe("kernel-sync-scheduler", func() {
		defer close(done)
		defer func() {
			s.mu.Lock()
			s.running = false
			s.cancel = nil
			s.mu.Unlock()
		}()
		s.loop(ctx)
	})
}

// loop 是调度主循环：等首拍 → 跑一轮 → 按成败算下一拍等待，ctx 取消即退出。
func (s *SyncScheduler) loop(ctx context.Context) {
	wait := s.initialDelay
	for {
		if err := s.wait(ctx, wait); err != nil {
			return
		}
		err := s.round(ctx)
		s.mu.Lock()
		after := s.afterRound
		s.mu.Unlock()
		if after != nil {
			after()
		}
		s.mu.Lock()
		if err != nil {
			s.failures++
			wait = nextSyncDelay(s.interval, true, s.failures)
			log.Printf("[kernel] intel 同步第 %d 次连续失败，%s 后重试", s.failures, wait)
		} else {
			if s.failures > 0 {
				log.Printf("[kernel] intel 同步恢复（此前连续失败 %d 次）", s.failures)
			}
			s.failures = 0
			wait = nextSyncDelay(s.interval, false, 0)
		}
		s.mu.Unlock()
	}
}

// Stop 取消循环并等待退出（ctx 取消会让进行中的一轮 intel.Run 尽快中止）。
// 挂进优雅停机链：先 Stop 本调度器，再关连接池。
func (s *SyncScheduler) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// FastLaneScheduler 定时调 RunFastLane（按 publishedDate 小窗口拉「刚披露的」，
// 只留 CVSS≥9 或 KEV）。与主同步共用 vuln_cves 表、游标独立（nvd_fastlane）：
// 主同步按 lastModified 回填全量目录要跨很多轮，快通道几十分钟就能把近期高危
// 送进库。默认关闭（intel.kernel.fastlane_enabled，契约 §C.12），装配层按设置启动。
type FastLaneScheduler struct {
	pool     PgxPool
	config   func() KernelSyncConfig
	interval time.Duration
	round    func(ctx context.Context) error
	wait     func(ctx context.Context, d time.Duration) error

	// afterRound 每轮结束后的回调（装配层用它排一轮归并）。
	afterRound func()

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// fastLaneDefaultInterval 两轮快通道的间隔：窗口下限 7 天，每小时一轮足够。
const fastLaneDefaultInterval = time.Hour

// NewFastLaneScheduler 组装快通道调度器；interval ≤0 时取默认 1h。
func NewFastLaneScheduler(pool PgxPool, config func() KernelSyncConfig, interval time.Duration) *FastLaneScheduler {
	if interval <= 0 {
		interval = fastLaneDefaultInterval
	}
	return &FastLaneScheduler{pool: pool, config: config, interval: interval, round: nil, wait: sleepCtx}
}

// SetAfterRound 设置每轮结束后的回调（见 SyncScheduler.SetAfterRound）。
func (s *FastLaneScheduler) SetAfterRound(fn func()) {
	s.mu.Lock()
	s.afterRound = fn
	s.mu.Unlock()
}

// RunOnce 手动跑一轮快通道。会打 [kernel] 日志。
func (s *FastLaneScheduler) RunOnce(ctx context.Context) error {
	res, err := RunFastLane(ctx, IntelStore(s.pool), s.config())
	if err != nil {
		log.Printf("[kernel] 快通道一轮失败: %v", err)
		return err
	}
	if res.Stored > 0 {
		log.Printf("[kernel] 快通道一轮完成: 扫过 %d 条，入库 %d 条（其中 KEV %d）", res.Scanned, res.Stored, res.KEVStored)
	}
	return nil
}

// Start 启动调度循环（幂等）。首轮立刻跑：快通道的意义就是时效。
func (s *FastLaneScheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	done := make(chan struct{})
	s.done = done
	s.mu.Unlock()

	goSafe("kernel-fastlane-scheduler", func() {
		defer close(done)
		defer func() {
			s.mu.Lock()
			s.running = false
			s.cancel = nil
			s.mu.Unlock()
		}()
		for {
			_ = s.RunOnce(ctx)
			s.mu.Lock()
			after := s.afterRound
			s.mu.Unlock()
			if after != nil {
				after()
			}
			if err := s.wait(ctx, s.interval); err != nil {
				return
			}
		}
	})
}

// Stop 取消循环并等待退出。
func (s *FastLaneScheduler) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}
