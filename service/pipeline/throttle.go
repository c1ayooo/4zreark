package pipeline

import (
	"context"
	"sync"
	"time"
)

// ThrottleValues 是一次流水线执行的节奏快照。0 只用于三个「跟随」项：
// ModuleConcurrency 按 rate/divisor 推导，ToolThreads 跟随模块并发，
// FingerprintConcurrency / FingerprintDelayMs 跟随通用模块并发与目标间隔。
type ThrottleValues struct {
	RatePerSec             int `json:"rate_per_sec"`
	ModuleConcurrency      int `json:"module_concurrency"`
	TargetDelayMs          int `json:"target_delay_ms"`
	HostConcurrency        int `json:"host_concurrency"`
	ToolProcessLimit       int `json:"tool_process_limit"`
	ToolThreads            int `json:"tool_threads"`
	FingerprintConcurrency int `json:"fingerprint_concurrency"`
	FingerprintDelayMs     int `json:"fingerprint_delay_ms"`
}

func (v ThrottleValues) normalized() ThrottleValues {
	if v.RatePerSec <= 0 {
		v.RatePerSec = 10
	}
	if v.TargetDelayMs < 0 {
		v.TargetDelayMs = 0
	}
	if v.HostConcurrency <= 0 {
		v.HostConcurrency = 4
	}
	if v.ToolProcessLimit <= 0 {
		v.ToolProcessLimit = 2
	}
	if v.ModuleConcurrency < 0 {
		v.ModuleConcurrency = 0
	}
	if v.ToolThreads < 0 {
		v.ToolThreads = 0
	}
	if v.FingerprintConcurrency < 0 {
		v.FingerprintConcurrency = 0
	}
	if v.FingerprintDelayMs < 0 {
		v.FingerprintDelayMs = 0
	}
	return v
}

func (v ThrottleValues) moduleConcurrency(divisor int) int {
	if v.ModuleConcurrency > 0 {
		return v.ModuleConcurrency
	}
	if divisor <= 0 {
		divisor = 4
	}
	n := v.RatePerSec / divisor
	if n < 1 {
		return 1
	}
	return n
}

// ToolGate 是进程级资源预算。由 service 层实现并注入，pipeline 不反向 import service。
type ToolGate interface {
	// 返回实际放行线程数：请求高于全局上限时钳回上限，避免永远等不到预算。
	Acquire(ctx context.Context, tool string, threads int) (release func(), effectiveThreads int, err error)
}

// DynamicSemaphore 的容量可热更新；调低时不强杀在途工作，只阻止新工作进入，
// 调高或释放时会唤醒等待者。与 close(channel) 不同，更新与等待都在同一把锁内换通知频道。
type DynamicSemaphore struct {
	mu       sync.Mutex
	limit    int
	inFlight int
	changed  chan struct{}
}

func NewDynamicSemaphore(limit int) *DynamicSemaphore {
	if limit < 1 {
		limit = 1
	}
	return &DynamicSemaphore{limit: limit, changed: make(chan struct{})}
}

func (s *DynamicSemaphore) signalLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *DynamicSemaphore) SetLimit(limit int) {
	if limit < 1 {
		limit = 1
	}
	s.mu.Lock()
	if s.limit != limit {
		s.limit = limit
		s.signalLocked()
	}
	s.mu.Unlock()
}

func (s *DynamicSemaphore) Limit() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limit
}

func (s *DynamicSemaphore) Acquire(ctx context.Context) bool {
	for {
		s.mu.Lock()
		if s.inFlight < s.limit {
			s.inFlight++
			s.mu.Unlock()
			return true
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
}

func (s *DynamicSemaphore) Release() {
	s.mu.Lock()
	if s.inFlight > 0 {
		s.inFlight--
		s.signalLocked()
	}
	s.mu.Unlock()
}

// RuntimeThrottle 持有任务级共享旋钮与已创建的信号量。API 更新任务快照后，
// executor 调 Set，已经运行的模块在下一个目标/工具进程上使用新值。
type RuntimeThrottle struct {
	mu        sync.RWMutex
	base      ThrottleValues
	values    ThrottleValues
	loadScale float64
	gate      ToolGate
	semMu     sync.Mutex
	sems      map[string]*DynamicSemaphore
	selector  map[string]func(ThrottleValues) int
}

func NewRuntimeThrottle(values ThrottleValues, gate ToolGate) *RuntimeThrottle {
	values = values.normalized()
	return &RuntimeThrottle{
		base:      values,
		values:    values,
		loadScale: 1,
		gate:      gate,
		sems:      make(map[string]*DynamicSemaphore),
		selector:  make(map[string]func(ThrottleValues) int),
	}
}

// Snapshot 是包含自动负载倍率的实际生效值。
func (t *RuntimeThrottle) Snapshot() ThrottleValues {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.values
}

// BaseSnapshot 是人工/任务配置基值；轮询同步必须比它，否则自动降档会被误当成人工变更。
func (t *RuntimeThrottle) BaseSnapshot() ThrottleValues {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.base
}

func scaledInt(n int, scale float64) int {
	if n <= 0 {
		return n
	}
	n = int(float64(n) * scale)
	if n < 1 {
		return 1
	}
	return n
}

func scaledDelay(n int, scale float64) int {
	if n <= 0 || scale >= 1 {
		return n
	}
	return int(float64(n) / scale)
}

func scaleThrottleValues(base ThrottleValues, scale float64) ThrottleValues {
	if scale >= 1 {
		return base
	}
	out := base
	out.RatePerSec = scaledInt(base.RatePerSec, scale)
	out.ModuleConcurrency = scaledInt(base.ModuleConcurrency, scale)
	out.TargetDelayMs = scaledDelay(base.TargetDelayMs, scale)
	out.HostConcurrency = scaledInt(base.HostConcurrency, scale)
	out.ToolProcessLimit = scaledInt(base.ToolProcessLimit, scale)
	out.ToolThreads = scaledInt(base.ToolThreads, scale)
	out.FingerprintConcurrency = scaledInt(base.FingerprintConcurrency, scale)
	out.FingerprintDelayMs = scaledDelay(base.FingerprintDelayMs, scale)
	return out
}

func (t *RuntimeThrottle) updateSemaphores() {
	t.semMu.Lock()
	defer t.semMu.Unlock()
	values := t.Snapshot()
	for key, sem := range t.sems {
		sem.SetLimit(t.selector[key](values))
	}
}

func (t *RuntimeThrottle) Set(values ThrottleValues) {
	t.mu.Lock()
	t.base = values.normalized()
	t.values = scaleThrottleValues(t.base, t.loadScale)
	t.mu.Unlock()
	t.updateSemaphores()
}

// SetLoadScale 只改自动倍率，保留 base；负载恢复后能精确回到人工配置。
func (t *RuntimeThrottle) SetLoadScale(scale float64) {
	if scale <= 0 {
		scale = 0.25
	}
	if scale > 1 {
		scale = 1
	}
	t.mu.Lock()
	t.loadScale = scale
	t.values = scaleThrottleValues(t.base, scale)
	t.mu.Unlock()
	t.updateSemaphores()
}

func (t *RuntimeThrottle) semaphore(key string, selectLimit func(ThrottleValues) int) *DynamicSemaphore {
	t.semMu.Lock()
	defer t.semMu.Unlock()
	if sem := t.sems[key]; sem != nil {
		return sem
	}
	sem := NewDynamicSemaphore(selectLimit(t.Snapshot()))
	t.sems[key] = sem
	t.selector[key] = selectLimit
	return sem
}

// HeadlessAllowed 仅在 100% 档允许新无头浏览器；降档期间 SPA 退化为普通爬取。
func (t *RuntimeThrottle) HeadlessAllowed() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.loadScale >= 1
}

func (t *RuntimeThrottle) ModuleSemaphore(name string, divisor int) *DynamicSemaphore {
	return t.semaphore("module:"+name, func(v ThrottleValues) int { return v.moduleConcurrency(divisor) })
}

func (t *RuntimeThrottle) HostSemaphore() *DynamicSemaphore {
	return t.semaphore("port-hosts", func(v ThrottleValues) int { return v.HostConcurrency })
}

func (t *RuntimeThrottle) FingerprintSemaphore() *DynamicSemaphore {
	return t.semaphore("fingerprint", func(v ThrottleValues) int {
		if v.FingerprintConcurrency > 0 {
			return v.FingerprintConcurrency
		}
		return v.moduleConcurrency(4)
	})
}

func (t *RuntimeThrottle) toolProcessSemaphore() *DynamicSemaphore {
	return t.semaphore("tool-processes", func(v ThrottleValues) int { return v.ToolProcessLimit })
}

func (t *RuntimeThrottle) Rate() int { return t.Snapshot().RatePerSec }

func (t *RuntimeThrottle) ModuleConcurrency(divisor int) int {
	return t.Snapshot().moduleConcurrency(divisor)
}

func (t *RuntimeThrottle) TargetDelay() time.Duration {
	return time.Duration(t.Snapshot().TargetDelayMs) * time.Millisecond
}

func (t *RuntimeThrottle) FingerprintDelay() time.Duration {
	v := t.Snapshot()
	if v.FingerprintDelayMs > 0 {
		return time.Duration(v.FingerprintDelayMs) * time.Millisecond
	}
	return time.Duration(v.TargetDelayMs) * time.Millisecond
}

func (t *RuntimeThrottle) ToolThreads(fallback int) int {
	t.mu.RLock()
	configured := t.values.ToolThreads
	scale := t.loadScale
	t.mu.RUnlock()
	if configured > 0 {
		return configured
	}
	if fallback < 1 {
		fallback = 1
	}
	return scaledInt(fallback, scale)
}

// AcquireTool 先过单任务进程闸，再过全平台进程/线程预算；任一步失败都会完整释放。
func (t *RuntimeThrottle) AcquireTool(ctx context.Context, gate ToolGate, tool string, fallbackThreads int) (func(), int, bool) {
	sem := t.toolProcessSemaphore()
	if !sem.Acquire(ctx) {
		return nil, 0, false
	}
	threads := t.ToolThreads(fallbackThreads)
	if gate == nil {
		gate = t.gate
	}
	if gate != nil {
		release, effective, err := gate.Acquire(ctx, tool, threads)
		if err != nil {
			sem.Release()
			return nil, 0, false
		}
		return func() {
			release()
			sem.Release()
		}, effective, true
	}
	return sem.Release, threads, true
}

// BaseModule 的运行期接缝放在这里，避免每个模块各存一份配置轮询逻辑。
func (m *BaseModule) setThrottle(t *RuntimeThrottle, work *DynamicSemaphore) {
	m.runtimeThrottle = t
	m.workSem = work
}

func (m *BaseModule) workSemaphore(fallback int) *DynamicSemaphore {
	if m.workSem != nil {
		return m.workSem
	}
	return NewDynamicSemaphore(fallback)
}

func (m *BaseModule) headlessAllowed() bool {
	return m.runtimeThrottle == nil || m.runtimeThrottle.HeadlessAllowed()
}

func (m *BaseModule) currentRate(fallback int) int {
	if m.runtimeThrottle != nil {
		return m.runtimeThrottle.Rate()
	}
	return fallback
}

func (m *BaseModule) currentDelay(fallback time.Duration) time.Duration {
	if m.runtimeThrottle != nil {
		return m.runtimeThrottle.TargetDelay()
	}
	return fallback
}

func (m *BaseModule) currentFingerprintDelay(fallback time.Duration) time.Duration {
	if m.runtimeThrottle != nil {
		return m.runtimeThrottle.FingerprintDelay()
	}
	return fallback
}

func (m *BaseModule) currentToolThreads(fallback int) int {
	if m.runtimeThrottle != nil {
		return m.runtimeThrottle.ToolThreads(fallback)
	}
	return fallback
}

func (m *BaseModule) acquireTool(fallbackThreads int) (func(), int, bool) {
	if m.runtimeThrottle == nil {
		return func() {}, fallbackThreads, true
	}
	return m.runtimeThrottle.AcquireTool(m.ctx, nil, m.name, fallbackThreads)
}
