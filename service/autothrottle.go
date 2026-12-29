package service

import (
	"context"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/service/pipeline"
)

const (
	autoThrottleHigh       = 0.85
	autoThrottleLow        = 0.55
	autoThrottleCooldown   = 15 * time.Second
	autoThrottleSampleTime = 5 * time.Second
)

var autoThrottleSteps = [...]int{100, 75, 50, 35, 25}

// autoThrottleController 是纯状态机：连续高负载降档、连续低负载恢复，
// 中间区清零两侧计数形成滞回；每次变化后再给系统 15 秒观察期。
type autoThrottleController struct {
	index      int
	highStreak int
	lowStreak  int
	lastChange time.Time
}

func (c *autoThrottleController) observe(factor float64, now time.Time) (int, string, bool) {
	if factor >= autoThrottleHigh {
		c.highStreak++
		c.lowStreak = 0
	} else if factor <= autoThrottleLow {
		c.lowStreak++
		c.highStreak = 0
	} else {
		c.highStreak = 0
		c.lowStreak = 0
	}
	if !c.lastChange.IsZero() && now.Sub(c.lastChange) < autoThrottleCooldown {
		return c.percent(), "", false
	}
	next := c.index
	reason := ""
	switch {
	case factor >= 1.5 && c.highStreak >= 2:
		next += 2
		reason = "高负载紧急降档"
	case c.highStreak >= 3:
		next++
		reason = "高负载降档"
	case c.lowStreak >= 6:
		next--
		reason = "低负载恢复"
	default:
		return c.percent(), "", false
	}
	if next < 0 {
		next = 0
	}
	if next >= len(autoThrottleSteps) {
		next = len(autoThrottleSteps) - 1
	}
	if next == c.index {
		return c.percent(), "", false
	}
	c.index = next
	c.lastChange = now
	c.highStreak = 0
	c.lowStreak = 0
	return c.percent(), reason, true
}

func (c *autoThrottleController) percent() int { return autoThrottleSteps[c.index] }

type AutoThrottleStatus struct {
	Enabled           bool    `json:"enabled"`
	Supported         bool    `json:"supported"`
	ScalePercent      int     `json:"scale_percent"`
	Load1             float64 `json:"load_1"`
	LoadFactor        float64 `json:"load_factor"`
	MemoryPressure    float64 `json:"memory_pressure"`
	MemoryTotalMB     int     `json:"memory_total_mb"`
	MemoryAvailableMB int     `json:"memory_available_mb"`
	Cores             int     `json:"cores"`
	Tasks             int     `json:"tasks"`
	Reason            string  `json:"reason"`
	LastChange        string  `json:"last_change,omitempty"`
}

// AutoThrottle 管理本进程所有任务；负载倍率由 RuntimeThrottle 各自应用到人工基值。
type AutoThrottle struct {
	mu         sync.RWMutex
	enabled    bool
	supported  bool
	load1      float64
	factor     float64
	memory     memoryStats
	reason     string
	lastChange time.Time
	tasks      map[string]*pipeline.RuntimeThrottle
	control    autoThrottleController
	readLoad   func() (float64, error)
	readMemory func() (memoryStats, error)
	now        func() time.Time
	interval   time.Duration
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	running    bool
}

func newAutoThrottle() *AutoThrottle {
	return &AutoThrottle{
		enabled:    os.Getenv("ZRE_AUTOTHROTTLE") != "0",
		supported:  true,
		reason:     "正常",
		tasks:      make(map[string]*pipeline.RuntimeThrottle),
		readLoad:   readLoad1,
		readMemory: readMemoryStats,
		now:        time.Now,
		interval:   autoThrottleSampleTime,
	}
}

var defaultAutoThrottle = newAutoThrottle()

func DefaultAutoThrottle() *AutoThrottle { return defaultAutoThrottle }

type memoryStats struct {
	TotalKB     int64
	AvailableKB int64
}

func (m memoryStats) pressure() float64 {
	if m.TotalKB <= 0 {
		return 0
	}
	return 1 - float64(m.AvailableKB)/float64(m.TotalKB)
}

func readMemoryStats() (memoryStats, error) {
	if runtime.GOOS != "linux" {
		return memoryStats{}, strconv.ErrSyntax
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return memoryStats{}, err
	}
	var out memoryStats
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			out.TotalKB = value
		case "MemAvailable:":
			out.AvailableKB = value
		}
	}
	if out.TotalKB <= 0 {
		return memoryStats{}, strconv.ErrSyntax
	}
	return out, nil
}

func readLoad1() (float64, error) {
	if runtime.GOOS != "linux" {
		return 0, strconv.ErrSyntax
	}
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseFloat(fields[0], 64)
}

func (a *AutoThrottle) Start() {
	a.mu.Lock()
	if !a.enabled || a.running {
		a.mu.Unlock()
		return
	}
	a.running = true
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.wg.Add(1)
	a.mu.Unlock()
	GoSafe("auto-throttle", func() {
		defer a.wg.Done()
		a.run(ctx)
	})
}

func (a *AutoThrottle) Stop() {
	a.mu.Lock()
	cancel := a.cancel
	a.cancel = nil
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
}

func (a *AutoThrottle) run(ctx context.Context) {
	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()
	if err := a.sample(); err != nil {
		log.Printf("[AutoThrottle] 系统负载不可用，保持 100%%：%v", err)
		return
	}
	ticker := time.NewTicker(a.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := a.sample(); err != nil {
				log.Printf("[AutoThrottle] 系统负载读取失败，保持当前倍率：%v", err)
			}
		}
	}
}

func (a *AutoThrottle) sample() error {
	load1, err := a.readLoad()
	if err != nil {
		a.mu.Lock()
		a.supported = false
		a.reason = "负载读取不可用"
		a.mu.Unlock()
		return err
	}
	now := a.now()
	cores := runtime.GOMAXPROCS(0)
	factor := load1 / float64(cores)
	memory, memoryErr := a.readMemory()
	if memoryErr == nil {
		pressure := memory.pressure()
		if pressure > factor {
			factor = pressure
		}
		if pressure >= 0.95 && factor < 1.5 {
			factor = 1.5
		}
	}

	a.mu.Lock()
	a.supported = true
	a.load1 = load1
	a.factor = factor
	a.memory = memory
	control := a.control
	a.mu.Unlock()
	percent, reason, changed := control.observe(factor, now)

	a.mu.Lock()
	a.control = control
	if changed {
		a.reason = reason
		a.lastChange = now
	}
	tasks := make([]*pipeline.RuntimeThrottle, 0, len(a.tasks))
	for _, task := range a.tasks {
		tasks = append(tasks, task)
	}
	a.mu.Unlock()
	if changed {
		for _, task := range tasks {
			task.SetLoadScale(float64(percent) / 100)
		}
		log.Printf("[AutoThrottle] %s：load1=%.2f，负载因子=%.2f，内存压力=%.0f%%，运行倍率=%d%%", reason, load1, factor, memory.pressure()*100, percent)
	}
	return nil
}

func (a *AutoThrottle) Register(taskID string, throttle *pipeline.RuntimeThrottle) {
	if throttle == nil {
		return
	}
	a.mu.Lock()
	a.tasks[taskID] = throttle
	percent := a.control.percent()
	a.mu.Unlock()
	throttle.SetLoadScale(float64(percent) / 100)
}

func (a *AutoThrottle) Unregister(taskID string) {
	a.mu.Lock()
	delete(a.tasks, taskID)
	a.mu.Unlock()
}

func (a *AutoThrottle) Status() AutoThrottleStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()
	status := AutoThrottleStatus{
		Enabled: a.enabled, Supported: a.supported, ScalePercent: a.control.percent(),
		Load1: a.load1, LoadFactor: a.factor, MemoryPressure: a.memory.pressure(),
		MemoryTotalMB: int(a.memory.TotalKB / 1024), MemoryAvailableMB: int(a.memory.AvailableKB / 1024),
		Cores: runtime.GOMAXPROCS(0), Tasks: len(a.tasks), Reason: a.reason,
	}
	if !a.enabled {
		status.Reason = "已停用"
	}
	if !a.lastChange.IsZero() {
		status.LastChange = a.lastChange.Format(time.RFC3339)
	}
	return status
}
