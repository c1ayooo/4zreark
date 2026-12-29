package service

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"sync"
)

// ResourceBudget 是本进程内所有扫描任务共享的外部工具预算。
// gogo / katana / spray / httpx 的高负载主要发生在线程与进程层，只限任务 QPS 管不住它。
type ResourceBudget struct {
	mu           sync.Mutex
	maxProcesses int
	maxThreads   int
	processes    int
	threads      int
	changed      chan struct{}
}

type ResourceBudgetStats struct {
	MaxProcesses int `json:"max_processes"`
	MaxThreads   int `json:"max_threads"`
	Processes    int `json:"processes"`
	Threads      int `json:"threads"`
}

func envPositiveInt(key string, fallback, max int) int {
	n, err := strconv.Atoi(os.Getenv(key))
	if err != nil || n <= 0 {
		return fallback
	}
	if n > max {
		return max
	}
	return n
}

func NewResourceBudget(maxProcesses, maxThreads int) *ResourceBudget {
	if maxProcesses < 1 {
		maxProcesses = 1
	}
	if maxThreads < 1 {
		maxThreads = 1
	}
	return &ResourceBudget{
		maxProcesses: maxProcesses,
		maxThreads:   maxThreads,
		changed:      make(chan struct{}),
	}
}

var defaultResourceBudget = NewResourceBudget(
	envPositiveInt("ZRE_SCAN_TOOL_PROCESSES", defaultToolProcesses(), 64),
	envPositiveInt("ZRE_SCAN_TOOL_THREADS", defaultToolThreads(), 1024),
)

func defaultToolProcesses() int {
	if procs := runtime.GOMAXPROCS(0); procs < 2 {
		return procs
	}
	return 2
}

func defaultToolThreads() int {
	n := runtime.GOMAXPROCS(0) * 8
	if n < 16 {
		return 16
	}
	if n > 256 {
		return 256
	}
	return n
}

func DefaultResourceBudget() *ResourceBudget { return defaultResourceBudget }

func (b *ResourceBudget) signalLocked() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// Acquire 实现 pipeline.ToolGate。请求线程高于全局上限时钳回上限，
// 保证单个大请求也能获得预算，不会把任务永久卡在等待区。
func (b *ResourceBudget) Acquire(ctx context.Context, _ string, threads int) (func(), int, error) {
	if threads < 1 {
		threads = 1
	}
	if threads > b.maxThreads {
		threads = b.maxThreads
	}
	for {
		b.mu.Lock()
		if b.processes < b.maxProcesses && b.threads+threads <= b.maxThreads {
			b.processes++
			b.threads += threads
			b.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					b.mu.Lock()
					b.processes--
					b.threads -= threads
					b.signalLocked()
					b.mu.Unlock()
				})
			}, threads, nil
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-changed:
		}
	}
}

func (b *ResourceBudget) Stats() ResourceBudgetStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return ResourceBudgetStats{
		MaxProcesses: b.maxProcesses,
		MaxThreads:   b.maxThreads,
		Processes:    b.processes,
		Threads:      b.threads,
	}
}
