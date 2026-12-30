package pipeline

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
)

// ModuleRunner 模块运行器接口
// 每个扫描模块都需要实现此接口
type ModuleRunner interface {
	// ModuleRun 运行模块
	ModuleRun() error
	// SetInput 设置输入通道
	SetInput(ch chan interface{})
	// GetInput 获取输入通道
	GetInput() chan interface{}
	// CloseInput 关闭输入通道
	CloseInput()
	// GetName 获取模块名称
	GetName() string
}

// DuplicateChecker 去重检查器
// 用于在任务内去重
type DuplicateChecker struct {
	subdomains sync.Map // map[string]bool
	ports      sync.Map // map[string]bool
	urls       sync.Map // map[string]bool
}

// NewDuplicateChecker 创建去重检查器
func NewDuplicateChecker() *DuplicateChecker {
	return &DuplicateChecker{}
}

// IsSubdomainDuplicate 检查子域名是否重复
func (dc *DuplicateChecker) IsSubdomainDuplicate(host string) bool {
	_, loaded := dc.subdomains.LoadOrStore(host, true)
	return loaded
}

// IsPortDuplicate 检查端口是否重复
func (dc *DuplicateChecker) IsPortDuplicate(host, port string) bool {
	key := host + ":" + port
	_, loaded := dc.ports.LoadOrStore(key, true)
	return loaded
}

// IsURLDuplicate 检查URL是否重复
func (dc *DuplicateChecker) IsURLDuplicate(url string) bool {
	_, loaded := dc.urls.LoadOrStore(url, true)
	return loaded
}

// BaseModule 基础模块
// 提供通用的模块功能
type BaseModule struct {
	name            string
	input           chan interface{}
	nextModule      ModuleRunner
	ctx             context.Context
	dupChecker      *DuplicateChecker
	progressTracker *ProgressTracker
	// logSink 模块运行明细出口（流水线装配时接入，落 task_logs 供任务日志页展示）
	logSink func(level, message string)
	// runtimeThrottle/workSem 由流水线统一注入；nil 时保持旧的固定并发行为。
	runtimeThrottle *RuntimeThrottle
	workSem         *DynamicSemaphore
}

// Logf 写一条模块运行明细（过程日志）。nil-safe；空消息忽略。
func (m *BaseModule) Logf(level, format string, args ...any) {
	if m.logSink == nil {
		return
	}
	msg := strings.TrimSpace(fmt.Sprintf(format, args...))
	if msg == "" {
		return
	}
	m.logSink(level, msg)
}

// SetLogSink 接运行明细出口（转发时自动带模块名）。
func (m *BaseModule) SetLogSink(sink func(module, level, message string)) {
	if sink == nil {
		return
	}
	m.logSink = func(level, message string) {
		sink(m.name, level, message)
	}
}

// SetInput 设置输入通道
func (m *BaseModule) SetInput(ch chan interface{}) {
	m.input = ch
}

// GetInput 获取输入通道
func (m *BaseModule) GetInput() chan interface{} {
	return m.input
}

// CloseInput 关闭输入通道
func (m *BaseModule) CloseInput() {
	if m.input != nil {
		close(m.input)
	}
}

// GetName 获取模块名称
func (m *BaseModule) GetName() string {
	return m.name
}

// SetNextModule 设置下一个模块
func (m *BaseModule) SetNextModule(next ModuleRunner) {
	m.nextModule = next
}

// SetProgressTracker 设置进度追踪器
func (m *BaseModule) SetProgressTracker(tracker *ProgressTracker) {
	m.progressTracker = tracker
}

// GetProgressTracker 获取进度追踪器
func (m *BaseModule) GetProgressTracker() *ProgressTracker {
	return m.progressTracker
}

// RunPassThrough 在模块不可用（缺少外部二进制等）时把输入原样转给下一个模块。
//
// 直接 CloseInput 会切断整条链：下游模块永远收不到数据，结果收集器也就拿不到
// 任何结果（子域扫描明明命中，任务统计却是 0）。模块级「跳过」必须是透传而不是终止。
func (m *BaseModule) RunPassThrough() error {
	if m.nextModule == nil {
		return nil
	}
	m.ReportModuleStart(0)
	defer m.ReportModuleComplete()

	nextRun := make(chan struct{})
	go func() {
		defer close(nextRun)
		if err := m.nextModule.ModuleRun(); err != nil {
			m.reportNextFailure(err)
			log.Printf("[%s] Next module error: %v", m.name, err)
		}
	}()

	forward := func(data interface{}) bool {
		select {
		case <-m.ctx.Done():
			return false
		case m.nextModule.GetInput() <- data:
			return true
		}
	}

	for {
		select {
		case <-m.ctx.Done():
			m.nextModule.CloseInput()
			<-nextRun
			return nil
		case data, ok := <-m.input:
			if !ok {
				m.nextModule.CloseInput()
				<-nextRun
				return nil
			}
			if !forward(data) {
				m.nextModule.CloseInput()
				<-nextRun
				return nil
			}
		}
	}
}

// ReportProgress 报告模块进度
func (m *BaseModule) ReportProgress(processed int, total int) {
	if m.progressTracker != nil {
		if total > 0 {
			m.progressTracker.UpdateModuleTotal(m.name, total)
		}
		m.progressTracker.IncrementModuleProcessed(m.name, processed)
	}
}

// ReportModuleStart 报告模块开始
func (m *BaseModule) ReportModuleStart(totalItems int) {
	if m.progressTracker != nil {
		m.progressTracker.StartModule(m.name, totalItems)
	}
}

// ReportModuleComplete 报告模块完成
func (m *BaseModule) ReportModuleComplete() {
	if m.progressTracker != nil {
		m.progressTracker.CompleteModule(m.name)
	}
}

// reportNextFailure 标记下游模块失败：链式拉起处 `nextModule.ModuleRun()` 的错误
// 此前只落日志（各模块统一的 `[X] Next module error` 行），进度里没有任何痕迹。
// 下游模块名从接口取，调用方无需关心；进度追踪器未接（单测裸模块）时为空操作。
func (m *BaseModule) reportNextFailure(err error) {
	if m.progressTracker == nil || err == nil || m.nextModule == nil {
		return
	}
	m.progressTracker.FailModule(m.nextModule.GetName(), err.Error())
}

// ReportOutput 报告输出
func (m *BaseModule) ReportOutput(count int) {
	if m.progressTracker != nil {
		m.progressTracker.IncrementModuleOutput(m.name, count)
	}
}

// SendToNext 发送数据到下一个模块
func (m *BaseModule) SendToNext(data interface{}) {
	if m.nextModule != nil {
		select {
		case <-m.ctx.Done():
			return
		case m.nextModule.GetInput() <- data:
		}
	}
}
