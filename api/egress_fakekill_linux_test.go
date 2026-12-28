//go:build linux

package api

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 假 rem 客户端「起来又退出」用例的确定性观察者（AGENTS §6.4：不写靠 sleep 等
// 定时器的测试）。这些用例要求客户端死在 waitRemStable 的稳定窗（测试缩短后
// 800ms）内，死亡时刻原本由假客户端自己的定时（STALE 睡 400ms / bind 失败即退）
// 决定——-race 插桩会拖慢测试二进制子进程的初始化，死亡漂出观察窗，把「起来又
// 退出」误判成「暂未跑起来」。观察者盯住 /proc：cmdline 带指定标记的假客户端
// 一出现，就安排在 fakeKillGrace 后 SIGKILL，把死亡锚定到「进程出现」这个事件上。
//
// fakeKillGrace 同时满足两个硬约束：
//   - 长过 waitRemReady 的 100ms 轮询：保活窗必须盖过一次轮询，「起来」才看得到；
//   - 短过 800ms 的稳定窗：死亡必须落在窗内，「退出」才被记为 NotReady。
//
// 250ms 对两端各有约 2 倍与 3 倍余量，抖动来源只剩进程内调度（毫秒级）。
const fakeKillGrace = 250 * time.Millisecond

// startFakeRemKiller 启动观察者并在 t.Cleanup 里停掉它。marker 是 /proc cmdline
// 里唯一能认出这批假客户端的片段（如 wrapper=STALE 或 @127.0.0.1:<出口端口>）。
func startFakeRemKiller(t *testing.T, marker string) {
	t.Helper()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		ticker := time.NewTicker(3 * time.Millisecond)
		defer ticker.Stop()
		seen := map[int]bool{}
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			for _, pid := range findFakeRemPids(marker) {
				if seen[pid] {
					continue
				}
				seen[pid] = true
				go func(pid int) {
					time.Sleep(fakeKillGrace)
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Signal(syscall.SIGKILL)
					}
				}(pid)
			}
		}
	}()
}

// findFakeRemPids 枚举 /proc，找 cmdline 带 marker 的假 rem 客户端。现场枚举现场
// 匹配，不存在 PID 复用误判（命中的就是活着的那个进程）。
func findFakeRemPids(marker string) []int {
	if marker == "" {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		data, err := os.ReadFile("/proc/" + ent.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if strings.Contains(strings.ReplaceAll(string(data), "\x00", " "), marker) {
			pids = append(pids, pid)
		}
	}
	return pids
}
