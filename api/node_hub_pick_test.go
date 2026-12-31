package api

import (
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

func TestNodeConnDispatchScoreAndFreshness(t *testing.T) {
	idle := &nodeConn{max: 2, systemInfo: models.NodeSystemInfo{CPUCores: 8, Load1: 0.2}, lastSeen: time.Now()}
	busy := &nodeConn{max: 2, active: 1, systemInfo: models.NodeSystemInfo{CPUCores: 8, Load1: 0.2}, lastSeen: time.Now()}
	if idle.dispatchScore() >= busy.dispatchScore() {
		t.Fatalf("空闲节点应优先于半满节点: idle=%v busy=%v", idle.dispatchScore(), busy.dispatchScore())
	}
	hot := &nodeConn{max: 2, active: 1, systemInfo: models.NodeSystemInfo{CPUCores: 8, Load1: 16}, lastSeen: time.Now()}
	if busy.dispatchScore() >= hot.dispatchScore() {
		t.Fatalf("同占用时低负载节点应优先: busy=%v hot=%v", busy.dispatchScore(), hot.dispatchScore())
	}
	if !idle.fresh(90 * time.Second) {
		t.Fatal("刚收到消息的连接应为新鲜")
	}
	stale := &nodeConn{max: 2, lastSeen: time.Now().Add(-2 * time.Minute)}
	if stale.fresh(90 * time.Second) {
		t.Fatal("超过窗口未上报的连接不应再被选为候选")
	}
	idle.setSystemInfo(models.NodeSystemInfo{CPUCores: 4})
	if got := idle.systemInfoSnapshot().CPUCores; got != 4 {
		t.Fatalf("system info 未更新: %d", got)
	}
	idle.setSystemInfo(models.NodeSystemInfo{})
	if got := idle.systemInfoSnapshot().CPUCores; got != 4 {
		t.Fatalf("空上报不应覆盖已缓存画像: %d", got)
	}
}
