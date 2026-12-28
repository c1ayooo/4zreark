package service

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/scanegress"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 任务出口（c 代理型节点·任务出口）在执行器里的接线。
//
// 任务带 egress_id（代理池行）时，端口扫描（gogo）、目录扫描（spray）、爬虫（katana）
// 经该出口出网。出口 URL 含解密后的 SOCKS 凭据，只在内存里流动，有两条来路：
//
//   - 远程 worker：worker 不连库，解析不了 egress_id。master 派单时解析好，经派发
//     指令（WebSocket 的 scan 指令）下发，RemoteAgent 收到后 SetTaskEgress 记在这里；
//   - 本机执行（master / all）：没有派发指令，执行器在启动流水线前按任务的 egress_id
//     现场解析（控制面有库）。
//
// 无论哪条来路，出口 URL 都只放进任务 ctx（internal/scanegress），由三个工具读取；
// 绝不进 tasks.config、任务日志与任何 API 响应（AGENTS.md 硬规则 6）。任务结束即
// 清掉。

// taskEgressValue 是按任务缓存的出口 URL（含凭据，只在内存里）。
type taskEgressValue struct{ raw string }

// SetTaskEgress 记下派发指令下发的任务出口；raw 为空等于没有出口。
func (e *TaskExecutor) SetTaskEgress(taskID, raw string) {
	if taskID == "" {
		return
	}
	if raw == "" {
		e.taskEgress.Delete(taskID)
		return
	}
	e.taskEgress.Store(taskID, taskEgressValue{raw: raw})
}

// ClearTaskEgress 任务结束（无论成败）后清掉出口；重复调用无害。
func (e *TaskExecutor) ClearTaskEgress(taskID string) {
	if taskID != "" {
		e.taskEgress.Delete(taskID)
	}
}

// taskEgress 返回任务的出口 URL：先看派发指令下发的，没有再看任务是否带了 egress_id
// （本机执行路径，现场解析）。两条都没有返回空串。解析失败只记日志、返回空串——
// 调用方按「没有出口」继续，但会把失败写进任务运行日志，不让流量悄悄从平台本地
// 出去而不留痕（见 applyTaskEgress）。
func (e *TaskExecutor) resolveTaskEgress(ctx context.Context, task *models.Task) string {
	if task == nil {
		return ""
	}
	taskID := task.ID.Hex()
	if v, ok := e.taskEgress.Load(taskID); ok {
		if cur, ok := v.(taskEgressValue); ok && cur.raw != "" {
			return cur.raw
		}
	}
	if task.EgressID <= 0 {
		return ""

	}
	raw, node, err := NewProxyPoolService().ExitInfo(ctx, task.EgressID)
	if err != nil {
		log.Printf("[TaskExecutor] 任务 %s 的出口节点 #%d 解析失败: %v", taskID, task.EgressID, err)
		return ""
	}
	// 隧道出口此刻没在跑（引擎停了、平台重启后没恢复）：可信本机出口登记处是唯一凭据，
	// 没登记就连不到本机 SOCKS——当出口不可用处理，不让工具从本机直连出去。
	if node.Source == repo.ProxyNodeSourceTunnel && !safehttp.IsTrustedLocalProxy(node.Host, node.Port) {
		log.Printf("[TaskExecutor] 任务 %s 的隧道出口 #%d 此刻没有在跑", taskID, task.EgressID)
		return ""
	}
	if !scanegress.IsSOCKS5(raw) {
		log.Printf("[TaskExecutor] 任务 %s 的出口节点 #%d 不是 socks5", taskID, task.EgressID)
		return ""
	}
	return raw
}

// applyTaskEgress 把任务出口放进 ctx 供工具读取，并把「经哪个出口」写进任务运行
// 日志（只写去凭据的 scheme://host:port）。任务指定了出口却解析不到时，把失败
// 写进运行日志并返回错误——出口不可用就不该让流量从平台本地发出：那不是操作者
// 授权的网络位置。
func (e *TaskExecutor) applyTaskEgress(ctx context.Context, task *models.Task) (context.Context, error) {
	raw := e.resolveTaskEgress(ctx, task)
	if raw == "" {
		if task != nil && task.EgressID > 0 {
			return ctx, &TaskEgressError{NodeID: task.EgressID}
		}
		return ctx, nil
	}
	if hp := scanegress.HostPort(raw); hp != "" {
		e.logAction(task, "system", "info", "任务经出口 "+hp+" 出网（端口扫描只能 connect 探测）")
	}
	return scanegress.WithProxy(ctx, raw), nil
}

// ErrTaskEgressUnavailable 是「任务指定了出口但此刻解析不到」的哨兵：禁用、被删或
// 凭据解不开。执行侧带着它让任务以明确的原因失败，派发侧（api）用 errors.Is 把它
// 翻成取消 River 作业——出口不可用就不该让流量从平台本地或 worker 本地发出。
var ErrTaskEgressUnavailable = errors.New("任务指定的出口节点此刻不可用")

// TaskEgressError 是执行侧的具名错误：NodeID 是解析不到的出口。
type TaskEgressError struct{ NodeID int64 }

func (e *TaskEgressError) Error() string {
	return fmt.Sprintf("%v（出口节点 #%d）：已停用、已删除或凭据无法解密；为避免流量从本机发出，任务未执行",
		ErrTaskEgressUnavailable, e.NodeID)
}

// Is 让 errors.Is(err, ErrTaskEgressUnavailable) 对 TaskEgressError 成立。
func (e *TaskEgressError) Is(target error) bool { return target == ErrTaskEgressUnavailable }
