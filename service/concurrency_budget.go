package service

import (
	"fmt"

	"github.com/c1ayooo/4zreark/config"
)

// ConcurrencyBudget 汇总所有队列/执行器的并发上限，并与 pgxpool 连接预算对齐。
// 超出时按「先降 Gate，再降情报队列，再降通用队列，最后降探测」夹紧；扫描队列不动。
type ConcurrencyBudget struct {
	Scan      int
	Gate      int
	Collect   int
	Judge     int
	Artifacts int
	Repro     int
	Audit     int
	TaskQueue int
	Probe     int
	// Intel 是情报模块六个 River 队列（归并 / 研判 / 审计 / 关注匹配 / 投递 / 信号同步）的
	// 并发合计；Publish 是模板仓发布队列（单 worker 串行）。两者优先级都低于 scan
	//（契约 intel-module §C.11），压减顺序排在 Gate 之后、通用队列之前。
	Intel    int
	Publish  int
	Total    int
	MaxConns int
	Warnings []string
}

func ComputeConcurrencyBudget(cfg *config.Config) ConcurrencyBudget {
	b := ConcurrencyBudget{}
	if cfg == nil {
		return b
	}
	b.Scan = cfg.Node.MaxTasks
	if b.Scan <= 0 {
		b.Scan = 5
	}
	if b.Scan > MaxNodeWorkers {
		b.Scan = MaxNodeWorkers
	}
	b.Gate = cfg.Collection.GateWorkers
	if b.Gate <= 0 {
		b.Gate = 4
	}
	// sentinel collect/judge 与队列 MaxWorkers 同源（config.yaml），改配置两边同步生效；
	// artifacts（LLM 产物流水线）固定串行；repro 由独立 pocsmith 进程消费。
	b.Collect = cfg.Sentinel.CollectWorkers
	if b.Collect <= 0 {
		b.Collect = 4
	}
	b.Judge = cfg.Sentinel.JudgeWorkers
	if b.Judge <= 0 {
		b.Judge = 8
	}
	b.Artifacts = 1
	b.Repro = 2
	// Audit 是仓级 AI 审计队列（sentinel_audit）：显式发起的重活，纳入预算并参与
	// 夹紧（排在情报之后、通用队列之前——审计可以慢，不该挤占业务扫描）。
	b.Audit = cfg.Sentinel.Audit.AuditWorkers
	if b.Audit <= 0 {
		b.Audit = 2
	}
	b.TaskQueue = cfg.Scanner.WorkerCount
	if b.TaskQueue <= 0 {
		b.TaskQueue = 10
	}
	// 全局口径：同域最多 2 并发（可慢不可挂）。
	b.Probe = 2
	b.Intel = DefaultIntelQueueWorkers().Total()
	b.Publish = 1
	b.MaxConns = cfg.Postgres.MaxConns
	if b.MaxConns <= 0 {
		b.MaxConns = 50
	}

	b.Total = b.Scan + b.Gate + b.Collect + b.Judge + b.Artifacts + b.Repro + b.Audit + b.TaskQueue + b.Probe + b.Intel + b.Publish
	b.clampToMaxConns()
	return b
}

// clampToMaxConns 把超出 pgxpool 上限的预算按「Gate → 情报队列 → 仓级审计 → 通用队列 →
// 探测」夹紧（扫描队列与哨兵 collect/judge/artifacts 不动），告警写进 Warnings。启动预算
// 与队列热调（queue_capacity.go）共用这一条夹紧路径，保证两处口径一致。调用前须先把 Total 算好。
func (b *ConcurrencyBudget) clampToMaxConns() {
	if b.Total <= b.MaxConns {
		return
	}

	original := b.Total
	b.Warnings = append(b.Warnings, fmt.Sprintf(
		"并发预算 %d 超过 pgxpool.max_conns=%d，开始按 Gate→情报队列→仓级审计→通用队列→探测 夹紧", b.Total, b.MaxConns))
	for b.Total > b.MaxConns {
		switch {
		case b.Gate > 1:
			b.Gate--
		case b.Intel > intelBudgetFloor:
			b.Intel--
		case b.Audit > 1:
			b.Audit--
		case b.TaskQueue > 1:
			b.TaskQueue--
		case b.Probe > 1:
			b.Probe--
		default:
			b.Warnings = append(b.Warnings,
				"已无可夹紧的队列，剩余超出由 PG 连接排队吸收，请调大 max_conns 或降低扫描并发")
			b.Total = b.MaxConns
			return
		}
		b.Total--
	}
	b.Warnings = append(b.Warnings, fmt.Sprintf(
		"并发预算已从 %d 夹紧到 %d（gate=%d intel=%d audit=%d task=%d probe=%d）",
		original, b.Total, b.Gate, b.Intel, b.Audit, b.TaskQueue, b.Probe))
}

// budgetTotal 重新求和。热调代入请求值后用它重算 Total，再走 clampToMaxConns。
func (b *ConcurrencyBudget) budgetTotal() int {
	return b.Scan + b.Gate + b.Collect + b.Judge + b.Artifacts + b.Repro + b.Audit + b.TaskQueue + b.Probe + b.Intel + b.Publish
}

// intelBudgetFloor 是情报队列被夹紧后的下限：六个队列各留 1 个 worker（River
// 不接受 MaxWorkers=0），保证新情报仍能归并成实体、命中仍能被算出来、KEV /
// EPSS 信号仍能对齐——慢一点可以，停了不行。
const intelBudgetFloor = 6

// IntelWorkers 把情报队列的预算摊回六个队列。预算被夹紧时先压投递与审计
// （结果可延后），再压研判与归并，关注匹配最后降到 1；信号同步固定 1。
func (b ConcurrencyBudget) IntelWorkers() IntelQueueWorkers {
	w := DefaultIntelQueueWorkers()
	for w.Total() > b.Intel {
		switch {
		case w.Deliver > 1:
			w.Deliver--
		case w.Audit > 1:
			w.Audit--
		case w.Report > 1:
			w.Report--
		case w.Ingest > 1:
			w.Ingest--
		case w.Watch > 1:
			w.Watch--
		default:
			return w
		}
	}
	return w
}
