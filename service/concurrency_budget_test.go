package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

func TestConcurrencyBudgetNoClamp(t *testing.T) {
	cfg := &config.Config{}
	cfg.Node.MaxTasks = 5
	cfg.Collection.GateWorkers = 4
	cfg.Scanner.WorkerCount = 10
	// 总额 52 = scan5+gate4+collect4+judge8+artifacts1+repro2+audit2+task10+probe2+intel13+publish1
	cfg.Postgres.MaxConns = 52

	b := ComputeConcurrencyBudget(cfg)
	if b.Total > b.MaxConns {
		t.Fatalf("预算不应超出 max_conns: total=%d max=%d", b.Total, b.MaxConns)
	}
	if len(b.Warnings) != 0 {
		t.Fatalf("未超预算不应产生告警: %v", b.Warnings)
	}
	if b.Scan != 5 || b.Gate != 4 {
		t.Fatalf("基础预算被意外改动: scan=%d gate=%d", b.Scan, b.Gate)
	}
}

func TestConcurrencyBudgetClampsAuxQueues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Node.MaxTasks = 5
	cfg.Collection.GateWorkers = 4
	cfg.Scanner.WorkerCount = 10
	cfg.Postgres.MaxConns = 25

	b := ComputeConcurrencyBudget(cfg)
	if b.Total > b.MaxConns {
		t.Fatalf("夹紧后仍超预算: total=%d max=%d", b.Total, b.MaxConns)
	}
	if b.Gate >= 4 || b.TaskQueue >= 10 || b.Probe >= 8 {
		t.Fatalf("应先夹紧 Gate/通用队列/探测: gate=%d task=%d probe=%d", b.Gate, b.TaskQueue, b.Probe)
	}
	if b.Scan != 5 {
		t.Fatalf("扫描队列不应被夹紧: scan=%d", b.Scan)
	}
	if len(b.Warnings) == 0 {
		t.Fatal("夹紧时必须给出告警")
	}
}

func TestConcurrencyBudgetCountsIntelQueues(t *testing.T) {
	// 情报五队列与发布队列都在预算内：不进预算的队列等于绕过 pgxpool 上限。
	cfg := &config.Config{}
	cfg.Node.MaxTasks = 5
	cfg.Postgres.MaxConns = 50
	b := ComputeConcurrencyBudget(cfg)
	if b.Intel != DefaultIntelQueueWorkers().Total() || b.Publish != 1 {
		t.Fatalf("情报队列 / 发布队列应计入预算: intel=%d publish=%d", b.Intel, b.Publish)
	}
	sum := b.Scan + b.Gate + b.Collect + b.Judge + b.Artifacts + b.Repro + b.Audit + b.TaskQueue + b.Probe + b.Intel + b.Publish
	if b.Total != sum {
		t.Fatalf("Total 应包含情报队列: total=%d sum=%d", b.Total, sum)
	}
	if b.Audit != 2 {
		t.Fatalf("仓级审计队列应计入预算（默认 2）: audit=%d", b.Audit)
	}
}

func TestConcurrencyBudgetClampsIntelAfterGate(t *testing.T) {
	// 压减顺序：Gate → 情报队列 → 仓级审计 → 通用队列 → 探测，scan 不动。
	// 总额 52、max_conns=40 → 压 12：gate -3、intel -7（到地板 6）、audit -1、task -1。
	cfg := &config.Config{}
	cfg.Node.MaxTasks = 5
	cfg.Collection.GateWorkers = 4
	cfg.Scanner.WorkerCount = 10
	cfg.Postgres.MaxConns = 40
	b := ComputeConcurrencyBudget(cfg)
	if b.Total > b.MaxConns {
		t.Fatalf("夹紧后仍超预算: total=%d max=%d", b.Total, b.MaxConns)
	}
	if b.Gate != 1 {
		t.Fatalf("应先把 Gate 压到 1: gate=%d", b.Gate)
	}
	if b.Intel >= DefaultIntelQueueWorkers().Total() {
		t.Fatalf("Gate 压完应轮到情报队列: intel=%d", b.Intel)
	}
	// 情报队列未压到地板之前，不得动审计与通用队列
	if b.Intel > intelBudgetFloor && (b.Audit != 2 || b.TaskQueue != 10) {
		t.Fatalf("情报队列未到地板不应动审计/通用: intel=%d audit=%d task=%d", b.Intel, b.Audit, b.TaskQueue)
	}
	if b.Intel == intelBudgetFloor && b.Audit > 1 && b.TaskQueue < 10 {
		t.Fatalf("情报到地板后应先压审计再压通用: audit=%d task=%d", b.Audit, b.TaskQueue)
	}
	if b.Scan != 5 {
		t.Fatalf("扫描队列不应被夹紧: scan=%d", b.Scan)
	}
	if w := b.IntelWorkers(); w.Total() > b.Intel {
		t.Fatalf("摊回后的并发不应超过预算: %d > %d", w.Total(), b.Intel)
	}
}
