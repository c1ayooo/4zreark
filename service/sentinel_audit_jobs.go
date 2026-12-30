package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/repo"

	"github.com/riverqueue/river"
)

// 仓级审计的 River 作业链（契约 sentinel-audit §4）：
//
//	sentinel_audit_plan → (批准) sentinel_audit_unit_sink → sentinel_audit_chain
//	                     ↘ vulnerable/inconclusive → sentinel_audit_chain_confirm
//	全部阶段收尾 → sentinel_audit_finalize（幂等收尾：只有没有 pending/running
//	工作项时才把会话置 completed）。
//
// 短检查点模式：单作业 10 分钟超时，长跑靠数据库状态机续排；会话暂停是纯状态位
// ——worker 每步检查，paused 即 JobSnooze(30s)，恢复后自然续跑。失败语义照
// sentinelJobError：限流 snooze、永久错误 cancel（chain/unit/session 落 error，
// 绝不静默改判）。

const (
	SentinelAuditQueueName           = "sentinel_audit"
	SentinelAuditPlanJobKind         = "sentinel_audit_plan"
	SentinelAuditUnitSinkJobKind     = "sentinel_audit_unit_sink"
	SentinelAuditChainJobKind        = "sentinel_audit_chain"
	SentinelAuditChainConfirmJobKind = "sentinel_audit_chain_confirm"
	SentinelAuditFinalizeJobKind     = "sentinel_audit_finalize"
)

// ---------------------------------------------------------------- 作业参数

// SentinelAuditPlanArgs 生成审计计划（按会话去重）。
type SentinelAuditPlanArgs struct {
	SessionID int64 `json:"session_id" river:"unique"`
}

// Kind 实现 river.JobArgs。
func (SentinelAuditPlanArgs) Kind() string { return SentinelAuditPlanJobKind }

// SentinelAuditUnitSinkArgs 对单个审计单元做 sink 发现。
type SentinelAuditUnitSinkArgs struct {
	SessionID int64 `json:"session_id"`
	UnitID    int64 `json:"unit_id" river:"unique"`
}

// Kind 实现 river.JobArgs。
func (SentinelAuditUnitSinkArgs) Kind() string { return SentinelAuditUnitSinkJobKind }

// SentinelAuditChainArgs 分析单条链路。
type SentinelAuditChainArgs struct {
	SessionID int64 `json:"session_id"`
	ChainID   int64 `json:"chain_id" river:"unique"`
}

// Kind 实现 river.JobArgs。
func (SentinelAuditChainArgs) Kind() string { return SentinelAuditChainJobKind }

// SentinelAuditChainConfirmArgs 质疑者复核单条链路。Model 是第二意见的模型覆盖
// （刻意不进 unique 键：同一链路重复请求第二意见覆盖上一份，历史在 review.history）。
type SentinelAuditChainConfirmArgs struct {
	SessionID int64  `json:"session_id"`
	ChainID   int64  `json:"chain_id" river:"unique"`
	Model     string `json:"model,omitempty"`
}

// Kind 实现 river.JobArgs。
func (SentinelAuditChainConfirmArgs) Kind() string { return SentinelAuditChainConfirmJobKind }

// SentinelAuditFinalizeArgs 会话收尾统计（幂等：无未完工作项才置终态）。
type SentinelAuditFinalizeArgs struct {
	SessionID int64 `json:"session_id" river:"unique"`
}

// Kind 实现 river.JobArgs。
func (SentinelAuditFinalizeArgs) Kind() string { return SentinelAuditFinalizeJobKind }

// ---------------------------------------------------------------- workers

type sentinelAuditPlanWorker struct {
	river.WorkerDefaults[SentinelAuditPlanArgs]
}

func (w *sentinelAuditPlanWorker) Work(ctx context.Context, job *river.Job[SentinelAuditPlanArgs]) error {
	svc := DefaultSentinelAuditService()
	if svc == nil {
		return errors.New("审计服务未初始化")
	}
	return sentinelJobError(runAuditPlanJob(ctx, svc, job.Args.SessionID))
}

type sentinelAuditUnitSinkWorker struct {
	river.WorkerDefaults[SentinelAuditUnitSinkArgs]
}

func (w *sentinelAuditUnitSinkWorker) Work(ctx context.Context, job *river.Job[SentinelAuditUnitSinkArgs]) error {
	svc := DefaultSentinelAuditService()
	if svc == nil {
		return errors.New("审计服务未初始化")
	}
	return sentinelJobError(runAuditUnitSinkJob(ctx, svc, job.Args.SessionID, job.Args.UnitID))
}

type sentinelAuditChainWorker struct {
	river.WorkerDefaults[SentinelAuditChainArgs]
}

func (w *sentinelAuditChainWorker) Work(ctx context.Context, job *river.Job[SentinelAuditChainArgs]) error {
	svc := DefaultSentinelAuditService()
	if svc == nil {
		return errors.New("审计服务未初始化")
	}
	return sentinelJobError(runAuditChainJob(ctx, svc, job.Args.SessionID, job.Args.ChainID))
}

type sentinelAuditChainConfirmWorker struct {
	river.WorkerDefaults[SentinelAuditChainConfirmArgs]
}

func (w *sentinelAuditChainConfirmWorker) Work(ctx context.Context, job *river.Job[SentinelAuditChainConfirmArgs]) error {
	svc := DefaultSentinelAuditService()
	if svc == nil {
		return errors.New("审计服务未初始化")
	}
	return sentinelJobError(runAuditChainConfirmJob(ctx, svc, job.Args.SessionID, job.Args.ChainID, job.Args.Model))
}

type sentinelAuditFinalizeWorker struct {
	river.WorkerDefaults[SentinelAuditFinalizeArgs]
}

// Timeout 是审计作业的统一超时（短检查点：超时后由数据库状态机在重试/续排里继续）。
func (w *sentinelAuditPlanWorker) Timeout(*river.Job[SentinelAuditPlanArgs]) time.Duration {
	return auditJobTimeout
}

func (w *sentinelAuditUnitSinkWorker) Timeout(*river.Job[SentinelAuditUnitSinkArgs]) time.Duration {
	return auditJobTimeout
}

func (w *sentinelAuditChainWorker) Timeout(*river.Job[SentinelAuditChainArgs]) time.Duration {
	return auditJobTimeout
}

func (w *sentinelAuditChainConfirmWorker) Timeout(*river.Job[SentinelAuditChainConfirmArgs]) time.Duration {
	return auditJobTimeout
}

func (w *sentinelAuditFinalizeWorker) Timeout(*river.Job[SentinelAuditFinalizeArgs]) time.Duration {
	return auditJobTimeout
}

func (w *sentinelAuditFinalizeWorker) Work(ctx context.Context, job *river.Job[SentinelAuditFinalizeArgs]) error {
	svc := DefaultSentinelAuditService()
	if svc == nil {
		return errors.New("审计服务未初始化")
	}
	return sentinelJobError(runAuditFinalizeJob(ctx, svc, job.Args.SessionID))
}

// ---------------------------------------------------------------- 入队

// enqueueAuditJob 是审计作业的统一入队口：队列、尝试上限与去重。
// 单作业 10 分钟超时由各 worker 的 Timeout() 给出（InsertOpts 不支持 per-job timeout）。
func enqueueAuditJob[T river.JobArgs](ctx context.Context, args T) error {
	q := DefaultSentinelQueue()
	if q == nil || q.RiverClient() == nil {
		return errors.New("提交哨兵队列未初始化")
	}
	_, err := q.client.Insert(ctx, args, &river.InsertOpts{
		Queue:       SentinelAuditQueueName,
		MaxAttempts: 3,
		UniqueOpts:  sentinelUniqueOpts(),
	})
	return err
}

// auditJobTimeout 是审计作业的超时（短检查点：超时靠数据库状态机续排）。
const auditJobTimeout = 10 * time.Minute

// EnqueueAuditPlan 入队计划作业。
func (q *SentinelQueue) EnqueueAuditPlan(ctx context.Context, sessionID int64) error {
	return enqueueAuditJob(ctx, SentinelAuditPlanArgs{SessionID: sessionID})
}

// EnqueueAuditUnitSink 入队单元 sink 作业。
func (q *SentinelQueue) EnqueueAuditUnitSink(ctx context.Context, sessionID, unitID int64) error {
	return enqueueAuditJob(ctx, SentinelAuditUnitSinkArgs{SessionID: sessionID, UnitID: unitID})
}

// EnqueueAuditChain 入队链路分析作业。
func (q *SentinelQueue) EnqueueAuditChain(ctx context.Context, sessionID, chainID int64) error {
	return enqueueAuditJob(ctx, SentinelAuditChainArgs{SessionID: sessionID, ChainID: chainID})
}

// EnqueueAuditChainConfirm 入队质疑者复核作业（modelOverride 为第二意见的模型覆盖）。
func (q *SentinelQueue) EnqueueAuditChainConfirm(ctx context.Context, sessionID, chainID int64, modelOverride string) error {
	return enqueueAuditJob(ctx, SentinelAuditChainConfirmArgs{SessionID: sessionID, ChainID: chainID, Model: modelOverride})
}

// EnqueueAuditFinalize 入队收尾作业（幂等：unique 吸收重复入队）。
func (q *SentinelQueue) EnqueueAuditFinalize(ctx context.Context, sessionID int64) error {
	return enqueueAuditJob(ctx, SentinelAuditFinalizeArgs{SessionID: sessionID})
}

// ---------------------------------------------------------------- 作业编排

// errAuditPaused 表示会话处于暂停：worker 转 JobSnooze 等待恢复。
var errAuditPaused = errors.New("审计会话已暂停")

// auditSessionGate 是所有审计作业的会话闸。返回 error：
//   - nil                  → 继续执行
//   - errAuditPaused       → worker 转 JobSnooze(30s)
//   - 其它（nil 特判后）    → 终态：返回 (false) 静默放弃
func auditSessionGate(sess *repo.AuditSession) error {
	switch sess.Status {
	case "running", "planning", "completed":
		// planning：计划作业的合法运行态；completed：会话收尾后人工重跑单链
		//（RequeueChain 允许 completed 链路重跑，结论刷新但会话状态不再翻转）。
		return nil
	case "paused":
		return errAuditPaused
	default:
		return errAuditDone
	}
}

// errAuditDone 表示会话已进入终态：作业幂等放弃，不算失败。
var errAuditDone = errors.New("审计会话已结束")

// runAuditPlanJob 计划阶段：生成计划 → awaiting_approval（或 auto_approve 直接管到批准）。
func runAuditPlanJob(ctx context.Context, svc *SentinelAuditService, sessionID int64) error {
	sess, err := svc.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if gerr := auditSessionGate(sess); gerr != nil {
		if errors.Is(gerr, errAuditPaused) {
			return river.JobSnooze(30 * time.Second)
		}
		return nil
	}
	plan, err := svc.runPlanStage(ctx, sess)
	if err != nil {
		logAuditStageError(sessionID, "plan", err)
		_ = svc.store.UpdateAuditSession(ctx, sessionID, map[string]interface{}{
			"status": "failed", "error": "计划阶段失败: " + err.Error(),
		})
		svc.emit(ctx, sess.RunID, "error", "audit_plan_failed",
			"计划阶段失败："+err.Error(), map[string]interface{}{"session_id": sessionID})
		finishAuditRun(ctx, svc.store, sess.RunID, "failed")
		return err
	}
	raw, merr := json.Marshal(plan)
	if merr != nil {
		return merr
	}
	_ = svc.store.UpdateAuditSession(ctx, sessionID, map[string]interface{}{
		"plan": raw, "status": "awaiting_approval",
	})
	svc.emit(ctx, sess.RunID, "info", "audit_plan_ready",
		fmt.Sprintf("审计计划已生成（%d 个语言），等待人工批准", len(plan.Languages)),
		map[string]interface{}{"session_id": sessionID, "languages": len(plan.Languages)})
	if sess.AutoApprove {
		svc.emit(ctx, sess.RunID, "info", "audit_auto_approve",
			"auto_approve 已开启：计划自动批准，开始逐单元审计", map[string]interface{}{"session_id": sessionID})
		if _, err := svc.ApproveSession(ctx, sessionID, raw, "auto"); err != nil {
			log.Printf("[SentinelAudit] 自动批准失败 session=%d: %v", sessionID, err)
			return err
		}
	}
	return nil
}

// runAuditUnitSinkJob 单元 sink 阶段：发现候选 → 建链路 → 逐链入队。
func runAuditUnitSinkJob(ctx context.Context, svc *SentinelAuditService, sessionID, unitID int64) error {
	sess, err := svc.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if gerr := auditSessionGate(sess); gerr != nil {
		if errors.Is(gerr, errAuditPaused) {
			return river.JobSnooze(30 * time.Second)
		}
		return nil
	}
	unit, err := svc.store.GetAuditUnit(ctx, unitID)
	if err != nil {
		return err
	}
	switch unit.Status {
	case "pending", "running": // running 可能是崩溃后的重跑，允许继续
	case "completed", "carried_over", "skipped", "failed":
		return nil // failed 由 requeue 显式触发
	}
	if werr := svc.checkWallClock(ctx, sess); werr != nil {
		_ = svc.store.UpdateAuditUnit(ctx, unitID, map[string]interface{}{
			"status": "skipped", "error": "会话预算耗尽，单元未执行",
		})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return nil
	}
	_ = svc.store.UpdateAuditUnit(ctx, unitID, map[string]interface{}{"status": "running"})
	svc.emit(ctx, sess.RunID, "info", "audit_unit_start",
		fmt.Sprintf("开始审计 %s / %s", unit.Language, unit.Category),
		map[string]interface{}{"session_id": sessionID, "unit_id": unitID})

	sinks, err := svc.runSinkStage(ctx, sess, unit)
	if err != nil {
		_ = svc.store.UpdateAuditUnit(ctx, unitID, map[string]interface{}{
			"status": "failed", "error": err.Error(),
		})
		svc.emit(ctx, sess.RunID, "error", "audit_unit_failed",
			fmt.Sprintf("单元 %s / %s sink 阶段失败：%v", unit.Language, unit.Category, err),
			map[string]interface{}{"session_id": sessionID, "unit_id": unitID})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return err
	}

	created := 0
	for i := range sinks {
		nodes := svc.buildSinkNodes(ctx, sess, sinks[i])
		raw, merr := json.Marshal(nodes)
		if merr != nil {
			continue
		}
		chainID, cerr := svc.store.CreateAuditChain(ctx, &repo.AuditChain{
			SessionID: sessionID,
			UnitID:    unitID,
			Status:    "pending",
			Nodes:     raw,
		})
		if cerr != nil {
			log.Printf("[SentinelAudit] 建链路失败 session=%d unit=%d: %v", sessionID, unitID, cerr)
			continue
		}
		created++
		if eerr := DefaultSentinelQueue().EnqueueAuditChain(ctx, sessionID, chainID); eerr != nil {
			log.Printf("[SentinelAudit] 链路作业入队失败 session=%d chain=%d: %v", sessionID, chainID, eerr)
		}
	}
	_ = svc.store.UpdateAuditUnit(ctx, unitID, map[string]interface{}{
		"status": "completed", "sink_count": len(sinks), "chain_count": created,
	})
	svc.emit(ctx, sess.RunID, "info", "audit_unit_done",
		fmt.Sprintf("单元 %s / %s 完成：sink 候选 %d，展开链路 %d", unit.Language, unit.Category, len(sinks), created),
		map[string]interface{}{"session_id": sessionID, "unit_id": unitID, "sinks": len(sinks), "chains": created})
	_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
	return nil
}

// runAuditChainJob 链路分析阶段：追踪调用路径 → verdict 三态。
func runAuditChainJob(ctx context.Context, svc *SentinelAuditService, sessionID, chainID int64) error {
	sess, err := svc.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if gerr := auditSessionGate(sess); gerr != nil {
		if errors.Is(gerr, errAuditPaused) {
			return river.JobSnooze(30 * time.Second)
		}
		return nil
	}
	chain, err := svc.store.GetAuditChain(ctx, chainID)
	if err != nil {
		return err
	}
	switch chain.Status {
	case "pending", "running":
	default:
		return nil
	}
	unit, err := svc.store.GetAuditUnit(ctx, chain.UnitID)
	if err != nil {
		return err
	}
	budgets := svc.budgetsOf(sess)
	if int64(chain.Tokens) >= budgets.MaxTokensPerChain {
		_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
			"status": "failed", "error": "链路 token 预算耗尽",
		})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return nil
	}
	if werr := svc.checkWallClock(ctx, sess); werr != nil {
		_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
			"status": "skipped", "error": "会话预算耗尽，链路未执行",
		})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return nil
	}
	target, ok := auditSinkNodeOf(chain.Nodes)
	if !ok {
		_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
			"status": "failed", "error": "链路缺少 sink 节点",
		})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return nil
	}
	_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{"status": "running"})

	out, run, err := svc.runChainStage(ctx, sess, unit, target)
	tokens := 0
	if run != nil {
		tokens = run.PromptTokens + run.CompletionTokens
	}
	if err != nil {
		_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
			"status": "failed", "error": err.Error(), "tokens": tokens,
		})
		svc.emit(ctx, sess.RunID, "error", "audit_chain_failed",
			fmt.Sprintf("链路 #%d（%s）分析失败：%v", chainID, target.Path, err),
			map[string]interface{}{"session_id": sessionID, "chain_id": chainID})
		_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
		return err
	}
	nodes := enrichAuditNodeSnippets(ctx, svc, sess, out.Nodes, budgets.MaxChainDepth)
	raw, merr := json.Marshal(nodes)
	if merr != nil {
		return merr
	}
	_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
		"status": "completed", "verdict": out.Verdict, "confidence": out.Confidence,
		"vuln_title": out.VulnTitle, "vuln_detail": out.VulnDetail,
		"nodes": raw, "tokens": tokens,
	})
	svc.emit(ctx, sess.RunID, "info", "audit_chain_done",
		auditChainDoneMessage(chainID, out.Verdict, out.VulnTitle),
		map[string]interface{}{"session_id": sessionID, "chain_id": chainID, "verdict": out.Verdict})
	_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
	// 只有 vulnerable / inconclusive 需要质疑者复核；not_vulnerable 没有可确认的对象。
	if out.Verdict == "vulnerable" || out.Verdict == "inconclusive" {
		if eerr := DefaultSentinelQueue().EnqueueAuditChainConfirm(ctx, sessionID, chainID, ""); eerr != nil {
			log.Printf("[SentinelAudit] 复核作业入队失败 session=%d chain=%d: %v", sessionID, chainID, eerr)
		}
	}
	return nil
}

// runAuditChainConfirmJob 质疑者复核阶段：独立上下文五假设审查；
// ai_confirmed 经共享 finalizeSecurityFinding 落 finding（不写 judgment 行：
// 审计发现与提交修复判定语义不同，避免污染 is_security_fix 口径）。
func runAuditChainConfirmJob(ctx context.Context, svc *SentinelAuditService, sessionID, chainID int64, modelOverride string) error {
	sess, err := svc.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if gerr := auditSessionGate(sess); gerr != nil {
		if errors.Is(gerr, errAuditPaused) {
			return river.JobSnooze(30 * time.Second)
		}
		return nil
	}
	chain, err := svc.store.GetAuditChain(ctx, chainID)
	if err != nil {
		return err
	}
	if chain.Status != "completed" {
		return nil
	}
	switch chain.Verdict {
	case "vulnerable", "inconclusive":
	default:
		return nil
	}
	// 已复核（含第二意见已覆盖）幂等跳过；'' 与 not_run 是待复核。
	switch chain.ConfirmationStatus {
	case "", "not_run":
	default:
		return nil
	}
	unit, err := svc.store.GetAuditUnit(ctx, chain.UnitID)
	if err != nil {
		return err
	}
	if werr := svc.checkWallClock(ctx, sess); werr != nil {
		return nil
	}

	review, err := svc.runReviewStage(ctx, sess, unit, chain, modelOverride)
	if err != nil {
		_ = svc.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
			"confirmation_status": "", "error": "复核失败: " + err.Error(),
		})
		svc.emit(ctx, sess.RunID, "error", "audit_review_failed",
			fmt.Sprintf("链路 #%d 复核失败：%v", chainID, err),
			map[string]interface{}{"session_id": sessionID, "chain_id": chainID})
		return err
	}

	fields := map[string]interface{}{
		"confirmation_status": review.Confirmation,
		"severity":            review.Severity,
		"confidence":          review.Confidence,
		"review":              mergeAuditReview(chain.Review, review),
	}
	if review.Confirmation == "ai_confirmed" {
		title := firstNonEmpty(review.VulnTitle, chain.VulnTitle)
		detail := firstNonEmpty(review.VulnDetail, chain.VulnDetail)
		commit, cerr := svc.ensureCommit(ctx, sess.RepoID, sess.SHA)
		if cerr != nil {
			fields["confirmation_status"] = "needs_review"
			fields["error"] = "落发现失败: " + cerr.Error()
		} else {
			verdict := &JudgeVerdict{
				IsSecurityFix: true,
				VulnClass:     auditCategoryToVulnClass(unit.Category),
				Severity:      review.Severity,
				Confidence:    review.Confidence,
				Title:         title,
				Reasoning:     detail,
			}
			findingID, ferr := finalizeSecurityFinding(ctx, svc.store, commit, nil, verdict,
				finalizeFindingOpts{Emit: func(level, kind, message string, payload map[string]interface{}) {
					svc.emit(ctx, sess.RunID, level, kind, message, payload)
				}})
			if ferr != nil {
				fields["confirmation_status"] = "needs_review"
				fields["error"] = "落发现失败: " + ferr.Error()
			} else {
				fields["finding_id"] = findingID
			}
		}
	}
	if err := svc.store.UpdateAuditChain(ctx, chainID, fields); err != nil {
		return err
	}
	msg := fmt.Sprintf("链路 #%d 复核完成：%s", chainID, auditConfirmationLabel(review.Confirmation))
	if fid, ok := fields["finding_id"].(int64); ok {
		msg += fmt.Sprintf("，已生成发现 #%d", fid)
	}
	svc.emit(ctx, sess.RunID, "info", "audit_chain_reviewed", msg,
		map[string]interface{}{"session_id": sessionID, "chain_id": chainID,
			"confirmation": review.Confirmation, "finding_id": fields["finding_id"]})
	_ = DefaultSentinelQueue().EnqueueAuditFinalize(ctx, sessionID)
	return nil
}

// runAuditFinalizeJob 收尾：刷新统计；无 pending/running 工作项且全部单元终态时
// 把会话置 completed（budget_exhausted 保持其状态，只补 finished_at 与事件）。
func runAuditFinalizeJob(ctx context.Context, svc *SentinelAuditService, sessionID int64) error {
	sess, err := svc.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return err
	}
	switch sess.Status {
	case "running", "budget_exhausted", "paused":
	default:
		return nil // cancelled / failed / completed 不重复收尾
	}
	counts, err := svc.store.CountAuditChains(ctx, sessionID)
	if err != nil {
		return err
	}
	units, _, err := svc.store.ListAuditUnits(ctx, sessionID, 1, 200)
	if err != nil {
		return err
	}
	unitsDone, unitsTotal := 0, len(units)
	unitsBusy := 0
	for _, u := range units {
		switch u.Status {
		case "completed", "carried_over", "skipped", "failed":
			unitsDone++
		default:
			unitsBusy++
		}
	}

	st := decodeAuditStats(sess.Stats)
	st.ChainsTotal = counts.Total
	st.ChainsDone = counts.Completed + counts.Failed + counts.Skipped
	st.UnitsTotal = int64(unitsTotal)
	st.UnitsDone = int64(unitsDone)
	st.Findings = counts.Findings

	// paused 会话只刷新统计，不收尾。
	if sess.Status == "paused" {
		_ = svc.store.UpdateAuditSession(ctx, sessionID, map[string]interface{}{"stats": encodeAuditStats(st)})
		return nil
	}
	if counts.Pending > 0 || counts.Running > 0 || unitsBusy > 0 {
		_ = svc.store.UpdateAuditSession(ctx, sessionID, map[string]interface{}{"stats": encodeAuditStats(st)})
		return nil
	}

	st.FinishedAt = time.Now().Format(time.RFC3339)
	fields := map[string]interface{}{"stats": encodeAuditStats(st)}
	if sess.Status == "running" {
		fields["status"] = "completed"
	}
	_ = svc.store.UpdateAuditSession(ctx, sessionID, fields)
	finishAuditRun(ctx, svc.store, sess.RunID, "completed")
	svc.emit(ctx, sess.RunID, "info", "audit_session_done",
		fmt.Sprintf("审计完成：单元 %d/%d，链路 %d/%d（vulnerable %d / 误报排除 %d / 存疑 %d），发现 %d 条",
			unitsDone, unitsTotal, counts.Completed+counts.Failed+counts.Skipped, counts.Total,
			counts.Vulnerable, counts.Refuted, counts.Inconcl, counts.Findings),
		map[string]interface{}{"session_id": sessionID,
			"units_done": unitsDone, "units_total": unitsTotal,
			"chains_total": counts.Total, "findings": counts.Findings})
	return nil
}

// ---------------------------------------------------------------- 编排小件

// auditSinkNodeOf 从链路 nodes 里取第一个 sink 节点（建链时的第 0 个）。
func auditSinkNodeOf(raw json.RawMessage) (AuditSink, bool) {
	var nodes []AuditNode
	if len(raw) == 0 || json.Unmarshal(raw, &nodes) != nil {
		return AuditSink{}, false
	}
	for _, n := range nodes {
		if n.Kind == "sink" {
			return AuditSink{
				Path:      n.Path,
				LineStart: n.LineStart,
				LineEnd:   n.LineEnd,
				Symbol:    n.Symbol,
				Reason:    n.Reason,
			}, true
		}
	}
	return AuditSink{}, false
}

// auditSnippetContext 是节点代码快照的上下文行数（前后各 4 行）。
const auditSnippetContext = 4

// buildSinkNodes 把一个 sink 候选展开为链路初始节点：sink 节点（带代码快照）
// ＋ related_exec 自动补全的 flow 节点（路径校验失败则跳过）。
func (s *SentinelAuditService) buildSinkNodes(ctx context.Context, sess *repo.AuditSession, sk AuditSink) []AuditNode {
	sink := AuditNode{
		Kind: "sink", Path: sk.Path, SHA: sess.SHA,
		LineStart: sk.LineStart, LineEnd: sk.LineEnd,
		Symbol: sk.Symbol, Reason: sk.Reason,
		Snippet: s.readSnippet(ctx, sess, sk.Path, sk.LineStart, sk.LineEnd),
	}
	nodes := []AuditNode{sink}
	if rel := parseAuditRelatedExec(ctx, s, sess, sk.RelatedExec); rel != nil {
		nodes = append(nodes, *rel)
	}
	return nodes
}

// parseAuditRelatedExec 解析 "path:line:symbol"（path 可含冒号，从右往左取），
// 校验路径合法且在目标提交存在；不合法返回 nil（自动补全是尽力而为，不阻断建链）。
func parseAuditRelatedExec(ctx context.Context, s *SentinelAuditService, sess *repo.AuditSession, tag string) *AuditNode {
	tag = strings.TrimSpace(strings.Trim(strings.TrimSpace(tag), "<>"))
	if tag == "" {
		return nil
	}
	lastColon := strings.LastIndexByte(tag, ':')
	if lastColon <= 0 {
		return nil
	}
	symbol := tag[lastColon+1:]
	head := tag[:lastColon]
	colon := strings.LastIndexByte(head, ':')
	if colon <= 0 {
		return nil
	}
	lineStr := head[colon+1:]
	path := head[:colon]
	line := 0
	for _, c := range lineStr {
		if c < '0' || c > '9' {
			return nil
		}
		line = line*10 + int(c-'0')
	}
	if line < 1 || strings.TrimSpace(symbol) == "" {
		return nil
	}
	if err := validateAuditRelPath(path); err != nil {
		return nil
	}
	if err := s.source.FileExistsAt(ctx, sess.RepoID, sess.SHA, path); err != nil {
		return nil
	}
	return &AuditNode{
		Kind: "flow", Path: path, SHA: sess.SHA,
		LineStart: line, LineEnd: line, Symbol: symbol,
		Reason:  "related_exec 自动补全的上游关联位置",
		Snippet: s.readSnippet(ctx, sess, path, line, line),
	}
}

// readSnippet 读取 (sha:path) 的 [start-ctx, end+ctx] 行并带行号前缀。
// 快照是尽力而为：读失败返回空串，不阻断证据链（前端退化为仅显示位置）。
func (s *SentinelAuditService) readSnippet(ctx context.Context, sess *repo.AuditSession, path string, start, end int) string {
	content, err := s.source.ReadCommitFile(ctx, sess.RepoID, sess.SHA, path, sentinelBlobLimit)
	if err != nil {
		return ""
	}
	lines := strings.Split(content, "\n")
	lo := start - auditSnippetContext
	if lo < 1 {
		lo = 1
	}
	hi := end + auditSnippetContext
	if hi > len(lines) {
		hi = len(lines)
	}
	if lo > hi {
		return ""
	}
	var b strings.Builder
	for i := lo; i <= hi; i++ {
		fmt.Fprintf(&b, "%d→%s\n", i, strings.TrimSuffix(lines[i-1], "\r"))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// enrichAuditNodeSnippets 给链路节点补代码快照（上限内逐节点读取，本地 git 调用）。
func enrichAuditNodeSnippets(ctx context.Context, svc *SentinelAuditService, sess *repo.AuditSession, nodes []AuditNode, maxDepth int) []AuditNode {
	if len(nodes) > maxDepth {
		nodes = nodes[:maxDepth]
	}
	for i := range nodes {
		if nodes[i].Snippet == "" {
			nodes[i].Snippet = svc.readSnippet(ctx, sess, nodes[i].Path, nodes[i].LineStart, nodes[i].LineEnd)
		}
	}
	return nodes
}

// mergeAuditReview 把新复核结论并入历史：{"history":[旧latest...],"latest":新}。
func mergeAuditReview(oldRaw json.RawMessage, review *AuditReview) json.RawMessage {
	var merged struct {
		History []json.RawMessage `json:"history,omitempty"`
		Latest  *AuditReview      `json:"latest"`
	}
	if len(oldRaw) > 0 {
		var old struct {
			History []json.RawMessage `json:"history,omitempty"`
			Latest  json.RawMessage   `json:"latest,omitempty"`
			// 兼容直接存过裸 review 的旧数据
			Confirmation string `json:"confirmation"`
		}
		if err := json.Unmarshal(oldRaw, &old); err == nil {
			merged.History = append(merged.History, old.History...)
			if len(old.Latest) > 0 {
				merged.History = append(merged.History, old.Latest)
			} else if old.Confirmation != "" {
				merged.History = append(merged.History, oldRaw)
			}
		}
	}
	merged.Latest = review
	raw, err := json.Marshal(merged)
	if err != nil {
		return json.RawMessage("{}")
	}
	return raw
}

// finishAuditRun 结束会话事件批。
func finishAuditRun(ctx context.Context, store *repo.Sentinel, runID *int64, status string) {
	if runID == nil || *runID == 0 {
		return
	}
	_ = store.UpdateRun(ctx, *runID, map[string]interface{}{
		"status": status, "finished_at": time.Now(),
	})
}

func auditChainDoneMessage(chainID int64, verdict, title string) string {
	switch verdict {
	case "vulnerable":
		return fmt.Sprintf("链路 #%d 判定为存在漏洞：%s", chainID, firstNonEmpty(title, "（未命名）"))
	case "not_vulnerable":
		return fmt.Sprintf("链路 #%d 判定为不可达（有确切防护证据）", chainID)
	default:
		return fmt.Sprintf("链路 #%d 证据不足，标记为存疑（inconclusive）", chainID)
	}
}

func auditConfirmationLabel(c string) string {
	switch c {
	case "ai_confirmed":
		return "AI 复核确认"
	case "ai_refuted":
		return "AI 复核驳回（有确切反证）"
	case "inconclusive":
		return "复核证据不足，维持存疑"
	case "needs_review":
		return "需人工或动态验证"
	}
	return c
}
