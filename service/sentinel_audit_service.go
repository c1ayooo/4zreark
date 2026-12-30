package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// 仓级 AI 审计服务（契约 sentinel-audit.md）：会话生命周期、预算扣减、
// 状态机与事件。LLM 编排在 sentinel_audit_agents.go，工具循环在
// sentinel_audit_tools.go，River 作业在 sentinel_audit_jobs.go。
//
// 状态纪律（硬规则 5：证据先于结论）：
//   - 预算耗尽 / 墙钟超限 / 分析失败都不产生 not_vulnerable；
//   - 只有质疑者 ai_confirmed 才经 finalizeSecurityFinding 落 finding；
//   - 机器验证（finding.verified_at）仍只归 pocsmith，本链路不触碰。

// errAuditBudgetExhausted 表示会话 token 或墙钟预算耗尽：作业应当停止发起新的
// 模型调用并把剩余工作标记为终止，绝不把未完成的链路改判为安全。
var errAuditBudgetExhausted = errors.New("审计预算已耗尽")

// SentinelAuditService 是仓级审计的门面：handler / River worker 都经由它。
type SentinelAuditService struct {
	store  *repo.Sentinel
	source *SentinelSource
	cfg    config.SentinelConfig
	llmCfg config.LLMConfig
}

// NewSentinelAuditService 构造审计服务。
func NewSentinelAuditService(cfg config.SentinelConfig, llmCfg config.LLMConfig) *SentinelAuditService {
	cfg.Normalize()
	return &SentinelAuditService{
		store:  repo.Default().Sentinel(),
		source: NewSentinelSource(cfg),
		cfg:    cfg,
		llmCfg: llmCfg,
	}
}

var (
	auditSvcMu      sync.RWMutex
	defaultAuditSvc *SentinelAuditService
)

// SetDefaultSentinelAuditService 设置进程级审计服务（main 装配）。
// River worker 经 DefaultSentinelAuditService 取用；未初始化时作业直接报错。
func SetDefaultSentinelAuditService(s *SentinelAuditService) {
	auditSvcMu.Lock()
	defaultAuditSvc = s
	auditSvcMu.Unlock()
}

// DefaultSentinelAuditService 返回进程级审计服务；未初始化（功能关闭/测试）为 nil。
func DefaultSentinelAuditService() *SentinelAuditService {
	auditSvcMu.RLock()
	defer auditSvcMu.RUnlock()
	return defaultAuditSvc
}

// ---------------------------------------------------------------- 预算与统计

// AuditBudgets 是会话预算（session.budgets jsonb 的结构化形态）。
// 零值字段在 resolveAuditBudgets 里回落 yaml 默认。
type AuditBudgets struct {
	MaxTokens         int64 `json:"max_tokens"`
	MaxTokensPerChain int64 `json:"max_tokens_per_chain"`
	MaxChainsPerUnit  int   `json:"max_chains_per_unit"`
	MaxBranchFanout   int   `json:"max_branch_fanout"`
	MaxChainDepth     int   `json:"max_chain_depth"`
	MaxWallMinutes    int   `json:"max_wall_minutes"`
	ToolIterations    int   `json:"tool_iterations"`
}

// resolveAuditBudgets 把会话里的 budgets jsonb 与 yaml 默认合并：会话显式给的值
// 优先生效，缺项回落 SentinelAuditConfig 的 Normalize 后默认。
func resolveAuditBudgets(raw json.RawMessage, cfg config.SentinelAuditConfig) AuditBudgets {
	b := AuditBudgets{
		MaxTokens:         int64(cfg.MaxTokensPerSession),
		MaxTokensPerChain: int64(cfg.MaxTokensPerChain),
		MaxChainsPerUnit:  cfg.MaxChainsPerUnit,
		MaxBranchFanout:   cfg.MaxBranchFanout,
		MaxChainDepth:     cfg.MaxChainDepth,
		MaxWallMinutes:    cfg.MaxWallMinutes,
		ToolIterations:    cfg.ToolIterations,
	}
	if len(raw) > 0 {
		var given AuditBudgets
		if err := json.Unmarshal(raw, &given); err == nil {
			if given.MaxTokens > 0 {
				b.MaxTokens = given.MaxTokens
			}
			if given.MaxTokensPerChain > 0 {
				b.MaxTokensPerChain = given.MaxTokensPerChain
			}
			if given.MaxChainsPerUnit > 0 {
				b.MaxChainsPerUnit = given.MaxChainsPerUnit
			}
			if given.MaxBranchFanout > 0 {
				b.MaxBranchFanout = given.MaxBranchFanout
			}
			if given.MaxChainDepth > 0 {
				b.MaxChainDepth = given.MaxChainDepth
			}
			if given.MaxWallMinutes > 0 {
				b.MaxWallMinutes = given.MaxWallMinutes
			}
			if given.ToolIterations > 0 {
				b.ToolIterations = given.ToolIterations
			}
		}
	}
	return b
}

// auditStats 是 session.stats jsonb 的结构化形态。
type auditStats struct {
	TokensUsed int64  `json:"tokens_used"`
	StartedAt  string `json:"started_at,omitempty"`  // RFC3339，approve 进入 running 时写入
	FinishedAt string `json:"finished_at,omitempty"` // RFC3339，finalize 终态时写入
	// 计数由 finalizeJob 从 CountAuditChains / 单元列表一次性回填（单一写点，
	// 不做增量自增——「urgency 缺 EPSS 项」的教训：散点自增迟早漂移）。
	UnitsTotal  int64 `json:"units_total"`
	UnitsDone   int64 `json:"units_done"`
	ChainsTotal int64 `json:"chains_total"`
	ChainsDone  int64 `json:"chains_done"`
	Findings    int64 `json:"findings"`
}

func decodeAuditStats(raw json.RawMessage) auditStats {
	var st auditStats
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func encodeAuditStats(st auditStats) json.RawMessage {
	raw, err := json.Marshal(st)
	if err != nil {
		return json.RawMessage("{}")
	}
	return raw
}

// budgetsOf 解析会话预算（含 yaml 回落）。
func (s *SentinelAuditService) budgetsOf(sess *repo.AuditSession) AuditBudgets {
	return resolveAuditBudgets(sess.Budgets, s.cfg.Audit)
}

// chargeTokens 把一次模型调用的用量计入会话预算。返回 errAuditBudgetExhausted
// 时会话已被置 budget_exhausted，调用方必须立刻停止并放弃后续阶段。
func (s *SentinelAuditService) chargeTokens(ctx context.Context, sess *repo.AuditSession, promptTokens, completionTokens int) error {
	if promptTokens+completionTokens <= 0 {
		return nil
	}
	b := s.budgetsOf(sess)
	ok, err := s.store.AddAuditSessionTokens(ctx, sess.ID, promptTokens+completionTokens, b.MaxTokens)
	if err != nil {
		return err
	}
	if !ok {
		_ = s.store.UpdateAuditSession(ctx, sess.ID, map[string]interface{}{
			"status": "budget_exhausted",
			"error":  "token 预算已耗尽，已完成链路保留",
		})
		s.emit(ctx, sess.RunID, "warn", "audit_budget_exhausted",
			"token 预算已耗尽，审计提前收尾（已完成链路保留）", map[string]interface{}{"session_id": sess.ID})
		return errAuditBudgetExhausted
	}
	return nil
}

// checkWallClock 检查会话墙钟：超过 MaxWallMinutes 置 budget_exhausted。
// started_at 在 approve 进入 running 时写入，planning/approval 等待不计入。
func (s *SentinelAuditService) checkWallClock(ctx context.Context, sess *repo.AuditSession) error {
	b := s.budgetsOf(sess)
	st := decodeAuditStats(sess.Stats)
	if st.StartedAt == "" {
		return nil
	}
	started, err := time.Parse(time.RFC3339, st.StartedAt)
	if err != nil || started.IsZero() {
		return nil
	}
	if time.Since(started) <= time.Duration(b.MaxWallMinutes)*time.Minute {
		return nil
	}
	_ = s.store.UpdateAuditSession(ctx, sess.ID, map[string]interface{}{
		"status": "budget_exhausted",
		"error":  fmt.Sprintf("墙钟超过 %d 分钟，审计提前收尾（已完成链路保留）", b.MaxWallMinutes),
	})
	s.emit(ctx, sess.RunID, "warn", "audit_budget_exhausted",
		"墙钟超限，审计提前收尾", map[string]interface{}{"session_id": sess.ID})
	return errAuditBudgetExhausted
}

// ---------------------------------------------------------------- 模型与事件

// chatModelFor 解析会话的活模型：sentinel_audit 用途覆盖层压全局配置，
// 会话级 model 字段非空时再覆盖模型名（第二意见的入口）。
func (s *SentinelAuditService) chatModelFor(ctx context.Context, sess *repo.AuditSession) (llmChatModel, error) {
	cfg := effectiveSentinelAuditLLMConfig(ctx, s.llmCfg)
	if sess != nil && sess.Model != "" {
		cfg.Model = sess.Model
	}
	return newAuditChatModel(ctx, cfg)
}

// emit 写会话事件批（run_type=audit），经 OnRunEvent 钩子广播到 WS。
func (s *SentinelAuditService) emit(ctx context.Context, runID *int64, level, kind, message string, payload map[string]interface{}) {
	if runID == nil || *runID == 0 {
		return
	}
	ev := &repo.SentinelRunEvent{RunID: *runID, Level: level, Kind: kind, Message: message}
	if len(payload) > 0 {
		if raw, err := json.Marshal(payload); err == nil {
			ev.Payload = raw
		}
	}
	if _, err := s.store.AppendRunEvent(ctx, ev); err != nil {
		log.Printf("[SentinelAudit] 写事件失败 run=%d: %v", runID, err)
	}
}

// ---------------------------------------------------------------- 会话生命周期

// CreateAuditSessionInput 是创建会话的入参。
type CreateAuditSessionInput struct {
	RepoID      string
	SHA         string
	Mode        string              // full / incremental（空=full）
	BaseSHA     string              // incremental 必填
	Scope       map[string][]string // {include: [], exclude: []}
	Budgets     *AuditBudgets       // nil = 全部走默认
	Model       string              // 会话级模型覆盖
	AutoApprove bool                // 计划生成后跳过人工批准（默认 false）
	Actor       string
}

// CreateSession 校验入参、建会话与事件批，并入队计划作业。
func (s *SentinelAuditService) CreateSession(ctx context.Context, in CreateAuditSessionInput) (*repo.AuditSession, error) {
	if in.RepoID == "" || in.SHA == "" {
		return nil, fmt.Errorf("%w: repo_id 与 sha 必填", errSentinelConfig)
	}
	r, err := s.store.GetRepo(ctx, in.RepoID)
	if err != nil {
		return nil, err
	}
	if err := s.source.CommitExists(ctx, in.RepoID, in.SHA); err != nil {
		return nil, fmt.Errorf("%w: %v", errSentinelConfig, err)
	}
	// 密钥前置检查：审计整条链路都是 LLM 驱动，没密钥时直接拒绝，
	// 不让会话建出来后每个阶段都失败。
	if s.llmCfg.EffectiveAPIKey() == "" {
		return nil, fmt.Errorf("%w: 模型密钥未配置，无法发起仓级审计", errSentinelConfig)
	}

	mode := in.Mode
	if mode == "" {
		mode = "full"
	}
	baseSHA := ""
	if mode == "incremental" {
		if in.BaseSHA == "" {
			return nil, fmt.Errorf("%w: 增量审计必须提供 base_sha", errSentinelConfig)
		}
		if err := s.source.CommitExists(ctx, in.RepoID, in.BaseSHA); err != nil {
			return nil, fmt.Errorf("%w: %v", errSentinelConfig, err)
		}
		baseSHA = in.BaseSHA
	}

	var budgetsRaw json.RawMessage
	if in.Budgets != nil {
		raw, err := json.Marshal(in.Budgets)
		if err != nil {
			return nil, err
		}
		budgetsRaw = raw
	}
	var scopeRaw json.RawMessage
	if len(in.Scope) > 0 {
		raw, err := json.Marshal(in.Scope)
		if err != nil {
			return nil, err
		}
		scopeRaw = raw
	}

	runID, err := s.store.CreateRun(ctx, &repo.SentinelRun{
		RunType: "audit", RepoID: &r.ID, Status: "running",
	})
	if err != nil {
		return nil, fmt.Errorf("创建审计事件批失败: %w", err)
	}

	sess := &repo.AuditSession{
		RepoID:      r.ID,
		SHA:         in.SHA,
		Branch:      r.EffectiveBranch(),
		Mode:        mode,
		BaseSHA:     baseSHA,
		Scope:       scopeRaw,
		Status:      "planning",
		PlanStatus:  "pending",
		AutoApprove: in.AutoApprove,
		Model:       in.Model,
		Budgets:     budgetsRaw,
		Stats:       encodeAuditStats(auditStats{}),
		RunID:       &runID,
		CreatedBy:   in.Actor,
	}
	id, err := s.store.CreateAuditSession(ctx, sess)
	if err != nil {
		_ = s.store.UpdateRun(ctx, runID, map[string]interface{}{"status": "failed", "finished_at": time.Now()})
		return nil, err
	}
	sess.ID = id
	sess.RunID = &runID

	created, err := s.store.GetAuditSession(ctx, id)
	if err != nil {
		return nil, err
	}
	s.emit(ctx, sess.RunID, "info", "audit_session_created",
		fmt.Sprintf("审计会话 #%d 已创建（%s @ %s，%s）", id, r.FullName, shortSHA(in.SHA), auditModeLabel(mode)),
		map[string]interface{}{"session_id": id, "repo": r.FullName, "sha": in.SHA, "mode": mode})
	_ = s.store.InsertAudit(ctx, in.Actor, "audit.create", fmt.Sprintf("session:%d", id),
		map[string]interface{}{"repo": r.FullName, "sha": in.SHA, "mode": mode})

	if err := DefaultSentinelQueue().EnqueueAuditPlan(ctx, id); err != nil {
		_ = s.store.UpdateAuditSession(ctx, id, map[string]interface{}{
			"status": "failed", "error": "计划作业入队失败: " + err.Error(),
		})
		return nil, err
	}
	return created, nil
}

// ApproveSession 人工批准（可带编辑后的计划）：展开单元、增量补 carried_over、
// 置 running 并入队各单元的 sink 作业。
func (s *SentinelAuditService) ApproveSession(ctx context.Context, id int64, planRaw json.RawMessage, actor string) (*repo.AuditSession, error) {
	sess, err := s.store.GetAuditSession(ctx, id)
	if err != nil {
		return nil, err
	}
	if sess.Status != "awaiting_approval" {
		return nil, fmt.Errorf("会话 #%d 当前状态 %s，不在待批准", id, sess.Status)
	}
	units, err := expandAuditPlan(s, sess, planRaw)
	if err != nil {
		return nil, err
	}
	// 生成阶段预写的 pending 单元整体作废，以人工编辑后的计划为准
	//（pending 单元不可能已有链路，直接删除无外键残留）。
	if _, derr := s.store.DeletePendingAuditUnits(ctx, id); derr != nil {
		return nil, derr
	}
	if _, err := s.store.CreateAuditUnits(ctx, id, units); err != nil {
		return nil, err
	}

	// 增量模式：与变更面不相交的上一会话链路整行继承，不重跑。
	if sess.Mode == "incremental" {
		if n, err := s.carryOverChains(ctx, sess, units); err != nil {
			log.Printf("[SentinelAudit] carried_over 继承失败 session=%d: %v", id, err)
		} else if n > 0 {
			s.emit(ctx, sess.RunID, "info", "audit_carry_over",
				fmt.Sprintf("增量审计：继承上一会话 %d 条不受影响链路", n),
				map[string]interface{}{"session_id": id, "carried": n})
		}
	}

	st := decodeAuditStats(sess.Stats)
	st.StartedAt = time.Now().Format(time.RFC3339)
	if err := s.store.UpdateAuditSession(ctx, id, map[string]interface{}{
		"plan":        safeJSONOrNull(planRaw),
		"plan_status": "approved",
		"status":      "running",
		"stats":       encodeAuditStats(st),
	}); err != nil {
		return nil, err
	}
	s.emit(ctx, sess.RunID, "info", "audit_plan_approved",
		fmt.Sprintf("审计计划已批准（%d 个单元），开始逐单元审计", len(units)),
		map[string]interface{}{"session_id": id, "units": len(units)})
	_ = s.store.InsertAudit(ctx, actor, "audit.approve", fmt.Sprintf("session:%d", id),
		map[string]interface{}{"units": len(units)})

	// 逐单元入队 sink 作业；作业幂等且按单元 unique，重启/重投无副作用。
	for _, u := range units {
		if u.Status != "pending" {
			continue
		}
		if err := DefaultSentinelQueue().EnqueueAuditUnitSink(ctx, id, u.ID); err != nil {
			log.Printf("[SentinelAudit] 单元作业入队失败 session=%d unit=%d: %v", id, u.ID, err)
		}
	}

	// 重新读取（stats 已更新）返回给调用方。
	return s.store.GetAuditSession(ctx, id)
}

// TransitionSession 是 pause/resume/cancel 的统一入口。
func (s *SentinelAuditService) TransitionSession(ctx context.Context, id int64, action, actor string) (*repo.AuditSession, error) {
	sess, err := s.store.GetAuditSession(ctx, id)
	if err != nil {
		return nil, err
	}
	var next string
	switch action {
	case "pause":
		if sess.Status != "running" {
			return nil, fmt.Errorf("只有运行中的会话可以暂停，当前 %s", sess.Status)
		}
		next = "paused"
	case "resume":
		if sess.Status != "paused" {
			return nil, fmt.Errorf("只有已暂停的会话可以恢复，当前 %s", sess.Status)
		}
		next = "running"
	case "cancel":
		switch sess.Status {
		case "planning", "awaiting_approval", "running", "paused":
			next = "cancelled"
		default:
			return nil, fmt.Errorf("会话 #%d 已是终态 %s，无法取消", id, sess.Status)
		}
	default:
		return nil, fmt.Errorf("未知操作: %s", action)
	}
	if err := s.store.UpdateAuditSession(ctx, id, map[string]interface{}{"status": next}); err != nil {
		return nil, err
	}
	s.emit(ctx, sess.RunID, "info", "audit_session_"+action,
		auditActionLabel(action), map[string]interface{}{"session_id": id, "from": sess.Status, "to": next})
	_ = s.store.InsertAudit(ctx, actor, "audit."+action, fmt.Sprintf("session:%d", id), nil)
	return s.store.GetAuditSession(ctx, id)
}

// RequeueChain 手动重跑单链（failed/skipped）：清结论、置 pending、重新入队。
func (s *SentinelAuditService) RequeueChain(ctx context.Context, sessionID, chainID int64, actor string) (*repo.AuditChain, error) {
	sess, err := s.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	chain, err := s.store.GetAuditChain(ctx, chainID)
	if err != nil {
		return nil, err
	}
	if chain.SessionID != sessionID {
		return nil, fmt.Errorf("链路 #%d 不属于会话 #%d", chainID, sessionID)
	}
	switch chain.Status {
	case "failed", "skipped", "completed":
	default:
		return nil, fmt.Errorf("链路 #%d 当前状态 %s，无法重跑", chainID, chain.Status)
	}
	if err := s.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
		"status": "pending", "verdict": "", "confirmation_status": "", "error": "",
	}); err != nil {
		return nil, err
	}
	if err := DefaultSentinelQueue().EnqueueAuditChain(ctx, sessionID, chainID); err != nil {
		return nil, err
	}
	s.emit(ctx, sess.RunID, "info", "audit_chain_requeue",
		fmt.Sprintf("链路 #%d 已重新入队", chainID), map[string]interface{}{"session_id": sessionID, "chain_id": chainID})
	_ = s.store.InsertAudit(ctx, actor, "audit.requeue_chain", fmt.Sprintf("chain:%d", chainID), nil)
	return s.store.GetAuditChain(ctx, chainID)
}

// RecheckChain 第二意见：清空质疑结论（保留分析结论），以可选模型覆盖重新复核。
// 复核输出整段替换 review（内部保留 history 追加，前端可看历次意见）。
func (s *SentinelAuditService) RecheckChain(ctx context.Context, sessionID, chainID int64, modelOverride string, actor string) (*repo.AuditChain, error) {
	sess, err := s.store.GetAuditSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	chain, err := s.store.GetAuditChain(ctx, chainID)
	if err != nil {
		return nil, err
	}
	if chain.SessionID != sessionID {
		return nil, fmt.Errorf("链路 #%d 不属于会话 #%d", chainID, sessionID)
	}
	if err := s.store.UpdateAuditChain(ctx, chainID, map[string]interface{}{
		"confirmation_status": "not_run",
	}); err != nil {
		return nil, err
	}
	if err := DefaultSentinelQueue().EnqueueAuditChainConfirm(ctx, sessionID, chainID, modelOverride); err != nil {
		return nil, err
	}
	s.emit(ctx, sess.RunID, "info", "audit_chain_recheck",
		fmt.Sprintf("链路 #%d 已请求第二意见（模型 %s）", chainID, modelLabel(modelOverride)),
		map[string]interface{}{"session_id": sessionID, "chain_id": chainID, "model": modelOverride})
	_ = s.store.InsertAudit(ctx, actor, "audit.recheck_chain", fmt.Sprintf("chain:%d", chainID),
		map[string]interface{}{"model": modelOverride})
	return s.store.GetAuditChain(ctx, chainID)
}

// ensureCommit 返回审计目标提交的 commit 行：已入库直接用；mirror 里存在但超出
// 采集范围的提交补一份记录（status=skipped/audit_snapshot，不进 CommitSentinel 判定管线），
// 供 finding 外键与现有发现页复用。
func (s *SentinelAuditService) ensureCommit(ctx context.Context, repoID, sha string) (*repo.GitCommit, error) {
	c, err := s.store.GetCommitBySHA(ctx, repoID, sha)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, err
	}
	return s.source.EnsureCommitRecord(ctx, repoID, sha)
}

// ---------------------------------------------------------------- 小件

func auditModeLabel(mode string) string {
	if mode == "incremental" {
		return "增量"
	}
	return "全量"
}

func auditActionLabel(action string) string {
	switch action {
	case "pause":
		return "审计会话已暂停"
	case "resume":
		return "审计会话已恢复"
	case "cancel":
		return "审计会话已取消"
	}
	return action
}

// modelLabel 空模型覆盖的展示文案。
func modelLabel(m string) string {
	if m == "" {
		return "跟随会话配置"
	}
	return m
}

// safeJSONOrNull 空/非法 JSON 存 NULL。
func safeJSONOrNull(raw json.RawMessage) interface{} {
	if len(raw) == 0 {
		return nil
	}
	return raw
}

// Source 暴露文件树/文件读取的采集源（api 层 repo tree/file 端点用）。
func (s *SentinelAuditService) Source() *SentinelSource {
	return s.source
}
