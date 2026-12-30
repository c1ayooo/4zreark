package repo

// 仓级 AI 审计仓储（契约 sentinel-audit.md）：session → unit → chain 三层。
// 只写 SQL 的域仓储，JSONB 字段以 json.RawMessage 透传——结构化解析归 service 层，
// repo 层不感知计划/节点/复核的业务形态。幂等与状态推进靠单条条件 UPDATE。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AuditSession 是对仓库@SHA 的一次仓级审计运行。
type AuditSession struct {
	ID           int64           `json:"id"`
	RepoID       string          `json:"repo_id"`
	RepoFullName string          `json:"repo_full_name"`
	SHA          string          `json:"sha"`
	Branch       string          `json:"branch"`
	Mode         string          `json:"mode"` // full / incremental
	BaseSHA      string          `json:"base_sha"`
	Scope        json.RawMessage `json:"scope"`
	Status       string          `json:"status"`
	Plan         json.RawMessage `json:"plan"`
	PlanStatus   string          `json:"plan_status"`
	AutoApprove  bool            `json:"auto_approve"`
	Model        string          `json:"model"`
	Budgets      json.RawMessage `json:"budgets"`
	Stats        json.RawMessage `json:"stats"`
	RunID        *int64          `json:"run_id"`
	Error        string          `json:"error"`
	CreatedBy    string          `json:"created_by"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// AuditUnit 是计划展开后的最小审计单元（语言 × 风险类别）。
type AuditUnit struct {
	ID              int64     `json:"id"`
	SessionID       int64     `json:"session_id"`
	Language        string    `json:"language"`
	Category        string    `json:"category"`
	RiskDescription string    `json:"risk_description"`
	ReasoningBasis  string    `json:"reasoning_basis"`
	Priority        int       `json:"priority"`
	PathScope       []string  `json:"path_scope"`
	Status          string    `json:"status"`
	SinkCount       int       `json:"sink_count"`
	ChainCount      int       `json:"chain_count"`
	CarriedFrom     *int64    `json:"carried_from"`
	Error           string    `json:"error"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// AuditChain 是一条 Source→Sink 证据链。
type AuditChain struct {
	ID                 int64           `json:"id"`
	SessionID          int64           `json:"session_id"`
	UnitID             int64           `json:"unit_id"`
	FindingID          *int64          `json:"finding_id"`
	Status             string          `json:"status"`
	Verdict            string          `json:"verdict"`             // vulnerable/not_vulnerable/inconclusive；失败保持空
	ConfirmationStatus string          `json:"confirmation_status"` // ai_confirmed/ai_refuted/inconclusive/needs_review
	Confidence         float64         `json:"confidence"`
	Severity           string          `json:"severity"`
	VulnTitle          string          `json:"vuln_title"`
	VulnDetail         string          `json:"vuln_detail"`
	Nodes              json.RawMessage `json:"nodes"`
	Review             json.RawMessage `json:"review"`
	Tokens             int             `json:"tokens"`
	Error              string          `json:"error"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// AuditSessionFilter 是会话列表筛选，零值表示不限制。
type AuditSessionFilter struct {
	RepoID string
	Status string
	Page   int
	Size   int
}

// AuditChainFilter 是链路列表筛选；SessionID 必填。
type AuditChainFilter struct {
	SessionID    int64
	UnitID       int64
	Status       string
	Verdict      string
	Confirmation string
	Page         int
	Size         int
}

const auditSessionColumns = `s.id, s.repo_id, coalesce(r.full_name, ''), s.sha, s.branch, s.mode,
	s.base_sha, s.scope, s.status, s.plan, s.plan_status, s.auto_approve, s.model, s.budgets, s.stats,
	s.run_id, s.error, s.created_by, s.created_at, s.updated_at`

const auditSessionFrom = ` from sentinel_audit_session s left join repo r on r.id = s.repo_id `

func scanAuditSession(row pgx.Row) (*AuditSession, error) {
	var a AuditSession
	err := row.Scan(&a.ID, &a.RepoID, &a.RepoFullName, &a.SHA, &a.Branch, &a.Mode,
		&a.BaseSHA, &a.Scope, &a.Status, &a.Plan, &a.PlanStatus, &a.AutoApprove, &a.Model,
		&a.Budgets, &a.Stats, &a.RunID, &a.Error, &a.CreatedBy, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

const auditUnitColumns = `id, session_id, language, category, risk_description, reasoning_basis,
	priority, path_scope, status, sink_count, chain_count, carried_from, error, created_at, updated_at`

func scanAuditUnit(row pgx.Row) (*AuditUnit, error) {
	var u AuditUnit
	err := row.Scan(&u.ID, &u.SessionID, &u.Language, &u.Category, &u.RiskDescription,
		&u.ReasoningBasis, &u.Priority, &u.PathScope, &u.Status, &u.SinkCount, &u.ChainCount,
		&u.CarriedFrom, &u.Error, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

const auditChainColumns = `id, session_id, unit_id, finding_id, status, verdict, confirmation_status,
	confidence, severity, vuln_title, vuln_detail, nodes, review, tokens, error, created_at, updated_at`

func scanAuditChain(row pgx.Row) (*AuditChain, error) {
	var c AuditChain
	err := row.Scan(&c.ID, &c.SessionID, &c.UnitID, &c.FindingID, &c.Status, &c.Verdict,
		&c.ConfirmationStatus, &c.Confidence, &c.Severity, &c.VulnTitle, &c.VulnDetail,
		&c.Nodes, &c.Review, &c.Tokens, &c.Error, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ---------------------------------------------------------------- 会话

// CreateAuditSession 新建审计会话。
func (s *Sentinel) CreateAuditSession(ctx context.Context, a *AuditSession) (int64, error) {
	var id int64
	err := s.pool().QueryRow(ctx, `
		insert into sentinel_audit_session (repo_id, sha, branch, mode, base_sha, scope,
		                                    status, plan, plan_status, auto_approve, model,
		                                    budgets, stats, run_id, created_by)
		values ($1,$2,$3,coalesce(nullif($4,''),'full'),$5,$6,
		        coalesce(nullif($7,''),'draft'),$8,coalesce(nullif($9,''),'pending'),$10,$11,$12,$13,$14,$15)
		returning id`,
		a.RepoID, a.SHA, a.Branch, a.Mode, a.BaseSHA, jsonOrNull(a.Scope),
		a.Status, jsonOrNull(a.Plan), a.PlanStatus, a.AutoApprove, a.Model,
		jsonOrNull(a.Budgets), jsonOrNull(a.Stats), a.RunID, a.CreatedBy).Scan(&id)
	return id, err
}

// GetAuditSession 读取会话（带仓库名）。
func (s *Sentinel) GetAuditSession(ctx context.Context, id int64) (*AuditSession, error) {
	return scanAuditSession(s.pool().QueryRow(ctx,
		`select `+auditSessionColumns+auditSessionFrom+` where s.id = $1`, id))
}

// ListAuditSessions 分页列出会话。
func (s *Sentinel) ListAuditSessions(ctx context.Context, f AuditSessionFilter) ([]*AuditSession, int64, error) {
	page, size := normalizePage(f.Page, f.Size)
	conds := []string{"true"}
	args := []interface{}{}
	if f.RepoID != "" {
		args = append(args, f.RepoID)
		conds = append(conds, fmt.Sprintf("s.repo_id = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, fmt.Sprintf("s.status = $%d", len(args)))
	}
	where := strings.Join(conds, " and ")

	var total int64
	if err := s.pool().QueryRow(ctx,
		`select count(*)`+auditSessionFrom+` where `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, size, (page-1)*size)
	rows, err := s.pool().Query(ctx,
		`select `+auditSessionColumns+auditSessionFrom+` where `+where+
			` order by s.created_at desc, s.id desc limit $`+strconv.Itoa(len(args)-1)+
			` offset $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*AuditSession, 0, size)
	for rows.Next() {
		a, err := scanAuditSession(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, a)
	}
	return items, total, rows.Err()
}

// UpdateAuditSession 按白名单更新会话；空 map 无操作。
func (s *Sentinel) UpdateAuditSession(ctx context.Context, id int64, fields map[string]interface{}) error {
	allowed := map[string]string{
		"status": "status", "plan": "plan", "plan_status": "plan_status",
		"model": "model", "budgets": "budgets", "stats": "stats",
		"run_id": "run_id", "error": "error", "branch": "branch",
	}
	return s.updateAuditTable(ctx, "sentinel_audit_session", id, allowed, fields)
}

// AddAuditSessionTokens 原子累加会话 token 用量。返回 false 表示超出预算上限
// （或会话不存在）：调用方必须立即停止发起新的模型调用并把会话置 budget_exhausted，
// 绝不允许超支后继续。单条条件 UPDATE 保证并发作业下的预算不击穿。
func (s *Sentinel) AddAuditSessionTokens(ctx context.Context, sessionID int64, tokens int, maxTokens int64) (bool, error) {
	if tokens < 0 {
		tokens = 0
	}
	tag, err := s.pool().Exec(ctx, `
		update sentinel_audit_session
		   set stats = jsonb_set(stats, '{tokens_used}',
		           to_jsonb(coalesce((stats->>'tokens_used')::bigint, 0) + $2)),
		       updated_at = now()
		 where id = $1
		   and coalesce((stats->>'tokens_used')::bigint, 0) + $2 <= $3`,
		sessionID, tokens, maxTokens)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ---------------------------------------------------------------- 审计单元

// CreateAuditUnits 批量写入计划的审计单元并回填自增 ID（返回 len(units)）。
// 调用方（ApproveSession）依赖 u.ID 入队逐单元作业——批量插入必须 RETURNING id
// 并回填，否则入队的是零值 ID，作业报 record not found（E2E 实测踩中）。
func (s *Sentinel) CreateAuditUnits(ctx context.Context, sessionID int64, units []*AuditUnit) (int, error) {
	batch := &pgx.Batch{}
	for _, u := range units {
		batch.Queue(`
			insert into sentinel_audit_unit (session_id, language, category, risk_description,
			                                 reasoning_basis, priority, path_scope, status)
			values ($1,$2,$3,$4,$5,$6,$7,coalesce(nullif($8,''),'pending'))
			returning id`,
			sessionID, u.Language, u.Category, u.RiskDescription, u.ReasoningBasis,
			u.Priority, u.PathScope, u.Status)
	}
	br := s.pool().SendBatch(ctx, batch)
	defer func() { _ = br.Close() }()
	for _, u := range units {
		if err := br.QueryRow().Scan(&u.ID); err != nil {
			return 0, err
		}
	}
	if err := br.Close(); err != nil {
		return 0, err
	}
	return len(units), nil
}

// GetAuditUnit 读取单元。
func (s *Sentinel) GetAuditUnit(ctx context.Context, id int64) (*AuditUnit, error) {
	return scanAuditUnit(s.pool().QueryRow(ctx,
		`select `+auditUnitColumns+` from sentinel_audit_unit where id = $1`, id))
}

// ListAuditUnits 分页列出会话的审计单元（priority asc = 先做高优先级）。
func (s *Sentinel) ListAuditUnits(ctx context.Context, sessionID int64, page, size int) ([]*AuditUnit, int64, error) {
	page, size = normalizePage(page, size)
	var total int64
	if err := s.pool().QueryRow(ctx,
		`select count(*) from sentinel_audit_unit where session_id = $1`, sessionID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool().Query(ctx,
		`select `+auditUnitColumns+` from sentinel_audit_unit where session_id = $1
		 order by priority asc, id asc limit $2 offset $3`, sessionID, size, (page-1)*size)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*AuditUnit, 0, size)
	for rows.Next() {
		u, err := scanAuditUnit(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, u)
	}
	return items, total, rows.Err()
}

// UpdateAuditUnit 按白名单更新单元。
func (s *Sentinel) UpdateAuditUnit(ctx context.Context, id int64, fields map[string]interface{}) error {
	allowed := map[string]string{
		"status": "status", "sink_count": "sink_count", "chain_count": "chain_count",
		"error": "error",
	}
	return s.updateAuditTable(ctx, "sentinel_audit_unit", id, allowed, fields)
}

// ---------------------------------------------------------------- 链路

// CreateAuditChain 新建链路，返回 id。
func (s *Sentinel) CreateAuditChain(ctx context.Context, c *AuditChain) (int64, error) {
	var id int64
	err := s.pool().QueryRow(ctx, `
		insert into sentinel_audit_chain (session_id, unit_id, status, verdict,
		                                  confirmation_status, confidence, severity,
		                                  vuln_title, vuln_detail, nodes, review, tokens, error)
		values ($1,$2,coalesce(nullif($3,''),'pending'),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		returning id`,
		c.SessionID, c.UnitID, c.Status, c.Verdict, c.ConfirmationStatus, c.Confidence,
		c.Severity, c.VulnTitle, c.VulnDetail, jsonOrNull(c.Nodes), jsonOrNull(c.Review),
		c.Tokens, c.Error).Scan(&id)
	return id, err
}

// GetAuditChain 读取链路。
func (s *Sentinel) GetAuditChain(ctx context.Context, id int64) (*AuditChain, error) {
	return scanAuditChain(s.pool().QueryRow(ctx,
		`select `+auditChainColumns+` from sentinel_audit_chain where id = $1`, id))
}

// ListAuditChains 分页列出链路；SessionID 必填，其余筛选零值表示不限制。
func (s *Sentinel) ListAuditChains(ctx context.Context, f AuditChainFilter) ([]*AuditChain, int64, error) {
	if f.SessionID <= 0 {
		return nil, 0, errors.New("session_id 必填")
	}
	page, size := normalizePage(f.Page, f.Size)
	conds := []string{"session_id = $1"}
	args := []interface{}{f.SessionID}
	if f.UnitID > 0 {
		args = append(args, f.UnitID)
		conds = append(conds, fmt.Sprintf("unit_id = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	if f.Verdict != "" {
		args = append(args, f.Verdict)
		conds = append(conds, fmt.Sprintf("verdict = $%d", len(args)))
	}
	if f.Confirmation != "" {
		args = append(args, f.Confirmation)
		conds = append(conds, fmt.Sprintf("confirmation_status = $%d", len(args)))
	}
	where := strings.Join(conds, " and ")

	var total int64
	if err := s.pool().QueryRow(ctx,
		`select count(*) from sentinel_audit_chain where `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, size, (page-1)*size)
	rows, err := s.pool().Query(ctx,
		`select `+auditChainColumns+` from sentinel_audit_chain where `+where+
			` order by id asc limit $`+strconv.Itoa(len(args)-1)+
			` offset $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*AuditChain, 0, size)
	for rows.Next() {
		c, err := scanAuditChain(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, c)
	}
	return items, total, rows.Err()
}

// UpdateAuditChain 按白名单更新链路。
func (s *Sentinel) UpdateAuditChain(ctx context.Context, id int64, fields map[string]interface{}) error {
	allowed := map[string]string{
		"status": "status", "verdict": "verdict", "confirmation_status": "confirmation_status",
		"confidence": "confidence", "severity": "severity", "vuln_title": "vuln_title",
		"vuln_detail": "vuln_detail", "nodes": "nodes", "review": "review",
		"tokens": "tokens", "error": "error", "finding_id": "finding_id",
	}
	return s.updateAuditTable(ctx, "sentinel_audit_chain", id, allowed, fields)
}

// AuditChainCounts 是会话链路的进度/结论聚合（finalize 与前端进度条共用）。
type AuditChainCounts struct {
	Total      int64 `json:"total"`
	Pending    int64 `json:"pending"`
	Running    int64 `json:"running"`
	Completed  int64 `json:"completed"`
	Failed     int64 `json:"failed"`
	Skipped    int64 `json:"skipped"`
	Vulnerable int64 `json:"vulnerable"`
	Safe       int64 `json:"not_vulnerable"`
	Inconcl    int64 `json:"inconclusive"`
	Confirmed  int64 `json:"ai_confirmed"`
	Refuted    int64 `json:"ai_refuted"`
	Tokens     int64 `json:"tokens"`
	Findings   int64 `json:"findings"`
}

// CountAuditChains 聚合会话链路状态与结论（一次往返）。
func (s *Sentinel) CountAuditChains(ctx context.Context, sessionID int64) (*AuditChainCounts, error) {
	var c AuditChainCounts
	err := s.pool().QueryRow(ctx, `
		select count(*),
		       count(*) filter (where status = 'pending'),
		       count(*) filter (where status = 'running'),
		       count(*) filter (where status = 'completed'),
		       count(*) filter (where status = 'failed'),
		       count(*) filter (where status = 'skipped'),
		       count(*) filter (where verdict = 'vulnerable'),
		       count(*) filter (where verdict = 'not_vulnerable'),
		       count(*) filter (where verdict = 'inconclusive'),
		       count(*) filter (where confirmation_status = 'ai_confirmed'),
		       count(*) filter (where confirmation_status = 'ai_refuted'),
		       coalesce(sum(tokens), 0),
		       count(*) filter (where finding_id is not null)
		  from sentinel_audit_chain where session_id = $1`, sessionID).Scan(
		&c.Total, &c.Pending, &c.Running, &c.Completed, &c.Failed, &c.Skipped,
		&c.Vulnerable, &c.Safe, &c.Inconcl, &c.Confirmed, &c.Refuted, &c.Tokens, &c.Findings)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListCompletedChains 列出会话全部 completed 链路（增量 carried_over 与 finalize 用；
// 行数受预算约束，不设上限分页）。
func (s *Sentinel) ListCompletedChains(ctx context.Context, sessionID int64) ([]*AuditChain, error) {
	rows, err := s.pool().Query(ctx,
		`select `+auditChainColumns+` from sentinel_audit_chain
		 where session_id = $1 and status = 'completed' order by id asc`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]*AuditChain, 0, 32)
	for rows.Next() {
		c, err := scanAuditChain(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

// DeletePendingAuditUnits 删除会话里仍处于 pending 的单元（人工批准编辑计划时
// 作废生成阶段预写的单元）。pending 单元不可能已有链路（链路只在 sink 阶段创建，
// 而那时单元已离开 pending），无外键残留。
func (s *Sentinel) DeletePendingAuditUnits(ctx context.Context, sessionID int64) (int64, error) {
	tag, err := s.pool().Exec(ctx,
		`delete from sentinel_audit_unit where session_id = $1 and status = 'pending'`, sessionID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CreateAuditUnit 插入单个单元（增量继承的 carried_over 单元用），返回 id。
func (s *Sentinel) CreateAuditUnit(ctx context.Context, u *AuditUnit) (int64, error) {
	var id int64
	err := s.pool().QueryRow(ctx, `
		insert into sentinel_audit_unit (session_id, language, category, risk_description,
		                                 reasoning_basis, priority, path_scope, status, carried_from)
		values ($1,$2,$3,$4,$5,$6,$7,coalesce(nullif($8,''),'pending'),$9)
		returning id`,
		u.SessionID, u.Language, u.Category, u.RiskDescription, u.ReasoningBasis,
		u.Priority, u.PathScope, u.Status, u.CarriedFrom).Scan(&id)
	return id, err
}

// GetPreviousCompletedAuditSession 返回同仓库在给定会话之前最近一个 completed
// 的会话（增量 carried_over 的继承源）；没有则 ErrNotFound。
func (s *Sentinel) GetPreviousCompletedAuditSession(ctx context.Context, repoID string, beforeID int64) (*AuditSession, error) {
	return scanAuditSession(s.pool().QueryRow(ctx,
		`select `+auditSessionColumns+auditSessionFrom+`
		 where s.repo_id = $1 and s.id < $2 and s.status = 'completed'
		 order by s.id desc limit 1`, repoID, beforeID))
}

// ---------------------------------------------------------------- 共用小件

// jsonOrNull 空 RawMessage 落 '{}'：这几列 NOT NULL（默认 '{}' 语义），
// 显式传 NULL 会撞 not-null 约束（E2E 首创即中）；"null" 字面量同样避免。
func jsonOrNull(raw json.RawMessage) interface{} {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}

// normalizePage 分页参数兜底（默认 20，上限 200），与 ListCommits 同口径。
func normalizePage(page, size int) (int, int) {
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 200 {
		size = 200
	}
	return page, size
}

// updateAuditTable 是列白名单动态 UPDATE 的公共实现（UpdateRepo 同形态）。
// 表名只来自本文件三处调用点的字面量，不拼接用户输入。
func (s *Sentinel) updateAuditTable(ctx context.Context, table string, id int64, allowed map[string]string, fields map[string]interface{}) error {
	sets := make([]string, 0, len(fields))
	args := make([]interface{}, 0, len(fields)+1)
	for key, val := range fields {
		col, ok := allowed[key]
		if !ok {
			return errors.New("字段不可更新: " + key)
		}
		args = append(args, val)
		sets = append(sets, col+" = $"+strconv.Itoa(len(args)))
	}
	if len(sets) == 0 {
		return nil
	}
	args = append(args, id)
	tag, err := s.pool().Exec(ctx,
		"update "+table+" set "+strings.Join(sets, ", ")+" where id = $"+strconv.Itoa(len(args)), args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAuditChainsByFinding 按 finding 反查关联链路（发现详情的利用链卡片数据源）。
func (s *Sentinel) ListAuditChainsByFinding(ctx context.Context, findingID int64) ([]*AuditChain, error) {
	rows, err := s.pool().Query(ctx,
		`select `+auditChainColumns+` from sentinel_audit_chain
		 where finding_id = $1 order by id asc`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]*AuditChain, 0, 4)
	for rows.Next() {
		c, err := scanAuditChain(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}
