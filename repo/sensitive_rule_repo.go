package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// SensitiveRule 是运营台维护的敏感信息检测规则（sensitive_rules 表）。
// pattern 为 Go RE2 正则（regexp.Compile 语法，线性时间）；builtin=true 的规则
// 由服务层种子写入，不允许删除（可以停用），也不允许改名。
type SensitiveRule struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Pattern     string    `json:"pattern"`
	Severity    string    `json:"severity"`
	Color       string    `json:"color"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SensitiveRuleFilter 是运营台规则列表的筛选条件（均可选）。
type SensitiveRuleFilter struct {
	Search   string
	Enabled  *bool
	Category string
}

// SensitiveStatFilter 是敏感结果统计的筛选条件。
// ProjectID>0 时经 tasks.project_id 关联过滤（扫描结果本身只带 task_id）；
// TaskID 非空时直接按 task_id 过滤；Days 为最近天数（<=0 由调用方/仓储兜底）。
type SensitiveStatFilter struct {
	ProjectID int64
	TaskID    string
	Days      int
}

// SensitiveStatGroup 是一个聚合分组：Key 为分组键，Hits 为结果行数，
// Matches 为各行 matches 数组元素数之和（匹配到的条数）。
type SensitiveStatGroup struct {
	Key     string
	Hits    int64
	Matches int64
}

// SensitiveStatsRaw 是仓储层返回的原始分组（未关联规则元数据、未排序）。
type SensitiveStatsRaw struct {
	ByPattern  []SensitiveStatGroup
	BySeverity []SensitiveStatGroup
	ByURL      []SensitiveStatGroup
}

// SensitiveStoredResult 是从 scan_results 读出的单条敏感结果原始行。
type SensitiveStoredResult struct {
	ID        string
	TaskID    string
	Data      json.RawMessage
	CreatedAt time.Time
}

// SensitiveRuleRepo 是 sensitive_rules 与敏感结果回查/统计的仓储接口。
type SensitiveRuleRepo interface {
	EnsureSchema(ctx context.Context) error
	List(ctx context.Context, filter SensitiveRuleFilter) ([]*SensitiveRule, error)
	ListEnabled(ctx context.Context) ([]*SensitiveRule, error)
	GetByID(ctx context.Context, id int64) (*SensitiveRule, error)
	GetByName(ctx context.Context, name string) (*SensitiveRule, error)
	Create(ctx context.Context, rule *SensitiveRule) error
	Update(ctx context.Context, rule *SensitiveRule) error
	SetEnabled(ctx context.Context, id int64, enabled bool) (*SensitiveRule, error)
	Delete(ctx context.Context, id int64) error
	// SeedBuiltin 幂等写入内置规则（按 name ON CONFLICT DO NOTHING），返回新插入条数。
	SeedBuiltin(ctx context.Context, rules []*SensitiveRule) (int64, error)
	Stats(ctx context.Context, filter SensitiveStatFilter) (*SensitiveStatsRaw, error)
	// GetSensitiveResult 按结果 ID 取一条 type='sensitive' 的扫描结果。
	GetSensitiveResult(ctx context.Context, id string) (*SensitiveStoredResult, error)
	// FindSensitiveBodyExcerpt 在同一任务、同一 URL 的其它敏感结果里找已保存的
	// 响应体原文快照（只有首个 body 命中保存 body_excerpt，其余命中据此回查）。
	FindSensitiveBodyExcerpt(ctx context.Context, taskID, url string) (excerpt string, truncated bool, err error)
}

// SensitiveRules 返回敏感规则仓储。
func (r *Repo) SensitiveRules() SensitiveRuleRepo { return &sensitiveRuleRepo{r: r} }

// EnsureSensitiveRulesSchema 为当前仓储幂等建表（sensitive_rules 表 + 索引）。
func (r *Repo) EnsureSensitiveRulesSchema(ctx context.Context) error {
	return (&sensitiveRuleRepo{r: r}).EnsureSchema(ctx)
}

// EnsureSensitiveRulesSchema 为默认仓储幂等建表（供启动初始化/服务层懒建表调用）。
func EnsureSensitiveRulesSchema(ctx context.Context) error {
	r := Default()
	if r == nil || r.Pool() == nil {
		return errUninitialized()
	}
	return r.EnsureSensitiveRulesSchema(ctx)
}

const sensitiveRuleColumns = `id, name, pattern, severity, color, category, description, enabled, builtin, created_at, updated_at`

const sensitiveRulesSchemaDDL = `
CREATE TABLE IF NOT EXISTS sensitive_rules (
	id          BIGSERIAL   PRIMARY KEY,
	name        TEXT        NOT NULL UNIQUE,
	pattern     TEXT        NOT NULL,
	severity    TEXT        NOT NULL DEFAULT 'medium',
	color       TEXT        NOT NULL DEFAULT '#2f54eb',
	category    TEXT        NOT NULL DEFAULT 'custom',
	description TEXT        NOT NULL DEFAULT '',
	enabled     BOOLEAN     NOT NULL DEFAULT TRUE,
	builtin     BOOLEAN     NOT NULL DEFAULT FALSE,
	created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sensitive_rules_enabled_idx ON sensitive_rules (enabled);
CREATE INDEX IF NOT EXISTS sensitive_rules_category_idx ON sensitive_rules (category);`

// 每个连接池只执行一次建表；用 map 而非 sync.Once，测试切换默认仓储时仍会为新库建表。
var (
	sensitiveRulesSchemaMu   sync.Mutex
	sensitiveRulesSchemaDone = make(map[*Repo]bool)
)

type sensitiveRuleRepo struct {
	r *Repo
}

func (s *sensitiveRuleRepo) EnsureSchema(ctx context.Context) error {
	if s == nil || s.r == nil || s.r.Pool() == nil {
		return errUninitialized()
	}
	sensitiveRulesSchemaMu.Lock()
	defer sensitiveRulesSchemaMu.Unlock()
	if sensitiveRulesSchemaDone[s.r] {
		return nil
	}
	if _, err := s.r.pool.Exec(ctx, sensitiveRulesSchemaDDL); err != nil {
		return fmt.Errorf("初始化 sensitive_rules 表失败: %w", err)
	}
	sensitiveRulesSchemaDone[s.r] = true
	return nil
}

func (s *sensitiveRuleRepo) ready(ctx context.Context) error {
	if s == nil || s.r == nil || s.r.Pool() == nil {
		return errUninitialized()
	}
	return s.EnsureSchema(ctx)
}

func scanSensitiveRule(row pgx.Row) (*SensitiveRule, error) {
	var rule SensitiveRule
	if err := row.Scan(&rule.ID, &rule.Name, &rule.Pattern, &rule.Severity, &rule.Color, &rule.Category,
		&rule.Description, &rule.Enabled, &rule.Builtin, &rule.CreatedAt, &rule.UpdatedAt); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (s *sensitiveRuleRepo) List(ctx context.Context, filter SensitiveRuleFilter) ([]*SensitiveRule, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	var conds []string
	var args []any
	if search := strings.TrimSpace(filter.Search); search != "" {
		args = append(args, "%"+search+"%")
		n := len(args)
		conds = append(conds, fmt.Sprintf("(name ILIKE $%d OR description ILIKE $%d OR pattern ILIKE $%d OR category ILIKE $%d)", n, n, n, n))
	}
	if filter.Enabled != nil {
		args = append(args, *filter.Enabled)
		conds = append(conds, fmt.Sprintf("enabled = $%d", len(args)))
	}
	if category := strings.TrimSpace(filter.Category); category != "" {
		args = append(args, category)
		conds = append(conds, fmt.Sprintf("category = $%d", len(args)))
	}
	query := `SELECT ` + sensitiveRuleColumns + ` FROM sensitive_rules`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query += ` ORDER BY builtin DESC, id ASC`

	rows, err := s.r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("查询敏感规则失败: %w", err)
	}
	defer rows.Close()
	out := make([]*SensitiveRule, 0)
	for rows.Next() {
		rule, err := scanSensitiveRule(rows)
		if err != nil {
			return nil, fmt.Errorf("读取敏感规则失败: %w", err)
		}
		out = append(out, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历敏感规则失败: %w", err)
	}
	return out, nil
}

func (s *sensitiveRuleRepo) ListEnabled(ctx context.Context) ([]*SensitiveRule, error) {
	enabled := true
	return s.List(ctx, SensitiveRuleFilter{Enabled: &enabled})
}

func (s *sensitiveRuleRepo) GetByID(ctx context.Context, id int64) (*SensitiveRule, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	rule, err := scanSensitiveRule(s.r.pool.QueryRow(ctx, `SELECT `+sensitiveRuleColumns+` FROM sensitive_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("查询敏感规则失败: %w", err)
	}
	return rule, nil
}

func (s *sensitiveRuleRepo) GetByName(ctx context.Context, name string) (*SensitiveRule, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	rule, err := scanSensitiveRule(s.r.pool.QueryRow(ctx, `SELECT `+sensitiveRuleColumns+` FROM sensitive_rules WHERE name = $1`, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("查询敏感规则失败: %w", err)
	}
	return rule, nil
}

func (s *sensitiveRuleRepo) Create(ctx context.Context, rule *SensitiveRule) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	if rule == nil {
		return fmt.Errorf("敏感规则不能为空")
	}
	err := s.r.pool.QueryRow(ctx,
		`INSERT INTO sensitive_rules (name, pattern, severity, color, category, description, enabled, builtin)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING id, created_at, updated_at`,
		rule.Name, rule.Pattern, rule.Severity, rule.Color, rule.Category, rule.Description, rule.Enabled, rule.Builtin,
	).Scan(&rule.ID, &rule.CreatedAt, &rule.UpdatedAt)
	if isUniqueViolation(err) {
		return fmt.Errorf("%w: 敏感规则名称已存在", ErrDuplicate)
	}
	if err != nil {
		return fmt.Errorf("创建敏感规则失败: %w", err)
	}
	return nil
}

func (s *sensitiveRuleRepo) Update(ctx context.Context, rule *SensitiveRule) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	if rule == nil {
		return fmt.Errorf("敏感规则不能为空")
	}
	err := s.r.pool.QueryRow(ctx,
		`UPDATE sensitive_rules
		 SET name = $2, pattern = $3, severity = $4, color = $5, category = $6, description = $7,
		     enabled = $8, updated_at = now()
		 WHERE id = $1
		 RETURNING updated_at`,
		rule.ID, rule.Name, rule.Pattern, rule.Severity, rule.Color, rule.Category, rule.Description, rule.Enabled,
	).Scan(&rule.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if isUniqueViolation(err) {
		return fmt.Errorf("%w: 敏感规则名称已存在", ErrDuplicate)
	}
	if err != nil {
		return fmt.Errorf("更新敏感规则失败: %w", err)
	}
	return nil
}

func (s *sensitiveRuleRepo) SetEnabled(ctx context.Context, id int64, enabled bool) (*SensitiveRule, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	rule, err := scanSensitiveRule(s.r.pool.QueryRow(ctx,
		`UPDATE sensitive_rules SET enabled = $2, updated_at = now() WHERE id = $1 RETURNING `+sensitiveRuleColumns,
		id, enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("切换敏感规则状态失败: %w", err)
	}
	return rule, nil
}

func (s *sensitiveRuleRepo) Delete(ctx context.Context, id int64) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	tag, err := s.r.pool.Exec(ctx, `DELETE FROM sensitive_rules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("删除敏感规则失败: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *sensitiveRuleRepo) SeedBuiltin(ctx context.Context, rules []*SensitiveRule) (int64, error) {
	if err := s.ready(ctx); err != nil {
		return 0, err
	}
	var inserted int64
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		tag, err := s.r.pool.Exec(ctx,
			`INSERT INTO sensitive_rules (name, pattern, severity, color, category, description, enabled, builtin)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE)
			 ON CONFLICT (name) DO NOTHING`,
			rule.Name, rule.Pattern, rule.Severity, rule.Color, rule.Category, rule.Description, rule.Enabled,
		)
		if err != nil {
			return inserted, fmt.Errorf("写入内置敏感规则 %s 失败: %w", rule.Name, err)
		}
		inserted += tag.RowsAffected()
	}
	return inserted, nil
}

func (s *sensitiveRuleRepo) Stats(ctx context.Context, filter SensitiveStatFilter) (*SensitiveStatsRaw, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	days := filter.Days
	if days <= 0 {
		days = 30
	}
	args := []any{days}
	join := ""
	where := `r.type = 'sensitive' AND r.created_at >= now() - make_interval(days => $1)`
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		args = append(args, taskID)
		where += fmt.Sprintf(` AND r.task_id = $%d`, len(args))
	}
	if filter.ProjectID > 0 {
		join = ` JOIN tasks t ON t.id = r.task_id`
		args = append(args, filter.ProjectID)
		where += fmt.Sprintf(` AND t.project_id = $%d`, len(args))
	}

	const patternExpr = `COALESCE(NULLIF(r.data->>'pattern', ''), 'unknown')`
	const severityExpr = `COALESCE(NULLIF(r.data->>'severity', ''), 'unknown')`
	const urlExpr = `COALESCE(NULLIF(r.data->>'url', ''), NULLIF(r.data->>'target', ''), 'unknown')`
	const matchesExpr = `COALESCE(SUM(CASE WHEN jsonb_typeof(r.data->'matches') = 'array' THEN jsonb_array_length(r.data->'matches') ELSE 0 END), 0)::bigint`

	grouped := func(expr, extraOrder string) ([]SensitiveStatGroup, error) {
		query := `SELECT ` + expr + ` AS k, COUNT(*)::bigint AS hits, ` + matchesExpr + ` AS matches
			FROM scan_results r` + join + ` WHERE ` + where + ` GROUP BY 1 ` + extraOrder
		rows, err := s.r.pool.Query(ctx, query, args...)
		if err != nil {
			return nil, fmt.Errorf("聚合敏感结果失败: %w", err)
		}
		defer rows.Close()
		out := make([]SensitiveStatGroup, 0)
		for rows.Next() {
			var g SensitiveStatGroup
			if err := rows.Scan(&g.Key, &g.Hits, &g.Matches); err != nil {
				return nil, fmt.Errorf("读取敏感结果聚合失败: %w", err)
			}
			out = append(out, g)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("遍历敏感结果聚合失败: %w", err)
		}
		return out, nil
	}

	raw := &SensitiveStatsRaw{}
	var err error
	if raw.ByPattern, err = grouped(patternExpr, `ORDER BY hits DESC, k ASC`); err != nil {
		return nil, err
	}
	if raw.BySeverity, err = grouped(severityExpr, `ORDER BY hits DESC, k ASC`); err != nil {
		return nil, err
	}
	if raw.ByURL, err = grouped(urlExpr, `ORDER BY hits DESC, k ASC LIMIT 200`); err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *sensitiveRuleRepo) GetSensitiveResult(ctx context.Context, id string) (*SensitiveStoredResult, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	var stored SensitiveStoredResult
	var data []byte
	err := s.r.pool.QueryRow(ctx,
		`SELECT id, task_id, data, created_at FROM scan_results
		 WHERE id = $1 AND type = 'sensitive'
		 ORDER BY created_at DESC LIMIT 1`, id,
	).Scan(&stored.ID, &stored.TaskID, &data, &stored.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("查询敏感结果失败: %w", err)
	}
	stored.ID = strings.TrimSpace(stored.ID)
	stored.TaskID = strings.TrimSpace(stored.TaskID)
	stored.Data = json.RawMessage(data)
	return &stored, nil
}

func (s *sensitiveRuleRepo) FindSensitiveBodyExcerpt(ctx context.Context, taskID, url string) (string, bool, error) {
	if err := s.ready(ctx); err != nil {
		return "", false, err
	}
	var data []byte
	err := s.r.pool.QueryRow(ctx,
		`SELECT data FROM scan_results
		 WHERE task_id = $1 AND type = 'sensitive' AND data->>'url' = $2
		   AND COALESCE(data->>'body_excerpt', '') <> ''
		 ORDER BY created_at DESC LIMIT 1`, taskID, url,
	).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("查询敏感结果原文失败: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return "", false, nil
	}
	excerpt, _ := m["body_excerpt"].(string)
	truncated, _ := m["body_truncated"].(bool)
	return excerpt, truncated, nil
}
