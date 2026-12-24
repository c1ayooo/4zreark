package fingerprint

// 指纹规则的 PG 存储与匹配入口。规则来源（互补，互不覆盖）：
//   - fingers-template: 模板仓 4zrecon-template fingers/ 的 regexps 规则，
//     由 kernel 翻译成 DSL 后经 service.SyncTemplateFingers 入库，随模板仓
//     commit 同步自动更新；
//   - fingers: fingers_http 出厂快照（c1ayooo/fingers resources/，go:embed），
//     由 service 层 SyncEmbedded 引导落库，离线开箱即用；
//   - custom/seed: 手工规则与内置种子。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Store 指纹规则的 PG 存储。持有 *sql.DB(database/sql 标准句柄),与宿主
// 的 db.DB 兼容(其内嵌 *sql.DB)。
type Store struct{ db *sql.DB }

// NewStore 建表并返回存储。
func NewStore(db *sql.DB) (*Store, error) {
	s := &Store{db: db}
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS fingerprint_rules(
 id TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 category TEXT NOT NULL DEFAULT '',
 expression TEXT NOT NULL,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 source TEXT NOT NULL DEFAULT 'custom',
 rule_hash TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE UNIQUE INDEX IF NOT EXISTS uniq_fingerprint_rules_hash ON fingerprint_rules(rule_hash);
 CREATE INDEX IF NOT EXISTS idx_fingerprint_rules_enabled ON fingerprint_rules(enabled);
 CREATE TABLE IF NOT EXISTS fingerprint_sources(
 name TEXT PRIMARY KEY,
 upstream_url TEXT NOT NULL DEFAULT '',
 content_hash TEXT NOT NULL DEFAULT '',
 rule_count INT NOT NULL DEFAULT 0,
 skipped_count INT NOT NULL DEFAULT 0,
 fetched_at TIMESTAMPTZ NOT NULL DEFAULT now());`)
	return s, err
}

// SourceMeta 来源元数据。
type SourceMeta struct {
	Name        string
	UpstreamURL string
	ContentHash string
	RuleCount   int
	Skipped     int
	FetchedAt   string
}

// GetSourceMeta 读来源元数据;不存在返回 (zero, false, nil)。
func (s *Store) GetSourceMeta(ctx context.Context, name string) (SourceMeta, bool, error) {
	var m SourceMeta
	var fetched sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT name, upstream_url, content_hash, rule_count, skipped_count, fetched_at
		FROM fingerprint_sources WHERE name=$1`, name,
	).Scan(&m.Name, &m.UpstreamURL, &m.ContentHash, &m.RuleCount, &m.Skipped, &fetched)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SourceMeta{}, false, nil
		}
		return SourceMeta{}, false, err
	}
	m.FetchedAt = fetched.String
	return m, true, nil
}

func ruleHash(name, expression string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(expression)))
	return hex.EncodeToString(sum[:])
}

// ImportUpstream 事务内:来源规则按 rule_hash 全量 upsert、新集合之外的旧
// source 规则删除、来源元数据更新。custom 规则不受影响。upsert 的 DO UPDATE
// 不改 source：同名规则撞上其他来源的既有行时按「退让」处理，不抢归属。
func (s *Store) ImportUpstream(ctx context.Context, sourceName, upstreamURL, contentHash string, rules []Rule, skipped int) (int, error) {
	if len(rules) == 0 {
		return 0, fmt.Errorf("导入集合为空,拒绝导入(疑似上游异常)")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	hashes := make([]string, 0, len(rules))
	for i := range rules {
		r := &rules[i]
		r.Source = sourceName
		r.RuleHash = ruleHash(r.Name, r.Expression)
		hashes = append(hashes, r.RuleHash)
		if _, err := tx.ExecContext(ctx, `INSERT INTO fingerprint_rules(id,name,category,expression,enabled,source,rule_hash,created_at,updated_at)
			VALUES('fp_'||md5(random()::text||clock_timestamp()::text),$1,$2,$3,TRUE,$4,$5,now(),now())
			ON CONFLICT (rule_hash) DO UPDATE SET name=EXCLUDED.name, category=EXCLUDED.category,
				expression=EXCLUDED.expression, enabled=TRUE, updated_at=now()`,
			r.Name, r.Category, r.Expression, sourceName, r.RuleHash); err != nil {
			return 0, fmt.Errorf("upsert 规则 %s: %w", r.Name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fingerprint_rules WHERE source=$1 AND NOT (rule_hash = ANY($2))`,
		sourceName, hashes); err != nil {
		return 0, fmt.Errorf("清理失效规则: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fingerprint_sources(name, upstream_url, content_hash, rule_count, skipped_count, fetched_at)
		VALUES($1,$2,$3,$4,$5,now())
		ON CONFLICT (name) DO UPDATE SET upstream_url=EXCLUDED.upstream_url, content_hash=EXCLUDED.content_hash,
			rule_count=EXCLUDED.rule_count, skipped_count=EXCLUDED.skipped_count, fetched_at=now()`,
		sourceName, upstreamURL, contentHash, len(rules), skipped); err != nil {
		return 0, fmt.Errorf("更新来源元数据: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	CacheInvalidate()
	return len(rules), nil
}

// signature 规则库签名(条数+最新更新时间):不变即复用编译缓存。
func (s *Store) signature(ctx context.Context) string {
	var n int64
	var latest sql.NullString
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(updated_at)::text FROM fingerprint_rules`).Scan(&n, &latest)
	return fmt.Sprintf("%d|%s", n, latest.String)
}

// EnabledRules 编译启用的规则(供匹配)。
func (s *Store) EnabledRules(ctx context.Context) ([]CompiledRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, COALESCE(category,''), expression FROM fingerprint_rules WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CompiledRule, 0, 256)
	for rows.Next() {
		var r CompiledRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Category, &r.Expression); err != nil {
			return nil, err
		}
		expr, err := ParseExpression(r.Expression)
		if err != nil {
			continue // 单条畸形不拖垮整个规则集
		}
		r.Expr = expr
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActiveRules 匹配用的当前规则集:store 有规则走 store(带编译缓存),
// store 为空(首次同步未完成)回退内置快照——保证任何时刻都有规则可用。
func ActiveRules(db *sql.DB) []CompiledRule {
	if db == nil {
		return DefaultRules()
	}
	s := &Store{db: db}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sig := s.signature(ctx)
	if rules, ok := CacheGet(sig); ok {
		return rules
	}
	rules, err := s.EnabledRules(ctx)
	if err != nil || len(rules) == 0 {
		return DefaultRules()
	}
	CachePut(sig, rules)
	return rules
}

// FingerprintRuleRow 规则库列表行(前端指纹规则库页)。
type FingerprintRuleRow struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	Expression string `json:"expression"`
	Source     string `json:"source"`
	Enabled    bool   `json:"enabled"`
}

// FingerprintSourceRow 数据源同步状态行。
type FingerprintSourceRow struct {
	Name        string `json:"name"`
	UpstreamURL string `json:"upstream_url"`
	RuleCount   int    `json:"rule_count"`
	FetchedAt   string `json:"fetched_at"`
}

// ListRulesPage 规则分页(名称/类别/来源模糊搜索)。
func (s *Store) ListRulesPage(ctx context.Context, query, source string, limit, offset int) ([]FingerprintRuleRow, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := "TRUE"
	args := []any{}
	if query != "" {
		args = append(args, "%"+query+"%")
		where += fmt.Sprintf(" AND (name ILIKE $%d OR category ILIKE $%d OR expression ILIKE $%d)", len(args), len(args), len(args))
	}
	if source != "" {
		args = append(args, source)
		where += fmt.Sprintf(" AND source=$%d", len(args))
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM fingerprint_rules WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, category, expression, source, enabled FROM fingerprint_rules WHERE `+where+`
ORDER BY source, name LIMIT `+fmt.Sprintf("$%d OFFSET $%d", len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]FingerprintRuleRow, 0, limit)
	for rows.Next() {
		var r FingerprintRuleRow
		if err := rows.Scan(&r.ID, &r.Name, &r.Category, &r.Expression, &r.Source, &r.Enabled); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ListSources 数据源同步状态(含规则计数)。
func (s *Store) ListSources(ctx context.Context) ([]FingerprintSourceRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT name, upstream_url, rule_count, fetched_at FROM fingerprint_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FingerprintSourceRow{}
	for rows.Next() {
		var r FingerprintSourceRow
		if err := rows.Scan(&r.Name, &r.UpstreamURL, &r.RuleCount, &r.FetchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
