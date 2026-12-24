package repo

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// HTTP 报文工作台（intel-module 契约 §B.4）：vuln_intel_http_pairs。
//
// 从已归档 nuclei 模板静态推演的请求/预期响应/匹配表达式/等效 cURL，
// 平台不发复现请求（契约 §0.2-4）；dedup_key（模板 id+path）保证重复推演幂等。
type IntelHTTPPairUpsert struct {
	IntelID          int64
	PocID            int64 // 0=不挂载体
	Title            string
	Variables        map[string]any // {"marker":"…","vars":{…}}
	RawRequest       string
	ExpectedResponse string // 规则推演，非真实流量
	MatchRules       []string
	Curl             string
	DedupKey         string
}

// IntelHTTPPairRow 是 vuln_intel_http_pairs 一行（全列）。
type IntelHTTPPairRow struct {
	ID               int64
	IntelID          int64
	PocID            int64 // 0=不挂载体
	Title            string
	Variables        json.RawMessage
	RawRequest       string
	ExpectedResponse string
	MatchRules       []string
	Curl             string
	DedupKey         string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// IntelHTTPPairRepo 是 HTTP 报文的仓储入口（契约 §B.4）。
type IntelHTTPPairRepo interface {
	// UpsertPair 幂等：UNIQUE(intel_id, dedup_key) 冲突时更新可变列。
	UpsertPair(ctx context.Context, in IntelHTTPPairUpsert) (id int64, created bool, err error)
	ListPairs(ctx context.Context, intelID int64) ([]*IntelHTTPPairRow, error)
	GetPair(ctx context.Context, id int64) (*IntelHTTPPairRow, error)
	DeletePair(ctx context.Context, id int64) error
}

type intelHTTPPairRepo struct{ r *Repo }

func (r *Repo) IntelHTTPPairs() IntelHTTPPairRepo { return &intelHTTPPairRepo{r: r} }

// intelHTTPPairColumns 与 scanIntelHTTPPairRow 的扫描顺序必须一致。
const intelHTTPPairColumns = `SELECT id, intel_id, coalesce(poc_id, 0), title,
	variables, raw_request, expected_response, match_rules, curl, dedup_key,
	created_at, updated_at`

func (r *intelHTTPPairRepo) UpsertPair(ctx context.Context, in IntelHTTPPairUpsert) (int64, bool, error) {
	if in.IntelID <= 0 {
		return 0, false, errors.New("HTTP 报文 intel_id 为空")
	}
	vars, err := jsonb(in.Variables)
	if err != nil {
		return 0, false, err
	}
	var id int64
	var created bool
	// (xmax = 0) 惯用法与 UpsertPoc 同口径，供推演统计 New / Updated。
	err = r.r.pool.QueryRow(ctx, `
		INSERT INTO vuln_intel_http_pairs (intel_id, poc_id, title, variables,
			raw_request, expected_response, match_rules, curl, dedup_key)
		VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7::jsonb,$8,$9)
		ON CONFLICT (intel_id, dedup_key) DO UPDATE SET
			poc_id            = EXCLUDED.poc_id,
			title             = EXCLUDED.title,
			variables         = EXCLUDED.variables,
			raw_request       = EXCLUDED.raw_request,
			expected_response = EXCLUDED.expected_response,
			match_rules       = EXCLUDED.match_rules,
			curl              = EXCLUDED.curl,
			updated_at        = now()
		RETURNING id, (xmax = 0)`,
		in.IntelID, int64OrNull(in.PocID), in.Title, string(vars),
		in.RawRequest, in.ExpectedResponse, jsonStringArray(in.MatchRules),
		in.Curl, in.DedupKey,
	).Scan(&id, &created)
	if err != nil {
		return 0, false, err
	}
	return id, created, nil
}

func (r *intelHTTPPairRepo) ListPairs(ctx context.Context, intelID int64) ([]*IntelHTTPPairRow, error) {
	rows, err := r.r.pool.Query(ctx,
		intelHTTPPairColumns+` FROM vuln_intel_http_pairs WHERE intel_id=$1 ORDER BY id`, intelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*IntelHTTPPairRow, 0, 8)
	for rows.Next() {
		p, err := scanIntelHTTPPairRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *intelHTTPPairRepo) GetPair(ctx context.Context, id int64) (*IntelHTTPPairRow, error) {
	row := r.r.pool.QueryRow(ctx, intelHTTPPairColumns+` FROM vuln_intel_http_pairs WHERE id=$1`, id)
	p, err := scanIntelHTTPPairRow(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return p, nil
}

func (r *intelHTTPPairRepo) DeletePair(ctx context.Context, id int64) error {
	tag, err := r.r.pool.Exec(ctx, `DELETE FROM vuln_intel_http_pairs WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanIntelHTTPPairRow(scan func(...any) error) (*IntelHTTPPairRow, error) {
	var p IntelHTTPPairRow
	var varsB, rulesB []byte
	var createdAt, updatedAt time.Time
	err := scan(&p.ID, &p.IntelID, &p.PocID, &p.Title, &varsB, &p.RawRequest,
		&p.ExpectedResponse, &rulesB, &p.Curl, &p.DedupKey, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	p.Variables = json.RawMessage(varsB)
	p.MatchRules = stringArrayFromJSON(rulesB)
	p.CreatedAt = createdAt.UTC()
	p.UpdatedAt = updatedAt.UTC()
	return &p, nil
}
