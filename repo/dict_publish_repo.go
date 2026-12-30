package repo

// 路径发布候选与发布日志（2026-12-28）：目录扫描学得路径（dict_learning 晋升）
// 聚合成候选，人工审批后经 poc_publish 队列推到模板仓 dicts/dirscan/。
// 状态机 pending → approved → published；rejected 终态（同时回写
// dict_learning.denied，热词不再喂扫描）。表由 migration_dict_path_candidates.sql
// 管理，进启动自检必需表清单，不设运行期 ensureSchema。

import (
	"context"
	"time"
)

// DictPathCandidate 一条词表发布候选。kind 区分两类词表——path（目录路径，
// dicts/dirscan/<分类>.txt）与 subdomain（子域首标签，dicts/subdomain/<分类>.txt）；
// 子域候选复用本表与同一状态机，HostCount 字段在子域语义下是独立根域数。
type DictPathCandidate struct {
	ID             int64      `json:"id"`
	Kind           string     `json:"kind"`
	Value          string     `json:"value"`
	Category       string     `json:"category"`
	Hits           int        `json:"hits"`
	HostCount      int        `json:"host_count"`
	Score          int        `json:"score"`
	Status         string     `json:"status"`
	// Advice 发布建议三档（publish/review/discard，空=未生成）＋可解释理由；
	// 生成候选时刷新，审批动作只读它——机器算档、人工拍板。
	Advice         string     `json:"advice"`
	AdviceReason   string     `json:"advice_reason"`
	SampleHosts    []byte     `json:"-"` // jsonb 原文，仓储层不展开；服务层组 DTO 时解析
	SampleHostsRaw string     `json:"sample_hosts"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	PublishLogID   int64      `json:"publish_log_id"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// DictPathStats 一个路径在 site_routes 里的聚合事实（候选生成的输入）。
type DictPathStats struct {
	HostCount int
	Samples   []byte // jsonb：[{host,project_id}] 至多 10 条
}

// DictStatusedValue SetStatus 返回的行值与类别（rejected 时服务层按 kind 回写
// dict_learning.denied，path/subdomain 各拉黑各的）。
type DictStatusedValue struct {
	Value string
	Kind  string
}

// DictPathCandidateRepo 词表发布候选仓储（path 与 subdomain 两种 kind 共用）。
type DictPathCandidateRepo interface {
	// UpsertBatch 批量写入/刷新候选统计。已存在（按 (kind,value) 唯一）的行只刷统计，
	// 不动 status/decided_at——审批结论不被重新生成覆盖。
	UpsertBatch(ctx context.Context, cands []*DictPathCandidate) (int64, error)
	// List 分页列出候选；kind/status/category 为空时不过滤，按 score 倒序。
	List(ctx context.Context, kind, status, category string, limit, offset int) ([]*DictPathCandidate, int64, error)
	// SetStatus 批量改状态（approved/rejected），写 decided_at，返回涉及值与类别
	// （rejected 时服务层据此回写 dict_learning.denied）。
	SetStatus(ctx context.Context, ids []int64, status string) ([]DictStatusedValue, error)
	// ApprovedByCategory 已批准候选；category 为空返回全部分类，按分类分组、
	// 组内 score 倒序（发布写文件的顺序）。
	ApprovedByCategory(ctx context.Context, kind, category string) ([]*DictPathCandidate, error)
	// MarkPublished 候选标记已发布并挂发布日志 id。
	MarkPublished(ctx context.Context, ids []int64, publishLogID int64) error
	// CountsByStatus 按类别与状态计数（UI 徽标）。
	CountsByStatus(ctx context.Context, kind string) (map[string]int64, error)
	// PathStats 按 path 批量聚合 site_routes 独立站点数与样例站点。
	PathStats(ctx context.Context, paths []string) (map[string]*DictPathStats, error)
	// PendingIDsByAdvice 取某建议档的全部 pending 候选 id（「按建议处理」批量审批的输入）。
	PendingIDsByAdvice(ctx context.Context, kind, advice string) ([]int64, error)
}

type dictPathCandidateRepo struct{ r *Repo }

// DictPathCandidates 返回路径发布候选仓储。
func (r *Repo) DictPathCandidates() DictPathCandidateRepo { return &dictPathCandidateRepo{r: r} }

func (r *dictPathCandidateRepo) UpsertBatch(ctx context.Context, cands []*DictPathCandidate) (int64, error) {
	if r.r == nil || len(cands) == 0 {
		return 0, nil
	}
	values := make([]string, len(cands))
	kinds := make([]string, len(cands))
	categories := make([]string, len(cands))
	hits := make([]int, len(cands))
	hostCounts := make([]int, len(cands))
	scores := make([]int, len(cands))
	samples := make([]string, len(cands))
	advices := make([]string, len(cands))
	reasons := make([]string, len(cands))
	for i, c := range cands {
		kind := c.Kind
		if kind == "" {
			kind = "path" // 兼容未带 kind 的旧调用方
		}
		kinds[i] = kind
		values[i] = c.Value
		categories[i] = c.Category
		hits[i] = c.Hits
		hostCounts[i] = c.HostCount
		scores[i] = c.Score
		advices[i] = c.Advice
		reasons[i] = c.AdviceReason
		// jsonb 走 text[] 传参再逐元素 cast：pgx 对 jsonb 数组元素的 []byte
		// 编码不可靠，文本中间层是稳妥路径。
		samples[i] = string(c.SampleHosts)
	}
	tag, err := r.r.pool.Exec(ctx, `
insert into dict_path_candidates (kind, value, category, hits, host_count, score, sample_hosts, advice, advice_reason)
select k, v, c, h, hc, sc, smp::jsonb, av, ar
  from unnest($1::text[], $2::text[], $3::text[], $4::int[], $5::int[], $6::int[], $7::text[], $8::text[], $9::text[])
       as t(k, v, c, h, hc, sc, smp, av, ar)
on conflict (kind, value) do update set
	category = excluded.category,
	hits = excluded.hits,
	host_count = excluded.host_count,
	score = excluded.score,
	sample_hosts = excluded.sample_hosts,
	advice = excluded.advice,
	advice_reason = excluded.advice_reason,
	updated_at = now()`,
		kinds, values, categories, hits, hostCounts, scores, samples, advices, reasons)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *dictPathCandidateRepo) List(ctx context.Context, kind, status, category string, limit, offset int) ([]*DictPathCandidate, int64, error) {
	if r.r == nil {
		return nil, 0, errUninitialized()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`select count(*) from dict_path_candidates where ($1 = '' or kind = $1) and ($2 = '' or status = $2) and ($3 = '' or category = $3)`,
		kind, status, category).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.r.pool.Query(ctx, `
select id, kind, value, category, hits, host_count, score, status, advice, advice_reason,
       coalesce(sample_hosts::text, '[]'), decided_at, coalesce(publish_log_id, 0), created_at, updated_at
  from dict_path_candidates
 where ($1 = '' or kind = $1) and ($2 = '' or status = $2) and ($3 = '' or category = $3)
 order by score desc, updated_at desc, id desc
 limit $4 offset $5`, kind, status, category, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*DictPathCandidate{}
	for rows.Next() {
		var c DictPathCandidate
		if err := rows.Scan(&c.ID, &c.Kind, &c.Value, &c.Category, &c.Hits, &c.HostCount, &c.Score,
			&c.Status, &c.Advice, &c.AdviceReason, &c.SampleHostsRaw, &c.DecidedAt, &c.PublishLogID, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, &c)
	}
	return out, total, rows.Err()
}

func (r *dictPathCandidateRepo) SetStatus(ctx context.Context, ids []int64, status string) ([]DictStatusedValue, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
update dict_path_candidates set status = $2, decided_at = now()
 where id = any($1::bigint[]) and status <> 'published'
returning value, kind`, ids, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []DictStatusedValue{}
	for rows.Next() {
		var v DictStatusedValue
		if err := rows.Scan(&v.Value, &v.Kind); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

func (r *dictPathCandidateRepo) ApprovedByCategory(ctx context.Context, kind, category string) ([]*DictPathCandidate, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
select id, kind, value, category, hits, host_count, score
  from dict_path_candidates
 where status = 'approved' and kind = $1 and ($2 = '' or category = $2)
 order by category, score desc, value`, kind, category)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DictPathCandidate{}
	for rows.Next() {
		var c DictPathCandidate
		if err := rows.Scan(&c.ID, &c.Kind, &c.Value, &c.Category, &c.Hits, &c.HostCount, &c.Score); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (r *dictPathCandidateRepo) MarkPublished(ctx context.Context, ids []int64, publishLogID int64) error {
	if r.r == nil {
		return errUninitialized()
	}
	tag, err := r.r.pool.Exec(ctx, `
update dict_path_candidates set status = 'published', publish_log_id = $2
 where id = any($1::bigint[]) and status = 'approved'`, ids, publishLogID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *dictPathCandidateRepo) CountsByStatus(ctx context.Context, kind string) (map[string]int64, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `select status, count(*) from dict_path_candidates where kind = $1 group by status`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

func (r *dictPathCandidateRepo) PendingIDsByAdvice(ctx context.Context, kind, advice string) ([]int64, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
select id from dict_path_candidates
 where kind = $1 and advice = $2 and status = 'pending'
 order by score desc, id`, kind, advice)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (r *dictPathCandidateRepo) PathStats(ctx context.Context, paths []string) (map[string]*DictPathStats, error) {
	if r.r == nil || len(paths) == 0 {
		return map[string]*DictPathStats{}, nil
	}
	// 样例站点走 LATERAL LIMIT 10：热门路径（/api 之类）全量 distinct 可能
	// 上千站点，jsonb_agg 之前先截断，聚合成本与候选无关路径大小无关。
	rows, err := r.r.pool.Query(ctx, `
with want as (select unnest($1::text[]) as path),
agg as (
    select r.path,
           count(distinct r.site_id) as hc,
           (select coalesce(jsonb_agg(jsonb_build_object('host', s.host, 'project_id', s.project_id)), '[]'::jsonb)
              from (select distinct sr.site_id from site_routes sr where sr.path = r.path limit 10) d
              join sites s on s.id = d.site_id) as samples
      from site_routes r
      join want w on w.path = r.path
     group by r.path)
select w.path, coalesce(a.hc, 0), coalesce(a.samples, '[]'::jsonb)
  from want w left join agg a on a.path = w.path`, paths)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*DictPathStats{}
	for rows.Next() {
		var path string
		var st DictPathStats
		if err := rows.Scan(&path, &st.HostCount, &st.Samples); err != nil {
			return nil, err
		}
		out[path] = &st
	}
	return out, rows.Err()
}

// DictPublishLog 一条路径词表发布记录（形态对齐 FpPublishLog）。
type DictPublishLog struct {
	ID         int64     `json:"id"`
	Category   string    `json:"category"`
	Path       string    `json:"path"`
	EntryCount int       `json:"entry_count"`
	Status     string    `json:"status"` // published | skipped | failed
	Commit     string    `json:"commit,omitempty"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// DictPublishLogRepo 路径词表发布日志仓储。
type DictPublishLogRepo interface {
	Add(ctx context.Context, category, path string, entryCount int, status, commit, errMsg string) (int64, error)
	Recent(ctx context.Context, limit int) ([]*DictPublishLog, error)
}

type dictPublishLogRepo struct{ r *Repo }

// DictPublishLog 返回路径词表发布日志仓储。
func (r *Repo) DictPublishLog() DictPublishLogRepo { return &dictPublishLogRepo{r: r} }

func (r *dictPublishLogRepo) Add(ctx context.Context, category, path string, entryCount int, status, commit, errMsg string) (int64, error) {
	var id int64
	err := r.r.pool.QueryRow(ctx, `
INSERT INTO dict_publish_log (category, path, entry_count, status, commit, error)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id`, category, path, entryCount, status, commit, errMsg).Scan(&id)
	return id, err
}

func (r *dictPublishLogRepo) Recent(ctx context.Context, limit int) ([]*DictPublishLog, error) {
	if limit < 1 || limit > 200 {
		limit = 100
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT id, category, path, entry_count, status, commit, error, created_at
  FROM dict_publish_log
 ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*DictPublishLog, 0, limit)
	for rows.Next() {
		var l DictPublishLog
		if err := rows.Scan(&l.ID, &l.Category, &l.Path, &l.EntryCount, &l.Status, &l.Commit, &l.Error, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}
