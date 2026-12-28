package repo

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// 采集目标聚合（UI-DESIGN §6.24）：种子、企业候选、发现候选三类「盯什么」的只读合并视图。
// 三张表各自的主键与字段名不同，这里用 UNION 统一成一行一目标；不复制内容、不落新表，
// 写路径仍是各源既有接口（seed:write / digital:write / asset:write）。

// CollectionTargetSrc 标记行来自哪张源表，前端按它渲染类型与操作。
type CollectionTargetSrc string

const (
	TargetSrcSeed       CollectionTargetSrc = "seed"       // seeds：七类采集种子
	TargetSrcEnterprise CollectionTargetSrc = "enterprise" // enterprise_candidates：企业采集候选域名
	TargetSrcDiscovery  CollectionTargetSrc = "discovery"  // asset_candidates：被动发现候选
)

// CollectionTarget 是合并表的一行。三类主键统一转字符串（企业候选在 API 层本就是字符串 id），
// 前端行键用 src:id 复合，避免跨表主键撞车。
type CollectionTarget struct {
	Src        CollectionTargetSrc `json:"src"`
	ID         string              `json:"id"`
	ProjectID  int64               `json:"project_id"`
	Kind       string              `json:"kind"`
	Value      string              `json:"value"`
	Source     string              `json:"source"`      // 发现候选：crtsh / engine；其余为空
	EntityName string              `json:"entity_name"` // 企业候选：归属企业；其余为空
	Confidence int                 `json:"confidence"`  // 发现候选 0-100；其余为 0
	Status     string              `json:"status"`      // seed: enabled/disabled；候选：各表原生状态
	CreatedAt  time.Time           `json:"created_at"`
	DecidedAt  *time.Time          `json:"decided_at"` // 发现候选决策时间；其余为 null
}

// CollectionTargetFilter 是合并表的筛选条件；零值字段表示不启用该条件。
type CollectionTargetFilter struct {
	ProjectID int64  // 0 = 全部资产组
	Src       string // seed / enterprise / discovery；空 = 全部
	Status    string // 各源原生状态值（seed 用 enabled/disabled）；空 = 不筛
	Keyword   string // value ILIKE 按字面匹配；空 = 不搜
	Page      int
	PageSize  int
}

// targetsUnionSQL 是三类目标的 UNION 视图；列序即 CollectionTarget 的扫描序。
const targetsUnionSQL = `
from (
    select 'seed' as src, s.id as src_id, s.project_id, s.kind, s.value,
           '' as source, '' as entity_name, 0 as confidence,
           case when s.enabled then 'enabled' else 'disabled' end as status,
           s.created_at as created_at, null::timestamptz as decided_at
      from seeds s
    union all
    select 'enterprise', c.id, c.project_id, 'domain', c.domain,
           '', c.entity_name, 0, c.status, c.created_at, null
      from enterprise_candidates c
    union all
    select 'discovery', a.id, a.project_id, a.kind, a.value,
           a.source, '', a.confidence, a.status, a.created_at, a.decided_at
      from asset_candidates a
) merged
where `

// ListTargets 返回一页合并目标与总数；按时间倒序、同秒内按来源与主键稳定排序，
// 保证翻页不重不漏。分页参数与全站口径一致（默认 10、上限 100）。
func (r *CollectionRepo) ListTargets(ctx context.Context, f CollectionTargetFilter) ([]*CollectionTarget, int64, error) {
	if r == nil || r.pool == nil {
		return nil, 0, ErrNotFound
	}
	page := f.Page
	if page < 1 {
		page = 1
	}
	size := f.PageSize
	if size < 1 || size > 100 {
		size = 10
	}

	w := newWhereBuilder(1)
	if f.ProjectID > 0 {
		w.parts = append(w.parts, "project_id = "+w.ph())
		w.args = append(w.args, f.ProjectID)
	}
	if f.Src != "" {
		w.parts = append(w.parts, "src = "+w.ph())
		w.args = append(w.args, f.Src)
	}
	if f.Status != "" {
		w.parts = append(w.parts, "status = "+w.ph())
		w.args = append(w.args, f.Status)
	}
	if kw := strings.TrimSpace(f.Keyword); kw != "" {
		w.parts = append(w.parts, "value ILIKE '%' || "+w.ph()+" || '%'")
		w.args = append(w.args, escapeLikePattern(kw))
	}
	where := w.String()
	base := targetsUnionSQL + where

	var total int64
	if err := r.pool.QueryRow(ctx, `select count(*) `+base, w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// limit / offset 接在筛选参数之后，占位符编号延续 whereBuilder 的游标。
	limitPh := "$" + strconv.Itoa(w.next)
	offsetPh := "$" + strconv.Itoa(w.next+1)
	args := append(append([]any{}, w.args...), size, (page-1)*size)
	rows, err := r.pool.Query(ctx, `
select src, src_id, project_id, kind, value, source, entity_name, confidence, status, created_at, decided_at
`+base+`
order by created_at desc, src, src_id desc
limit `+limitPh+` offset `+offsetPh, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []*CollectionTarget{}
	for rows.Next() {
		var (
			t     CollectionTarget
			srcID int64
		)
		if err := rows.Scan(&t.Src, &srcID, &t.ProjectID, &t.Kind, &t.Value, &t.Source,
			&t.EntityName, &t.Confidence, &t.Status, &t.CreatedAt, &t.DecidedAt); err != nil {
			return nil, 0, err
		}
		t.ID = strconv.FormatInt(srcID, 10)
		t.CreatedAt = t.CreatedAt.UTC()
		out = append(out, &t)
	}
	return out, total, rows.Err()
}

// escapeLikePattern 转义 ILIKE 模式里的通配符，用户输入按字面匹配。
func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
