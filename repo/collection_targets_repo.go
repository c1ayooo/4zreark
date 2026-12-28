package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// 采集目标聚合（UI-DESIGN §6.24，契约 docs/contracts/collection-targets.md）：种子、企业候选、
// 发现候选三类「盯什么」的只读合并视图。三张表各自的主键与字段名不同，这里用 UNION 统一成
// 一行一目标；不复制内容、不落新表，写路径仍是各源既有接口（seed:write / digital:write / asset:write）。
//
// 为什么要自己写而不用现成方案：这是三条本地表的 UNION ALL 分页，GitHub 上的通用聚合层
// （Hasura、PostgREST、各类 GraphQL 网关）都要新起服务或改表结构，为一个只读页面引入它们不值；
// 本仓约定 SQL 只写在 repo 层、参数化、无 ORM，几十行 UNION 是成本最低的做法。

// CollectionTargetSrc 标记行来自哪张源表，前端按它渲染类型与操作。
type CollectionTargetSrc string

const (
	TargetSrcSeed       CollectionTargetSrc = "seed"       // seeds：七类采集种子
	TargetSrcEnterprise CollectionTargetSrc = "enterprise" // enterprise_candidates：企业采集候选域名
	TargetSrcDiscovery  CollectionTargetSrc = "discovery"  // asset_candidates：发现轮产出的候选
)

// AllTargetSrcs 三个源的固定顺序：合并表的 UNION 分支顺序、可读源过滤的遍历顺序都以它为准。
var AllTargetSrcs = []CollectionTargetSrc{TargetSrcSeed, TargetSrcEnterprise, TargetSrcDiscovery}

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
	// Capability 种子的能力配置（原 /seeds 详情抽屉展示的同一份 JSON）；候选行与无配置的种子为 nil。
	// 沿用 GET /seeds 的口径：能读种子行的调用方本就能读到它，不额外放开。
	Capability map[string]any `json:"capability"`
	// Evidence 企业候选的证据（站点 ＋ 备案号，与 GET /enterprise-entities/candidates 的 evidence 同算式）；
	// 其余源为空串。
	Evidence string `json:"evidence"`
}

// CollectionTargetFilter 是合并表的筛选条件；零值字段表示不启用该条件。
type CollectionTargetFilter struct {
	ProjectID int64                 // 0 = 全部资产组
	Src       string                // 只看一个源（seed / enterprise / discovery）；非空时忽略 Sources
	Sources   []CollectionTargetSrc // 参与 UNION 的源集合（调用方按可读权限收敛）；与 Src 都为空 = 全部
	Status    string                // 各源原生状态值（seed 用 enabled/disabled）；空 = 不筛
	Keyword   string                // value ILIKE 按字面匹配；空 = 不搜
	Page      int
	PageSize  int
}

// ErrInvalidTargetSrc 过滤条件里的源不在 AllTargetSrcs 里。
var ErrInvalidTargetSrc = errors.New("非法的采集目标源")

// targetBranches 每个源的 UNION 分支；列序即 CollectionTarget 的扫描序。
// 三个分支必须给每一列起同名别名：UNION 的列名由第一个分支决定，只放开单个源时它就是第一个分支，
// 少一个别名，外层 select 那一列就会报 column does not exist（CI 的 TestListCollectionTargets 抓到过）。
var targetBranches = map[CollectionTargetSrc]string{
	TargetSrcSeed: `
    select 'seed' as src, s.id as src_id, s.project_id, s.kind as kind, s.value as value,
           '' as source, '' as entity_name, 0 as confidence,
           case when s.enabled then 'enabled' else 'disabled' end as status,
           s.created_at as created_at, null::timestamptz as decided_at, s.capability as capability, '' as evidence
      from seeds s`,
	TargetSrcEnterprise: `
    select 'enterprise' as src, c.id as src_id, c.project_id, 'domain' as kind, c.domain as value,
           '' as source, c.entity_name as entity_name, 0 as confidence, c.status as status,
           c.created_at as created_at, null::timestamptz as decided_at, null::jsonb as capability,
           trim(coalesce(c.site, '') || ' ' || coalesce(c.icp, '')) as evidence
      from enterprise_candidates c`,
	TargetSrcDiscovery: `
    select 'discovery' as src, a.id as src_id, a.project_id, a.kind as kind, a.value as value,
           a.source as source, '' as entity_name, a.confidence as confidence, a.status as status,
           a.created_at as created_at, a.decided_at as decided_at, null::jsonb as capability, '' as evidence
      from asset_candidates a`,
}

const targetColumns = `src, src_id, project_id, kind, value, source, entity_name, confidence, status, created_at, decided_at, capability, evidence`

// targetsQuery 一条合并表查询：count 与分页两条语句共用同一组筛选参数。
type targetsQuery struct {
	countSQL string
	listSQL  string
	args     []any
}

// resolvedSources 收敛出实际参与 UNION 的源：Src 非空只看它；否则取 Sources（空 = 全部）。
// 返回按 AllTargetSrcs 的固定顺序去重后的集合。
func (f CollectionTargetFilter) resolvedSources() ([]CollectionTargetSrc, error) {
	if f.Src != "" {
		src := CollectionTargetSrc(f.Src)
		if _, ok := targetBranches[src]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTargetSrc, f.Src)
		}
		return []CollectionTargetSrc{src}, nil
	}
	if len(f.Sources) == 0 {
		return append([]CollectionTargetSrc(nil), AllTargetSrcs...), nil
	}
	allowed := make(map[CollectionTargetSrc]bool, len(f.Sources))
	for _, s := range f.Sources {
		if _, ok := targetBranches[s]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTargetSrc, s)
		}
		allowed[s] = true
	}
	out := make([]CollectionTargetSrc, 0, len(allowed))
	for _, s := range AllTargetSrcs {
		if allowed[s] {
			out = append(out, s)
		}
	}
	return out, nil
}

// buildTargetsQuery 把筛选条件拼成两条语句。只有可读的源进 UNION——没有 governance:read 的
// 调用方，查询里连 seeds 表都不出现，而不是查出来再由上层丢弃。纯函数，便于不连库单测。
func buildTargetsQuery(f CollectionTargetFilter) (targetsQuery, error) {
	sources, err := f.resolvedSources()
	if err != nil {
		return targetsQuery{}, err
	}
	page := f.Page
	if page < 1 {
		page = 1
	}
	size := f.PageSize
	if size < 1 || size > 100 {
		size = 10
	}

	branches := make([]string, 0, len(sources))
	for _, s := range sources {
		branches = append(branches, targetBranches[s])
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
		w.args = append(w.args, escapeLike(kw))
	}
	base := "from (\n" + strings.Join(branches, "\n    union all\n") + "\n) merged\nwhere " + w.String()

	// limit / offset 接在筛选参数之后，占位符编号延续 whereBuilder 的游标。
	args := append(append([]any{}, w.args...), size, (page-1)*size)
	return targetsQuery{
		countSQL: "select count(*) " + base,
		listSQL: "select " + targetColumns + "\n" + base + `
order by created_at desc, src, src_id desc
limit $` + strconv.Itoa(w.next) + ` offset $` + strconv.Itoa(w.next+1),
		args: args,
	}, nil
}

// ListTargets 返回一页合并目标与总数；按时间倒序、同秒内按来源与主键稳定排序，
// 保证翻页不重不漏。分页参数与全站口径一致（默认 10、上限 100）。
func (r *CollectionRepo) ListTargets(ctx context.Context, f CollectionTargetFilter) ([]*CollectionTarget, int64, error) {
	if r == nil || r.pool == nil {
		return nil, 0, ErrNotFound
	}
	q, err := buildTargetsQuery(f)
	if err != nil {
		return nil, 0, err
	}

	var total int64
	if err := r.pool.QueryRow(ctx, q.countSQL, q.args[:len(q.args)-2]...).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.pool.Query(ctx, q.listSQL, q.args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []*CollectionTarget{}
	for rows.Next() {
		var (
			t     CollectionTarget
			src   string
			srcID int64
			capB  []byte
		)
		// src 先扫进 string 再转命名类型：不依赖驱动对自定义 string 类型的反射支持
		if err := rows.Scan(&src, &srcID, &t.ProjectID, &t.Kind, &t.Value, &t.Source,
			&t.EntityName, &t.Confidence, &t.Status, &t.CreatedAt, &t.DecidedAt, &capB, &t.Evidence); err != nil {
			return nil, 0, err
		}
		t.Src = CollectionTargetSrc(src)
		t.ID = strconv.FormatInt(srcID, 10)
		t.CreatedAt = t.CreatedAt.UTC()
		if t.DecidedAt != nil {
			decided := t.DecidedAt.UTC()
			t.DecidedAt = &decided
		}
		if len(capB) > 0 {
			// 解析失败不当错误：抽屉里还有「原始数据」兜底，一行配置坏了不该拖垮整页
			_ = json.Unmarshal(capB, &t.Capability)
		}
		out = append(out, &t)
	}
	return out, total, rows.Err()
}
