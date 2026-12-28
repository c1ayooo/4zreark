package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 企业关联 ICP 备案的检索（P5 MCP 工具 get_enterprise_profile）。
//
// icp_filings 此前的读入口只有「按查询任务列出快照」（ListICPFilings），没有按企业反查的
// 路径：画像要把企业实体与它的备案快照对上，只能把项目下每次查询的快照全拉到内存再筛，
// 行数随查询次数线性涨。这里补一条按关联条件命中的分页查询，行数由 LIMIT 收口。
//
// 关联规则（三者任一命中即算关联，OR）：
//
//	主办单位  icp_filings.unit_name = 企业名（btrim 后精确匹配；手工线索与采集实体
//	          都以工商全称落 name，主办单位也是全称，精确匹配最可靠）
//	备案号    icp_filings.main_licence / service_licence ∈ enterprise_entities.icp_numbers
//	备案域名  icp_filings.domain ∈ enterprise_entities.domains[].domain（两侧都小写）
//
// 三个条件全空时直接返回空集，不回落成「项目全量快照」——关联为空是结论，不是放行。

// EnterpriseICPFilter 是企业关联备案的检索条件。
type EnterpriseICPFilter struct {
	ProjectID int64
	UnitName  string   // 企业名（主办单位），精确匹配
	Licences  []string // 备案号（主体备案号 / 网站备案号）
	Domains   []string // 备案域名
}

// icpTextSet 归一一个文本集合：trim、丢弃空串、去重。
func icpTextSet(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// icpFilingMatch 是企业关联备案的匹配条件（三条规则 OR 起来）：unit / licences / domains
// 分别是「主办单位 / 备案号集合 / 备案域名集合」的 SQL 表达式，单条查询传参数占位符
// （$2 / $3 / $4），批量计数传 jsonb 行的列引用（e.unit / e.licences / e.domains）。
// 两处共用这一份拼装，口径才不会漂。三个实参都是本文件里的字面量，不接用户输入。
func icpFilingMatch(unit, licences, domains string) string {
	return `(` + unit + ` <> '' AND btrim(f.unit_name) = ` + unit + `
   OR f.main_licence = ANY(` + licences + `::text[])
   OR f.service_licence = ANY(` + licences + `::text[])
   OR lower(btrim(f.domain)) = ANY(` + domains + `::text[]))`
}

// normalizeEnterpriseICPFilter 整理关联条件：主办单位去空白、备案号去空白去重、
// 备案域名小写后去空白去重（库里存的域名大小写不一，匹配时才小写）。
func normalizeEnterpriseICPFilter(f EnterpriseICPFilter) (unit string, licences, domains []string) {
	unit = strings.TrimSpace(f.UnitName)
	licences = icpTextSet(f.Licences)
	domains = make([]string, 0, len(f.Domains))
	for _, d := range f.Domains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			domains = append(domains, d)
		}
	}
	return unit, licences, icpTextSet(domains)
}

// ListEnterpriseICPFilings 分页返回与企业关联的 ICP 备案快照。
// page 从 1 起；pageSize 缺省 20、上限 200。
func (r *Repo) ListEnterpriseICPFilings(ctx context.Context, f EnterpriseICPFilter, page, pageSize int) ([]*ICPFiling, int64, error) {
	if r == nil || r.pool == nil {
		return nil, 0, errUninitialized()
	}
	if f.ProjectID <= 0 {
		return nil, 0, errors.New("project_id 必填")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 20
	}
	unit, licences, domains := normalizeEnterpriseICPFilter(f)
	if unit == "" && len(licences) == 0 && len(domains) == 0 {
		return []*ICPFiling{}, 0, nil
	}
	if licences == nil {
		licences = []string{}
	}
	if domains == nil {
		domains = []string{}
	}

	// 未给的集合传空数组 '{}'：= ANY('{}') 恒假（不能传 ['']——备案号列默认就是空串，
	// 会把没备案号的行误判成命中），SQL 形状保持固定。
	where := `f.project_id = $1 AND ` + icpFilingMatch("$2", "$3", "$4")
	args := []any{f.ProjectID, unit, licences, domains}

	var total int64
	if err := r.pool.QueryRow(ctx,
		`SELECT count(*) FROM icp_filings f WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计企业关联备案失败: %w", err)
	}
	if total == 0 {
		return []*ICPFiling{}, 0, nil
	}

	args = append(args, pageSize, (page-1)*pageSize)
	// 按 lower(domain) 排序而不是 domain：部署镜像 postgres:16-alpine 是 musl，
	// en_US.utf8 实际按码点排（大写在前），glibc 镜像才是大小写不敏感——两种库上
	// 同一句话的分页顺序不一样。取小写后两库名义顺序一致，分页才稳定。
	rows, err := r.pool.Query(ctx, `
	SELECT f.id, f.query_id, f.project_id, f.domain, f.main_licence, f.service_licence, f.unit_name,
	       f.nature_name, f.content_type, f.leader_name, f.update_record_time, f.created_at
	  FROM icp_filings f
	 WHERE `+where+`
	 ORDER BY lower(f.domain), f.id
	 LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询企业关联备案失败: %w", err)
	}
	defer rows.Close()
	out := make([]*ICPFiling, 0, pageSize)
	for rows.Next() {
		var (
			filing    ICPFiling
			createdAt time.Time
		)
		if err := rows.Scan(&filing.ID, &filing.QueryID, &filing.ProjectID, &filing.Domain, &filing.MainLicence,
			&filing.ServiceLicence, &filing.UnitName, &filing.NatureName, &filing.ContentType,
			&filing.LeaderName, &filing.UpdateRecordTime, &createdAt); err != nil {
			return nil, 0, fmt.Errorf("读取企业关联备案失败: %w", err)
		}
		filing.CreatedAt = timeFromPG(&createdAt)
		out = append(out, &filing)
	}
	return out, total, rows.Err()
}

// icpFilingCountRow 是批量计数里的一家企业的关联条件（JSON 形态交给 jsonb_to_recordset）。
type icpFilingCountRow struct {
	Idx      int      `json:"idx"`
	Unit     string   `json:"unit"`
	Licences []string `json:"licences"`
	Domains  []string `json:"domains"`
}

// CountEnterpriseICPFilings 一次查询统计一组企业各自关联的备案快照数，关联规则与
// ListEnterpriseICPFilings 同一份 icpFilingMatch。企业检索列表每条都要带这个计数，
// 逐条 count(*) 是 N+1（单页最多 50 条统计查询，谓词又走不了索引），这里把整页的
// 条件一次交给库。返回与 filters 等长的计数，没有关联条件或没有命中的企业计 0
// （与单条查询返回空集一致）；filters 为空返回空切片、不查库。
func (r *Repo) CountEnterpriseICPFilings(ctx context.Context, projectID int64, filters []EnterpriseICPFilter) ([]int64, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	if projectID <= 0 {
		return nil, errors.New("project_id 必填")
	}
	counts := make([]int64, len(filters))
	if len(filters) == 0 {
		return counts, nil
	}
	rows := make([]icpFilingCountRow, len(filters))
	for i, f := range filters {
		unit, licences, domains := normalizeEnterpriseICPFilter(f)
		// 集合恒为数组（不出 JSON null）：text[] 列收到 null 时 = ANY(NULL) 虽然也只是
		// 不命中，但形状固定更好核对。
		rows[i] = icpFilingCountRow{Idx: i, Unit: unit, Licences: nonNilStrings(licences), Domains: nonNilStrings(domains)}
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return nil, fmt.Errorf("序列化企业关联条件失败: %w", err)
	}
	// 以 text 传参再转 jsonb（[]byte 会被 pgx 当 bytea，bytea 不能转 jsonb）。
	found, err := r.pool.Query(ctx, `
	SELECT e.idx, count(f.id)
	FROM jsonb_to_recordset($2::jsonb) AS e(idx int, unit text, licences text[], domains text[])
	LEFT JOIN icp_filings f ON f.project_id = $1 AND `+icpFilingMatch("e.unit", "e.licences", "e.domains")+`
	GROUP BY e.idx`, projectID, string(payload))
	if err != nil {
		return nil, fmt.Errorf("统计企业关联备案失败: %w", err)
	}
	defer found.Close()
	for found.Next() {
		var idx int
		var n int64
		if err := found.Scan(&idx, &n); err != nil {
			return nil, fmt.Errorf("读取企业关联备案计数失败: %w", err)
		}
		if idx >= 0 && idx < len(counts) {
			counts[idx] = n
		}
	}
	return counts, found.Err()
}
