package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 情报域：9 个公开漏洞源的轮询结果落 vuln_intel。
//
// 契约两条：
//   - UpsertIntel 按 unique_key 幂等（ON CONFLICT DO UPDATE），重复轮询同一漏洞
//     不产生新行；返回 created 表示本次是 INSERT 还是 UPDATE，供轮询统计
//     New / Updated 使用。
//   - severity 只收 critical/high/medium/low/info。上游（vulnmonitor）输出
//     中文档位，映射在 service 层做，repo 不猜。

// IntelRow 是 vuln_intel 一行。
type IntelRow struct {
	ID          int64
	UniqueKey   string
	Title       string
	Description string
	Severity    string
	CVE         string
	Disclosure  string
	Solutions   string
	Source      string
	SourceName  string
	SourceURL   string
	Tags        []string
	References  []string
	CreatedAt   time.Time
	UpdatedAt   time.Time

	// 以下为富化（T3）写入的列，T1 只读不写。
	EnrichedAt time.Time
	GithubPoc  []POCRef
	CVSSScore  float64
	CVSSVector string
	CWEs       []int
	Affected   []string
	LabOnly    bool

	// 以下为统一实体扩展列（migration_intel_entity.sql，契约 §B.1）。
	VPID           string    // vp_id，可为空（未归并的旧行落空串）
	Maturity       string    // T0..T4
	Urgency        int       // 紧迫度 0–100
	Kev            bool      // CISA KEV 在野利用标记
	KevDateAdded   time.Time // 零值=无
	Epss           float64   // 0=无评分（列可空，扫描 coalesce 0）
	EpssPercentile float64
	EpssSet        bool      // 区分「评分 0」与「未覆盖」
	SummaryZh      string    // AI 研判中文摘要
	VerifyForm     string    // remote_http/remote_net/local/logic/unknown
	FirstSeenAt    time.Time // 首次收录，零值=无
	AiQualityScore int       // -1=无（列可空）
	PoisonRisk     int       // 全载体审计最大值 0–100
}

// POCRef 是一条通过分诊的 GitHub PoC 仓库。只保留调用方真正会用的字段：
// 全名、链接、热度、分诊结论。恶意与噪音仓库在 Enrich 阶段已被过滤，不会入库。
type POCRef struct {
	FullName    string `json:"full_name"`
	URL         string `json:"url"`
	Stars       int    `json:"stars"`
	Verdict     string `json:"verdict"`
	TriageScore int    `json:"triage_score"`
}

// IntelFilter 是情报列表的查询条件。空值表示不筛。
type IntelFilter struct {
	Severity   string
	SourceName string
	CVE        string
	Keyword    string
	Page       int
	PageSize   int

	// 以下为统一实体筛选（契约 §B.1），全部空值/零值表示不筛。
	Maturity    string // 精确匹配（T0..T4）
	MinMaturity string // >=（T 序比较，repo 内用 CASE 映射成数值）
	// Tier 是 P02 分层芯片（all/t4/t2t4/hunting/t0）的语义备注位：
	// 契约约定分层条件由 service 层翻译成 Maturity / MinMaturity（hunting 走
	// ListHunting），repo 不消费本字段，避免两处翻译漂移。
	Tier       string
	WithoutCVE bool   // cve = ''
	MineOfUser string // 非空时：watch_hits 里该用户或系统级命中的实体
	// Sort 排序白名单内键：cve（空值默认，编号新→旧——面向列表页）/ urgency /
	// first_seen / created。内部取数请显式传 Sort，不要依赖空值默认：后台任务
	// 要的多半是时间序，默认值随列表口径调整过一次，吃过亏。
	Sort string
	Year string // first_seen_at 的年份，格式 YYYY，正则校验后使用
	// EntitiesOnly 只取统一实体（vp_id 非空）。归并器把同一 CVE 的多条源记录
	// 并成一个实体后被吸收的源记录行 vp_id 仍为空——它们不是实体，统一实体
	// 列表 / 态势 / 关注匹配 / 研判都只看实体，否则同一 CVE 会在列表里出现多次。
	EntitiesOnly bool
}

// IntelRepo 是情报域仓储入口。
type IntelRepo interface {
	UpsertIntel(ctx context.Context, in IntelUpsert) (created bool, err error)
	GetByUniqueKey(ctx context.Context, key string) (*IntelRow, error)
	List(ctx context.Context, f IntelFilter) ([]*IntelRow, int64, error)
	SourceStats(ctx context.Context) ([]IntelSourceStat, error)
	SeverityStats(ctx context.Context) ([]IntelSeverityStat, error)
	GetSettings(ctx context.Context) (map[string]string, error)
	SetSetting(ctx context.Context, key, value string) error
	DeleteSetting(ctx context.Context, key string) error
	MarkEnriched(ctx context.Context, in IntelEnrich) error
	// SetAffected 覆盖实体的受影响组件列表（jsonb 字符串数组）。affected 的
	// 唯一数据主是内核 vuln_cpe_products 倒排表（对齐 4zreco），空列表不要
	// 调用——避免把已有组件清空。
	SetAffected(ctx context.Context, id int64, items []string) error

	// 以下为统一实体方法（契约 §B.1）。
	// GetByVPID 按 VP 编号取实体；无 VP 的旧行走 GetByUniqueKey。
	GetByVPID(ctx context.Context, vpID string) (*IntelRow, error)
	// SetEntityCore 统一实体的核心列写入（归并器专用，幂等）。
	SetEntityCore(ctx context.Context, id int64, in IntelEntityCore) error
	// NextVPID 取下一个 VP 流水号并格式化为 VP-YYYY-NNNNNN（内部 nextval('intel_vp_seq')）。
	NextVPID(ctx context.Context, year int) (string, error)
	// ListHunting 高危待捕队列：critical/high 且 maturity<T2，按 urgency 降序。
	ListHunting(ctx context.Context, limit, offset int) ([]*IntelRow, int64, error)
	// ListHuntingDue 高危待捕的「检索」队列（口径同 ListHunting）：还没检索过、或上次
	// 检索早于 notHuntedSince 的实体，最久没查的在前、其次 urgency 降序。调用方查完
	// 要 MarkHunted，队列才会往后轮转（实现在 intel_hunt_repo.go）。
	ListHuntingDue(ctx context.Context, limit int, notHuntedSince time.Time) ([]*IntelRow, error)
	// MarkHunted 记录一批实体最近一次 PoC 检索的时间。
	MarkHunted(ctx context.Context, intelIDs []int64, at time.Time) error
	// EnsureHuntingSchema 启动兜底：幂等补 hunted_at 列与检索队列索引。
	EnsureHuntingSchema(ctx context.Context) error
	// ListWithUnindexedPocLeads 内核 vuln_pocs 里已有线索、但至少一条还没进载体索引
	// 的统一实体（内核每轮聚合写的线索不经过归并器，靠这里补进索引）；同样按
	// hunted_at 到期轮转。
	ListWithUnindexedPocLeads(ctx context.Context, limit int, notHuntedSince time.Time) ([]*IntelRow, error)
}

// IntelEntityCore 是归并器写统一实体的载荷（契约 §B.1）。
// 零值字段跳过不写（不回退已有值）。
type IntelEntityCore struct {
	ID       int64
	VPID     string // 非空时写
	Maturity string // 只允许 T0/T1（T2+ 由载体审计/验证流水线晋级，见契约 §B.2/§C.3）
	// Urgency 直写紧迫度，绕过公式：只给测试夹具与导入用。业务代码改了 KEV / EPSS /
	// 成熟度之后一律 IntelMatchRepo.RecomputeUrgency 按公式现算（AGENTS §4.6 写入纪律）。
	Urgency        int
	Kev            *bool // nil=不动
	KevDateAdded   *time.Time
	Epss           *float64
	EpssPercentile *float64
	SummaryZh      string // 非空且比现值长才覆盖
	VerifyForm     string // 非空时写
	FirstSeenAt    *time.Time
}

// IntelEnrich 是 T3 富化的写回内容。enriched_at 只在成功时由 repo 落 now()：
// 失败不写，避免「查过一次但没查成」被当成已处理而不再重试。
type IntelEnrich struct {
	UniqueKey  string
	GithubPoc  []POCRef
	CVSSScore  float64
	CVSSVector string
	CWEs       []int
	Affected   []string
	LabOnly    bool
}

// IntelUpsert 是轮询产出的归一化情报。字段与 vulnmonitor.Intel 一一对应，
// severity 已由调用方映射成英文档位，source 是展示名、source_name 是引擎键。
type IntelUpsert struct {
	UniqueKey  string
	Title      string
	Desc       string
	Severity   string
	CVE        string
	Disclosure string
	Solutions  string
	Source     string
	SourceName string
	SourceURL  string
	From       string
	Tags       []string
	References []string
}

// IntelSourceStat 按源计数。
type IntelSourceStat struct {
	SourceName string
	Count      int64
}

// IntelSeverityStat 按严重度计数。
type IntelSeverityStat struct {
	Severity string
	Count    int64
}

type intelRepo struct{ r *Repo }

func (r *Repo) Intels() IntelRepo { return &intelRepo{r: r} }

func (r *intelRepo) UpsertIntel(ctx context.Context, in IntelUpsert) (bool, error) {
	if in.UniqueKey == "" {
		return false, errors.New("情报 unique_key 为空")
	}
	if in.Severity == "" {
		return false, errors.New("情报 severity 为空")
	}
	// From 是源站详情页；source_url 为空时用 From 兜底，避免丢链接。
	sourceURL := in.SourceURL
	if sourceURL == "" {
		sourceURL = in.From
	}

	// (xmax = 0) 是 Postgres 判断「本行由当前语句 INSERT」的惯用法：走 UPDATE
	// 分支时 xmax 不为 0。返回的 created 就是 New / Updated 统计的依据。
	var created bool
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO vuln_intel (unique_key, title, description, severity, cve,
		                        disclosure, solutions, source, source_name,
		                        source_url, tags, refs)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (unique_key) DO UPDATE SET
			title       = EXCLUDED.title,
			description = EXCLUDED.description,
			severity    = EXCLUDED.severity,
			cve         = EXCLUDED.cve,
			disclosure  = EXCLUDED.disclosure,
			solutions   = EXCLUDED.solutions,
			source      = EXCLUDED.source,
			source_url  = EXCLUDED.source_url,
			tags        = EXCLUDED.tags,
			refs        = EXCLUDED.refs,
			updated_at  = now()
		RETURNING (xmax = 0)`,
		in.UniqueKey, in.Title, in.Desc, in.Severity, in.CVE,
		in.Disclosure, in.Solutions, in.Source, in.SourceName,
		sourceURL, jsonStringArray(in.Tags), jsonStringArray(in.References),
	).Scan(&created)
	if err != nil {
		return false, err
	}
	return created, nil
}

func (r *intelRepo) GetByUniqueKey(ctx context.Context, key string) (*IntelRow, error) {
	row := r.r.pool.QueryRow(ctx, intelColumns+` FROM vuln_intel WHERE unique_key=$1`, key)
	i, err := scanIntelRow(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return i, nil
}

func (r *intelRepo) List(ctx context.Context, f IntelFilter) ([]*IntelRow, int64, error) {
	cond, args := intelFilter(f)

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vuln_intel`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := clampPage(f.Page, f.PageSize)
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := r.r.pool.Query(ctx,
		intelColumns+` FROM vuln_intel`+cond+intelOrderClause(f.Sort)+
			` LIMIT $`+strconv.Itoa(len(listArgs)-1)+
			` OFFSET $`+strconv.Itoa(len(listArgs)),
		listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*IntelRow, 0, pageSize)
	for rows.Next() {
		i, err := scanIntelRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, i)
	}
	return out, total, rows.Err()
}

func (r *intelRepo) SourceStats(ctx context.Context) ([]IntelSourceStat, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT source_name, count(*) FROM vuln_intel
		GROUP BY source_name ORDER BY count(*) DESC, source_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IntelSourceStat, 0, 12)
	for rows.Next() {
		var s IntelSourceStat
		if err := rows.Scan(&s.SourceName, &s.Count); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *intelRepo) SeverityStats(ctx context.Context) ([]IntelSeverityStat, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT severity, count(*) FROM vuln_intel
		GROUP BY severity ORDER BY count(*) DESC, severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IntelSeverityStat, 0, 6)
	for rows.Next() {
		var s IntelSeverityStat
		if err := rows.Scan(&s.Severity, &s.Count); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *intelRepo) GetSettings(ctx context.Context) (map[string]string, error) {
	rows, err := r.r.pool.Query(ctx, `SELECT key, value FROM vuln_intel_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string, 8)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (r *intelRepo) SetSetting(ctx context.Context, key, value string) error {
	_, err := r.r.pool.Exec(ctx, `
		INSERT INTO vuln_intel_settings (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		key, value)
	return err
}

func (r *intelRepo) DeleteSetting(ctx context.Context, key string) error {
	_, err := r.r.pool.Exec(ctx, `DELETE FROM vuln_intel_settings WHERE key = $1`, key)
	return err
}

func (r *intelRepo) MarkEnriched(ctx context.Context, in IntelEnrich) error {
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE vuln_intel SET
			github_poc  = $2::jsonb,
			cvss_score  = $3,
			cvss_vector = $4,
			cwes        = $5::jsonb,
			affected    = $6::jsonb,
			lab_only    = $7,
			enriched_at = now(),
			updated_at  = now()
		WHERE unique_key = $1`,
		in.UniqueKey, jsonPOCRefs(in.GithubPoc), in.CVSSScore, in.CVSSVector,
		jsonIntArray(in.CWEs), jsonStringArray(in.Affected), in.LabOnly)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAffected 覆盖实体的受影响组件列表。affected 的唯一数据主是内核
// vuln_cpe_products 倒排表（对齐 4zreco 的组件倒排做法），空列表不要调用。
func (r *intelRepo) SetAffected(ctx context.Context, id int64, items []string) error {
	tag, err := r.r.pool.Exec(ctx,
		`UPDATE vuln_intel SET affected = $2::jsonb, updated_at = now() WHERE id = $1`,
		id, jsonStringArray(items))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// GetByVPID 按 VP 编号取统一实体（契约 §B.1）。
func (r *intelRepo) GetByVPID(ctx context.Context, vpID string) (*IntelRow, error) {
	row := r.r.pool.QueryRow(ctx, intelColumns+` FROM vuln_intel WHERE vp_id=$1`, vpID)
	i, err := scanIntelRow(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return i, nil
}

// SetEntityCore 归并器写统一实体核心列（契约 §B.1）。SET 子句按载荷动态拼装：
// 零值字段跳过不写；summary_zh 只增不减；first_seen_at 只提前不推迟。
func (r *intelRepo) SetEntityCore(ctx context.Context, id int64, in IntelEntityCore) error {
	if id <= 0 {
		return errors.New("情报实体 id 为空")
	}
	clauses, args, err := intelCoreSetClauses(in)
	if err != nil {
		return err
	}
	if len(clauses) == 0 {
		return nil
	}
	args = append(args, id)
	sql := `UPDATE vuln_intel SET ` + strings.Join(clauses, ", ") +
		` WHERE id = $` + strconv.Itoa(len(args))
	tag, err := r.r.pool.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// NextVPID 取下一个 VP 流水号并格式化为 VP-YYYY-NNNNNN。序列跨年不清零：
// 编号只保证唯一，不承诺每年重排（契约 §C.1-2）。
func (r *intelRepo) NextVPID(ctx context.Context, year int) (string, error) {
	var seq int64
	if err := r.r.pool.QueryRow(ctx, `SELECT nextval('intel_vp_seq')`).Scan(&seq); err != nil {
		return "", err
	}
	return formatVPID(year, seq), nil
}

// ListHunting 高危待捕队列（契约 §B.1）：critical/high 且 maturity<T2，
// 与 migration_intel_entity.sql 的 intel_hunting_idx 部分索引同口径，
// 按 urgency 降序。
func (r *intelRepo) ListHunting(ctx context.Context, limit, offset int) ([]*IntelRow, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	const huntingCond = ` WHERE severity IN ('critical','high') AND maturity IN ('T0','T1')` +
		` AND coalesce(vp_id, '') <> ''`

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vuln_intel`+huntingCond).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.r.pool.Query(ctx,
		intelColumns+` FROM vuln_intel`+huntingCond+
			` ORDER BY urgency DESC, id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*IntelRow, 0, limit)
	for rows.Next() {
		i, err := scanIntelRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, i)
	}
	return out, total, rows.Err()
}

// intelColumns 与 scanIntelRow 的扫描顺序必须一致。
const intelColumns = `SELECT id, unique_key, title, description, severity, cve,
	disclosure, solutions, source, source_name, source_url, tags, refs,
	created_at, updated_at, enriched_at, github_poc,
	coalesce(cvss_score, 0), cvss_vector, cwes, affected, lab_only,
	coalesce(vp_id, ''), maturity, urgency, kev, kev_date_added,
	coalesce(epss, 0), coalesce(epss_percentile, 0), epss IS NOT NULL,
	summary_zh, verify_form, first_seen_at,
	coalesce(ai_quality_score, -1), poison_risk`

func scanIntelRow(scan func(...any) error) (*IntelRow, error) {
	var i IntelRow
	var enrichedAt, kevDateAdded, firstSeenAt *time.Time
	var tagsB, refsB, pocB, cwesB, affectedB []byte
	err := scan(&i.ID, &i.UniqueKey, &i.Title, &i.Description, &i.Severity, &i.CVE,
		&i.Disclosure, &i.Solutions, &i.Source, &i.SourceName, &i.SourceURL, &tagsB, &refsB,
		&i.CreatedAt, &i.UpdatedAt, &enrichedAt, &pocB,
		&i.CVSSScore, &i.CVSSVector, &cwesB, &affectedB, &i.LabOnly,
		&i.VPID, &i.Maturity, &i.Urgency, &i.Kev, &kevDateAdded,
		&i.Epss, &i.EpssPercentile, &i.EpssSet,
		&i.SummaryZh, &i.VerifyForm, &firstSeenAt,
		&i.AiQualityScore, &i.PoisonRisk)
	if err != nil {
		return nil, err
	}
	i.EnrichedAt = timeFromPG(enrichedAt)
	i.KevDateAdded = timeFromPG(kevDateAdded)
	i.FirstSeenAt = timeFromPG(firstSeenAt)
	i.Tags = stringArrayFromJSON(tagsB)
	i.References = stringArrayFromJSON(refsB)
	i.GithubPoc = pocRefsFromJSON(pocB)
	i.CWEs = intArrayFromJSON(cwesB)
	i.Affected = stringArrayFromJSON(affectedB)
	return &i, nil
}

// intelMaturityNumExpr 把 maturity 文档位映射成可比较的数值（契约 §B.1：
// MinMaturity 的 T 序比较在 repo 内用 CASE 完成，不建生成列）。
const intelMaturityNumExpr = `CASE maturity WHEN 'T4' THEN 4 WHEN 'T3' THEN 3 WHEN 'T2' THEN 2 WHEN 'T1' THEN 1 ELSE 0 END`

// intelMaturityRank 是 MinMaturity / Maturity 的白名单与数值档位。
var intelMaturityRank = map[string]int{"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

// intelYearRe 校验「全部年份」下拉传来的 YYYY。
var intelYearRe = regexp.MustCompile(`^\d{4}$`)

// intelOrderClause 列表排序白名单：只允许四个内键，默认「以 CVE 编号为准」
// （AGENTS §4.6 口径，2026-12-25 修订：编号新→旧、同年内序号大在前——紧迫度
// 公式偏爱 KEV+T3 的多年老漏洞，作默认会让 2010-2017 的老 KEV 霸屏，看起来
// 像数据陈旧）。编号不能按字符串降序（序号不定长会错序），拆年份+序号两段
// 数值排；表达式与 docs/sql/migration_intel_cve_sort_index.sql 的索引完全一致，
// 绝不让用户输入进 SQL。
func intelOrderClause(sort string) string {
	switch sort {
	case "urgency":
		return ` ORDER BY urgency DESC, created_at DESC, id DESC`
	case "first_seen":
		return ` ORDER BY first_seen_at DESC NULLS LAST, id DESC`
	case "created":
		return ` ORDER BY created_at DESC, id DESC`
	default: // "cve"（含空值默认）
		return ` ORDER BY (coalesce((regexp_match(cve, '^CVE-([0-9]{4})-'))[1], '0'))::int DESC,` +
			` (coalesce((regexp_match(cve, '-([0-9]+)$'))[1], '0'))::bigint DESC,` +
			` created_at DESC, id DESC`
	}
}

func intelFilter(f IntelFilter) (string, []any) {
	var cond strings.Builder
	var args []any

	add := func(column, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(column + ` = $` + strconv.Itoa(len(args)))
	}

	add("severity", f.Severity)
	add("source_name", f.SourceName)
	add("cve", f.CVE)
	add("maturity", f.Maturity)

	if f.MinMaturity != "" && f.MinMaturity != "any" {
		if rank, ok := intelMaturityRank[f.MinMaturity]; ok {
			args = append(args, rank)
			cond.WriteString(andOrWhere(&cond))
			cond.WriteString(`(` + intelMaturityNumExpr + ` >= $` + strconv.Itoa(len(args)) + `)`)
		}
	}

	if f.WithoutCVE {
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`cve = ''`)
	}

	if f.EntitiesOnly {
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`coalesce(vp_id, '') <> ''`)
	}

	if f.MineOfUser != "" {
		args = append(args, f.MineOfUser)
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`EXISTS (SELECT 1 FROM watch_hits h WHERE h.intel_id = vuln_intel.id` +
			` AND h.match_type IN ('word','asset') AND (h.user_id = $` + strconv.Itoa(len(args)) + ` OR h.user_id IS NULL))`)
	}

	if f.Year != "" && intelYearRe.MatchString(f.Year) {
		args = append(args, f.Year)
		cond.WriteString(andOrWhere(&cond))
		cond.WriteString(`to_char(first_seen_at, 'YYYY') = $` + strconv.Itoa(len(args)))
	}

	if f.Keyword != "" {
		args = append(args, "%"+f.Keyword+"%")
		n := strconv.Itoa(len(args))
		cond.WriteString(andOrWhere(&cond))
		// CVE 编号也要参与检索（对齐 4zreco PageVulns 的 cve_id+title）：这是
		// 情报检索最高频的入口，只搜标题/描述会让「拿编号查」返回 0 条。
		cond.WriteString(`(title ILIKE $` + n + ` OR description ILIKE $` + n + ` OR cve ILIKE $` + n + `)`)
	}
	return cond.String(), args
}

// intelCoreSetClauses 把 IntelEntityCore 拼成 UPDATE 的 SET 子句与参数
// （契约 §B.1 的零值跳过 / 只升不降 / 只提前不推迟语义都在这里落实）。
func intelCoreSetClauses(in IntelEntityCore) ([]string, []any, error) {
	var clauses []string
	var args []any
	// param 追加一个参数并返回它的占位符，供需要重复引用同一参数的表达式使用。
	param := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}

	if in.VPID != "" {
		clauses = append(clauses, "vp_id = "+param(in.VPID))
	}
	if in.Maturity != "" {
		// 归并器只允许写 T0/T1：T2+ 晋级只能由载体审计（§C.3）与验证流水线
		//（§B.2 MarkVerified）写入，这里拦住是最靠前的闸门。
		if in.Maturity != "T0" && in.Maturity != "T1" {
			return nil, nil, errors.New("归并器只允许写 T0/T1 成熟度（T2+ 由证据链路晋级）")
		}
		clauses = append(clauses, "maturity = "+param(in.Maturity))
	}
	if in.Urgency != 0 {
		clauses = append(clauses, "urgency = "+param(in.Urgency))
	}
	if in.Kev != nil {
		// kev 只升不降（契约 §C.1-3）：OR 语义让 false 永远拉不低已验真的在野标记。
		clauses = append(clauses, "kev = kev OR "+param(*in.Kev))
	}
	if in.KevDateAdded != nil {
		clauses = append(clauses, "kev_date_added = "+param(timeToPG(*in.KevDateAdded)))
	}
	if in.Epss != nil {
		// epss / epss_percentile 只升不降：GREATEST 钉住历史高值。
		clauses = append(clauses, "epss = GREATEST(coalesce(epss, 0), "+param(*in.Epss)+")")
	}
	if in.EpssPercentile != nil {
		clauses = append(clauses, "epss_percentile = GREATEST(coalesce(epss_percentile, 0), "+param(*in.EpssPercentile)+")")
	}
	if in.SummaryZh != "" {
		// 摘要只会越写越全：比现值长才覆盖，避免短回复冲掉长摘要。
		p := param(in.SummaryZh)
		clauses = append(clauses,
			"summary_zh = CASE WHEN length("+p+") > length(summary_zh) THEN "+p+" ELSE summary_zh END")
	}
	if in.VerifyForm != "" {
		clauses = append(clauses, "verify_form = "+param(in.VerifyForm))
	}
	if in.FirstSeenAt != nil {
		// 首次收录只提前不推迟（契约 §C.1-3 字段合并口径）。
		p := param(timeToPG(*in.FirstSeenAt))
		clauses = append(clauses,
			"first_seen_at = CASE WHEN first_seen_at IS NULL OR "+p+" < first_seen_at THEN "+p+" ELSE first_seen_at END")
	}
	return clauses, args, nil
}

// formatVPID 把年份与序列值格式化成 VP-YYYY-NNNNNN。
func formatVPID(year int, seq int64) string {
	return fmt.Sprintf("VP-%04d-%06d", year, seq)
}

// int64OrNull 把「0=无」的 bigint 参数落成 NULL，避免写入 0 值外键。
func int64OrNull(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// clampPage 归一化分页参数，与 clusters / vuln 域同一口径（上限 500）。
func clampPage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 500 {
		pageSize = 20
	}
	return page, pageSize
}

func andOrWhere(b *strings.Builder) string {
	if b.Len() == 0 {
		return " WHERE "
	}
	return " AND "
}

// jsonStringArray 把字符串切片序列化成 jsonb 列的值，nil 落成 []（不是 {}）。
func jsonStringArray(ss []string) string {
	if len(ss) == 0 {
		return "[]"
	}
	b, err := json.Marshal(ss)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func stringArrayFromJSON(b []byte) []string {
	out := []string{}
	if len(b) == 0 {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func intArrayFromJSON(b []byte) []int {
	if len(b) == 0 {
		return nil
	}
	var out []int
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

// jsonIntArray 把 CWE 编号数组序列化成 jsonb。
func jsonIntArray(in []int) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// jsonPOCRefs 把分诊后的 PoC 列表序列化成 jsonb。
func jsonPOCRefs(in []POCRef) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func pocRefsFromJSON(b []byte) []POCRef {
	out := []POCRef{}
	if len(b) == 0 {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return []POCRef{}
	}
	if out == nil {
		return []POCRef{}
	}
	return out
}
