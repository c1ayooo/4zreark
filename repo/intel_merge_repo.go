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

// 归并器（intel-module 契约 §C.1）专用的仓储面：内核表水线读取、实体查找与
// 字段合并。vuln_cves 是 4zrecon 内核的表（kernel 写、这里只读）——内核的
// intel 包只提供按 CVE 单条读取（GetVuln），没有「按同步时间列增量」的入口，
// 而归并正是增量语义，所以水线查询落在本层。

// KernelCVERow 是 vuln_cves 一行的归并投影（只取归并用得到的列）。
type KernelCVERow struct {
	CVEID          string
	Source         string
	Title          string
	Description    string
	Severity       string // CRITICAL/HIGH/MEDIUM/LOW/NONE/UNKNOWN（内核大写，入库前映射）
	CVSSScore      *float64
	CVSSVector     string
	PublishedAt    *time.Time
	Refs           []string
	KEV            bool
	KEVDateAdded   *time.Time
	EPSS           *float64
	EPSSPercentile *float64
	CWEs           []string
	SyncedAt       time.Time
	ID             int64
}

// MergeCursor 是内核表的水线：synced_at ＋ id 双键。同一事务写入的多行
// synced_at 相同（now() 是事务开始时间），只按时间比较会漏掉同毫秒的后写行。
type MergeCursor struct {
	SyncedAt time.Time
	ID       int64
}

// String / ParseMergeCursor 是水线的持久化形态（存 vuln_intel_settings 键
// intel.merge.cursor）："RFC3339Nano|id"。
func (c MergeCursor) String() string {
	return c.SyncedAt.UTC().Format(time.RFC3339Nano) + "|" + strconv.FormatInt(c.ID, 10)
}

// ParseMergeCursor 解析水线；空串或格式不符返回 nil（nil = 从头归并）。
func ParseMergeCursor(s string) *MergeCursor {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	ts, id, ok := strings.Cut(s, "|")
	if !ok {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(ts))
	if err != nil {
		return nil
	}
	idn, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil {
		return nil
	}
	return &MergeCursor{SyncedAt: t.UTC(), ID: idn}
}

// IntelMergedFields 是并进既有实体时按契约 §C.1-3 合并的字段：严重度取更严
// 档位、描述取更长、CVSS 只升不降、CVE 空才补、引用去重并入。
type IntelMergedFields struct {
	Severity    string
	Description string
	CVE         string
	CVSSScore   *float64
	CVSSVector  string
	References  []string
}

// IntelMergeRepo 是归并器的仓储入口。
type IntelMergeRepo interface {
	// ListCVEsSince 按水线增量读内核 CVE 行（synced_at, id 升序）；cur 为 nil
	// 时从头读。
	ListCVEsSince(ctx context.Context, cur *MergeCursor, limit int) ([]KernelCVERow, error)
	// GetCVE 读单条内核 CVE 行；找不到返回 repo.ErrNotFound。
	GetCVE(ctx context.Context, cveID string) (*KernelCVERow, error)
	// FindIntelIDByCVE 归并规则②：vuln_intel.cve 列直接命中；找不到返回
	// repo.ErrNotFound。
	FindIntelIDByCVE(ctx context.Context, cve string) (int64, error)
	// ListUnmerged 还没有 VP 编号的旧行（vulnmonitor 轮询落库的、归并器之前
	// 的），按 updated_at 升序。
	ListUnmerged(ctx context.Context, limit int) ([]*IntelRow, error)
	// ApplyMergedFields 把一条源记录的字段并进既有实体（幂等）。
	ApplyMergedFields(ctx context.Context, id int64, in IntelMergedFields) error
	// CPEProducts 取一个 CVE 的受影响组件（内核 vuln_cpe_products 倒排表，
	// vendor+product 对，字典序前 limit 个；空 CVE 返回空集。对齐 4zreco 的
	// 组件倒排做法，affected 的唯一数据主）。
	CPEProducts(ctx context.Context, cveID string, limit int) ([]string, error)
	// GetIntelByID 按主键取实体行（归并器按别名回查后回读用；IntelRepo 只提供
	// 按 unique_key / vp_id 两种取法）。
	GetIntelByID(ctx context.Context, id int64) (*IntelRow, error)
	// PromoteMaturity 证据化晋级到 T3 / T4（只升不降，与 SetEvidenceMaturity 的
	// T1/T2 同一套写法）。证据交给数据库自验，调用方说了不算：
	//   T3 = 至少一份「审计 pass ＋ 有归档快照 ＋ 权威来源」的载体；
	//   T4 = 至少一份 verified=true 的载体（机器复现证据；verified 只能由验证
	//        流水线经 MarkVerified 写入，硬规则 5）。
	// 返回 false 表示守卫未放行（证据不足或已是更高档），不是错误。
	PromoteMaturity(ctx context.Context, intelID int64, target string, evidencePocID int64) (bool, error)
	// SyncKernelSignals 把内核在已同步行上原地更新的信号对齐到统一实体：
	// KEV 标记（kev=true 只升不降）、KEV 裸标题回填、EPSS 评分 / 百分位（GREATEST）。
	// 这几类更新不改 vuln_cves.synced_at，归并器的增量扫描看不到它们。被更新的实体
	// 同一条语句里按 §4.6 重算 urgency。分批执行，一次调用最多花 budget；返回受影响
	// 的实体数与「是否还有积压」（由调用方决定续排——生产走 intel_signal 队列）。
	SyncKernelSignals(ctx context.Context, budget time.Duration) (n int64, more bool, err error)
}

type intelMergeRepo struct{ r *Repo }

func (r *Repo) IntelMerge() IntelMergeRepo { return &intelMergeRepo{r: r} }

const kernelCVEColumns = `SELECT cve_id, coalesce(source, ''), title, description, severity,
	cvss_score, coalesce(cvss_vector, ''), published_at, coalesce(refs, '[]'::jsonb),
	kev, kev_date_added, epss, epss_percentile, coalesce(cwes, '{}'),
	synced_at, id`

func scanKernelCVE(scan func(...any) error) (*KernelCVERow, error) {
	var (
		c                  KernelCVERow
		refs               []byte
		published, kevDate *time.Time
	)
	if err := scan(&c.CVEID, &c.Source, &c.Title, &c.Description, &c.Severity,
		&c.CVSSScore, &c.CVSSVector, &published, &refs, &c.KEV, &kevDate,
		&c.EPSS, &c.EPSSPercentile, &c.CWEs, &c.SyncedAt, &c.ID); err != nil {
		return nil, err
	}
	c.PublishedAt, c.KEVDateAdded = published, kevDate
	c.Refs = []string{}
	if len(refs) > 0 {
		if err := json.Unmarshal(refs, &c.Refs); err != nil {
			return nil, err
		}
	}
	if c.Refs == nil {
		c.Refs = []string{}
	}
	return &c, nil
}

func (r *intelMergeRepo) ListCVEsSince(ctx context.Context, cur *MergeCursor, limit int) ([]KernelCVERow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 {
		limit = 500
	}
	rows, err := r.r.pool.Query(ctx, kernelCVEColumns+`
		  FROM vuln_cves
		 WHERE $1::timestamptz IS NULL OR (synced_at, id) > ($1::timestamptz, $2::bigint)
		 ORDER BY synced_at, id
		 LIMIT $3`, timeToPGPtr(cursorTime(cur)), cursorID(cur), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KernelCVERow{}
	for rows.Next() {
		c, err := scanKernelCVE(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func cursorTime(c *MergeCursor) *time.Time {
	if c == nil {
		return nil
	}
	t := c.SyncedAt
	return &t
}

func cursorID(c *MergeCursor) int64 {
	if c == nil {
		return 0
	}
	return c.ID
}

func (r *intelMergeRepo) GetCVE(ctx context.Context, cveID string) (*KernelCVERow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	c, err := scanKernelCVE(r.r.pool.QueryRow(ctx, kernelCVEColumns+
		` FROM vuln_cves WHERE cve_id = $1`, strings.TrimSpace(cveID)).Scan)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (r *intelMergeRepo) FindIntelIDByCVE(ctx context.Context, cve string) (int64, error) {
	if r == nil || r.r == nil {
		return 0, errUninitialized()
	}
	var id int64
	err := r.r.pool.QueryRow(ctx,
		`SELECT id FROM vuln_intel WHERE cve = $1 ORDER BY vp_id DESC, id LIMIT 1`,
		strings.TrimSpace(cve)).Scan(&id)
	if isNoRows(err) {
		return 0, ErrNotFound
	}
	return id, err
}

func (r *intelMergeRepo) ListUnmerged(ctx context.Context, limit int) ([]*IntelRow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := r.r.pool.Query(ctx, intelColumns+`
		  FROM vuln_intel
		 WHERE coalesce(vp_id, '') = ''
		 ORDER BY updated_at, id
		 LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*IntelRow{}
	for rows.Next() {
		i, err := scanIntelRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// severityRankExpr 是严重度档位的 SQL 序：critical 4 → low 1，其余（unknown/
// info）0。与 service 层 severityRank 同口径。
const severityRankExpr = `CASE lower(%s)
	WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`

func (r *intelMergeRepo) ApplyMergedFields(ctx context.Context, id int64, in IntelMergedFields) error {
	if r == nil || r.r == nil {
		return errUninitialized()
	}
	if id <= 0 {
		return ErrNotFound
	}
	refs, err := json.Marshal(nonEmptyStrings(in.References))
	if err != nil {
		return err
	}
	tag, err := r.r.pool.Exec(ctx, `
		UPDATE vuln_intel SET
			severity = CASE WHEN `+strings.Replace(severityRankExpr, "%s", "$2", 1)+` >
			                     `+strings.Replace(severityRankExpr, "%s", "severity", 1)+`
			               THEN $2 ELSE severity END,
			description = CASE WHEN length($3) > length(description) THEN $3 ELSE description END,
			cve = CASE WHEN cve = '' THEN $4 ELSE cve END,
			cvss_score = CASE WHEN $5::float8 IS NOT NULL AND coalesce(cvss_score, 0) < $5
			                  THEN $5 ELSE cvss_score END,
			cvss_vector = CASE WHEN $5::float8 IS NOT NULL AND coalesce(cvss_score, 0) < $5
			                    THEN $6 ELSE cvss_vector END,
			refs = CASE WHEN jsonb_array_length($7::jsonb) > 0 THEN
			             (SELECT coalesce(jsonb_agg(DISTINCT x), '[]'::jsonb)
			                FROM jsonb_array_elements_text(coalesce(refs, '[]'::jsonb) || $7::jsonb) x)
			           ELSE refs END,
			updated_at = now()
		WHERE id = $1`,
		id, normalizeSeverityToken(in.Severity), in.Description, strings.TrimSpace(in.CVE),
		in.CVSSScore, in.CVSSVector, string(refs))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CPEProducts 取一个 CVE 的受影响组件（内核 vuln_cpe_products 倒排表，
// vendor+product 对，字典序前 limit 个；空 CVE 返回空集。对齐 4zreco 的
// 组件倒排做法，affected 的唯一数据主）。
func (r *intelMergeRepo) CPEProducts(ctx context.Context, cveID string, limit int) ([]string, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if cveID == "" {
		return nil, nil
	}
	rows, err := r.r.pool.Query(ctx,
		`SELECT vendor || ' ' || product FROM vuln_cpe_products WHERE cve_id = $1
		 GROUP BY vendor, product ORDER BY 1 LIMIT $2`, cveID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0, 8)
	for rows.Next() {
		var pair string
		if err := rows.Scan(&pair); err != nil {
			return nil, err
		}
		out = append(out, pair)
	}
	return out, rows.Err()
}

func (r *intelMergeRepo) GetIntelByID(ctx context.Context, id int64) (*IntelRow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	row, err := scanIntelRow(r.r.pool.QueryRow(ctx, intelColumns+
		` FROM vuln_intel WHERE id = $1`, id).Scan)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return row, nil
}

func (r *intelMergeRepo) PromoteMaturity(ctx context.Context, intelID int64, target string, evidencePocID int64) (bool, error) {
	if r == nil || r.r == nil {
		return false, errUninitialized()
	}
	t := strings.ToUpper(strings.TrimSpace(target))
	var bonus int
	var guard string
	switch t {
	case "T3":
		bonus = 15
		guard = `v.maturity IN ('T0','T1','T2')
			  AND EXISTS (
			    SELECT 1 FROM vuln_intel_pocs p
			     WHERE p.intel_id = v.id AND p.audit_state = 'pass'
			       AND p.origin IN ` + authoritativeCarrierOrigins + `
			       AND EXISTS (SELECT 1 FROM vuln_intel_poc_snapshots s
			                    WHERE s.poc_id = p.id))`
	case "T4":
		bonus = 25
		guard = `v.maturity IN ('T0','T1','T2','T3')
			  AND EXISTS (
			    SELECT 1 FROM vuln_intel_pocs p
			     WHERE p.intel_id = v.id AND p.verified)`
	default:
		return false, errors.New("证据化晋级只允许 t3/t4（t1/t2 走 SetEvidenceMaturity）")
	}
	var exists bool
	if err := r.r.pool.QueryRow(ctx,
		`SELECT true FROM vuln_intel WHERE id = $1`, intelID).Scan(&exists); err != nil {
		if isNoRows(err) {
			return false, ErrNotFound
		}
		return false, err
	}
	// evidencePocID 只进 SQL 注释（int64 白名单格式化，无注入面），留痕审计用。
	sql := `UPDATE vuln_intel v /* evidence_poc=` + strconv.FormatInt(evidencePocID, 10) + ` */
			   SET maturity = $2,
			       urgency = ` + fmt.Sprintf(intelUrgencySetExpr, bonus) + `,
			       updated_at = now()
			 WHERE v.id = $1 AND ` + guard
	tag, err := r.r.pool.Exec(ctx, sql, intelID, t)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// signalSyncBatch 是信号同步一批的行数。整表一条 UPDATE 会被 statement_timeout
// （30s）砍掉——EPSS 首次到位时要更新 43 万行，一次做完必超时，而且每轮都重试、
// 每轮都失败。按批做，每批「先选出一小撮行、再只更新这些行」。
const signalSyncBatch = 5000

// kernelSignalPhases 是信号同步的三个段，按序执行。顺序有讲究：KEV 与标题回填
// 行数少、直接影响展示，排前面；EPSS 可能带着几十万行的首次到位积压，排最后，
// 预算不够就留给下一次调用。每段的 updateSQL 必须原样带上 selectSQL 的同一组
// 条件——候选是选出来瞬间的快照，更新时要再判一次。
//
// urgency 一栏各段代入的是「本语句写入之后」的值（见 urgencyExpr）：KEV 段把
// kev 置真、EPSS 段写入新的百分位，SET 列表里的 v.kev / v.epss_percentile 却
// 还是旧值，直接读列会让刚到位的信号进不了紧迫度。
var kernelSignalPhases = []struct{ name, update, selectIDs string }{
	{
		name: "kev",
		update: `
		UPDATE vuln_intel v
		   SET kev = true,
		       kev_date_added = COALESCE(v.kev_date_added, c.kev_date_added),
		       urgency = ` + urgencyExpr(`1`, urgencyEpssPercentileColumn, urgencyMaturityByColumn) + `,
		       updated_at = now()
		  FROM vuln_cves c
		 WHERE v.id = ANY($1::bigint[]) AND v.cve = c.cve_id AND c.kev AND NOT v.kev`,
		selectIDs: `
		SELECT v.id FROM vuln_intel v JOIN vuln_cves c ON v.cve = c.cve_id
		 WHERE c.kev AND NOT v.kev ORDER BY v.id LIMIT $1`,
	},
	{
		// KEV 实体的裸标题回填：实体建立时内核行只有「KEV: 日期」占位（或为空），标题
		// 按契约退回 CVE 编号；内核目录随后会补上真实短描述，而已在野标记的增量同步
		// 不再触发归并——标题会永远停在裸编号。只动「标题=编号或 KEV 日期占位」的行，
		// 人工改过 / 归并器后来写过的真实标题不受影响。
		name: "title",
		update: `
		UPDATE vuln_intel v
		   SET title = c.title,
		       updated_at = now()
		  FROM vuln_cves c
		 WHERE v.id = ANY($1::bigint[]) AND v.cve = c.cve_id
		   AND c.title <> '' AND c.title <> c.cve_id
		   AND c.title !~* '^kev: \d{4}-\d{2}-\d{2}$'`,
		selectIDs: `
		SELECT v.id FROM vuln_intel v JOIN vuln_cves c ON v.cve = c.cve_id
		 WHERE (v.title = v.cve OR v.title ~* '^kev: \d{4}-\d{2}-\d{2}$')
		   AND c.title <> '' AND c.title <> c.cve_id
		   AND c.title !~* '^kev: \d{4}-\d{2}-\d{2}$'
		 ORDER BY v.id LIMIT $1`,
	},
	{
		name: "epss",
		// 精度口径：vuln_intel.epss / epss_percentile 是 real（单精度），内核表是
		// double precision。比较与赋值都必须先把内核值 ::real——拿双精度原值去比落库后
		// 的单精度值，约一半的行永远"还差一点"，每轮都被重复更新、永远追不平。
		// urgency 里的 EPSS 项代入与 epss_percentile 列相同的新值表达式。
		update: `
		UPDATE vuln_intel v
		   SET epss = GREATEST(coalesce(v.epss, 0), c.epss::real),
		       epss_percentile = GREATEST(coalesce(v.epss_percentile, 0), c.epss_percentile::real),
		       urgency = ` + urgencyExpr(urgencyKevColumn, signalEpssPercentileNew, urgencyMaturityByColumn) + `,
		       updated_at = now()
		  FROM vuln_cves c
		 WHERE v.id = ANY($1::bigint[]) AND v.cve = c.cve_id AND c.epss IS NOT NULL
		   AND (v.epss IS NULL OR c.epss::real > v.epss OR c.epss_percentile::real > coalesce(v.epss_percentile, 0))`,
		selectIDs: `
		SELECT v.id FROM vuln_intel v JOIN vuln_cves c ON v.cve = c.cve_id
		 WHERE c.epss IS NOT NULL
		   AND (v.epss IS NULL OR c.epss::real > v.epss OR c.epss_percentile::real > coalesce(v.epss_percentile, 0))
		 ORDER BY v.id LIMIT $1`,
	},
}

// signalEpssPercentileNew 是 EPSS 段写入后的 epss_percentile（与 SET 里是同一个
// 表达式）。
const signalEpssPercentileNew = `GREATEST(coalesce(v.epss_percentile, 0), c.epss_percentile::real)`

// SyncKernelSignals 见接口注释。每批幂等，中断不留半成品；more=true 表示预算
// 用完时仍有积压（或后面的段还没轮到），调用方应当续排。
func (r *intelMergeRepo) SyncKernelSignals(ctx context.Context, budget time.Duration) (int64, bool, error) {
	if r == nil || r.r == nil {
		return 0, false, errUninitialized()
	}
	deadline := time.Now().Add(budget)
	var total int64
	for _, phase := range kernelSignalPhases {
		n, more, err := r.syncSignalBatches(ctx, deadline, phase.update, phase.selectIDs)
		total += n
		if err != nil {
			return total, more, err
		}
		if more {
			// 这一段没追平：后面的段还没做，也算积压。
			return total, true, nil
		}
	}
	return total, false, nil
}

// syncSignalBatches 分批执行一段信号同步：selectSQL 选出至多一批候选 id，
// updateSQL 只更新这些 id。预算用完就停，more=true 表示可能还有积压。
func (r *intelMergeRepo) syncSignalBatches(ctx context.Context, deadline time.Time, updateSQL, selectSQL string) (total int64, more bool, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return total, true, err
		}
		if !time.Now().Before(deadline) {
			return total, true, nil
		}
		rows, err := r.r.pool.Query(ctx, selectSQL, signalSyncBatch)
		if err != nil {
			return total, true, err
		}
		ids := make([]int64, 0, signalSyncBatch)
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return total, true, err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return total, true, err
		}
		rows.Close()
		if len(ids) == 0 {
			return total, false, nil
		}
		tag, err := r.r.pool.Exec(ctx, updateSQL, ids)
		if err != nil {
			return total, true, err
		}
		total += tag.RowsAffected()
		// 不足一批说明选的时候已经见底；下一轮调用会再确认一次。
		if len(ids) < signalSyncBatch {
			return total, false, nil
		}
	}
}

func nonEmptyStrings(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// normalizeSeverityToken 把来源严重度（含中文分级与内核大写）归一到
// critical/high/medium/low，认不出落 unknown（AGENTS §4.6 口径）。
func normalizeSeverityToken(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return "critical"
	case "high", "高危":
		return "high"
	case "medium", "中危":
		return "medium"
	case "low", "低危":
		return "low"
	default:
		return "unknown"
	}
}
