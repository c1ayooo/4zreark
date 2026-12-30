package repo

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// 情报 PoC → 模板转换处置台账（intel-module 契约 §C.14）：vuln_intel_template_converts。
//
// 情报载体（T2+）的分级处置：高危好利用（severity/verify_form/kind 达标）转
// neutron 模板（T3+/T4 自动入 pocs 库 origin='intel'，T2 待审），其余原文归档
// 模板仓 archive/<CVE|VP>/（不进扫描链）。行以 UNIQUE(poc_id, origin_hash) 幂等
// ——载体内容变化（指纹变）产生新一轮处置。

// 转换处置状态（契约 §C.14 状态机）。
const (
	ConvertStatusCandidate     = "candidate"      // 已入候选，未处置
	ConvertStatusConverted     = "converted"      // 模板已生成（T3+ 落库前的中间态）
	ConvertStatusPendingReview = "pending_review" // T2 转模板产物待人工确认
	ConvertStatusImported      = "imported"       // 已入 pocs 库（扫描链可用）
	ConvertStatusArchived      = "archived"       // 已归档（archive/ 分支，不进扫描链）
	ConvertStatusPublished     = "published"      // 已发布到模板仓
	ConvertStatusSkipped       = "skipped"
	ConvertStatusFailed        = "failed"
)

// 处置分流。
const (
	ConvertDispositionConvert = "convert" // 转模板（进扫描链）
	ConvertDispositionArchive = "archive" // 原文归档（不进扫描链）
)

// IntelConvertUpsert 候选行的入库载荷。
type IntelConvertUpsert struct {
	IntelID           int64
	PocID             int64
	VPID              string
	CVE               string
	SourceKind        string
	Severity          string
	MaturityAtConvert string
	Disposition       string
	OriginHash        string
	ArchivePath       string
}

// IntelConvertRow 是台账一行（全列）。
type IntelConvertRow struct {
	ID                int64     `json:"id"`
	IntelID           int64     `json:"intel_id"`
	PocID             int64     `json:"poc_id"`
	VPID              string    `json:"vpid"`
	CVE               string    `json:"cve"`
	SourceKind        string    `json:"source_kind"`
	Severity          string    `json:"severity"`
	MaturityAtConvert string    `json:"maturity_at_convert"`
	Disposition       string    `json:"disposition"`
	Status            string    `json:"status"`
	TemplateID        string    `json:"template_id"`
	OriginHash        string    `json:"origin_hash"`
	ArchivePath       string    `json:"archive_path"`
	SkipReason        string    `json:"skip_reason"`
	DraftContent      string    `json:"draft_content"` // AI 草稿（T2 待审行），确认入库直接用，不重烧 token
	Error             string    `json:"error"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// IntelConvertQuery 分页查询条件。
type IntelConvertQuery struct {
	Status   string
	Severity string
	Keyword  string // VP / CVE / 模板 id / 载体标题模糊
	Limit    int
	Offset   int
}

// IntelConvertRepo 转换处置台账仓储。
type IntelConvertRepo interface {
	// UpsertCandidate 幂等：UNIQUE(poc_id, origin_hash) 冲突只刷新实体维度字段
	// 与处置分流，不动 status/template_id（已处置的结论不被覆盖）。
	UpsertCandidate(ctx context.Context, in IntelConvertUpsert) (created bool, err error)
	// List 分页台账；条件为空不过滤，updated_at 倒序。
	List(ctx context.Context, q IntelConvertQuery) ([]*IntelConvertRow, int64, error)
	// CountsByStatus 按状态计数（工坊统计卡）。
	CountsByStatus(ctx context.Context) (map[string]int64, error)
	// Get 获取单行。
	Get(ctx context.Context, id int64) (*IntelConvertRow, error)
	// SetStatus 批量改状态；template_id 非空时回填；error 非空时记录。返回影响行数。
	SetStatus(ctx context.Context, ids []int64, status, templateID, errMsg string) (int64, error)
	// SetArchivePath 回填归档分支的模板仓相对路径。
	SetArchivePath(ctx context.Context, id int64, path string) error
	// ExistsByTemplateID 判断台账里是否已有该载体产出的已入库模板（防重）。
	ExistsByTemplateID(ctx context.Context, templateID string) (bool, error)
	// ListConvertCandidates 拉取 T2+ 载体并关联实体字段（处置分流的输入）。
	ListConvertCandidates(ctx context.Context) ([]*ConvertCandidateRow, error)
	// LatestByPoc 取该载体台账最新一行（归档发布入队要 convert id 作幂等键）。
	LatestByPoc(ctx context.Context, pocID int64) (*IntelConvertRow, error)
	// MarkPendingReview / MarkImported / MarkArchived 按载体更新台账状态
	//（键最新一行：一轮扫描里刚 upsert 的就是它）。
	MarkPendingReview(ctx context.Context, pocID int64) error
	MarkImported(ctx context.Context, pocID int64, templateID string) error
	MarkArchived(ctx context.Context, pocID int64) error
	// SetDraft 存 AI 草稿并置待审（AI 路径：确认入库直接采用，不重烧 token）。
	SetDraft(ctx context.Context, pocID int64, draft string) error
}

// ConvertCandidateRow 处置分流输入（T2+ 载体 × 实体字段）。
type ConvertCandidateRow struct {
	PocID      int64
	IntelID    int64
	Kind       string
	VPID       string
	CVE        string
	Severity   string
	Maturity   string
	VerifyForm string
}

type intelConvertRepo struct{ r *Repo }

func (r *Repo) IntelConverts() IntelConvertRepo { return &intelConvertRepo{r: r} }

// intelConvertColumns 与 scanIntelConvertRow 的扫描顺序必须一致。
const intelConvertColumns = `SELECT id, intel_id, poc_id, vpid, cve, source_kind,
	severity, maturity_at_convert, disposition, status, template_id, origin_hash,
	archive_path, skip_reason, draft_content, error, created_at, updated_at`

func scanIntelConvertRow(row interface{ Scan(...any) error }) (*IntelConvertRow, error) {
	var v IntelConvertRow
	err := row.Scan(&v.ID, &v.IntelID, &v.PocID, &v.VPID, &v.CVE, &v.SourceKind,
		&v.Severity, &v.MaturityAtConvert, &v.Disposition, &v.Status, &v.TemplateID,
		&v.OriginHash, &v.ArchivePath, &v.SkipReason, &v.DraftContent, &v.Error, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (r *intelConvertRepo) UpsertCandidate(ctx context.Context, in IntelConvertUpsert) (bool, error) {
	if r.r == nil {
		return false, errUninitialized()
	}
	tag, err := r.r.pool.Exec(ctx, `
INSERT INTO vuln_intel_template_converts
	(intel_id, poc_id, vpid, cve, source_kind, severity, maturity_at_convert,
	 disposition, origin_hash, archive_path, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (poc_id, origin_hash) DO UPDATE SET
	intel_id = EXCLUDED.intel_id,
	vpid = EXCLUDED.vpid,
	cve = EXCLUDED.cve,
	source_kind = EXCLUDED.source_kind,
	severity = EXCLUDED.severity,
	maturity_at_convert = EXCLUDED.maturity_at_convert,
	disposition = EXCLUDED.disposition,
	archive_path = EXCLUDED.archive_path,
	updated_at = now()
WHERE vuln_intel_template_converts.status = 'candidate'`,
		in.IntelID, in.PocID, in.VPID, in.CVE, in.SourceKind, in.Severity,
		in.MaturityAtConvert, in.Disposition, in.OriginHash, in.ArchivePath,
		ConvertStatusCandidate)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *intelConvertRepo) List(ctx context.Context, q IntelConvertQuery) ([]*IntelConvertRow, int64, error) {
	if r.r == nil {
		return nil, 0, errUninitialized()
	}
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	where := ` WHERE 1=1`
	args := []any{}
	if q.Status != "" {
		args = append(args, q.Status)
		where += ` AND status = $` + strconv.Itoa(len(args))
	}
	if q.Severity != "" {
		args = append(args, q.Severity)
		where += ` AND severity = $` + strconv.Itoa(len(args))
	}
	if q.Keyword != "" {
		args = append(args, "%"+q.Keyword+"%")
		where += ` AND (vpid ILIKE $` + strconv.Itoa(len(args)) + ` OR cve ILIKE $` + strconv.Itoa(len(args)) +
			` OR template_id ILIKE $` + strconv.Itoa(len(args)) + `)`
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vuln_intel_template_converts`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := r.r.pool.Query(ctx,
		intelConvertColumns+` FROM vuln_intel_template_converts`+where+
			` ORDER BY updated_at DESC, id DESC LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)),
		args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*IntelConvertRow{}
	for rows.Next() {
		v, err := scanIntelConvertRow(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

func (r *intelConvertRepo) CountsByStatus(ctx context.Context) (map[string]int64, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx,
		`SELECT status, count(*) FROM vuln_intel_template_converts GROUP BY status`)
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

func (r *intelConvertRepo) Get(ctx context.Context, id int64) (*IntelConvertRow, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	row := r.r.pool.QueryRow(ctx, intelConvertColumns+` FROM vuln_intel_template_converts WHERE id = $1`, id)
	v, err := scanIntelConvertRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return v, nil
}

func (r *intelConvertRepo) SetStatus(ctx context.Context, ids []int64, status, templateID, errMsg string) (int64, error) {
	if r.r == nil {
		return 0, errUninitialized()
	}
	tag, err := r.r.pool.Exec(ctx, `
UPDATE vuln_intel_template_converts SET status = $2,
	template_id = CASE WHEN $3 <> '' THEN $3 ELSE template_id END,
	error = CASE WHEN $4 <> '' THEN $4 ELSE error END,
	updated_at = now()
 WHERE id = ANY($1::bigint[])`, ids, status, templateID, errMsg)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *intelConvertRepo) SetArchivePath(ctx context.Context, id int64, path string) error {
	if r.r == nil {
		return errUninitialized()
	}
	_, err := r.r.pool.Exec(ctx,
		`UPDATE vuln_intel_template_converts SET archive_path = $2, updated_at = now() WHERE id = $1`,
		id, path)
	return err
}

func (r *intelConvertRepo) LatestByPoc(ctx context.Context, pocID int64) (*IntelConvertRow, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	row := r.r.pool.QueryRow(ctx, intelConvertColumns+`
 FROM vuln_intel_template_converts WHERE poc_id = $1
 ORDER BY updated_at DESC, id DESC LIMIT 1`, pocID)
	v, err := scanIntelConvertRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return v, nil
}

func (r *intelConvertRepo) ExistsByTemplateID(ctx context.Context, templateID string) (bool, error) {
	if r.r == nil {
		return false, errUninitialized()
	}
	var exists bool
	err := r.r.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM vuln_intel_template_converts WHERE template_id = $1)`,
		templateID).Scan(&exists)
	return exists, err
}

// ListConvertCandidates 拉取 T2+ 载体 × 实体字段（处置分流输入）。
func (r *intelConvertRepo) ListConvertCandidates(ctx context.Context) ([]*ConvertCandidateRow, error) {
	if r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT p.id, p.intel_id, coalesce(p.kind, ''),
       coalesce(v.vp_id, ''), coalesce(v.cve, ''),
       coalesce(v.severity, ''), coalesce(v.maturity, ''),
       coalesce(v.verify_form, 'unknown')
  FROM vuln_intel_pocs p
  JOIN vuln_intel v ON v.id = p.intel_id
 WHERE upper(v.maturity) IN ('T2', 'T3', 'T4')
 ORDER BY p.updated_at DESC, p.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ConvertCandidateRow{}
	for rows.Next() {
		var c ConvertCandidateRow
		if err := rows.Scan(&c.PocID, &c.IntelID, &c.Kind, &c.VPID, &c.CVE,
			&c.Severity, &c.Maturity, &c.VerifyForm); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// markByPoc 更新该载体台账最新一行（一轮扫描里刚 upsert 的就是它）。
func (r *intelConvertRepo) markByPoc(ctx context.Context, pocID int64, setSQL string, args ...any) error {
	if r.r == nil {
		return errUninitialized()
	}
	tag, err := r.r.pool.Exec(ctx, `
UPDATE vuln_intel_template_converts
   SET `+setSQL+`, updated_at = now()
 WHERE id = (SELECT id FROM vuln_intel_template_converts
              WHERE poc_id = $1 ORDER BY updated_at DESC, id DESC LIMIT 1)`,
		append([]any{pocID}, args...)...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *intelConvertRepo) MarkPendingReview(ctx context.Context, pocID int64) error {
	return r.markByPoc(ctx, pocID, `status = 'pending_review'`)
}

func (r *intelConvertRepo) MarkImported(ctx context.Context, pocID int64, templateID string) error {
	return r.markByPoc(ctx, pocID, `status = 'imported', template_id = $2`, templateID)
}

func (r *intelConvertRepo) MarkArchived(ctx context.Context, pocID int64) error {
	return r.markByPoc(ctx, pocID, `status = 'archived'`)
}

// SetDraft 存 AI 草稿并置待审（AI 路径：确认入库直接采用，不重烧 token）。
func (r *intelConvertRepo) SetDraft(ctx context.Context, pocID int64, draft string) error {
	return r.markByPoc(ctx, pocID, `draft_content = $2, status = 'pending_review'`, draft)
}
