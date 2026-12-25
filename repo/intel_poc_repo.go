package repo

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 载体索引（intel-module 契约 §B.2）：情报实体下的 PoC / 模板 / 脚本 /
// HTTP 报文索引（vuln_intel_pocs），归档快照（vuln_intel_poc_snapshots）。
//
// 两条硬口径：
//   - UpsertPoc 按 (intel_id, origin, external_key) 幂等；冲突只更新可变列，
//     audit_state / verified / best 分别归审计、验证流水线与人工精选所有，
//     归并/检索路径不得回退它们。
//   - MarkVerified 是 verified=true 的唯一写入口（契约 §0.2-5：T4 只能由
//     验证流水线写入）。
type IntelPocUpsert struct {
	IntelID      int64
	Kind         string // nuclei_yaml/script/http_pair/advisory（白名单 service 层校验）
	Purpose      string // attack/verify
	Origin       string // github/sentinel/poclib/manual/template_repo
	ExternalKey  string // github=`owner/repo<path>`；sentinel=`artifact:<id>`；poclib=`pocs:<id>`
	Title        string
	RepoFullName string
	RepoPath     string
	URL          string
	Stars        int
	Verdict      string
	TriageScore  int
	QuarSHA256   string
	Lang         string
}

// IntelPocFilter 是载体列表的查询条件。空值表示不筛。
type IntelPocFilter struct {
	Kind       string
	Purpose    string
	AuditState string
	Page       int
	PageSize   int
}

// IntelPocRow 是 vuln_intel_pocs 一行（全列）。
type IntelPocRow struct {
	ID           int64
	IntelID      int64
	Kind         string
	Purpose      string
	Origin       string
	ExternalKey  string
	Title        string
	RepoFullName string
	RepoPath     string
	URL          string
	Stars        int
	Verdict      string
	TriageScore  int
	QuarSHA256   string
	AuditState   string
	Verified     bool
	VerifiedAt   time.Time // 零值=未验真
	Lang         string
	Best         bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// IntelPocSnapshot 是一次归档快照的写入载荷（契约 §B.2）。
type IntelPocSnapshot struct {
	PocID       int64
	Repo        string
	CommitSHA   string
	Version     string // V1/V2…（按 poc 内序号）
	SizeBytes   int64
	SHA256      string
	StoragePath string // data/intel/archives/ 下的相对路径
	FileCount   int
}

// IntelPocSnapshotRow 是 vuln_intel_poc_snapshots 一行（全列）。
type IntelPocSnapshotRow struct {
	ID          int64
	PocID       int64
	Repo        string
	CommitSHA   string
	Version     string
	SizeBytes   int64
	SHA256      string
	StoragePath string
	FileCount   int
	CreatedAt   time.Time
}

// IntelPocRepo 是载体索引与归档快照的仓储入口（契约 §B.2）。
type IntelPocRepo interface {
	// UpsertPoc 幂等：UNIQUE(intel_id, origin, external_key) 冲突时更新
	// stars/verdict/url 等可变列。created=false 表示命中既有行。
	UpsertPoc(ctx context.Context, in IntelPocUpsert) (id int64, created bool, err error)
	ListPocs(ctx context.Context, intelID int64, f IntelPocFilter) ([]*IntelPocRow, int64, error)
	// CountByIntelIDs 批量取载体计数（列表行归档芯片；见 IntelPocCounts）。
	CountByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64]IntelPocCounts, error)
	GetPoc(ctx context.Context, id int64) (*IntelPocRow, error)
	// SetAuditState 回写防投毒审计结论：pending/pass/suspicious/dangerous。
	SetAuditState(ctx context.Context, id int64, state string) error
	// SetBest 设置/取消主入口精选（P05 最优）。
	SetBest(ctx context.Context, id int64, best bool) error
	// MarkVerified T4 专用：只有验证流水线（internal/vulnverify /
	// sentinelsandbox 的回写路径）允许调用（契约 §0.2-5）。
	MarkVerified(ctx context.Context, id int64, at time.Time) error
	DeletePoc(ctx context.Context, id int64) error
	// AddSnapshot 追加一份归档快照，返回快照 id。
	AddSnapshot(ctx context.Context, in IntelPocSnapshot) (int64, error)
	// ListSnapshots 版本历史，新的在前。
	ListSnapshots(ctx context.Context, pocID int64) ([]*IntelPocSnapshotRow, error)
	// CountArchivedByIntel 晋级数据源：按 audit_state='pass' + 有快照统计
	// 各情报的已归档载体数（归并器算 T2 用，契约 §C.4）。
	CountArchivedByIntel(ctx context.Context, intelIDs []int64) (map[int64]int, error)
	// SetEvidenceMaturity 按机器证据把成熟度晋级到 t1/t2（载体管道专用；
	// 越界登记见契约 §F 变更记录）。返回 false 表示守卫未放行。
	SetEvidenceMaturity(ctx context.Context, intelID int64, target string, evidencePocID int64) (bool, error)
}

type intelPocRepo struct{ r *Repo }

func (r *Repo) IntelPocs() IntelPocRepo { return &intelPocRepo{r: r} }

// intelPocColumns 与 scanIntelPocRow 的扫描顺序必须一致。
const intelPocColumns = `SELECT id, intel_id, kind, purpose, origin, external_key,
	title, repo_full_name, repo_path, url, stars, verdict, triage_score,
	quar_sha256, audit_state, verified, verified_at, lang, best,
	created_at, updated_at`

func (r *intelPocRepo) UpsertPoc(ctx context.Context, in IntelPocUpsert) (int64, bool, error) {
	if in.IntelID <= 0 {
		return 0, false, errors.New("载体 intel_id 为空")
	}
	if in.Origin == "" {
		return 0, false, errors.New("载体 origin 为空")
	}
	// (xmax = 0) 是 Postgres 判断「本行由当前语句 INSERT」的惯用法，与
	// UpsertIntel 同口径：created 供归并统计 New / Updated 使用。
	var id int64
	var created bool
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO vuln_intel_pocs (intel_id, kind, purpose, origin, external_key,
			title, repo_full_name, repo_path, url, stars, verdict, triage_score,
			quar_sha256, lang)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (intel_id, origin, external_key) DO UPDATE SET
			kind           = EXCLUDED.kind,
			purpose        = EXCLUDED.purpose,
			title          = EXCLUDED.title,
			repo_full_name = EXCLUDED.repo_full_name,
			repo_path      = EXCLUDED.repo_path,
			url            = EXCLUDED.url,
			stars          = EXCLUDED.stars,
			verdict        = EXCLUDED.verdict,
			triage_score   = EXCLUDED.triage_score,
			quar_sha256    = EXCLUDED.quar_sha256,
			lang           = EXCLUDED.lang,
			updated_at     = now()
		RETURNING id, (xmax = 0)`,
		in.IntelID, in.Kind, in.Purpose, in.Origin, in.ExternalKey,
		in.Title, in.RepoFullName, in.RepoPath, in.URL, in.Stars, in.Verdict,
		in.TriageScore, in.QuarSHA256, in.Lang,
	).Scan(&id, &created)
	if err != nil {
		return 0, false, err
	}
	return id, created, nil
}

func intelPocFilter(f IntelPocFilter) (string, []any) {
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
	add("kind", f.Kind)
	add("purpose", f.Purpose)
	add("audit_state", f.AuditState)
	return cond.String(), args
}

// pgPlaceholderRe 匹配 SQL 片段里的 $N 占位符（$1、$12…），用于整体重新编号。
var pgPlaceholderRe = regexp.MustCompile(`\$(\d+)`)

// shiftPlaceholders 把 SQL 片段里的 $N 全部加上 by（在参数表前面插入参数时用）。
func shiftPlaceholders(sql string, by int) string {
	return pgPlaceholderRe.ReplaceAllStringFunc(sql, func(m string) string {
		n, err := strconv.Atoi(strings.TrimPrefix(m, "$"))
		if err != nil {
			return m
		}
		return "$" + strconv.Itoa(n+by)
	})
}

// IntelPocCounts 是一个实体的载体计数（列表行「本地归档 N 份」芯片用）。
type IntelPocCounts struct {
	NucleiYAML int
	Script     int
	HTTPPair   int
	Advisory   int
	Archived   int // 至少有一份快照的载体数
}

// CountByIntelIDs 批量取一批实体的载体计数（按 kind 分组 ＋ 已归档数）。两次
// 聚合查询；空名单直接返回空表。
func (r *intelPocRepo) CountByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64]IntelPocCounts, error) {
	out := make(map[int64]IntelPocCounts, len(intelIDs))
	if len(intelIDs) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT intel_id, kind, count(*) FROM vuln_intel_pocs
		 WHERE intel_id = ANY($1) GROUP BY intel_id, kind`, intelIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var kind string
		var n int
		if err := rows.Scan(&id, &kind, &n); err != nil {
			return nil, err
		}
		c := out[id]
		switch kind {
		case "nuclei_yaml":
			c.NucleiYAML = n
		case "script":
			c.Script = n
		case "http_pair":
			c.HTTPPair = n
		case "advisory":
			c.Advisory = n
		}
		out[id] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows2, err := r.r.pool.Query(ctx, `
		SELECT ip.intel_id, count(*) FROM vuln_intel_pocs ip
		 WHERE ip.intel_id = ANY($1)
		   AND EXISTS (SELECT 1 FROM vuln_intel_poc_snapshots s WHERE s.poc_id = ip.id)
		 GROUP BY ip.intel_id`, intelIDs)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var id int64
		var n int
		if err := rows2.Scan(&id, &n); err != nil {
			return nil, err
		}
		c := out[id]
		c.Archived = n
		out[id] = c
	}
	return out, rows2.Err()
}

func (r *intelPocRepo) ListPocs(ctx context.Context, intelID int64, f IntelPocFilter) ([]*IntelPocRow, int64, error) {
	cond, args := intelPocFilter(f)
	// intel_id 恒在条件里，所以 cond 可能为空也可能以 AND 开头。
	if cond == "" {
		cond = ` WHERE intel_id = $1`
		args = append(args, intelID)
	} else {
		// 筛选条件的占位符是按「还没有 intel_id」编的号；把 intel_id 插到参数表最前
		// 之后，原占位符要整体后移一位，否则 kind = $1 会拿实体 id 去比文本列。
		cond = ` WHERE intel_id = $1 AND ` + shiftPlaceholders(strings.TrimPrefix(cond, " WHERE "), 1)
		args = append([]any{intelID}, args...)
	}

	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM vuln_intel_pocs`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := clampPage(f.Page, f.PageSize)
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := r.r.pool.Query(ctx,
		intelPocColumns+` FROM vuln_intel_pocs`+cond+
			` ORDER BY best DESC, stars DESC, id DESC LIMIT $`+strconv.Itoa(len(listArgs)-1)+
			` OFFSET $`+strconv.Itoa(len(listArgs)),
		listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*IntelPocRow, 0, pageSize)
	for rows.Next() {
		p, err := scanIntelPocRow(rows.Scan)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

func (r *intelPocRepo) GetPoc(ctx context.Context, id int64) (*IntelPocRow, error) {
	row := r.r.pool.QueryRow(ctx, intelPocColumns+` FROM vuln_intel_pocs WHERE id=$1`, id)
	p, err := scanIntelPocRow(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return p, nil
}

func (r *intelPocRepo) SetAuditState(ctx context.Context, id int64, state string) error {
	return r.updatePoc(ctx, id, `audit_state = $2`, state)
}

func (r *intelPocRepo) SetBest(ctx context.Context, id int64, best bool) error {
	return r.updatePoc(ctx, id, `best = $2`, best)
}

// MarkVerified T4 唯一写入口（契约 §0.2-5）。verified=true 之外同时定格
// verified_at，两者必须成对写入。
func (r *intelPocRepo) MarkVerified(ctx context.Context, id int64, at time.Time) error {
	return r.updatePoc(ctx, id, `verified = true, verified_at = $2`, timeToPG(at))
}

func (r *intelPocRepo) DeletePoc(ctx context.Context, id int64) error {
	tag, err := r.r.pool.Exec(ctx, `DELETE FROM vuln_intel_pocs WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// updatePoc 是 SetAuditState / SetBest / MarkVerified 共用的按 id 单点更新，
// 0 行受影响一律 ErrNotFound（跨实体或已删除 → 404 口径）。
func (r *intelPocRepo) updatePoc(ctx context.Context, id int64, set string, args ...any) error {
	tag, err := r.r.pool.Exec(ctx,
		`UPDATE vuln_intel_pocs SET `+set+`, updated_at = now() WHERE id = $1`,
		append([]any{id}, args...)...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *intelPocRepo) AddSnapshot(ctx context.Context, in IntelPocSnapshot) (int64, error) {
	if in.PocID <= 0 {
		return 0, errors.New("快照 poc_id 为空")
	}
	var id int64
	err := r.r.pool.QueryRow(ctx, `
		INSERT INTO vuln_intel_poc_snapshots (poc_id, repo, commit_sha, version,
			size_bytes, sha256, storage_path, file_count)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id`,
		in.PocID, in.Repo, in.CommitSHA, in.Version, in.SizeBytes, in.SHA256,
		in.StoragePath, in.FileCount).Scan(&id)
	return id, err
}

func (r *intelPocRepo) ListSnapshots(ctx context.Context, pocID int64) ([]*IntelPocSnapshotRow, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT id, poc_id, repo, commit_sha, version, size_bytes, sha256,
		       storage_path, file_count, created_at
		  FROM vuln_intel_poc_snapshots
		 WHERE poc_id = $1
		 ORDER BY created_at DESC, id DESC`, pocID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*IntelPocSnapshotRow, 0, 4)
	for rows.Next() {
		var s IntelPocSnapshotRow
		if err := rows.Scan(&s.ID, &s.PocID, &s.Repo, &s.CommitSHA, &s.Version,
			&s.SizeBytes, &s.SHA256, &s.StoragePath, &s.FileCount, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

func (r *intelPocRepo) CountArchivedByIntel(ctx context.Context, intelIDs []int64) (map[int64]int, error) {
	out := make(map[int64]int, len(intelIDs))
	if len(intelIDs) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT p.intel_id, count(DISTINCT p.id)
		  FROM vuln_intel_pocs p
		 WHERE p.intel_id = ANY($1) AND p.audit_state = 'pass'
		   AND EXISTS (SELECT 1 FROM vuln_intel_poc_snapshots s WHERE s.poc_id = p.id)
		 GROUP BY p.intel_id`, intelIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var intelID int64
		var n int
		if err := rows.Scan(&intelID, &n); err != nil {
			return nil, err
		}
		out[intelID] = n
	}
	return out, rows.Err()
}

// SetEvidenceMaturity 按机器证据把实体成熟度晋级到 t1/t2，是载体管道
// （service/intel_poc_service.go）写 vuln_intel.maturity 的唯一入口。
//
// 为什么在 repo 层加方法（越界登记，2026-12-24 交接裁决）：契约 §C.4 要求
// 「≥1 份载体 pass 且有快照 → T2」由载体管道落地，而 SetEntityCore 只允许
// 归并器写 T0/T1（intel_repo.go 的既有闸门必须保留），载体管道需要自己的
// 证据化写入口。护栏：
//   - target 只接受 t1/t2（大小写不敏感）；t0/t3/t4 一律报错——T3/T4 仍归
//     验证链路（契约 §B.2 MarkVerified）；
//   - 只升不降：把成熟度秩写进 WHERE（t2 只能覆盖 T0/T1，t1 只能覆盖 T0），
//     并发下不会把 T3/T4 拉回 T2；
//   - target=t2 由数据库自验证据：本情报必须已存在 audit_state='pass' 且
//     有快照的载体（AGENTS §4.6 的 T2 判据，不靠 service 层记得检查）；
//   - 同一条 UPDATE 里按 AGENTS §4.6 公式重算 urgency（成熟度加分随档位
//     变化），避免晋级后紧迫度失真；
//   - 返回 false 表示守卫未放行（已是更高档或证据不足），不是错误。
//
// urgencyExpr 拼紧迫度公式（AGENTS §4.6：30×KEV + 25×EPSS百分位 + 20×(CVSS/10)
// + 成熟度加分 + 10×命中我方资产，封顶 100）。列均可空，全部 coalesce。
//
// kev / epssPercentile / maturityBonus 三个入参都是 SQL 表达式，而且必须是
// 「这条语句更新之后的值」：UPDATE 的 SET 列表里引用 v.列，拿到的是本语句更新前
// 的旧值。同一条语句里刚置真的 KEV、刚写入的 EPSS 百分位、刚换的成熟度，不把新值
// 代进公式就进不了紧迫度——信号同步曾因此让几十万实体的紧迫度缺 EPSS 项。
// 只刷新 urgency 的语句（RecomputeUrgency）什么都不改，用列本身即可。
func urgencyExpr(kev, epssPercentile, maturityBonus string) string {
	return `LEAST(100::numeric, ROUND(
	  30::numeric * (` + kev + `)
	+ 25::numeric * (` + epssPercentile + `)
	+ 20::numeric * (COALESCE(v.cvss_score, 0) / 10.0)
	+ (` + maturityBonus + `)
	+ 10::numeric * CASE WHEN EXISTS (
	      SELECT 1 FROM watch_hits h
	       WHERE h.intel_id = v.id AND h.match_type IN ('word','asset')
	   ) THEN 1 ELSE 0 END
))::int`
}

// 公式各项读列的表达式（语句没有改这一列时用）。
const (
	urgencyKevColumn            = `CASE WHEN v.kev THEN 1 ELSE 0 END`
	urgencyEpssPercentileColumn = `COALESCE(v.epss_percentile, 0)`
	urgencyMaturityByColumn     = `CASE v.maturity WHEN 'T4' THEN 25 WHEN 'T3' THEN 15 WHEN 'T2' THEN 8 WHEN 'T1' THEN 3 ELSE 0 END`
)

// intelUrgencySetExpr 是成熟度晋级时同一条 UPDATE 里重算紧迫度的 SQL 片段：
// %d 处填新档位的加分（晋级后的档位这条语句才知道，不能读列）。
// SetEvidenceMaturity（T1/T2）与 IntelMergeRepo.PromoteMaturity（T3/T4）共用。
var intelUrgencySetExpr = urgencyExpr(urgencyKevColumn, urgencyEpssPercentileColumn, "%d::numeric")

// intelUrgencyByMaturityExpr 与 intelUrgencySetExpr 同公式，成熟度加分按实体
// 当前档位现算，给「不改变 KEV / EPSS / 成熟度、只刷新紧迫度」的语句用。
var intelUrgencyByMaturityExpr = urgencyExpr(urgencyKevColumn, urgencyEpssPercentileColumn, urgencyMaturityByColumn)

// authoritativeCarrierOrigins 是 T3「权威来源」的载体来源集合（AGENTS §4.6：
// 官方 verified 模板 / 厂商公告 PoC / Exploit-DB）。SQL IN 列表里的字面量。
const authoritativeCarrierOrigins = `('template_repo', 'exploit-db', 'vendor')`

func (r *intelPocRepo) SetEvidenceMaturity(ctx context.Context, intelID int64, target string, evidencePocID int64) (bool, error) {
	t := strings.ToUpper(strings.TrimSpace(target))
	if t != "T1" && t != "T2" {
		return false, errors.New("成熟度晋级只允许 t1/t2（T3/T4 由验证链路写入）")
	}
	var exists bool
	if err := r.r.pool.QueryRow(ctx,
		`SELECT true FROM vuln_intel WHERE id = $1`, intelID).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}

	urgencyExpr := intelUrgencySetExpr

	bonus, guard := 3, `v.maturity = 'T0'`
	if t == "T2" {
		bonus = 8
		// T2 判据直接交给数据库：载体 pass ＋ 有归档快照，缺一不可。
		guard = `v.maturity IN ('T0','T1')
			  AND EXISTS (
			    SELECT 1 FROM vuln_intel_pocs p
			     WHERE p.intel_id = v.id AND p.audit_state = 'pass'
			       AND EXISTS (SELECT 1 FROM vuln_intel_poc_snapshots s
			                    WHERE s.poc_id = p.id))`
	}
	// evidencePocID 只进 SQL 注释（int64 白名单格式化，无注入面），留痕审计用。
	sql := `UPDATE vuln_intel v /* evidence_poc=` + strconv.FormatInt(evidencePocID, 10) + ` */
			   SET maturity = $2,
			       urgency = ` + fmt.Sprintf(urgencyExpr, bonus) + `,
			       updated_at = now()
			 WHERE v.id = $1 AND ` + guard
	tag, err := r.r.pool.Exec(ctx, sql, intelID, t)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func scanIntelPocRow(scan func(...any) error) (*IntelPocRow, error) {
	var p IntelPocRow
	var verifiedAt *time.Time
	err := scan(&p.ID, &p.IntelID, &p.Kind, &p.Purpose, &p.Origin, &p.ExternalKey,
		&p.Title, &p.RepoFullName, &p.RepoPath, &p.URL, &p.Stars, &p.Verdict,
		&p.TriageScore, &p.QuarSHA256, &p.AuditState, &p.Verified, &verifiedAt,
		&p.Lang, &p.Best, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	p.VerifiedAt = timeFromPG(verifiedAt)
	return &p, nil
}
