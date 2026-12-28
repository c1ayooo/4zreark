package repo

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// 「命中我方」引擎（AGENTS §3.3）专用的仓储面。引擎分两级、取数口径都不走
// IntelRepo.List：
//   - 词库级按 (updated_at, id) 水线增量取「新增或内容变过的实体」——List 没有
//     updated_at 排序键，而命中必须随实体文本变化重算；
//   - 资产级只取「值得处置」的情报（KEV 或成熟度 ≥ T1）与站点上识别出的产品。
// 两级都只取匹配用得到的列：全量重算要翻完整个实体表，intelColumns 里的
// refs / cwes 等宽列取了也是白传。

// IntelMatchText 是参与匹配的情报文本投影。
type IntelMatchText struct {
	ID          int64
	UpdatedAt   time.Time
	VPID        string
	UniqueKey   string
	Title       string
	SummaryZh   string
	Description string
	Affected    []string
	Tags        []string
	CVE         string
	Severity    string
	Maturity    string
	Kev         bool
	SourceURL   string
}

// IntelMatchSiteBrief 是站点及其所属项目名（命中记录反查用）。
type IntelMatchSiteBrief struct {
	Host        string
	ProjectName string
}

// intelMatchSitesPerProduct / intelMatchSiteProductCap 是资产级关联的规模护栏：
// 单个产品最多带多少个站点参与写命中、「产品 × 站点」总行数上限。被截断时
// 计数照常累加，结果里能看出截断。
const (
	intelMatchSitesPerProduct = 2000
	intelMatchSiteProductCap  = 20000
)

// IntelMatchSiteProduct 是站点上识别出的一个产品（指纹规则）及其命中的站点
// （Sites 复用 assets_repo 的 IntelMatchSite，RuleID 即本产品的规则 id）。
type IntelMatchSiteProduct struct {
	RuleID    string
	Name      string
	Category  string
	Sites     []IntelMatchSite
	SiteTotal int // 该产品命中的站点总数（Sites 被上限截断时 SiteTotal 仍是全量）
}

// IntelAssetHitKey 是一条资产级命中的身份（intel × site）。
type IntelAssetHitKey struct {
	IntelID int64
	SiteID  int64
}

// IntelMatchRepo 是命中引擎的仓储入口。
type IntelMatchRepo interface {
	// ListMatchTextSince 词库级增量扫描：水线 (since, sinceID) 之后、按同序的实体。
	ListMatchTextSince(ctx context.Context, since time.Time, sinceID int64, limit int) ([]IntelMatchText, error)
	// ListMatchTextAfter 词库级全量扫描：id > afterID 的实体，按 id 升序。
	ListMatchTextAfter(ctx context.Context, afterID int64, limit int) ([]IntelMatchText, error)
	// ListNotableMatchText 资产级关联的情报候选：统一实体里 KEV 或成熟度 ≥ T1 的。
	ListNotableMatchText(ctx context.Context) ([]IntelMatchText, error)
	// SiteFingerprintProducts 全部项目里带指纹命中的站点，按产品（指纹规则）归组。
	// limit 是「产品 × 站点」总行数上限。
	SiteFingerprintProducts(ctx context.Context, limit int) ([]IntelMatchSiteProduct, error)

	// UserWordHitIntelIDs 某用户当前有词库级命中的情报 id（全量重算前取旧集合，
	// 用来只对「新命中」的情报触发订阅投递）。
	UserWordHitIntelIDs(ctx context.Context, userID string) ([]int64, error)
	// ReplaceUserWordHits 全量重算的原子换入：清掉该用户全部词库级命中，写入新集合。
	ReplaceUserWordHits(ctx context.Context, userID string, hits []WatchHitInsert) error
	// ReplaceUserWordHitsForIntel 增量重算：换掉某用户在某条情报上的词库级命中；
	// 返回新写入的行数（>0 表示这条情报有新命中）。
	ReplaceUserWordHitsForIntel(ctx context.Context, userID string, intelID int64, hits []WatchHitInsert) (int, error)
	// ReplaceSystemAssetHits 资产级全量重算的原子换入：系统级资产命中里本轮没算
	// 出来的删掉、缺的补插（重复吸收）；返回本轮新建的与删掉的 (intel, site) 对——
	// 调用方据此重算这些实体的紧迫度（「命中我方」加分的加与撤）。
	ReplaceSystemAssetHits(ctx context.Context, hits []WatchHitInsert) (created, stale []IntelAssetHitKey, err error)
	// RecomputeUrgency 按统一公式分批重算这批实体的紧迫度（公式里的「命中我方」
	// 加分项按 watch_hits 现算）。只写 urgency，不动 updated_at——否则会被词库级的
	// updated_at 水线当成「内容变了」再扫一遍。
	RecomputeUrgency(ctx context.Context, ids []int64) error
	// RepairUrgency 自愈扫描：按时间片分批把 urgency 偏离统一公式的统一实体修回
	// 公式值（AGENTS §4.6 写入纪律的兜底）。归并批尾的批量重算没有兜底——批中断
	// （停实例、重算超时）这批实体就停在旧输入的值，而 urgency 不参与任何水线，
	// 之后没有写入点再碰它们。返回修复行数与是否仍有积压（调用方续排）。
	// 只写 urgency，不动 updated_at。
	RepairUrgency(ctx context.Context, budget time.Duration) (n int64, more bool, err error)
	// ListByIDs 批量取实体行（命中记录反查标题 / 编号用）。
	ListByIDs(ctx context.Context, ids []int64) ([]*IntelRow, error)
	// SiteBriefs 批量取站点 host 与所属项目名（命中记录反查用）。
	SiteBriefs(ctx context.Context, ids []int64) (map[int64]IntelMatchSiteBrief, error)
	// MatchStatusCounts 命中状态卡的一次性计数：该用户的词库级命中数、系统级
	// 资产命中数、带指纹的站点数、站点上识别出的产品数、资产级关联的情报候选数。
	MatchStatusCounts(ctx context.Context, userID string) (wordHits, assetHits, sites, products, notable int64, err error)
}

type intelMatchRepo struct{ r *Repo }

func (r *Repo) IntelMatch() IntelMatchRepo { return &intelMatchRepo{r: r} }

const intelMatchTextColumns = `SELECT id, updated_at, coalesce(vp_id, ''), unique_key, title,
	coalesce(summary_zh, ''), description, affected, tags, cve, severity, coalesce(maturity, ''), kev,
	coalesce(source_url, '')`

func scanIntelMatchText(scan func(...any) error) (*IntelMatchText, error) {
	var (
		t         IntelMatchText
		affectedB []byte
		tagsB     []byte
	)
	if err := scan(&t.ID, &t.UpdatedAt, &t.VPID, &t.UniqueKey, &t.Title,
		&t.SummaryZh, &t.Description, &affectedB, &tagsB, &t.CVE, &t.Severity,
		&t.Maturity, &t.Kev, &t.SourceURL); err != nil {
		return nil, err
	}
	t.Affected = stringArrayFromJSON(affectedB)
	t.Tags = stringArrayFromJSON(tagsB)
	return &t, nil
}

func (r *intelMatchRepo) queryText(ctx context.Context, tail string, args ...any) ([]IntelMatchText, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx, intelMatchTextColumns+` FROM vuln_intel`+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelMatchText{}
	for rows.Next() {
		t, err := scanIntelMatchText(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (r *intelMatchRepo) ListMatchTextSince(ctx context.Context, since time.Time, sinceID int64, limit int) ([]IntelMatchText, error) {
	if limit <= 0 {
		limit = 1000
	}
	// 行值比较走 intel_updated_idx (updated_at, id)：同一毫秒写入的多行只按时间
	// 比较会漏（与归并器的 synced_at 水线同一个道理）。
	return r.queryText(ctx, `
		 WHERE coalesce(vp_id, '') <> '' AND (updated_at, id) > ($1::timestamptz, $2::bigint)
		 ORDER BY updated_at, id
		 LIMIT $3`, since, sinceID, limit)
}

func (r *intelMatchRepo) ListMatchTextAfter(ctx context.Context, afterID int64, limit int) ([]IntelMatchText, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.queryText(ctx, `
		 WHERE coalesce(vp_id, '') <> '' AND id > $1
		 ORDER BY id
		 LIMIT $2`, afterID, limit)
}

func (r *intelMatchRepo) ListNotableMatchText(ctx context.Context) ([]IntelMatchText, error) {
	return r.queryText(ctx, `
		 WHERE coalesce(vp_id, '') <> ''
		   AND (kev OR maturity IN ('T1', 'T2', 'T3', 'T4'))`)
}

func (r *intelMatchRepo) SiteFingerprintProducts(ctx context.Context, limit int) ([]IntelMatchSiteProduct, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 {
		limit = intelMatchSiteProductCap
	}
	// 被忽略的站点不算我方在册资产；已删站点的残留命中行自然被 JOIN 挡掉。
	rows, err := r.r.pool.Query(ctx, `
		SELECT fr.id, fr.name, coalesce(fr.category, ''), s.id, s.host, s.project_id
		  FROM fingerprint_rules fr
		  JOIN fingerprint_hits f ON f.rule_id = fr.id
		  JOIN sites s ON s.id = f.site_id
		 WHERE NOT coalesce(s.ignored, false)
		 ORDER BY fr.id, s.id
		 LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelMatchSiteProduct{}
	byRule := map[string]int{}
	for rows.Next() {
		var (
			ruleID, name, category string
			site                   IntelMatchSite
		)
		if err := rows.Scan(&ruleID, &name, &category, &site.SiteID, &site.Host, &site.ProjectID); err != nil {
			return nil, err
		}
		idx, ok := byRule[ruleID]
		if !ok {
			idx = len(out)
			byRule[ruleID] = idx
			out = append(out, IntelMatchSiteProduct{RuleID: ruleID, Name: name, Category: category})
		}
		// 单个产品的站点只带前 intelMatchSitesPerProduct 个（写命中用），计数照加。
		if len(out[idx].Sites) < intelMatchSitesPerProduct {
			out[idx].Sites = append(out[idx].Sites, site)
		}
		out[idx].SiteTotal++
	}
	return out, rows.Err()
}

// watchHitArrays 把命中行拆成并行数组（unnest 多数组形式按位置对齐）。
func watchHitArrays(hits []WatchHitInsert) (intelIDs, siteIDs, projectIDs []int64, slugs, words, evidences []string) {
	n := len(hits)
	intelIDs = make([]int64, 0, n)
	siteIDs = make([]int64, 0, n)
	projectIDs = make([]int64, 0, n)
	slugs = make([]string, 0, n)
	words = make([]string, 0, n)
	evidences = make([]string, 0, n)
	for _, h := range hits {
		intelIDs = append(intelIDs, h.IntelID)
		siteIDs = append(siteIDs, h.SiteID)
		projectIDs = append(projectIDs, h.ProjectID)
		slugs = append(slugs, h.Slug)
		words = append(words, h.Word)
		evidences = append(evidences, h.Evidence)
	}
	return
}

func (r *intelMatchRepo) UserWordHitIntelIDs(ctx context.Context, userID string) ([]int64, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	rows, err := r.r.pool.Query(ctx,
		`SELECT DISTINCT intel_id FROM watch_hits WHERE user_id = $1 AND match_type = 'word'`, userID)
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

func (r *intelMatchRepo) ReplaceUserWordHits(ctx context.Context, userID string, hits []WatchHitInsert) error {
	if r == nil || r.r == nil {
		return errUninitialized()
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 提交成功后回滚是空操作
	if _, err := tx.Exec(ctx,
		`DELETE FROM watch_hits WHERE user_id = $1 AND match_type = 'word'`, userID); err != nil {
		return err
	}
	if _, err := insertUserWordHits(ctx, tx, userID, hits); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *intelMatchRepo) ReplaceUserWordHitsForIntel(ctx context.Context, userID string, intelID int64, hits []WatchHitInsert) (int, error) {
	if r == nil || r.r == nil {
		return 0, errUninitialized()
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 提交成功后回滚是空操作
	if _, err := tx.Exec(ctx,
		`DELETE FROM watch_hits WHERE user_id = $1 AND match_type = 'word' AND intel_id = $2`,
		userID, intelID); err != nil {
		return 0, err
	}
	created, err := insertUserWordHits(ctx, tx, userID, hits)
	if err != nil {
		return 0, err
	}
	return int(created), tx.Commit(ctx)
}

func (r *intelMatchRepo) ReplaceSystemAssetHits(ctx context.Context, hits []WatchHitInsert) (created, stale []IntelAssetHitKey, err error) {
	if r == nil || r.r == nil {
		return nil, nil, errUninitialized()
	}
	for _, h := range hits {
		if h.IntelID <= 0 || h.SiteID <= 0 {
			return nil, nil, errors.New("资产级命中需要 intel_id 与 site_id")
		}
	}
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 提交成功后回滚是空操作
	intelIDs, siteIDs, projectIDs, slugs, words, evidences := watchHitArrays(hits)
	// 先删陈旧（本轮没算出来的）再补缺的；空集合法——站点都下线时全部清掉。
	// 删掉的行要带回来：这些实体的「命中我方」加分得撤。
	rows, err := tx.Query(ctx, `
		WITH d AS (
			DELETE FROM watch_hits h
			 WHERE h.match_type = 'asset' AND h.user_id IS NULL
			   AND NOT EXISTS (
			       SELECT 1 FROM unnest($1::bigint[], $2::bigint[]) u(a, b)
			        WHERE u.a = h.intel_id AND u.b = h.site_id)
			RETURNING h.intel_id, h.site_id)
		SELECT intel_id, site_id FROM d`,
		intelIDs, siteIDs)
	if err != nil {
		return nil, nil, err
	}
	stale = []IntelAssetHitKey{}
	for rows.Next() {
		var k IntelAssetHitKey
		if err := rows.Scan(&k.IntelID, &k.SiteID); err != nil {
			rows.Close()
			return nil, nil, err
		}
		stale = append(stale, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()
	created = []IntelAssetHitKey{}
	if len(hits) > 0 {
		rows, err := tx.Query(ctx, `
			INSERT INTO watch_hits (user_id, intel_id, match_type, slug, word, site_id, project_id, evidence)
			SELECT NULL, a, 'asset', s, w, b, p, e
			  FROM unnest($1::bigint[], $2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[])
			       AS t(a, b, p, s, w, e)
			ON CONFLICT (user_id, intel_id, match_type, slug, site_id) DO NOTHING
			RETURNING intel_id, site_id`, intelIDs, siteIDs, projectIDs, slugs, words, evidences)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var k IntelAssetHitKey
			if err := rows.Scan(&k.IntelID, &k.SiteID); err != nil {
				rows.Close()
				return nil, nil, err
			}
			created = append(created, k)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, nil, err
		}
		rows.Close()
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return created, stale, nil
}

// insertUserWordHits 用一条语句批量写入某用户的词库级命中（无站点，site_id /
// project_id 落 NULL）；重复命中由 watch_hits_uniq 吸收。
func insertUserWordHits(ctx context.Context, tx pgx.Tx, userID string, hits []WatchHitInsert) (int64, error) {
	if len(hits) == 0 {
		return 0, nil
	}
	for _, h := range hits {
		if h.IntelID <= 0 {
			return 0, errors.New("词库级命中需要 intel_id")
		}
	}
	intelIDs, siteIDs, projectIDs, slugs, words, evidences := watchHitArrays(hits)
	tag, err := tx.Exec(ctx, `
		INSERT INTO watch_hits (user_id, intel_id, match_type, slug, word, site_id, project_id, evidence)
		SELECT $7::text, a, 'word', s, w, NULLIF(b, 0), NULLIF(p, 0), e
		  FROM unnest($1::bigint[], $2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[])
		       AS t(a, b, p, s, w, e)
		ON CONFLICT (user_id, intel_id, match_type, slug, site_id) DO NOTHING`,
		intelIDs, siteIDs, projectIDs, slugs, words, evidences, userID)
	return tag.RowsAffected(), err
}

// urgencyRecomputeBatch 是 RecomputeUrgency 单条语句的行数上限。命中集合可能有
// 几万个实体（内置词库全量命中近 4 万），一条 UPDATE 做完会撞 statement_timeout。
const urgencyRecomputeBatch = 5000

func (r *intelMatchRepo) RecomputeUrgency(ctx context.Context, ids []int64) error {
	if r == nil || r.r == nil {
		return errUninitialized()
	}
	for start := 0; start < len(ids); start += urgencyRecomputeBatch {
		if _, err := r.r.pool.Exec(ctx, `UPDATE vuln_intel v SET urgency = `+
			intelUrgencyByMaturityExpr+` WHERE v.id = ANY($1::bigint[])`,
			ids[start:min(start+urgencyRecomputeBatch, len(ids))]); err != nil {
			return err
		}
	}
	return nil
}

// urgencyRepairBatch 是 RepairUrgency 每批修复的行数。与 urgencyRecomputeBatch
// 同量级：一批一条语句在开发库实测约 3 秒，statement_timeout（30s）内。
const urgencyRepairBatch = 5000

func (r *intelMatchRepo) RepairUrgency(ctx context.Context, budget time.Duration) (n int64, more bool, err error) {
	if r == nil || r.r == nil {
		return 0, false, errUninitialized()
	}
	deadline := time.Now().Add(budget)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, true, err
		}
		if !time.Now().Before(deadline) {
			return total, true, nil
		}
		// 一批一条语句：选批（偏离公式的最小 id 段）＋按公式修回，自动提交。
		// SKIP LOCKED 不与应用抢锁；选批与修复用同一个表达式，公平起见两处都写全。
		tag, err := r.r.pool.Exec(ctx, `WITH stale AS (
			SELECT v.id FROM vuln_intel v
			 WHERE coalesce(v.vp_id, '') <> ''
			   AND v.urgency <> (`+intelUrgencyByMaturityExpr+`)
			 ORDER BY v.id
			 LIMIT $1
			 FOR UPDATE SKIP LOCKED
		) UPDATE vuln_intel v
		       SET urgency = (`+intelUrgencyByMaturityExpr+`)
		      FROM stale s
		     WHERE v.id = s.id`, urgencyRepairBatch)
		if err != nil {
			return total, true, err
		}
		fixed := tag.RowsAffected()
		total += fixed
		// 不足一批说明选批时已见底（本批被锁跳过一部分也算——残余下一轮兜）。
		if fixed < urgencyRepairBatch {
			return total, false, nil
		}
	}
}

func (r *intelMatchRepo) ListByIDs(ctx context.Context, ids []int64) ([]*IntelRow, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := r.r.pool.Query(ctx, intelColumns+` FROM vuln_intel WHERE id = ANY($1::bigint[]) ORDER BY id`, ids)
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

func (r *intelMatchRepo) SiteBriefs(ctx context.Context, ids []int64) (map[int64]IntelMatchSiteBrief, error) {
	if r == nil || r.r == nil {
		return nil, errUninitialized()
	}
	out := make(map[int64]IntelMatchSiteBrief, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT s.id, s.host, coalesce(p.name, '')
		  FROM sites s
		  LEFT JOIN projects p ON p.id = s.project_id
		 WHERE s.id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var b IntelMatchSiteBrief
		if err := rows.Scan(&id, &b.Host, &b.ProjectName); err != nil {
			return nil, err
		}
		out[id] = b
	}
	return out, rows.Err()
}

func (r *intelMatchRepo) MatchStatusCounts(ctx context.Context, userID string) (wordHits, assetHits, sites, products, notable int64, err error) {
	if r == nil || r.r == nil {
		return 0, 0, 0, 0, 0, errUninitialized()
	}
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM watch_hits WHERE user_id = $1 AND match_type = 'word'`, userID).Scan(&wordHits); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM watch_hits WHERE user_id IS NULL AND match_type = 'asset'`).Scan(&assetHits); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if err := r.r.pool.QueryRow(ctx, `
		SELECT count(DISTINCT s.id), count(DISTINCT f.rule_id)
		  FROM fingerprint_hits f
		  JOIN sites s ON s.id = f.site_id
		 WHERE NOT coalesce(s.ignored, false)`).Scan(&sites, &products); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if err := r.r.pool.QueryRow(ctx, `
		SELECT count(*) FROM vuln_intel
		 WHERE coalesce(vp_id, '') <> '' AND (kev OR maturity IN ('T1', 'T2', 'T3', 'T4'))`).Scan(&notable); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	return wordHits, assetHits, sites, products, notable, nil
}
