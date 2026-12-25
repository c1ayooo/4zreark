package service

// 归并归一（intel-module 契约 §C.1）：把 4zrecon 内核同步来的 vuln_cves 行与
// vulnmonitor 9 源轮询落库的 vuln_intel 行，归并成带 VP 编号的统一实体。
//
// 为什么必须有归并器：三张情报表各自独立（AGENTS §7.3-1）——vuln_cves 只有
// CVE 维度、没有本仓的严重度口径也没有 VP 编号；vuln_intel 的旧行按源站
// unique_key 落库，同一个 CVE 可能来自好几个源。02–07 全部挂在统一实体上，
// 不归并就没有可研判、可关注、可订阅的对象。
//
// 幂等：重复归并同一条源记录不会产生新实体——别名表 vuln_intel_aliases 的
// UNIQUE(id_type, id_value) 就是归并主键；字段合并只朝「更严 / 更长 / 更早 /
// 只升不降」单向走。成熟度这里只写 T0/T1，T2 以上一律由载体审计与验证流水线
// 按证据晋级（硬规则 5）；人工降级（intel.maturity.override.<vp>）之后归并器
// 不再把成熟度抬回去。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/vulnmonitor/grab"
	"github.com/c1ayooo/4zreark/repo"
)

const (
	// intelMergeCursorKey 内核表水线（vuln_intel_settings，契约 §C.1）。
	intelMergeCursorKey = "intel.merge.cursor"
	// intelMergeEnabledKey 归并器总闸，默认开（纯本地计算，不出网、不计用量；
	// 关掉只影响「不出新实体」，契约 §C.12）。
	intelMergeEnabledKey = "intel.merge.enabled"
	// intelMaturityOverrideKey 人工降级理由的键前缀，值为理由文本。
	intelMaturityOverrideKey = "intel.maturity.override."

	// intelMergeKernelBatch 一轮最多归并的内核 CVE 行数；达到上限时 HasMore=true，
	// 调用方应立即再入队一轮（单轮有超时预算，不能在一个作业里跑完整量目录）。
	intelMergeKernelBatch = 500
	// intelMergeLegacyBatch 一轮顺手处理的未归并旧行数（vulnmonitor 落库的行）。
	intelMergeLegacyBatch = 200

	// intelKernelEntitySource 内核行新建实体时的 source 标识（按内核来源细分）。
	intelKernelUniqueKeyPrefix = "cve:"
)

// IntelMergeResult 一轮归并的统计（契约 §C.1）。
type IntelMergeResult struct {
	Scanned  int  `json:"scanned"`  // 扫过的候选（vuln_cves 行 + 未归并旧行）
	Merged   int  `json:"merged"`   // 并进既有实体的条数
	Created  int  `json:"created"`  // 新建 VP 实体的条数（含旧行首次拿到编号）
	Relinked int  `json:"relinked"` // source_key ↔ CVE 互认回链的条数
	Errors   int  `json:"errors"`   // 单条失败计数（失败不中断整轮）
	HasMore  bool `json:"has_more"` // 还有增量没扫完，调用方应再入队一轮
}

// IntelMergeService 是归并器。MergeAll / MergeOne 互斥：两路同时跑会对同一条
// 源记录各建一个实体（别名唯一约束会拦住第二个，但白费一次 VP 流水号）。
type IntelMergeService struct {
	mu sync.Mutex
}

func NewIntelMergeService() *IntelMergeService { return &IntelMergeService{} }

func (s *IntelMergeService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	return r, nil
}

// ---------------------------------------------------------------- 口径函数

// UrgencyInput 是紧迫度指数的归一化输入；百分位与比例用 0–1（契约 §C.1）。
type UrgencyInput struct {
	Kev            bool
	EpssPercentile float64 // 0–1
	Cvss           float64 // 0–10
	Maturity       string  // T0..T4
	MineHit        bool    // 命中我方资产
}

// ComputeUrgency 紧迫度指数（AGENTS §4.6 公式）：
// round(min(100, 30×KEV + 25×EPSS百分位 + 20×(CVSS/10) + 成熟度加分 + 10×命中))。
// 成熟度加分 T4=25 / T3=15 / T2=8 / T1=3 / T0=0。列表默认按它降序。
func ComputeUrgency(in UrgencyInput) int {
	score := 0.0
	if in.Kev {
		score += 30
	}
	if in.EpssPercentile > 0 {
		score += 25 * in.EpssPercentile
	}
	if in.Cvss > 0 {
		score += 20 * (in.Cvss / 10)
	}
	switch strings.ToUpper(strings.TrimSpace(in.Maturity)) {
	case "T4":
		score += 25
	case "T3":
		score += 15
	case "T2":
		score += 8
	case "T1":
		score += 3
	}
	if in.MineHit {
		score += 10
	}
	return int(math.Min(100, score) + 0.5)
}

// urgencyOf 按实体行现值算紧迫度的内存近似值：公式与库里的 repo.urgencyExpr 一致，
// 但「命中我方资产」只有库知道（watch_hits），这里按未命中算。库里的 urgency 一律
// 由 SQL 公式现算（归并收尾的 RecomputeUrgency），不要把这个值写回去。
func urgencyOf(row *repo.IntelRow) int {
	return ComputeUrgency(UrgencyInput{
		Kev:            row.Kev,
		EpssPercentile: row.EpssPercentile,
		Cvss:           row.CVSSScore,
		Maturity:       row.Maturity,
	})
}

// maturityRank 是成熟度的序号（只用于比较，不代表证据强度之外的任何含义）。
func maturityRank(m string) int {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "T4":
		return 4
	case "T3":
		return 3
	case "T2":
		return 2
	case "T1":
		return 1
	case "T0":
		return 0
	}
	return -1
}

// MapSeverityZh 把来源的中文分级映射成本仓口径（契约 §C.1-4）：严重→critical、
// 高危→high、中危→medium、低危→low，认不出→unknown。
//
// 与既有 mapSeverity（intel_service.go）的区别：那个是 vulnmonitor 落库链路用的，
// 认不出落 info；本函数只服务统一实体这条新链路，实体口径里没有 info，
// 认不出就是「待评」（AGENTS §4.6），不猜档位。同时接受英文与内核的大写
// CRITICAL/HIGH/…/NONE。
func MapSeverityZh(level grab.SeverityLevel) string {
	switch strings.ToLower(strings.TrimSpace(string(level))) {
	case "严重", "critical":
		return "critical"
	case "高危", "high":
		return "high"
	case "中危", "medium":
		return "medium"
	case "低危", "low", "none":
		return "low"
	default:
		return "unknown"
	}
}

// kernelEntityTitle 给内核行一个能看的标题。KEV 源在内核里只落
// 「KEV: <收录日期>」，对用户没有信息量——在野标记实体上有独立字段，
// 标题退回 CVE 编号本身，等 NVD/GHSA 的描述到了再由字段合并补上。
func kernelEntityTitle(kc *repo.KernelCVERow) string {
	t := strings.TrimSpace(kc.Title)
	if t == "" || strings.HasPrefix(strings.ToLower(t), "kev:") {
		return kc.CVEID
	}
	return t
}

func kernelSourceName(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "kev":
		return "CISA KEV"
	case "ghsa", "github":
		return "GitHub Advisory"
	case "nvd", "":
		return "NVD"
	default:
		return source
	}
}

// MergeAll 扫增量做归并（契约 §C.1）：① 内核 vuln_cves 按水线增量；② 顺手把
// 还没有 VP 编号的旧行（vulnmonitor 落库的）补归并一批。重复调用幂等。
// 单条失败只计数不中断——失败行同样推进水线，否则一条毒丸会永久卡住增量。
func (s *IntelMergeService) MergeAll(ctx context.Context, limit int) (*IntelMergeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, err := s.store()
	if err != nil {
		return nil, err
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取归并设置失败: %w", err)
	}
	res := &IntelMergeResult{}
	if kv[intelMergeEnabledKey] == "false" {
		// 归并器关着是明确结论，不是错误：不扫、不出新实体。
		return res, nil
	}
	if limit <= 0 {
		limit = intelMergeKernelBatch
	}

	// 内核信号（KEV / EPSS / 裸标题回填）不在这里做：内核在已同步的行上原地更新
	// 这些列、不动 synced_at，增量扫描看不到它们，但整表对齐是写重的批量 UPDATE
	//（EPSS 首次到位 43 万行，一条语句必撞 statement_timeout）。归并作业收尾时排
	// intel_signal 队列按批做（intel_queue.go 的 intelSignalWorker）。

	// ① 内核 CVE 增量。
	cur := repo.ParseMergeCursor(kv[intelMergeCursorKey])
	rows, err := r.IntelMerge().ListCVEsSince(ctx, cur, limit)
	if err != nil {
		return nil, fmt.Errorf("读取内核 CVE 增量失败: %w", err)
	}
	for i := range rows {
		res.Scanned++
		created, relinked, err := s.mergeKernelCVE(ctx, r, kv, &rows[i])
		if err != nil {
			res.Errors++
			log.Printf("[IntelMerge] 归并内核行失败 cve=%s: %v", rows[i].CVEID, err)
			continue
		}
		if created {
			res.Created++
		} else {
			res.Merged++
		}
		if relinked {
			res.Relinked++
		}
	}
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		next := repo.MergeCursor{SyncedAt: last.SyncedAt, ID: last.ID}
		if cur == nil || next.SyncedAt.After(cur.SyncedAt) ||
			(next.SyncedAt.Equal(cur.SyncedAt) && next.ID > cur.ID) {
			if err := r.Intels().SetSetting(ctx, intelMergeCursorKey, next.String()); err != nil {
				return nil, fmt.Errorf("保存归并水线失败: %w", err)
			}
		}
	}
	res.HasMore = len(rows) >= limit

	// ② 未归并旧行：每轮固定处理一批，批满同样提示再来一轮。
	legacy, err := r.IntelMerge().ListUnmerged(ctx, intelMergeLegacyBatch)
	if err != nil {
		return nil, fmt.Errorf("读取未归并旧行失败: %w", err)
	}
	for _, row := range legacy {
		res.Scanned++
		if err := s.mergeLegacyRow(ctx, r, kv, row); err != nil {
			res.Errors++
			log.Printf("[IntelMerge] 归并旧行失败 unique_key=%s: %v", row.UniqueKey, err)
			continue
		}
		res.Created++
	}
	if len(legacy) >= intelMergeLegacyBatch {
		res.HasMore = true
	}
	return res, nil
}

// MergeOne 归并/修复单个源记录（契约 §C.1）：cveID 非空按内核行归并，
// uniqueKey 非空按 vuln_intel 旧行归并。两者都给时以 cveID 为准。
func (s *IntelMergeService) MergeOne(ctx context.Context, cveID, uniqueKey string) (*IntelMergeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, err := s.store()
	if err != nil {
		return nil, err
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取归并设置失败: %w", err)
	}
	res := &IntelMergeResult{}
	if cve := strings.ToUpper(strings.TrimSpace(cveID)); cve != "" {
		kc, err := r.IntelMerge().GetCVE(ctx, cve)
		if errors.Is(err, repo.ErrNotFound) {
			return nil, fmt.Errorf("内核情报表里没有 %s（内核同步尚未覆盖）", cve)
		}
		if err != nil {
			return nil, err
		}
		res.Scanned = 1
		created, relinked, err := s.mergeKernelCVE(ctx, r, kv, kc)
		if err != nil {
			res.Errors = 1
			return res, err
		}
		if created {
			res.Created = 1
		} else {
			res.Merged = 1
		}
		if relinked {
			res.Relinked = 1
		}
		return res, nil
	}
	if key := strings.TrimSpace(uniqueKey); key != "" {
		row, err := r.Intels().GetByUniqueKey(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("情报记录不存在（%s）: %w", key, err)
		}
		res.Scanned = 1
		if err := s.mergeLegacyRow(ctx, r, kv, row); err != nil {
			res.Errors = 1
			return res, err
		}
		res.Created = 1
		return res, nil
	}
	return nil, errors.New("cve_id 与 unique_key 至少给一个")
}

// EntitySeed 是内核里还没有这个 CVE 时新建实体用的最小信息。哨兵产物、模板仓
// 模板常常先于 NVD 把一个 CVE 带进系统，实体不能等内核——先按 seed 建，
// 内核行到了以后归并器按「更严 / 更长 / 更早」把字段补齐。
type EntitySeed struct {
	Title       string
	Description string
	Severity    string // 任意来源写法，经 MapSeverityZh 归一
	Source      string
	SourceName  string
	SourceURL   string
	FirstSeenAt *time.Time
}

// EnsureCVEEntity 保证某个 CVE 有统一实体并返回它：已有就返回（顺带补 VP
// 编号）；没有时优先按内核行归并（字段最全），内核也没有才用 seed 新建。
func (s *IntelMergeService) EnsureCVEEntity(ctx context.Context, cve string, seed EntitySeed) (*repo.IntelRow, error) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil, errors.New("缺少 CVE 编号")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	r, err := s.store()
	if err != nil {
		return nil, err
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取归并设置失败: %w", err)
	}
	existing, findErr := s.findEntity(ctx, r, cve, "")
	if findErr == nil {
		if existing.VPID == "" {
			if existing, err = s.applyCore(ctx, r, kv, existing, repo.IntelEntityCore{ID: existing.ID}); err != nil {
				return nil, err
			}
		}
		return existing, nil
	}
	if !errors.Is(findErr, repo.ErrNotFound) {
		return nil, findErr
	}
	kc, err := r.IntelMerge().GetCVE(ctx, cve)
	if err == nil {
		if _, _, err := s.mergeKernelCVE(ctx, r, kv, kc); err != nil {
			return nil, err
		}
		return r.Intels().GetByUniqueKey(ctx, intelKernelUniqueKeyPrefix+cve)
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, err
	}

	key := intelKernelUniqueKeyPrefix + cve
	if _, err := r.Intels().UpsertIntel(ctx, repo.IntelUpsert{
		UniqueKey:  key,
		Title:      firstNonEmptyString(strings.TrimSpace(seed.Title), cve),
		Desc:       seed.Description,
		Severity:   MapSeverityZh(grab.SeverityLevel(seed.Severity)),
		CVE:        cve,
		Source:     firstNonEmptyString(strings.TrimSpace(seed.Source), "sentinel"),
		SourceName: firstNonEmptyString(strings.TrimSpace(seed.SourceName), seed.Source),
		SourceURL:  seed.SourceURL,
	}); err != nil {
		return nil, err
	}
	row, err := r.Intels().GetByUniqueKey(ctx, key)
	if err != nil {
		return nil, err
	}
	fresh, err := s.applyCore(ctx, r, kv, row, repo.IntelEntityCore{ID: row.ID, FirstSeenAt: seed.FirstSeenAt})
	if err != nil {
		return nil, err
	}
	if err := r.IntelAliases().ReplaceAliases(ctx, fresh.ID, []repo.IntelAlias{
		{IDType: "cve", IDValue: cve, Source: "seed"},
	}); err != nil {
		return nil, err
	}
	return fresh, nil
}

// findEntity 按契约 §C.1-1 的优先级找既有实体：① 别名表按 ('cve', cve)；
// ② vuln_intel.cve 列；③ 别名表按 ('source_key', unique_key)；都没有返回
// repo.ErrNotFound。
func (s *IntelMergeService) findEntity(ctx context.Context, r *repo.Repo, cve, uniqueKey string) (*repo.IntelRow, error) {
	if cve != "" {
		if id, err := r.IntelAliases().FindIntelID(ctx, "cve", cve); err == nil {
			return r.IntelMerge().GetIntelByID(ctx, id)
		} else if !errors.Is(err, repo.ErrNotFound) {
			return nil, err
		}
		if id, err := r.IntelMerge().FindIntelIDByCVE(ctx, cve); err == nil {
			return r.IntelMerge().GetIntelByID(ctx, id)
		} else if !errors.Is(err, repo.ErrNotFound) {
			return nil, err
		}
	}
	if uniqueKey != "" {
		if id, err := r.IntelAliases().FindIntelID(ctx, "source_key", uniqueKey); err == nil {
			return r.IntelMerge().GetIntelByID(ctx, id)
		} else if !errors.Is(err, repo.ErrNotFound) {
			return nil, err
		}
	}
	return nil, repo.ErrNotFound
}

// mergeKernelCVE 归并一条内核 CVE 行。返回是否新建了实体、是否完成了一次
// source_key ↔ CVE 回链（既有的是一条按源站编号落库的旧行，这次才认上 CVE）。
func (s *IntelMergeService) mergeKernelCVE(ctx context.Context, r *repo.Repo, kv map[string]string, kc *repo.KernelCVERow) (created, relinked bool, err error) {
	cve := strings.ToUpper(strings.TrimSpace(kc.CVEID))
	if cve == "" {
		return false, false, errors.New("内核行缺 cve_id")
	}
	key := intelKernelUniqueKeyPrefix + cve
	severity := MapSeverityZh(grab.SeverityLevel(kc.Severity))

	existing, findErr := s.findEntity(ctx, r, cve, key)
	if findErr != nil && !errors.Is(findErr, repo.ErrNotFound) {
		return false, false, findErr
	}

	if errors.Is(findErr, repo.ErrNotFound) {
		// ④ 都没有 → 新建实体。unique_key 用 cve:<编号>：内核行没有源站编号，
		// CVE 本身就是它的唯一键；别的源后续带来同一 CVE 时走别名表并进来。
		if _, err := r.Intels().UpsertIntel(ctx, repo.IntelUpsert{
			UniqueKey:  key,
			Title:      kernelEntityTitle(kc),
			Desc:       kc.Description,
			Severity:   severity,
			CVE:        cve,
			Source:     strings.ToLower(strings.TrimSpace(kc.Source)),
			SourceName: kernelSourceName(kc.Source),
			SourceURL:  "https://nvd.nist.gov/vuln/detail/" + cve,
			Tags:       kc.CWEs,
			References: kc.Refs,
		}); err != nil {
			return false, false, err
		}
		existing, err = r.Intels().GetByUniqueKey(ctx, key)
		if err != nil {
			return false, false, err
		}
		created = true
	} else if existing.VPID == "" {
		// 命中的是一条没有 VP 编号的旧行：这次回链让它成为统一实体。
		relinked = true
	}

	// 字段合并（契约 §C.1-3）：只朝更严 / 更长 / 更早 / 只升不降走。新建实体
	// 也要走一遍——UpsertIntel 不写 CVSS，评分与向量只能由这里并入。
	if err := r.IntelMerge().ApplyMergedFields(ctx, existing.ID, repo.IntelMergedFields{
		Severity:    severity,
		Description: kc.Description,
		CVE:         cve,
		CVSSScore:   kc.CVSSScore,
		CVSSVector:  kc.CVSSVector,
		References:  kc.Refs,
	}); err != nil {
		return created, relinked, err
	}

	// 受影响组件（对齐 4zreco 的 CPE 倒排做法）：内核 vuln_cpe_products 是
	// affected 的唯一数据主，有组件对就整列刷新；内核没有该 CVE 的 CPE 行时
	// 保持原值不动（不把已有组件清空）。
	if pairs, perr := r.IntelMerge().CPEProducts(ctx, cve, 12); perr == nil && len(pairs) > 0 {
		if err := r.Intels().SetAffected(ctx, existing.ID, pairs); err != nil {
			return created, relinked, err
		}
	}

	core := repo.IntelEntityCore{ID: existing.ID}
	if existing.VPID == "" {
		vp, err := r.Intels().NextVPID(ctx, time.Now().Year())
		if err != nil {
			return created, relinked, err
		}
		core.VPID = vp
	}
	core.Kev = &kc.KEV
	if kc.KEVDateAdded != nil {
		core.KevDateAdded = kc.KEVDateAdded
	}
	if kc.EPSS != nil {
		core.Epss = kc.EPSS
	}
	if kc.EPSSPercentile != nil {
		core.EpssPercentile = kc.EPSSPercentile
	}
	// 首次收录取上游公开日期。KEV 源的行没有 published_at——用 KEV 收录日期
	//（在野利用的起点），实在没有才退回同步时间：全部落成同步时间会让态势
	// 趋势把整个 KEV 目录堆在同一天。
	switch {
	case kc.PublishedAt != nil:
		core.FirstSeenAt = kc.PublishedAt
	case kc.KEVDateAdded != nil:
		core.FirstSeenAt = kc.KEVDateAdded
	case created:
		t := kc.SyncedAt
		core.FirstSeenAt = &t
	}
	fresh, err := s.applyCore(ctx, r, kv, existing, core)
	if err != nil {
		return created, relinked, err
	}

	// 别名：CVE ＋（命中旧行时）它自己的源站编号，全量换入保证幂等。
	aliases := []repo.IntelAlias{{IDType: "cve", IDValue: cve, Source: "kernel"}}
	if fresh.UniqueKey != "" && fresh.UniqueKey != key {
		aliases = append(aliases, repo.IntelAlias{
			IDType: "source_key", IDValue: fresh.UniqueKey, Source: fresh.Source,
		})
	}
	if err := r.IntelAliases().ReplaceAliases(ctx, fresh.ID, aliases); err != nil {
		return created, relinked, err
	}

	// 内核 vuln_pocs → 载体线索行（契约 §C.1-8），让「高危待捕」队列看得到线索。
	if _, err := s.indexCarriers(ctx, r, fresh); err != nil {
		return created, relinked, err
	}
	return created, relinked, nil
}

// mergeLegacyRow 给一条 vulnmonitor 落库的旧行补统一实体属性。同一 CVE 已经
// 有统一实体时，旧行的源站编号回链到那个实体（不另起 VP）；否则本行自己
// 成为实体：VP 编号、别名、内核字段（KEV / EPSS / CVSS）、载体线索、成熟度。
func (s *IntelMergeService) mergeLegacyRow(ctx context.Context, r *repo.Repo, kv map[string]string, row *repo.IntelRow) error {
	if row == nil || row.VPID != "" {
		return nil
	}
	cve := strings.ToUpper(strings.TrimSpace(row.CVE))

	target, err := s.findUnifiedByCVE(ctx, r, cve, row.ID)
	if err != nil {
		return err
	}
	if target != nil {
		aliases := []repo.IntelAlias{{IDType: "source_key", IDValue: row.UniqueKey, Source: row.Source}}
		if err := r.IntelAliases().ReplaceAliases(ctx, target.ID, aliases); err != nil {
			return err
		}
		return r.IntelMerge().ApplyMergedFields(ctx, target.ID, repo.IntelMergedFields{
			Severity:    row.Severity,
			Description: row.Description,
			CVSSScore:   nonZeroFloat(row.CVSSScore),
			CVSSVector:  row.CVSSVector,
			References:  row.References,
		})
	}

	core := repo.IntelEntityCore{ID: row.ID}
	vp, err := r.Intels().NextVPID(ctx, time.Now().Year())
	if err != nil {
		return err
	}
	core.VPID = vp
	if !row.CreatedAt.IsZero() {
		t := row.CreatedAt
		core.FirstSeenAt = &t
	}
	// 内核里有同一 CVE 时补 KEV / EPSS 与缺失的评分、描述。
	if cve != "" {
		kc, err := r.IntelMerge().GetCVE(ctx, cve)
		if errors.Is(err, repo.ErrNotFound) {
			kc = nil
		} else if err != nil {
			return err
		}
		if kc != nil {
			core.Kev = &kc.KEV
			core.KevDateAdded = kc.KEVDateAdded
			core.Epss, core.EpssPercentile = kc.EPSS, kc.EPSSPercentile
			if kc.PublishedAt != nil {
				core.FirstSeenAt = kc.PublishedAt
			}
			if err := r.IntelMerge().ApplyMergedFields(ctx, row.ID, repo.IntelMergedFields{
				Severity:    MapSeverityZh(grab.SeverityLevel(kc.Severity)),
				Description: kc.Description,
				CVSSScore:   kc.CVSSScore,
				CVSSVector:  kc.CVSSVector,
				References:  kc.Refs,
			}); err != nil {
				return err
			}
		}
	}
	fresh, err := s.applyCore(ctx, r, kv, row, core)
	if err != nil {
		return err
	}
	aliases := []repo.IntelAlias{{IDType: "source_key", IDValue: row.UniqueKey, Source: row.Source}}
	if cve != "" {
		aliases = append(aliases, repo.IntelAlias{IDType: "cve", IDValue: cve, Source: row.Source})
	}
	if err := r.IntelAliases().ReplaceAliases(ctx, fresh.ID, aliases); err != nil {
		return err
	}
	_, err = s.indexCarriers(ctx, r, fresh)
	return err
}

// findUnifiedByCVE 找同一 CVE 已有的统一实体（别名表优先，其次 cve 列），
// 排除 excludeID（旧行自己）。没有返回 nil。
func (s *IntelMergeService) findUnifiedByCVE(ctx context.Context, r *repo.Repo, cve string, excludeID int64) (*repo.IntelRow, error) {
	if cve == "" {
		return nil, nil
	}
	lookups := []func() (int64, error){
		func() (int64, error) { return r.IntelAliases().FindIntelID(ctx, "cve", cve) },
		func() (int64, error) { return r.IntelMerge().FindIntelIDByCVE(ctx, cve) },
	}
	for _, lookup := range lookups {
		id, err := lookup()
		if errors.Is(err, repo.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if id == excludeID {
			continue
		}
		t, err := r.IntelMerge().GetIntelByID(ctx, id)
		if errors.Is(err, repo.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if t.VPID != "" {
			return t, nil
		}
	}
	return nil, nil
}

func nonZeroFloat(v float64) *float64 {
	if v <= 0 {
		return nil
	}
	return &v
}

// applyCore 写实体核心列（VP 编号、KEV / EPSS / 首次收录、成熟度 T0/T1、紧迫度）
// 并回读。成熟度受人工降级约束：intel.maturity.override.<vp> 有值时不再抬档。
func (s *IntelMergeService) applyCore(ctx context.Context, r *repo.Repo, kv map[string]string, row *repo.IntelRow, core repo.IntelEntityCore) (*repo.IntelRow, error) {
	// 先写 VP / KEV / EPSS / 首次收录，再按载体证据定 T0/T1 与紧迫度。
	if err := r.Intels().SetEntityCore(ctx, row.ID, core); err != nil {
		return nil, err
	}
	fresh, err := r.IntelMerge().GetIntelByID(ctx, row.ID)
	if err != nil {
		return nil, err
	}
	// VP 编号：调用方没带（seed 新建、回链既有旧行）时在这里补，保证走出本
	// 函数的实体一定有编号。
	if fresh.VPID == "" {
		vp, err := r.Intels().NextVPID(ctx, time.Now().Year())
		if err != nil {
			return nil, err
		}
		if err := r.Intels().SetEntityCore(ctx, fresh.ID, repo.IntelEntityCore{ID: fresh.ID, VPID: vp}); err != nil {
			return nil, err
		}
		fresh.VPID = vp
	}
	_, total, err := r.IntelPocs().ListPocs(ctx, fresh.ID, repo.IntelPocFilter{Page: 1, PageSize: 1})
	if err != nil {
		return nil, err
	}
	target := "T0"
	if total > 0 {
		target = "T1"
	}
	override := ""
	if fresh.VPID != "" {
		override = kv[intelMaturityOverrideKey+fresh.VPID]
	}
	if override == "" && maturityRank(fresh.Maturity) < maturityRank(target) {
		fresh.Maturity = target
		if err := r.Intels().SetEntityCore(ctx, fresh.ID, repo.IntelEntityCore{ID: fresh.ID, Maturity: target}); err != nil {
			return nil, err
		}
	}
	// 紧迫度在库里按统一公式重算（repo.urgencyExpr）：「命中我方」的 +10 只有库
	// 知道（watch_hits）。此前把 Go 侧按「未命中」算的值写回，有命中的实体每被
	// 归并碰一次加分就被抹掉。内存里的值仍是未命中口径，只随返回值带出。
	fresh.Urgency = urgencyOf(fresh)
	if err := r.IntelMatch().RecomputeUrgency(ctx, []int64{fresh.ID}); err != nil {
		return nil, err
	}
	return fresh, nil
}

// indexCarriers 把实体的载体候选（内核 vuln_pocs ＋ 富化结果）落进载体索引，
// 返回新建的载体线索行数。单个候选失败已在 indexCarrierCandidates 里跳过。
func (s *IntelMergeService) indexCarriers(ctx context.Context, r *repo.Repo, row *repo.IntelRow) (int, error) {
	_, created, _, skipped := indexCarrierCandidates(ctx, r, row, NewIntelPocService().CollectCandidates(ctx, row))
	if len(skipped) > 0 {
		log.Printf("[IntelMerge] 载体线索落库部分失败 vp=%s: %d 条", row.VPID, len(skipped))
	}
	return created, nil
}
