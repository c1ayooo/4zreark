package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/extractor"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap/icpquery"
	"github.com/c1ayooo/4zreark/repo"
)

// ICP 备案号裂变反查：把探活写进 sites.icp 的备案号交给测绘引擎反查新域名，
// 结果入 asset_candidates（kind=domain, source=icp_expand）候选池，人工确认后进资产域。
//
// 流水：sites.icp（逗号分隔多条）→ 正则拆分/校验 → 水线去重（app_settings 存
// 已处理备案号，不建新表）→ 引擎反查（fofa 优先、quake 兜底；额度闸与
// seed_expand 的公司反查同款：AllowMasterQuery + Consume）→ 域名过滤
// （全局禁扫黑名单 + 已知站点 + 已知种子 + 已有候选）→ UpsertCandidates。
// 每轮每项目发一条汇总日志；不发用户通知（通知面另行治理）。

const (
	// icpFissionWatermarkKey 存 app_settings 的水线键：项目 → 已反查备案号 → 时间戳。
	icpFissionWatermarkKey = "icp_fission.processed"
	// icpFissionQuerySize 单次引擎反查的行数上限。
	icpFissionQuerySize = 200
	// icpFissionWatermarkCap 单项目水线最大条数，防 json 无界膨胀。
	icpFissionWatermarkCap = 500
)

type ICPFissionService struct {
	stopCh   chan struct{}
	stopOnce sync.Once

	// runMu 单飞：周期 tick 与手动触发重叠时后来者直接跳过，
	// 引擎查询串行排队没有意义，只会重复烧额度。
	runMu sync.Mutex
}

var (
	icpFissionOnce sync.Once
	icpFissionSvc  *ICPFissionService
)

// GetICPFissionService 进程级单例（风格照 GetCollectionPlanService）。
func GetICPFissionService() *ICPFissionService {
	icpFissionOnce.Do(func() {
		icpFissionSvc = &ICPFissionService{stopCh: make(chan struct{})}
	})
	return icpFissionSvc
}

// Start 周期调度（默认 6h，config icp_fission / ZRE_ICP_FISSION_* 可调）。
// 只在控制面启动；Enabled=false 时调用方不 Start。
func (s *ICPFissionService) Start(ctx context.Context) {
	if s == nil {
		return
	}
	interval := time.Duration(config.GetConfig().ICPFission.IntervalHours) * time.Hour
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-ticker.C:
				res, err := s.RunOnce(ctx, 0)
				if err != nil {
					log.Printf("[ICPFission] 周期裂变失败: %v", err)
					continue
				}
				log.Printf("[ICPFission] 周期裂变完成: %s", res.Summary())
			}
		}
	}()
}

// Stop 停止周期调度。
func (s *ICPFissionService) Stop() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stopCh) })
}

// ICPFissionRunResult 一轮裂变的汇总。
type ICPFissionRunResult struct {
	Projects   int      `json:"projects"`          // 本轮覆盖的项目数
	ICPs       int      `json:"icps"`              // 实际反查的备案号数
	Candidates int      `json:"candidates"`        // 新入池的候选域名数
	Engine     string   `json:"engine"`            // 实际使用的引擎（空=无可用 key）
	Skipped    []string `json:"skipped,omitempty"` // 每项目的跳过原因
}

// Summary 人类可读的一行汇总（日志用）。
func (r *ICPFissionRunResult) Summary() string {
	return fmt.Sprintf("资产组 %d，备案号 %d，新候选 %d，引擎 %s",
		r.Projects, r.ICPs, r.Candidates, firstNonEmptyStr(r.Engine, "无可用 key"))
}

// 可替换的访问点（单测不起 PG / 不打真引擎）。
var (
	icpFissionEngineKeys = func(ctx context.Context) map[string]string {
		return NewSourceService().EngineKeys(ctx)
	}
	// icpFissionSearchRows master 直查引擎：额度闸（AllowMasterQuery）+ 记账
	//（Consume，无论成败上游按请求计费），与 seed_expand 的公司反查同款。
	icpFissionSearchRows = func(ctx context.Context, keys map[string]string, engine, query string, limit int) ([]map[string]any, error) {
		if budget := GetEngineBudgetService(); budget.CanAccount() && !budget.AllowMasterQuery(ctx, engine) {
			return nil, fmt.Errorf("引擎 %s 今日查询额度已用尽（治理面板可调整限额）", engine)
		}
		client := spacemap.NewClient()
		client.KeyResolver = func(provider string) string {
			return keys[strings.ToLower(strings.TrimSpace(provider))]
		}
		_, rows, _, err := client.SearchEngineAssets(ctx, engine, query, limit, 1)
		GetEngineBudgetService().Consume(ctx, engine, 1)
		return rows, err
	}
)

// RunOnce 执行一轮裂变。projectID=0 表示全部项目；手动触发与周期 tick 共用。
// icp_fission.enabled 只闸周期调度，手动触发始终可用。
func (s *ICPFissionService) RunOnce(ctx context.Context, projectID int64) (*ICPFissionRunResult, error) {
	if s == nil {
		return nil, errors.New("裂变服务未初始化")
	}
	if !s.runMu.TryLock() {
		return nil, errors.New("上一轮裂变仍在执行，请稍后再试")
	}
	defer s.runMu.Unlock()

	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	assets := repo.NewAssetRepo()

	projects := []*repo.Project{}
	if projectID > 0 {
		p, err := assets.GetProject(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("资产组不存在: %w", err)
		}
		projects = append(projects, p)
	} else {
		ps, err := assets.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		projects = ps
	}

	keys := icpFissionEngineKeys(ctx)
	engine := ""
	// 引擎选择：fofa 优先（结果行带 icp 与 company 字段），quake 兜底。
	for _, cand := range []string{"fofa", "quake"} {
		if icpquery.Supported(cand) && strings.TrimSpace(keys[cand]) != "" {
			engine = cand
			break
		}
	}

	out := &ICPFissionRunResult{Projects: len(projects), Engine: engine}
	if engine == "" {
		out.Skipped = append(out.Skipped, "未配置 fofa/quake 引擎 key，本轮不反查")
		return out, nil
	}

	wm, err := s.loadWatermark(ctx, r)
	if err != nil {
		return nil, err
	}
	perRun := config.GetConfig().ICPFission.PerRunLimit

	for _, p := range projects {
		if ctx.Err() != nil {
			break
		}
		added, queried, skip, err := s.fissionProject(ctx, r, p.ID, engine, keys, perRun, wm)
		if err != nil {
			log.Printf("[ICPFission] 项目 %d 裂变失败: %v", p.ID, err)
			out.Skipped = append(out.Skipped, fmt.Sprintf("资产组 %d: %v", p.ID, err))
			continue
		}
		out.ICPs += queried
		out.Candidates += added
		if skip != "" {
			out.Skipped = append(out.Skipped, fmt.Sprintf("资产组 %d: %s", p.ID, skip))
		}
	}

	if err := s.saveWatermark(ctx, r, wm); err != nil {
		log.Printf("[ICPFission] 水线回写失败（下轮会重复反查）: %v", err)
	}
	return out, nil
}

// fissionProject 单项目裂变：返回（新候选数, 反查备案号数, 跳过原因, 错误）。
func (s *ICPFissionService) fissionProject(ctx context.Context, r *repo.Repo, projectID int64,
	engine string, keys map[string]string, perRun int, wm *icpFissionWatermark) (int, int, string, error) {

	raws, err := r.DistinctSiteICPs(ctx, projectID, 500)
	if err != nil {
		return 0, 0, "", err
	}
	icps := normalizeFissionICPs(raws)
	if len(icps) == 0 {
		return 0, 0, "sites 上没有备案号", nil
	}

	done := wm.Done[strconv.FormatInt(projectID, 10)]
	pending := filterPendingICPs(icps, done)
	if len(pending) == 0 {
		return 0, 0, "备案号均已处理过", nil
	}
	if perRun > 0 && len(pending) > perRun {
		pending = pending[:perRun]
	}

	// 已知资产/种子/候选一把抓，逐备案号复用。
	known, err := s.knownDomainSet(ctx, r, projectID)
	if err != nil {
		return 0, 0, "", err
	}

	projectIdStr := strconv.FormatInt(projectID, 10)
	if wm.Done == nil {
		wm.Done = map[string]map[string]int64{}
	}
	if wm.Done[projectIdStr] == nil {
		wm.Done[projectIdStr] = map[string]int64{}
	}

	queried := 0
	var domains []string
	for _, icp := range pending {
		if ctx.Err() != nil {
			break
		}
		query, ok := icpquery.QueryFor(engine, icpquery.KindICP, icp)
		if !ok {
			continue
		}
		rows, err := icpFissionSearchRows(ctx, keys, engine, query, icpFissionQuerySize)
		if err != nil {
			// 引擎失败不标水线：下轮重试同一个备案号。
			log.Printf("[ICPFission] 项目 %d 备案号 %s 引擎反查失败: %v", projectID, icp, err)
			continue
		}
		queried++
		// 查成功即记水线（哪怕 0 域名）：避免每轮对同一备案号重复烧额度。
		wm.Done[projectIdStr][icp] = time.Now().Unix()
		for _, row := range rows {
			domains = append(domains, icpquery.DomainsFromRow(engine, row)...)
		}
	}
	if queried == 0 {
		return 0, 0, "引擎反查全部失败（额度或网络）", nil
	}

	fresh := filterFissionDomains(domains, known)
	if len(fresh) == 0 {
		return 0, queried, "", nil
	}
	items := make([]repo.AssetCandidate, 0, len(fresh))
	for _, d := range fresh {
		items = append(items, repo.AssetCandidate{
			Kind: "domain", Value: d, Source: "icp_expand", Confidence: 60,
		})
	}
	inserted, err := r.AssetCandidates().UpsertCandidates(ctx, projectID, items)
	if err != nil {
		return 0, queried, "", err
	}
	if inserted > 0 {
		log.Printf("[ICPFission] 项目 %d 备案号裂变：反查 %d 个备案号，新候选域名 %d 个（engine=%s，源 icp_expand）",
			projectID, queried, inserted, engine)
	}
	return int(inserted), queried, "", nil
}

// knownDomainSet 汇总「已知域名」三来源：sites 主机、domain 种子、已有候选
// （含 rejected——用户拒绝过的域名不再反复进池）。
func (s *ICPFissionService) knownDomainSet(ctx context.Context, r *repo.Repo, projectID int64) (map[string]bool, error) {
	known := map[string]bool{}
	hosts, err := r.KnownSiteHosts(ctx, projectID)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		known[h] = true
	}
	seeds, err := r.Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return nil, err
	}
	for _, sd := range seeds {
		if sd.Kind == "domain" {
			known[strings.ToLower(strings.TrimSpace(sd.Value))] = true
		}
	}
	cands, err := r.ListCandidateValues(ctx, projectID, "domain")
	if err != nil {
		return nil, err
	}
	for _, c := range cands {
		known[c] = true
	}
	return known, nil
}

// icpFissionWatermark app_settings 里的去重水线：项目 → 备案号 → 处理时间。
type icpFissionWatermark struct {
	Done map[string]map[string]int64 `json:"done"`
}

func (s *ICPFissionService) loadWatermark(ctx context.Context, r *repo.Repo) (*icpFissionWatermark, error) {
	wm := &icpFissionWatermark{}
	ok, err := r.Settings().Get(ctx, icpFissionWatermarkKey, wm)
	if err != nil {
		return nil, err
	}
	if !ok || wm.Done == nil {
		wm.Done = map[string]map[string]int64{}
	}
	return wm, nil
}

// saveWatermark 回写水线，顺带把单项目条数裁到上限（保留最近处理的）。
func (s *ICPFissionService) saveWatermark(ctx context.Context, r *repo.Repo, wm *icpFissionWatermark) error {
	for pid, done := range wm.Done {
		if len(done) <= icpFissionWatermarkCap {
			continue
		}
		type kv struct {
			k string
			t int64
		}
		items := make([]kv, 0, len(done))
		for k, t := range done {
			items = append(items, kv{k, t})
		}
		// 时间升序裁掉最旧的。
		for i := 0; i < len(items); i++ {
			for j := i + 1; j < len(items); j++ {
				if items[j].t < items[i].t {
					items[i], items[j] = items[j], items[i]
				}
			}
		}
		trimmed := make(map[string]int64, icpFissionWatermarkCap)
		for _, it := range items[len(items)-icpFissionWatermarkCap:] {
			trimmed[it.k] = it.t
		}
		wm.Done[pid] = trimmed
	}
	return r.Settings().Set(ctx, icpFissionWatermarkKey, wm)
}

// normalizeFissionICPs 把 sites.icp 原文（可多条逗号分隔）拆分、正则校验、
// 归一去重。正则复用 internal/extractor 的备案号提取口径（探活写入侧同源）。
func normalizeFissionICPs(raws []string) []string {
	if len(raws) == 0 {
		return nil
	}
	return extractor.ExtractICPNumbers(strings.Join(raws, ","))
}

// filterPendingICPs 过滤水线里已处理的备案号，保持原顺序。
func filterPendingICPs(icps []string, done map[string]int64) []string {
	out := make([]string, 0, len(icps))
	for _, icp := range icps {
		if _, processed := done[icp]; processed {
			continue
		}
		out = append(out, icp)
	}
	return out
}

// filterFissionDomains 过滤引擎反查出的域名候选：
//   - deny：命中全局禁扫黑名单的（config scanner.deny_*，与任务创建同口径）；
//   - known：项目已知站点主机 / domain 种子 / 已有候选（含 rejected）。
//
// 返回需要新入池的域名（保持顺序去重）。
func filterFissionDomains(domains []string, known map[string]bool) []string {
	if len(domains) == 0 {
		return nil
	}
	// 禁扫黑名单按批校验（DeniedTargets 接收列表返回命中的），命中集合不查库。
	deny := map[string]bool{}
	for _, d := range DeniedTargets(domains) {
		deny[strings.ToLower(d)] = true
	}
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || deny[d] || known[d] {
			continue
		}
		known[d] = true // 顺带去重
		out = append(out, d)
	}
	return out
}
