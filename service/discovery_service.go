package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/ctlog"
	"github.com/c1ayooo/4zreark/internal/recon/subdomain"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// DiscoveryService 是巡航的「新内容发现」层：对每个项目按天做一轮被动源
// 反查（测绘引擎 live 反查 + crt.sh 证书透明），diff 掉已有资产/种子/候选后，
// 新内容落 asset_candidates 等人工确认。全程不接触目标主机——符合巡航
// 「纯被动、绝不影响目标」原则。
//
// 节奏：每项目每 24h ± 抖动一轮；测绘引擎查询受 engine_budget 按天额度
// 约束；crt.sh 每项目每天至多查 5 个根域（防止单项目刷爆 crt.sh）。
type DiscoveryService struct {
	candidates func() repo.AssetCandidateRepo
	cycle      *CycleService
	notify     *notify.NotifyManager

	stopOnce sync.Once
	stopCh   chan struct{}
}

var (
	discoveryOnce sync.Once
	discoverySvc  *DiscoveryService
)

func GetDiscoveryService() *DiscoveryService {
	discoveryOnce.Do(func() {
		discoverySvc = &DiscoveryService{
			candidates: func() repo.AssetCandidateRepo { return repo.Default().AssetCandidates() },
			cycle:      NewCycleService(),
			notify:     notify.GetGlobalManager(),
			stopCh:     make(chan struct{}),
		}
	})
	return discoverySvc
}

// Start 启动每日发现循环；启动后延迟 5 分钟错开进程启动高峰。
func (s *DiscoveryService) Start() {
	go func() {
		select {
		case <-time.After(5 * time.Minute):
		case <-s.stopCh:
			return
		}
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			if err := s.RunOnce(ctx); err != nil {
				log.Printf("[Discovery] 发现轮失败: %v", err)
			}
			cancel()
			// 24h ± 30min 抖动，避免多实例同拍
			jitter := time.Duration(rand.Intn(60)-30) * time.Minute
			select {
			case <-s.stopCh:
				return
			case <-time.After(24*time.Hour + jitter):
			}
		}
	}()
}

func (s *DiscoveryService) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}

// RunOnce 对全部项目各跑一轮发现。返回汇总统计。
func (s *DiscoveryService) RunOnce(ctx context.Context) error {
	projects, err := repo.NewAssetRepo().ListProjectOptions(ctx)
	if err != nil {
		return err
	}
	for _, p := range projects {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		// 项目暂停采集时跳过发现轮（恢复后再纳入）
		if paused, err := repo.NewAssetRepo().IsProjectPaused(ctx, p.ID); err == nil && paused {
			continue
		}
		summary, err := s.RunForProject(ctx, p.ID)
		if err != nil {
			log.Printf("[Discovery] 项目 %s(%d) 发现失败: %v", p.Name, p.ID, err)
			_ = repo.Default().RecordDiscoveryRun(ctx, p.ID, 0, 0, 0, err.Error())
			continue
		}
		_ = repo.Default().RecordDiscoveryRun(ctx, p.ID, summary.FromCTLog, summary.FromEngines, int(summary.NewCount), "")
		if summary.NewCount > 0 {
			log.Printf("[Discovery] 项目 %s 发现 %d 个新候选（crt.sh %d / 引擎 %d）",
				p.Name, summary.NewCount, summary.FromCTLog, summary.FromEngines)
		}
	}
	return nil
}

// DiscoverySummary 一轮发现的回执。
type DiscoverySummary struct {
	Sources      int   `json:"sources"`
	FromCTLog    int   `json:"from_ctlog"`
	FromEngines  int   `json:"from_engines"`
	FromPassive  int   `json:"from_passive"`
	NewCount     int64 `json:"new_count"`
	AutoAccepted int64 `json:"auto_accepted"`
	// HistoryRecords 本轮写入 dns_history 的历史解析记录数（插入或合并）。
	HistoryRecords int `json:"history_records"`
}

// discoveryRootsCap 发现轮每项目最多展开的根域数（与 crt.sh 配额共用，
// 两个源都按这份根域清单走）。
const discoveryRootsCap = 5

// 候选质量参数（误报修复 P2）：预检并发与单域超时、高置信线。
const (
	discoveryPrecheckWorkers = 8               // DNS 预检 worker 池
	discoveryPrecheckTimeout = 3 * time.Second // 单域解析超时
	discoveryHighConfidence  = 55              // ≥ 此线才计入「高置信」（crt.sh=60/引擎=55/被动 DNS=50）
)

// discoveryResolve 抽成变量：单测注入假解析器即可覆盖预检逻辑，不真发 DNS。
var discoveryResolve = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// prefilterUnresolvable 候选存活预检：并发纯 DNS 解析（worker 池 + 每域独立
// 超时），解析失败（NXDOMAIN/无记录）的域名不进候选池。被动源难免混入已
// 消失的域名——证书过期后 crt.sh 仍返回、被动 DNS 库陈旧，人工确认列表
// 不该被死线索刷屏。全程只解析不接触目标主机，符合巡航被动原则。
// lookup 注入便于单测；非常规形态（通配符残留等）跳过预检直接放行。
func prefilterUnresolvable(ctx context.Context, items []repo.AssetCandidate, workers int, perTimeout time.Duration, lookup func(context.Context, string) ([]net.IPAddr, error)) ([]repo.AssetCandidate, int) {
	if len(items) == 0 {
		return items, 0
	}
	if workers <= 0 {
		workers = discoveryPrecheckWorkers
	}
	alive := make([]bool, len(items))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, it := range items {
		host := strings.ToLower(strings.TrimSpace(it.Value))
		if it.Kind != "domain" || host == "" || strings.ContainsAny(host, "*@ ") || !strings.Contains(host, ".") {
			alive[i] = true
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, perTimeout)
			defer cancel()
			ips, err := lookup(lctx, host)
			alive[i] = err == nil && len(ips) > 0
		}(i, host)
	}
	wg.Wait()
	kept := make([]repo.AssetCandidate, 0, len(items))
	dropped := 0
	for i, it := range items {
		if alive[i] {
			kept = append(kept, it)
		} else {
			dropped++
		}
	}
	return kept, dropped
}

// collectDiscoveryRoots 挑出参与本轮发现的启用 domain 种子根域（纯函数）。
// 禁用种子不参与发现轮：用户关掉的种子不该继续烧配额。
func collectDiscoveryRoots(seeds []*repo.Seed, cap int) []string {
	roots := make([]string, 0, cap)
	seen := map[string]bool{}
	for _, seed := range seeds {
		if !seed.Enabled || seed.Kind != "domain" || len(roots) >= cap {
			continue
		}
		root := normalizeDiscoverDomain(seed.Value)
		if root == "" || seen[root] {
			continue
		}
		seen[root] = true
		roots = append(roots, root)
	}
	return roots
}

// RunForProject 对单个项目执行一轮被动发现。
func (s *DiscoveryService) RunForProject(ctx context.Context, projectID int64) (*DiscoverySummary, error) {
	seeds, err := repo.Default().Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if len(seeds) == 0 {
		return &DiscoverySummary{}, nil
	}

	summary := &DiscoverySummary{}
	discovered := map[string]repo.AssetCandidate{} // key: domain

	roots := collectDiscoveryRoots(seeds, discoveryRootsCap)
	// 泛解析根域一票否决（2026-12-29）：泛解析根的「子域发现」只会产出无主垃圾
	// （美团项目实测单根 1.1 万条），枚举之前先判，判中的根连 crt.sh / 引擎反查
	// 都不发。判定按根域缓存，解析失败放行。
	keptRoots := make([]string, 0, len(roots))
	for _, root := range roots {
		if IsWildcardRoot(ctx, root) {
			log.Printf("[Discovery] 泛解析根域 %s 已否决，本轮跳过枚举", root)
			continue
		}
		keptRoots = append(keptRoots, root)
	}
	roots = keptRoots

	// 源 1：crt.sh 证书透明（每项目至多 discoveryRootsCap 个根域，防刷 crt.sh）
	for _, root := range roots {
		names, err := ctlog.QuerySubdomains(ctx, root)
		if err != nil {
			log.Printf("[Discovery] crt.sh 查询 %s 失败（跳过）: %v", root, err)
			continue
		}
		for _, n := range names {
			discovered[n] = repo.AssetCandidate{Kind: "domain", Value: n, Source: "crtsh", Confidence: 60}
			summary.FromCTLog++
		}
		// crt.sh 慢：查询间隔 3s，绝不给 crt.sh 施压
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}

	// 源 2：测绘引擎 live 反查——复用 CycleService.expandDomainLive 的单种子口径，
	// 只取域名结果（引擎查询进 engine_budget 按天额度）。
	for _, seed := range seeds {
		if !seed.Enabled || seed.Kind != "domain" {
			continue
		}
		root := normalizeDiscoverDomain(seed.Value)
		if root == "" {
			continue
		}
		// 泛解析根域一票否决：引擎反查对泛解析根只会产出无主垃圾。
		if IsWildcardRoot(ctx, root) {
			log.Printf("[Discovery] 泛解析根域 %s 已否决，跳过引擎反查", root)
			continue
		}
		if _, seen := discovered[root]; seen {
			continue
		}
		targets, _, err := s.cycle.expandDomainLive(ctx, projectID, root, seed.Capability, 100)
		if err != nil {
			continue
		}
		for _, t := range targets {
			host := normalizeDiscoverDomain(t.Host)
			if host == "" {
				continue
			}
			if _, seen := discovered[host]; !seen {
				discovered[host] = repo.AssetCandidate{Kind: "domain", Value: host, Source: "engine", Confidence: 55}
				summary.FromEngines++
			}
		}
	}
	// 源 3：免 key 公开被动 DNS 聚合（OTX/RapidDNS/HackerTarget + 国内三源）。
	// 复用 recon 包的 Enumerate：去重/归一化/按源容错都在里面，出网走 recon 代理。
	// 与 crt.sh 共用同一份根域清单；这些源很轻，间隔 2s 即可。
	for _, root := range roots {
		res, err := subdomain.Enumerate(ctx, root, subdomain.Options{
			EnablePassiveDNS:   true,
			EnableCNPassiveDNS: true,
			Limit:              200,
			Timeout:            30 * time.Second,
		})
		if err != nil {
			log.Printf("[Discovery] 被动源聚合 %s 失败（跳过）: %v", root, err)
			continue
		}
		for src, e := range res.Errors { // 有源失败只记日志，不拖累其他源
			log.Printf("[Discovery] 被动源 %s/%s 失败: %v", root, src, e)
		}
		for _, h := range res.Hits {
			host := normalizeDiscoverDomain(h.Name)
			if host == "" {
				continue
			}
			if _, seen := discovered[host]; !seen {
				discovered[host] = repo.AssetCandidate{Kind: "domain", Value: host, Source: "passive", Confidence: 50}
				summary.FromPassive++
			}
		}
		// 历史解析记录落 dns_history（挂 CDN 之前的 A 记录是源站发现的首选
		// 证据，此前 OTX 已返回却只取了主机名）。master 本地直写；失败只记
		// 日志，不影响候选产出。
		if len(res.History) > 0 {
			recs := make([]repo.DNSHistoryInput, 0, len(res.History))
			for _, h := range res.History {
				recs = append(recs, repo.DNSHistoryInput{
					Host: h.Host, IP: h.IP, Source: h.Source,
					FirstSeen: nonZeroTime(h.FirstSeen), LastSeen: nonZeroTime(h.LastSeen),
				})
			}
			if n, err := IngestDNSHistory(ctx, projectID, recs); err != nil {
				log.Printf("[Discovery] 历史解析入库 %s 失败（跳过）: %v", root, err)
			} else {
				summary.HistoryRecords += n
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if summary.FromCTLog > 0 || summary.FromEngines > 0 || summary.FromPassive > 0 {
		summary.Sources = 1
	}

	// Diff：减去已有站点 host、种子值、pending 候选——只留真正的新内容。
	// 在 diff 之前先处理上一轮遗留的 pending：已有启用 domain 种子的同根子域
	// 自动转正（新根域保持 pending；泛解析候选在转正前一票否决）。
	if accepted, err := s.autoAcceptSameRootCandidates(ctx, projectID); err != nil {
		log.Printf("[AutoSeed] 发现轮同根候选自动入种失败（project=%d）: %v", projectID, err)
	} else {
		summary.AutoAccepted += accepted
	}
	existing, err := s.knownDomains(ctx, projectID)
	if err != nil {
		return nil, err
	}
	items := make([]repo.AssetCandidate, 0, len(discovered))
	for v, c := range discovered {
		if existing[v] {
			continue
		}
		items = append(items, c)
	}
	if len(items) == 0 {
		return summary, nil
	}
	// 存活预检：NXDOMAIN 的域不进候选（误报修复 P2.1）
	items, dnsDropped := prefilterUnresolvable(ctx, items, discoveryPrecheckWorkers, discoveryPrecheckTimeout, discoveryResolve)
	if len(items) == 0 {
		if dnsDropped > 0 {
			log.Printf("[Discovery] 项目 %d 本轮 %d 个新域名全部解析失败，未入候选", projectID, dnsDropped)
		}
		return summary, nil
	}
	// confidence 接入决策（误报修复 P2.2）：≥55 才计入「高置信」，被动 DNS(50)
	// 照常入库但不进值得关注计数。分两批落库，各自的实际新增数都拿得到。
	high := make([]repo.AssetCandidate, 0, len(items))
	low := make([]repo.AssetCandidate, 0)
	for _, c := range items {
		if c.Confidence >= discoveryHighConfidence {
			high = append(high, c)
		} else {
			low = append(low, c)
		}
	}
	insertedHigh, err := s.candidates().UpsertCandidates(ctx, projectID, high)
	if err != nil {
		return nil, err
	}
	insertedLow, err := s.candidates().UpsertCandidates(ctx, projectID, low)
	if err != nil {
		return nil, err
	}
	inserted := insertedHigh + insertedLow
	summary.NewCount = inserted
	if inserted > 0 {
		if accepted, acceptErr := s.autoAcceptSameRootCandidates(ctx, projectID); acceptErr != nil {
			log.Printf("[AutoSeed] 新发现候选同根自动入种失败（project=%d）: %v", projectID, acceptErr)
		} else {
			summary.AutoAccepted += accepted
		}
	}
	if inserted > 0 {
		pending, _ := s.candidates().CountPending(ctx, projectID)
		name := ""
		if p, err := repo.NewAssetRepo().GetProject(ctx, projectID); err == nil {
			name = p.Name
		}
		content := fmt.Sprintf(
			"资产组「%s」本轮新增 %d 条资产候选（其中高置信 %d 条），当前待确认 %d 个。前往采集目标页批量确认。",
			name, inserted, insertedHigh, pending)
		if dnsDropped > 0 {
			content += fmt.Sprintf("另有 %d 个域名因解析失败未入候选。", dnsDropped)
		}
		// 每项目每天最多触达一次（冷却 key 不含 asset 段，项目级事件）。候选的确认入口在采集目标页
		// （UI-DESIGN §6.24，2026-12-28 自资产组详情「发现候选」面板并入），链接带 project_id 深链。
		NotifyAssetChangeCooled(projectID,
			fmt.Sprintf("collection:%d:discovery_candidates", projectID), "",
			notify.NotifyLevelInfo, "巡航发现新资产候选", content,
			map[string]interface{}{"link": fmt.Sprintf("/collection?tab=targets&project_id=%d", projectID)})
	}
	return summary, nil
}

// knownDomains 汇总三类「已见」域名：sites 已有 host 归一、种子值、pending 候选值。
func (s *DiscoveryService) knownDomains(ctx context.Context, projectID int64) (map[string]bool, error) {
	known := map[string]bool{}

	rows, err := repo.Default().Pool().Query(ctx,
		`select distinct lower(host) from sites where project_id = $1 limit 50000`, projectID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return nil, err
		}
		known[h] = true
		// 站点 host 是子域时，其注册域也算已见（引擎反查常返回注册域本身）
		if parts := strings.Split(h, "."); len(parts) > 2 {
			known[strings.Join(parts[len(parts)-2:], ".")] = true
		}
	}
	rows.Close()

	seeds, err := repo.Default().Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return nil, err
	}
	for _, seed := range seeds {
		if seed.Kind == "domain" {
			known[normalizeDiscoverDomain(seed.Value)] = true
		}
	}

	candidates, err := s.candidates().ListCandidates(ctx, projectID, string(repo.CandidatePending), 1000)
	if err != nil {
		return nil, err
	}
	for _, c := range candidates {
		known[strings.ToLower(c.Value)] = true
	}
	return known, nil
}

// normalizeDiscoverDomain 归一化发现域名：小写、去协议/路径/端口、去尾部点。
func normalizeDiscoverDomain(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "https://")
	v = strings.TrimPrefix(v, "http://")
	if i := strings.IndexAny(v, "/:"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSuffix(v, ".")
	v = strings.TrimPrefix(v, "*.")
	if v == "" || !strings.Contains(v, ".") {
		return ""
	}
	return v
}

// AcceptOrReject 统一入口：accept=true 走候选转种子，false 仅标记拒绝。
func (s *DiscoveryService) AcceptOrReject(ctx context.Context, projectID int64, ids []int64, accept bool) (int64, error) {
	if accept {
		return s.AcceptCandidates(ctx, projectID, ids)
	}
	return repo.Default().AssetCandidates().DecideCandidates(ctx, projectID, ids, false)
}

// AcceptCandidates 人工确认候选：建 domain 种子 + 直接入资产（未验证站点），
// 并把种子交给收集队列，后续巡航再补 HTTP 探测信息。此前「accept 只建种子」，
// 候选池里 696 个 accepted 域名因此长期停在中间态、资产页看不到。
func (s *DiscoveryService) AcceptCandidates(ctx context.Context, projectID int64, ids []int64) (int64, error) {
	// 泛解析一票否决（2026-12-29）：先按值把泛解析候选从接受名单里剔出去直接拒绝，
	// 再转正剩下的——拒绝必须发生在转正之前，DecideCandidates 的 WHERE 只匹配
	// pending，转正后再翻是翻不动的。泛解析根域的子域枚举只会产出无主垃圾
	// （美团项目实测单根 1.1 万条），不该以 accepted 身份进候选池。
	// 注意：通配符形态的候选（证书/被动源里常见的 "*.foo.meituan.com"）不是
	// 拒绝理由——它代表 foo.meituan.com 这个子域存在，经 normalizeDiscoverDomain
	// 归一成 foo.meituan.com 后照常转正、自动入种；只有归一后的主机解析到的
	// 根域被 DNS 判定为泛解析时才拒绝。
	pending, err := repo.Default().AssetCandidates().ListCandidates(ctx, projectID, string(repo.CandidatePending), 5000)
	if err != nil {
		return 0, err
	}
	pendingValue := map[int64]string{}
	for _, c := range pending {
		pendingValue[c.ID] = c.Value
	}
	acceptIDs := make([]int64, 0, len(ids))
	wildcardIDs := make([]int64, 0)
	for _, id := range ids {
		value, ok := pendingValue[id]
		if !ok {
			// 不在 pending 名单（已被决定过）——原样进接受名单，由下方 UPDATE 的
			// where status='pending' 兜底，保持原行为。
			acceptIDs = append(acceptIDs, id)
			continue
		}
		if IsWildcardRoot(ctx, normalizeDiscoverDomain(value)) {
			wildcardIDs = append(wildcardIDs, id)
			continue
		}
		acceptIDs = append(acceptIDs, id)
	}
	updated := int64(0)
	if len(acceptIDs) > 0 {
		if updated, err = repo.Default().AssetCandidates().DecideCandidates(ctx, projectID, acceptIDs, true); err != nil {
			return 0, err
		}
	}
	if len(wildcardIDs) > 0 {
		if _, err := repo.Default().AssetCandidates().DecideCandidates(ctx, projectID, wildcardIDs, false); err != nil {
			log.Printf("[Discovery] 泛解析候选拒绝失败（%d 个）: %v", len(wildcardIDs), err)
		} else {
			log.Printf("[Discovery] 泛解析根域一票否决：%d 个候选已拒绝，不建种子不入资产", len(wildcardIDs))
		}
	}
	// 取全量 accepted 列表按 ids 精确过滤，避免列表截断漏掉较早的候选。
	candidates, err := repo.Default().AssetCandidates().ListCandidates(ctx, projectID, string(repo.CandidateAccepted), 5000)
	if err != nil {
		return updated, err
	}
	accepted := map[int64]bool{}
	for _, id := range ids {
		accepted[id] = true
	}
	seedIDs := make([]int64, 0, len(ids))
	assetRecords := make([]repo.RawRecord, 0, len(ids))
	for _, c := range candidates {
		if !accepted[c.ID] || c.Kind != "domain" {
			continue
		}
		host := normalizeDiscoverDomain(c.Value)
		if host == "" {
			continue
		}
		seed := &repo.Seed{ProjectID: projectID, Kind: "domain", Value: host, Enabled: true}
		if err := repo.Default().Seeds().CreateSeed(ctx, seed); err != nil {
			if !errors.Is(err, repo.ErrDuplicate) {
				log.Printf("[Discovery] 候选 %s 建种子失败: %v", host, err)
			}
		} else if seed.ID > 0 {
			seedIDs = append(seedIDs, seed.ID)
		}
		// 接受即入库：纯 DNS 证据先建站点，标记为未验证；后续巡航探测刷新状态。
		assetRecords = append(assetRecords, repo.RawRecord{
			Source:   "discovery",
			Host:     host,
			Protocol: "https",
			Value:    "https://" + host,
			Evidence: map[string]any{
				"dns_only":      true,
				"candidate_id":  c.ID,
				"discovered_by": c.Source,
			},
		})
	}
	if len(assetRecords) > 0 {
		// ImportRecords 单批上限 5000，按批切片，避免一次确认上千候选时整批失败。
		const chunk = 5000
		for start := 0; start < len(assetRecords); start += chunk {
			end := start + chunk
			if end > len(assetRecords) {
				end = len(assetRecords)
			}
			if _, err := NewAssetService().Ingest(ctx, projectID, "discovery", assetRecords[start:end]); err != nil {
				// 不影响候选确认结果，但必须留痕，避免静默丢数据。
				log.Printf("[Discovery] 候选转资产失败（project=%d, 第 %d 批 %d 条）: %v",
					projectID, start/chunk+1, end-start, err)
			}
		}
	}
	if len(seedIDs) > 0 {
		if n, _, err := GetSeedCollectionService().Enqueue(ctx, projectID, seedIDs, false); err != nil {
			log.Printf("[Discovery] 候选种子入收集队列失败: %v", err)
		} else if n > 0 {
			log.Printf("[Discovery] 候选种子已入收集队列: %d 个", n)
		}
	}
	return updated, nil
}
