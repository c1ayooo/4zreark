package service

// 情报 × 资产匹配引擎（「命中我方」的资产级，AGENTS §3.3 第二级）。
//
// 口径（2026-12-25 重建。此前只认「PoC 模板 id ∩ 指纹规则名」一个桥——全库 463 个
// nuclei 模板、202 个带 CVE，自上线起一条命中都没产生过）：
//
//	站点侧  全部项目里带指纹命中的站点，按产品（指纹规则）归组。资产来自信息收集
//	        （种子 → 扫描 → 站点指纹），不在这里手工填。
//	情报侧  只关联「值得处置」的统一实体：KEV 在野，或成熟度 ≥ T1（有 PoC 线索
//	        及以上）。指纹不带版本，一个产品名下全部历史 CVE 都「可能受影响」，
//	        不过滤就是噪音；T0 的公告类情报走词库级（关注清单）。
//
// 三个桥，任一成立即命中（情报 × 产品）：
//
//	① 组件键  情报受影响组件（CPE product）≡ 站点产品的归一键
//	          （componentprofile.TechProductKeys / CPEProductKeys，移植自 4zrecon）；
//	② PoC 边 带 CVE 的 nuclei 模板的 tech 令牌 ∩ 指纹规则名（MineCVEEdges）；
//	③ 内置词库 情报的标题 / 受影响组件命中内置产品词，站点产品名命中同一分组
//	          （中文产品没有 CPE，靠词条表把两侧对上）。
//
// 全量无状态重算：情报候选只有两千来条，每轮从零算出完整集合再与库内比对——
// 新落的站点指纹下一轮即关联，下线的站点 / 降级的情报自动清掉，不需要台账。
// 命中只落 watch_hits（系统级，全体可见）与站点变更时间线的资产事件，不建漏洞
// 记录（硬规则 5：指纹相似 ≠ 漏洞存在）。

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"

	"github.com/c1ayooo/4zreark/internal/componentprofile"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

const (
	// intelMatchEventCap 单轮最多写多少条站点资产事件。命中行本身不限（那是
	// 「命中我方」的数据源），时间线只取前这么多条，避免首轮把站点刷屏。
	intelMatchEventCap = 500
	// intelMatchPocPageSize PoC 边挖掘每页读取的模板数（与 repo 分页上限一致）。
	intelMatchPocPageSize = 500
	// intelMatchPocMaxPages PoC 边挖掘最多翻多少页（500 × 40 = 2 万个模板）。
	intelMatchPocMaxPages = 40
	// intelMatchSitesShown 单条情报在结果里最多带多少个站点。
	intelMatchSitesShown = 20
	// intelMatchDictionaryPageSize 内置产品库分组一次取全的分页上限。
	intelMatchDictionaryPageSize = 500
)

// MatchedSite 是一条「情报命中资产」。
type MatchedSite struct {
	SiteID   int64  `json:"site_id"`
	Host     string `json:"host"`
	Project  int64  `json:"project"`
	Product  string `json:"product"`  // 指纹规则展示名
	Evidence string `json:"evidence"` // 匹配依据摘要
}

// IntelAssetMatch 是一条情报的匹配结果。
type IntelAssetMatch struct {
	IntelKey  string        `json:"intel_key"`
	Title     string        `json:"title"`
	CVE       string        `json:"cve"`
	Severity  string        `json:"severity"`
	SourceURL string        `json:"source_url,omitempty"`
	Sites     []MatchedSite `json:"sites"`
}

// AssetMatchResult 是一轮资产级关联的统计。
type AssetMatchResult struct {
	Sites    int   `json:"sites"`    // 带指纹命中的站点数
	Products int   `json:"products"` // 站点上识别出的产品（指纹规则）数
	Notable  int   `json:"notable"`  // 参与关联的情报候选数（KEV 或成熟度 ≥ T1）
	Matched  int   `json:"matched"`  // 命中的情报数
	Hits     int   `json:"hits"`     // 当前系统级资产命中行数
	Created  int   `json:"created"`  // 本轮新增的命中行数
	Stale    int64 `json:"stale"`    // 本轮清掉的陈旧命中行数
}

// IntelAssetMatchService 情报资产匹配器。锁是包级的：调用方每次都 new 一个实例，
// 实例锁挡不住并发的两轮重算。
type IntelAssetMatchService struct{}

// intelAssetMatchMu 串行化资产级重算（队列并发 2，全量与单用户作业可能同时到）。
var intelAssetMatchMu sync.Mutex

func NewIntelAssetMatchService() *IntelAssetMatchService { return &IntelAssetMatchService{} }

// MatchAssets 全量重算资产级命中。先在内存里算出完整集合，再一条事务换入
// （删陈旧、补缺的）；算的过程中失败不会动库里的旧命中。
func (s *IntelAssetMatchService) MatchAssets(ctx context.Context) (*AssetMatchResult, []IntelAssetMatch, error) {
	intelAssetMatchMu.Lock()
	defer intelAssetMatchMu.Unlock()

	r := repo.Default()
	if r == nil {
		return nil, nil, errRepoUnavailable
	}
	m := r.IntelMatch()
	products, err := m.SiteFingerprintProducts(ctx, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("读取站点指纹产品失败: %w", err)
	}
	notable, err := m.ListNotableMatchText(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("读取情报候选失败: %w", err)
	}
	res := &AssetMatchResult{Products: len(products), Notable: len(notable)}
	for _, p := range products {
		res.Sites += p.SiteTotal
	}

	var (
		pocIndex map[string]map[string]bool
		dict     []repo.WatchWordEntry
	)
	if len(products) > 0 && len(notable) > 0 {
		if pocIndex, err = s.cveRuleKeys(ctx, r, products); err != nil {
			return nil, nil, fmt.Errorf("读取 PoC 模板边失败: %w", err)
		}
		if dict, err = systemWatchDictionary(ctx, r); err != nil {
			return nil, nil, fmt.Errorf("读取内置产品词库失败: %w", err)
		}
	}
	hits, matches := MatchAssetSets(notable, products, pocIndex, dict)
	created, stale, err := m.ReplaceSystemAssetHits(ctx, hits)
	if err != nil {
		return nil, nil, fmt.Errorf("写入资产命中失败: %w", err)
	}
	res.Matched, res.Hits, res.Created, res.Stale = len(matches), len(hits), len(created), int64(len(stale))
	if res.Created > 0 {
		recordIntelMatchEvents(ctx, hits, created, notable)
	}
	// 紧迫度里的「命中我方」加分跟着资产命中走：新建的加上，删掉的撤掉。
	if err := m.RecomputeUrgency(ctx, assetHitIntelIDs(created, stale)); err != nil {
		// 命中已经换入，紧迫度回写失败只影响排序；站点再变一轮时会重算。
		log.Printf("[intel-match] 回写紧迫度失败（新建 %d / 清掉 %d 条命中涉及的实体）: %v", len(created), len(stale), err)
	}
	return res, matches, nil
}

// assetHitIntelIDs 取一批命中对涉及的情报 id（去重）。
func assetHitIntelIDs(groups ...[]repo.IntelAssetHitKey) []int64 {
	seen := map[int64]bool{}
	var ids []int64
	for _, g := range groups {
		for _, k := range g {
			if !seen[k.IntelID] {
				seen[k.IntelID] = true
				ids = append(ids, k.IntelID)
			}
		}
	}
	return ids
}

// cveRuleKeys 挖「CVE → 指纹规则归一键」的边（桥 ②）：只对站点上出现过的产品
// 建档案，模板翻全量分页。与 component_service 同一套 MineCVEEdges 口径。
func (s *IntelAssetMatchService) cveRuleKeys(ctx context.Context, r *repo.Repo, products []repo.IntelMatchSiteProduct) (map[string]map[string]bool, error) {
	profiles := make([]componentprofile.Profile, 0, len(products))
	for _, p := range products {
		key := componentprofile.Normalize(p.Name)
		if key == "" {
			continue
		}
		profiles = append(profiles, componentprofile.Profile{
			Product: key, DisplayName: p.Name, Category: p.Category,
			Tokens: componentprofile.MatchTokens(key),
		})
	}
	index := map[string]map[string]bool{}
	if len(profiles) == 0 {
		return index, nil
	}
	for page := 1; page <= intelMatchPocMaxPages; page++ {
		pocs, _, err := r.Pocs().List(ctx, repo.POCFilter{Type: "nuclei", Page: page, PageSize: intelMatchPocPageSize})
		if err != nil {
			return nil, err
		}
		templates := make([]componentprofile.TemplateIndexEntry, 0, len(pocs))
		for _, p := range pocs {
			if p == nil || len(p.CVEID) == 0 {
				continue
			}
			tech := strings.TrimSpace(p.TemplateID)
			for _, tag := range p.Tags {
				tech += " " + tag
			}
			templates = append(templates, componentprofile.TemplateIndexEntry{
				ID: p.TemplateID, Tech: tech, CVEs: p.CVEID,
			})
		}
		for _, e := range componentprofile.MineCVEEdges(templates, profiles) {
			if index[e.Target] == nil {
				index[e.Target] = map[string]bool{}
			}
			index[e.Target][e.Product] = true
		}
		if len(pocs) < intelMatchPocPageSize {
			break
		}
	}
	return index, nil
}

// systemWatchDictionary 内置产品库全量词条（桥 ③ 的系统级字典，不看任何用户的
// 启停——启停是用户对「词库级」的偏好，站点产品叫什么不随之变）。
func systemWatchDictionary(ctx context.Context, r *repo.Repo) ([]repo.WatchWordEntry, error) {
	groups, _, err := r.WatchProducts().ListGroups(ctx, repo.WatchGroupFilter{Page: 1, PageSize: intelMatchDictionaryPageSize})
	if err != nil {
		return nil, err
	}
	out := make([]repo.WatchWordEntry, 0, len(groups))
	for _, g := range groups {
		e := repo.WatchWordEntry{Slug: g.Slug, Name: g.Name, Core: g.Core, Words: make([]string, 0, len(g.Words))}
		for _, w := range g.Words {
			e.Words = append(e.Words, w.Word)
		}
		out = append(out, e)
	}
	return out, nil
}

// recordIntelMatchEvents 给本轮新建的命中写站点资产事件（变更时间线可见）。
// 已存在的命中不重复写；单轮超过 intelMatchEventCap 的部分只记日志。
func recordIntelMatchEvents(ctx context.Context, hits []repo.WatchHitInsert, created []repo.IntelAssetHitKey, notable []repo.IntelMatchText) {
	intel := make(map[int64]repo.IntelMatchText, len(notable))
	for _, n := range notable {
		intel[n.ID] = n
	}
	first := make(map[repo.IntelAssetHitKey]repo.WatchHitInsert, len(created))
	for _, h := range hits {
		k := repo.IntelAssetHitKey{IntelID: h.IntelID, SiteID: h.SiteID}
		if _, ok := first[k]; !ok {
			first[k] = h
		}
	}
	assets := repo.NewAssetRepo()
	for i, k := range created {
		if i >= intelMatchEventCap {
			log.Printf("[intel-match] 本轮新增 %d 条资产命中，站点事件只写前 %d 条", len(created), intelMatchEventCap)
			break
		}
		h, it := first[k], intel[k.IntelID]
		label := it.CVE
		if label == "" {
			label = it.VPID
		}
		if err := assets.InsertEvent(ctx, h.ProjectID, k.SiteID, nil, "intel_match", "情报命中: "+label, nil, map[string]any{
			"cve":        it.CVE,
			"intel_key":  it.UniqueKey,
			"intel":      it.Title,
			"severity":   it.Severity,
			"source_url": it.SourceURL,
			"product":    h.Word,
			"evidence":   h.Evidence,
		}); err != nil {
			log.Printf("[intel-match] 写入资产事件失败 (intel=%d site=%d): %v", k.IntelID, k.SiteID, err)
		}
	}
}

// --- 匹配核心（纯函数，可离线测） ---

// assetIntelSide / assetProductSide 是两侧预算好的索引，一轮里各建一次。
type assetIntelSide struct {
	row     repo.IntelMatchText
	cve     string
	cpeKeys map[string]string // 归一键 → 受影响组件原文（证据用）
	slugs   map[string]string // 内置词库分组 slug → 命中的词
}

type assetProductSide struct {
	product repo.IntelMatchSiteProduct
	ruleKey string   // componentprofile.Normalize(name)，给 PoC 边用
	cpeKeys []string // 给组件键桥用
	slugs   map[string]string
}

func buildAssetIntelSide(row *repo.IntelMatchText, dict []repo.WatchWordEntry) assetIntelSide {
	in := assetIntelSide{row: *row, cve: row.CVE, cpeKeys: map[string]string{}}
	for _, pair := range row.Affected {
		// 受影响组件是 "vendor product" 对；没有空格的整串当 product。
		product := pair
		if i := strings.IndexByte(pair, ' '); i >= 0 {
			product = pair[i+1:]
		}
		for _, k := range componentprofile.CPEProductKeys(product) {
			if _, ok := in.cpeKeys[k]; !ok {
				in.cpeKeys[k] = pair
			}
		}
	}
	if len(dict) > 0 {
		// 桥 ③ 只认标题与受影响组件：描述里顺带提到一个产品词太常见，
		// 拿它去连站点会大量误报。
		in.slugs = map[string]string{}
		for _, h := range matchWatchIndex(strings.ToLower(row.Title+"\n"+strings.Join(row.Affected, "\n")), dict) {
			in.slugs[h.Slug] = h.Word
		}
	}
	return in
}

func buildAssetProductSide(p *repo.IntelMatchSiteProduct, dict []repo.WatchWordEntry) assetProductSide {
	side := assetProductSide{
		product: *p,
		ruleKey: componentprofile.Normalize(p.Name),
		cpeKeys: componentprofile.TechProductKeys(p.Name),
	}
	if len(dict) > 0 {
		side.slugs = map[string]string{}
		for _, h := range matchWatchIndex(strings.ToLower(p.Name), dict) {
			side.slugs[h.Slug] = h.Word
		}
	}
	return side
}

// assetMatchEvidence 判定一条情报是否命中一个站点产品；命中时返回依据。
func assetMatchEvidence(in *assetIntelSide, p *assetProductSide, pocIndex map[string]map[string]bool) (string, bool) {
	for _, k := range p.cpeKeys {
		if pair, ok := in.cpeKeys[k]; ok {
			return "组件匹配: " + pair + " ≈ " + p.product.Name, true
		}
	}
	if in.cve != "" && pocIndex[in.cve][p.ruleKey] {
		return "PoC 模板关联: " + in.cve, true
	}
	for slug, w := range in.slugs {
		if _, ok := p.slugs[slug]; ok {
			return "产品词命中: " + w, true
		}
	}
	return "", false
}

// MatchAssetSets 资产级匹配的纯函数：返回全部命中行（情报 × 站点，系统级）与
// 按情报归并的结果（每条最多带 intelMatchSitesShown 个站点）。
func MatchAssetSets(notable []repo.IntelMatchText, products []repo.IntelMatchSiteProduct,
	pocIndex map[string]map[string]bool, dict []repo.WatchWordEntry) ([]repo.WatchHitInsert, []IntelAssetMatch) {
	prods := make([]assetProductSide, 0, len(products))
	for i := range products {
		prods = append(prods, buildAssetProductSide(&products[i], dict))
	}
	hits := []repo.WatchHitInsert{}
	matches := []IntelAssetMatch{}
	for i := range notable {
		in := buildAssetIntelSide(&notable[i], dict)
		var sites []MatchedSite
		for pi := range prods {
			p := &prods[pi]
			evidence, ok := assetMatchEvidence(&in, p, pocIndex)
			if !ok {
				continue
			}
			for _, st := range p.product.Sites {
				hits = append(hits, repo.WatchHitInsert{
					IntelID: in.row.ID, MatchType: "asset",
					Word: p.product.Name, SiteID: st.SiteID, ProjectID: st.ProjectID,
					Evidence: evidence,
				})
				if len(sites) < intelMatchSitesShown {
					sites = append(sites, MatchedSite{
						SiteID: st.SiteID, Host: st.Host, Project: st.ProjectID,
						Product: p.product.Name, Evidence: evidence,
					})
				}
			}
		}
		if len(sites) == 0 {
			continue
		}
		matches = append(matches, IntelAssetMatch{
			IntelKey: in.row.UniqueKey, Title: in.row.Title, CVE: in.row.CVE,
			Severity: in.row.Severity, SourceURL: in.row.SourceURL, Sites: sites,
		})
	}
	return hits, matches
}

// NotifyMatches 汇总通知本轮新增的资产命中。
func NotifyMatches(matches []IntelAssetMatch) {
	if len(matches) == 0 {
		return
	}
	m := notify.GetGlobalManager()
	if m == nil {
		return
	}
	var body strings.Builder
	body.WriteString("情报资产匹配命中 ")
	body.WriteString(strconv.Itoa(len(matches)))
	body.WriteString(" 条情报、")
	siteTotal := 0
	for _, mt := range matches {
		siteTotal += len(mt.Sites)
	}
	body.WriteString(strconv.Itoa(siteTotal))
	body.WriteString(" 个站点：\n")
	for i, mt := range matches {
		if i >= 10 {
			body.WriteString("...\n")
			break
		}
		body.WriteString("· " + mt.CVE + "（" + mt.Title + "）→ " + strconv.Itoa(len(mt.Sites)) + " 个站点\n")
	}
	m.SendAsync(&notify.NotifyMessage{
		Level:   notify.NotifyLevelWarning,
		Title:   "情报资产匹配提醒",
		Content: body.String(),
		Source:  "vuln-intel",
	})
}
