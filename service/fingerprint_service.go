package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/fingerprint"
)

// ResponseSnapshot 是指纹匹配需要的响应快照（探测时顺手采集，不额外发请求）。
type ResponseSnapshot struct {
	StatusCode int
	Title      string
	Server     string
	Headers    map[string]string
	Body       string
	// 图标指纹：mmh3 对齐外部资产库的 icon_hash，sha256 用来区分 mmh3 相同的不同图
	IconMMH3   int64
	IconSHA256 string
}

// FingerprintService 负责「规则 → 站点」的匹配与落库。
//
// 规则来源是数据库的 fingerprint_rules，三种形态一起跑：
//   - dsl_version=1：扁平数组，读的时候折算成等价的 AND 树
//   - dsl_version=2：condition_tree，支持 and / or / not 嵌套
//   - expression（reconkit DSL）：库内的绝大多数规则（fingers 快照 / 种子 / 模板仓 / learned），
//     2026-12-28 起经 DSLEngine 求值（见 Match 的 expression 通道）
//
// 规则缓存 60 秒，写入规则时主动失效。
// 规则缓存是**进程级共享**的：治理接口与探测执行器是两个 FingerprintService 实例，
// 如果缓存挂在实例上，写规则时 Invalidate 的是自己那份，探测那边要等 TTL 过期才看得到。
type FingerprintService struct {
	// ruleLoader 规则加载接缝：nil = 进程级缓存 + 数据库（生产路径）；测试注入内存规则集，
	// 不连库。注入后不走缓存，每轮 Match 都重新调用（测试要自己控制加载次数）。
	ruleLoader func(ctx context.Context) (*fpRuleSet, error)
}

// fpRuleSet 一轮匹配用的全部规则，两条通道：
//   - tree：条件树 / 旧版扁平规则（FingerprintRepo.ListRules）；
//   - expression：DSLEngine 里已编译的库内表达式规则，exprIDs 把引擎命中回报的规则名映射回
//     rule_id（SaveHits 按 ID 写行），exprUniverse 是这条通道参与判定的规则 ID 全集。
//
// 两条通道整体缓存、一起失效：只换一半会让 universe 与实际评估的规则集错位，
// PruneHits 的清理边界就不可信了。
type fpRuleSet struct {
	tree         []*repo.FpRule
	engine       *fingerprint.DSLEngine
	exprIDs      map[string]string
	exprUniverse []string
}

var (
	fpCacheMu       sync.RWMutex
	fpCacheRules    *fpRuleSet
	fpCacheLoadedAt time.Time
	fpCacheTTL      = 60 * time.Second
)

func NewFingerprintService() *FingerprintService { return &FingerprintService{} }

// Invalidate 让下一次匹配重新读规则（规则变更后调用）。
func (s *FingerprintService) Invalidate() {
	fpCacheMu.Lock()
	fpCacheRules = nil
	fpCacheLoadedAt = time.Time{}
	fpCacheMu.Unlock()
}

func (s *FingerprintService) fpRepo() (repo.FingerprintRepo, error) {
	if repo.Default() == nil {
		return nil, errors.New("数据层未初始化")
	}
	return repo.Default().Fingerprints(), nil
}

// loadRulesFromDB 从数据库读两条通道的规则并编译 expression 规则。
func (s *FingerprintService) loadRulesFromDB(ctx context.Context) (*fpRuleSet, error) {
	fp, err := s.fpRepo()
	if err != nil {
		return nil, err
	}
	tree, err := fp.ListRules(ctx, true)
	if err != nil {
		return nil, err
	}
	exprRules, err := fp.ListExpressionRules(ctx, true)
	if err != nil {
		return nil, err
	}
	return buildRuleSet(tree, exprRules), nil
}

// buildRuleSet 把两条通道的规则装成一个匹配集（纯函数，测试与生产共用）。
//
// expression 规则装进一个全新的 DSLEngine（gram 预筛见 scanner/fingerprint.LoadExpressionRules）。
// 同名规则只认第一条：引擎按 name 存规则，后到的会覆盖先到的，而命中只回报规则名，
// ID 映射必须跟着引擎里的那条走。表达式编译失败的规则引擎不会装入——它不参与匹配，
// 也不进 universe（没评估过的规则没有资格被判定为「已消失」）。
func buildRuleSet(tree, exprRules []*repo.FpRule) *fpRuleSet {
	rs := &fpRuleSet{tree: tree}
	seen := map[string]bool{}
	var kept []*repo.FpRule
	loaded := make([]fingerprint.ExpressionRule, 0, len(exprRules))
	for _, r := range exprRules {
		if r == nil || strings.TrimSpace(r.Name) == "" || seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		kept = append(kept, r)
		loaded = append(loaded, fingerprint.ExpressionRule{
			ID: r.ID, Name: r.Name, Category: r.Category, Expression: r.Expression,
		})
	}
	if len(loaded) == 0 {
		return rs
	}
	engine := fingerprint.NewDSLEngine()
	engine.LoadExpressionRules(loaded)
	if engine.RulesCount() == 0 {
		return rs
	}
	rs.engine = engine
	rs.exprIDs = make(map[string]string, len(kept))
	for _, r := range kept {
		if !engine.HasRule(r.Name) {
			continue
		}
		rs.exprIDs[r.Name] = r.ID
		rs.exprUniverse = append(rs.exprUniverse, r.ID)
	}
	return rs
}

// cachedRuleSet 进程级缓存包装：TTL 内重复取不触发 load；Invalidate 清空后下一次重新加载。
// 缓存挂在包级变量而不是实例上：治理接口与探测执行器是两个 FingerprintService 实例，
// 写规则时 Invalidate 的是自己那份，探测那边要等 TTL 过期才看得到。
func cachedRuleSet(ctx context.Context, load func(context.Context) (*fpRuleSet, error)) (*fpRuleSet, error) {
	fpCacheMu.RLock()
	if fpCacheRules != nil && time.Since(fpCacheLoadedAt) < fpCacheTTL {
		out := fpCacheRules
		fpCacheMu.RUnlock()
		return out, nil
	}
	fpCacheMu.RUnlock()

	rs, err := load(ctx)
	if err != nil {
		return nil, err
	}
	fpCacheMu.Lock()
	fpCacheRules, fpCacheLoadedAt = rs, time.Now()
	fpCacheMu.Unlock()
	return rs, nil
}

// ruleSet 取本轮匹配用的规则集：注入了接缝走接缝（测试自己决定要不要套缓存），
// 否则走进程级缓存 + 数据库。
func (s *FingerprintService) ruleSet(ctx context.Context) (*fpRuleSet, error) {
	if s.ruleLoader != nil {
		return s.ruleLoader(ctx)
	}
	return cachedRuleSet(ctx, s.loadRulesFromDB)
}

// LoadRules 返回启用的条件树规则，带 60 秒缓存。
func (s *FingerprintService) LoadRules(ctx context.Context) ([]*repo.FpRule, error) {
	rs, err := s.ruleSet(ctx)
	if err != nil {
		return nil, err
	}
	return rs.tree, nil
}

// Match 对快照跑一遍规则，返回命中的规则 ID 与技术栈名。
// Match 用规则库里的 DSL 规则判定一次响应快照。
// 返回值：命中的规则 ID、命中的规则名（去重）、本轮参与判定的规则 ID 全集。
// universe 是 PruneHits 的作用域：只有本轮真正评估过的规则才允许被判定为「已消失」。
//
// 两条通道各评一遍、按 ID 合并：
//   - 条件树 / 旧版扁平规则：evalCondition；
//   - expression 规则：DSLEngine.AnalyzeResponse（与扫描器同一引擎、同一 gram 预筛）。
//     gram 预筛只是收窄候选、不改变结果，所以 universe 是全部装入引擎的规则。
//     探测快照里没有的观测（证书、路径）在这条通道上是空的，依赖它们的规则不会命中——
//     扫描侧已把结论按规则名写进命中表，这里不命中也不会清掉（PruneHits 的 source 边界）。
func (s *FingerprintService) Match(ctx context.Context, snap ResponseSnapshot) (ids []string, tech []string, universe []string, err error) {
	rs, err := s.ruleSet(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	seenID := map[string]bool{}
	seenName := map[string]bool{}
	seenUniverse := map[string]bool{}
	inUniverse := func(id string) {
		if id == "" || seenUniverse[id] {
			return
		}
		seenUniverse[id] = true
		universe = append(universe, id)
	}
	addHit := func(id, name string) {
		if id == "" || seenID[id] {
			return
		}
		seenID[id] = true
		ids = append(ids, id)
		if name != "" && !seenName[name] {
			seenName[name] = true
			tech = append(tech, name)
		}
	}
	for _, rule := range rs.tree {
		tree := rule.Condition
		if tree == nil || rule.DSLVersion < 2 {
			tree = legacyTree(rule.Legacy)
		}
		if tree == nil {
			continue
		}
		inUniverse(rule.ID)
		if evalCondition(tree, snap) {
			addHit(rule.ID, rule.Name)
		}
	}
	if rs.engine != nil && len(rs.exprUniverse) > 0 {
		for _, id := range rs.exprUniverse {
			inUniverse(id)
		}
		for _, m := range rs.engine.AnalyzeResponse(responseFromSnapshot(snap)) {
			addHit(rs.exprIDs[m.Technology], m.Technology)
		}
	}
	return ids, tech, universe, nil
}

// responseFromSnapshot 把探测快照映射成 DSLEngine 的输入。字段口径与扫描器的
// observationFromHTTP 一致（头小写化、HeaderText 拼接、cookie 聚合、正文按字符集解码都在
// 引擎里做）；icon_hash 取 mmh3 的有符号十进制（fofa 口径，与扫描器 getFaviconHash 同形）。
// 证书归属与路径探测快照里没有，留空。
func responseFromSnapshot(snap ResponseSnapshot) *fingerprint.HTTPResponse {
	iconHash := ""
	if snap.IconMMH3 != 0 {
		iconHash = strconv.FormatInt(snap.IconMMH3, 10)
	}
	return &fingerprint.HTTPResponse{
		StatusCode: snap.StatusCode,
		Headers:    snap.Headers,
		Body:       snap.Body,
		Title:      snap.Title,
		IconHash:   iconHash,
	}
}

// ApplyToSite 匹配并把结果写回：命中表、站点技术栈、标题。
// 命中集合以本次为准，没再命中的旧命中会被清掉。
// 集合有增减时写一条 fingerprint_change 事件（变更时间线此前「只增不减」：
// 指纹消失完全不可见）。事件写入是尽力而为，失败不影响匹配主流程。
func (s *FingerprintService) ApplyToSite(ctx context.Context, siteID int64, snap ResponseSnapshot, recordID *int64) ([]string, []string, error) {
	ids, tech, universe, err := s.Match(ctx, snap)
	if err != nil {
		return nil, nil, err
	}
	fp, err := s.fpRepo()
	if err != nil {
		return nil, nil, err
	}
	var beforeNames []string
	if hits, herr := fp.ListHits(ctx, siteID); herr == nil {
		beforeNames = hitRuleNames(hits)
	} else {
		log.Printf("[Fingerprint] 读取站点 %d 旧命中失败，跳过变更事件: %v", siteID, herr)
	}
	if err := fp.SaveHits(ctx, siteID, ids, recordID, map[string]any{
		"title":       snap.Title,
		"server":      snap.Server,
		"status_code": snap.StatusCode,
	}); err != nil {
		return nil, nil, err
	}
	if pruned, err := fp.PruneHits(ctx, siteID, ids, universe); err != nil {
		return nil, nil, err
	} else if pruned > 0 {
		log.Printf("[Fingerprint] 站点 %d 清理已消失的命中 %d 行（本轮评估规则 %d 条，命中 %d 条）",
			siteID, pruned, len(universe), len(ids))
	}
	if err := fp.UpdateSiteProfile(ctx, siteID, snap.Title, snap.Server, tech); err != nil {
		return nil, nil, err
	}
	s.recordFingerprintChange(ctx, siteID, beforeNames, ids, tech, recordID)
	return ids, tech, nil
}

// recordFingerprintChange 指纹集合有增减时写 fingerprint_change 事件。
// before/after 存技术栈名（规则名）；规则被删/禁用时旧名回退为规则 ID。
// 旧集合为空时不发：空 → 有命中是站点的初始识别，first_seen 已经覆盖，
// 事件只跟踪「识别之后的变化」（含全部消失）。
func (s *FingerprintService) recordFingerprintChange(ctx context.Context, siteID int64,
	beforeNames []string, newIDs, newTech []string, recordID *int64) {

	if len(beforeNames) == 0 {
		return
	}
	added, removed := diffStringSets(beforeNames, newTech)
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	assets := repo.NewAssetRepo()
	site, err := assets.SiteSnapshot(ctx, siteID)
	if err != nil {
		log.Printf("[Fingerprint] 读取站点 %d 归属失败，跳过变更事件: %v", siteID, err)
		return
	}
	title := fingerprintChangeTitle(added, removed)
	if err := assets.InsertEvent(ctx, site.ProjectID, siteID, recordID, "fingerprint_change", title,
		map[string]any{"technologies": beforeNames},
		map[string]any{"technologies": newTech}); err != nil {
		log.Printf("[Fingerprint] 写指纹变更事件失败: %v", err)
	}
}

func hitRuleNames(hits []*repo.FpHit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		if h == nil {
			continue
		}
		name := h.RuleName
		if name == "" {
			name = h.RuleID
		}
		out = append(out, name)
	}
	sortStrings(out)
	return out
}

// diffStringSets 集合语义的增减 diff（入参应已去重；大小写敏感）。
func diffStringSets(old, new []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(old))
	for _, v := range old {
		oldSet[v] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(new))
	for _, v := range new {
		newSet[v] = struct{}{}
	}
	for _, v := range new {
		if _, ok := oldSet[v]; !ok {
			added = append(added, v)
		}
	}
	for _, v := range old {
		if _, ok := newSet[v]; !ok {
			removed = append(removed, v)
		}
	}
	sortStrings(added)
	sortStrings(removed)
	return added, removed
}

// fingerprintChangeTitle 事件标题：增量最多列 3 个，余下用计数。
func fingerprintChangeTitle(added, removed []string) string {
	part := func(list []string, sign string) string {
		if len(list) == 0 {
			return ""
		}
		shown := list
		if len(shown) > 3 {
			shown = shown[:3]
		}
		s := sign + strings.Join(shown, "、"+sign)
		if len(list) > 3 {
			s += fmt.Sprintf(" 等 %d 项", len(list))
		}
		return s
	}
	title := "指纹变化"
	if a, r := part(added, "+"), part(removed, "-"); a != "" || r != "" {
		title += "：" + a
		if a != "" && r != "" {
			title += " "
		}
		title += r
	}
	return title
}

func sortStrings(in []string) {
	sort.Strings(in)
}

// --- 条件树求值 ---

var regexCache sync.Map // pattern → *regexp.Regexp

func evalCondition(c *repo.Condition, snap ResponseSnapshot) bool {
	if c == nil {
		return false
	}
	switch {
	case len(c.And) > 0:
		for _, sub := range c.And {
			if !evalCondition(sub, snap) {
				return false
			}
		}
		return true
	case len(c.Or) > 0:
		for _, sub := range c.Or {
			if evalCondition(sub, snap) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return !evalCondition(c.Not, snap)
	}
	return evalLeaf(c, snap)
}

func evalLeaf(c *repo.Condition, snap ResponseSnapshot) bool {
	var subject string
	switch strings.ToLower(c.Type) {
	case "header":
		subject = lookupHeader(snap.Headers, c.Key)
	case "body":
		subject = snap.Body
	case "title":
		subject = snap.Title
	case "server":
		subject = snap.Server
	case "status":
		// 状态码只做等值比较
		n, err := strconv.Atoi(strings.TrimSpace(c.Value))
		return err == nil && snap.StatusCode == n
	case "icon_hash":
		if snap.IconSHA256 == "" && snap.IconMMH3 == 0 {
			return false
		}
		// 64 位十六进制按 sha256 比，其余按 mmh3 比，两种写法都收
		if len(c.Value) == 64 && isHex(c.Value) {
			return strings.EqualFold(snap.IconSHA256, c.Value)
		}
		return strconv.FormatInt(snap.IconMMH3, 10) == strings.TrimSpace(c.Value)
	default:
		return false
	}
	if subject == "" || c.Value == "" {
		return false
	}
	return matchOp(subject, c.Op, c.Value)
}

func lookupHeader(headers map[string]string, key string) string {
	if len(headers) == 0 {
		return ""
	}
	if v, ok := headers[strings.ToLower(key)]; ok {
		return v
	}
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func matchOp(subject, op, value string) bool {
	switch strings.ToLower(op) {
	case "equals", "eq", "==":
		return strings.EqualFold(subject, value)
	case "prefix", "startswith":
		return strings.HasPrefix(strings.ToLower(subject), strings.ToLower(value))
	case "regex", "re":
		re := compileRegex(value)
		return re != nil && re.MatchString(subject)
	case "", "contains":
		return strings.Contains(strings.ToLower(subject), strings.ToLower(value))
	}
	return false
}

func compileRegex(pattern string) *regexp.Regexp {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		regexCache.Store(pattern, (*regexp.Regexp)(nil))
		return nil
	}
	regexCache.Store(pattern, re)
	return re
}

// legacyTree 把老规则的扁平匹配项折算成 AND 树。
// 老语义是「全部匹配项都命中」，所以包一层 and；单项时直接返回叶子。
func legacyTree(matches []repo.LegacyMatch) *repo.Condition {
	if len(matches) == 0 {
		return nil
	}
	leaves := make([]*repo.Condition, 0, len(matches))
	for _, m := range matches {
		if m.Pattern == "" {
			continue
		}
		leaf := &repo.Condition{
			Type:  strings.ToLower(m.Type),
			Key:   m.Key,
			Op:    strings.ToLower(m.Operator),
			Value: m.Pattern,
		}
		// 老 operator 里的 hash 是图标哈希，当前没有图标通道
		if leaf.Op == "hash" {
			leaf.Type = "icon_hash"
		}
		leaves = append(leaves, leaf)
	}
	if len(leaves) == 0 {
		return nil
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	return &repo.Condition{And: leaves}
}

// EvalTree 用给定快照试跑一棵条件树，供导入预览使用（不落库）。
func (s *FingerprintService) EvalTree(tree *repo.Condition, snap ResponseSnapshot) bool {
	return evalCondition(tree, snap)
}

// ValidateCondition 校验条件树：结构完整、叶子字段与操作符合法、正则能编译。
func ValidateCondition(c *repo.Condition) error {
	if c == nil {
		return errors.New("条件树为空")
	}
	return validateNode(c, 0)
}

func validateNode(c *repo.Condition, depth int) error {
	if depth > 8 {
		return errors.New("条件树嵌套超过 8 层")
	}
	switch {
	case len(c.And) > 0 && len(c.Or) > 0:
		return errors.New("同一层不能同时有 and 与 or")
	case len(c.And) > 0:
		for _, sub := range c.And {
			if err := validateNode(sub, depth+1); err != nil {
				return err
			}
		}
		return nil
	case len(c.Or) > 0:
		for _, sub := range c.Or {
			if err := validateNode(sub, depth+1); err != nil {
				return err
			}
		}
		return nil
	case c.Not != nil:
		return validateNode(c.Not, depth+1)
	}
	if c.Type == "" || c.Value == "" {
		return errors.New("叶子节点需要 type 与 value")
	}
	switch c.Type {
	case "header", "body", "title", "server", "status", "icon_hash":
	default:
		return errors.New("不支持的叶子类型: " + c.Type)
	}
	if c.Type == "header" && c.Key == "" {
		return errors.New("header 叶子需要 key")
	}
	switch c.Op {
	case "", "contains", "equals", "prefix", "regex":
	case "eq", "==", "startswith", "re":
	default:
		return errors.New("不支持的操作符: " + c.Op)
	}
	if c.Op == "regex" {
		if _, err := regexp.Compile(c.Value); err != nil {
			return errors.New("正则无效: " + err.Error())
		}
	}
	return nil
}

func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return s != ""
}
