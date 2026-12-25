package service

// 指纹候选（被动学习最小闭环，2026-12-25）：信息收集每次采集都已把 favicon 的
// mmh3 落在 sites.icon_mmh3（schema_icon.sql），聚类即「同 favicon 的站点群」——
// 同图标基本等于同一应用（Shodan / EHole 的 icon_hash 同款思路）。流水线全被动、
// 零额外发包，分三步：
//
//  1. 聚类：簇内站点数 ≥ fpCandidateMinSites，且至少一个站点没有任何指纹命中
//     （现有规则没覆盖的才值得成为候选，repo 层 SQL HAVING 完成判别）；
//  2. 排除：图标哈希字面量已被任何启用规则引用的簇跳过（icon_hash / icon_md5 /
//     icon_sha256 字面量扫描，best-effort；条件树规则靠上一步的命中兜底）；
//  3. 待审：候选只是 fingerprint_candidates 表里的一行，管理员在指纹库页确认后
//     才生成 source='learned' 的规则并失效匹配缓存——指纹相似 ≠ 漏洞存在，
//     自动产物不过人工确认门就不参与匹配（铁律 5）。
//
// 硬规则 13（为什么自研）：调研结论与出处写在 internal/recon/fingerprint/rules.go
// 的 SourceLearned 注释里——没有可复用的现成实现。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
	"github.com/c1ayooo/4zreark/repo"
)

// fpCandidateKindIcon 最小闭环唯一的候选类型：同 favicon 聚类。
const fpCandidateKindIcon = "icon_mmh3"

// fpCandidateMinSites 判别性阈值：同图标站点少于这个数不生成候选，
// 避免把「恰好两张站用了同一张占位图」当发现。
const fpCandidateMinSites = 3

// FingerprintCandidateService 指纹候选服务。
type FingerprintCandidateService struct{}

func NewFingerprintCandidateService() *FingerprintCandidateService {
	return &FingerprintCandidateService{}
}

// Run 跑一轮候选分析，返回（新增/刷新的候选数，扫描过的簇数）。
func (s *FingerprintCandidateService) Run(ctx context.Context) (created int, scanned int, err error) {
	r := repo.Default()
	if r == nil {
		return 0, 0, errors.New("数据层未初始化")
	}
	repoC := r.FingerprintCandidate()

	exprs, err := repoC.EnabledRuleExpressions(ctx)
	if err != nil {
		return 0, 0, err
	}
	covered := extractIconRuleLiterals(exprs)

	clusters, err := repoC.IconCandidateClusters(ctx, fpCandidateMinSites)
	if err != nil {
		return 0, 0, err
	}
	for _, cl := range clusters {
		scanned++
		key := strconv.FormatInt(cl.Mmh3, 10)
		if covered[key] {
			continue
		}
		expr := fmt.Sprintf(`icon_hash=="%s"`, key)
		// 表达式先过解析器，绝不带病入库（对齐模板仓导入的校验纪律）。
		if _, perr := reconfp.ParseExpression(expr); perr != nil {
			continue
		}
		cand := &repo.FpCandidate{
			Kind:          fpCandidateKindIcon,
			FeatureKey:    fpCandidateKindIcon + ":" + key,
			SuggestedName: suggestCandidateName(cl.Samples),
			DslExpr:       expr,
			SiteCount:     cl.SiteCount,
			HitSiteCount:  cl.HitSiteCount,
			Samples:       cl.Samples,
		}
		if _, uerr := repoC.UpsertPending(ctx, cand); uerr != nil {
			return created, scanned, uerr
		}
		created++
	}
	if created > 0 {
		log.Printf("[fingerprint-candidates] 候选分析完成：扫描簇 %d，新增/刷新候选 %d（待人工确认）", scanned, created)
	}
	return created, scanned, nil
}

// Confirm 确认候选：生成 source='learned' 规则（名字优先取入参，其次标题建议），
// 并失效匹配缓存让它立即参与扫描。只有 pending 行能被确认。
func (s *FingerprintCandidateService) Confirm(ctx context.Context, id int64, ruleName string) (*repo.FpCandidate, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	repoC := r.FingerprintCandidate()
	cand, err := repoC.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cand.Status != repo.FpCandidatePending {
		return nil, fmt.Errorf("候选已处置（%s），不能再确认", cand.Status)
	}
	name := strings.TrimSpace(ruleName)
	if name == "" {
		name = strings.TrimSpace(cand.SuggestedName)
	}
	if name == "" {
		return nil, errors.New("该候选没有可用的名称建议，请填写规则名")
	}
	if _, perr := reconfp.ParseExpression(cand.DslExpr); perr != nil {
		return nil, fmt.Errorf("候选表达式校验失败: %w", perr)
	}
	ruleID, err := repoC.CreateLearnedRule(ctx, name, "icon", cand.DslExpr, fpRuleHash(name, cand.DslExpr))
	if err != nil {
		return nil, err
	}
	if err := repoC.MarkReviewed(ctx, id, repo.FpCandidateConfirmed, ruleID); err != nil {
		return nil, err
	}
	// 学习到的规则立即生效：失效治理域规则缓存（扫描侧 60s TTL 同被失效）。
	NewFingerprintService().Invalidate()
	log.Printf("[fingerprint-candidates] 候选 #%d 已确认为规则 %q（%s）", id, name, cand.DslExpr)
	return repoC.Get(ctx, id)
}

// Reject 驳回候选：标记后不再复现（UpsertPending 不碰非 pending 行）。
func (s *FingerprintCandidateService) Reject(ctx context.Context, id int64) error {
	r := repo.Default()
	if r == nil {
		return errors.New("数据层未初始化")
	}
	return r.FingerprintCandidate().MarkReviewed(ctx, id, repo.FpCandidateRejected, "")
}

// List 候选列表（status 为空 = 全部，pending 在前）。
func (s *FingerprintCandidateService) List(ctx context.Context, status string, page, pageSize int) ([]*repo.FpCandidate, int64, error) {
	r := repo.Default()
	if r == nil {
		return nil, 0, errors.New("数据层未初始化")
	}
	return r.FingerprintCandidate().List(ctx, status, page, pageSize)
}

// fpIconLiteralRe 从 DSL 表达式里抠图标哈希字面量。覆盖 icon_hash / icon_md5 /
// icon_sha256 及其无下划线别名，= 与 == 两种写法；~=（正则）不收——图标哈希不会用正则写。
var fpIconLiteralRe = regexp.MustCompile(`(?i)icon_?(?:hash|md5|sha256)\s*==?\s*"([^"]+)"`)

// extractIconRuleLiterals 从启用规则表达式集合提取图标哈希字面量集合。
func extractIconRuleLiterals(exprs []string) map[string]bool {
	out := make(map[string]bool, 64)
	for _, expr := range exprs {
		for _, m := range fpIconLiteralRe.FindAllStringSubmatch(expr, -1) {
			out[strings.TrimSpace(m[1])] = true
		}
	}
	return out
}

// suggestCandidateName 从样例站点标题里挑一个像产品名的字符串。挑不出来就空着，
// 确认时必须人工填名——宁可空也不要拿「首页」这种词污染规则库。
func suggestCandidateName(samples []repo.FpCandidateSite) string {
	best := ""
	for _, s := range samples {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		title := strings.TrimSpace(s.Title)
		if !candidateNameUsable(title, host) {
			continue
		}
		if len([]rune(title)) > len([]rune(best)) {
			best = title
		}
	}
	if len([]rune(best)) > 40 {
		best = string([]rune(best)[:40])
	}
	return best
}

// candidateNameUsable 标题可用性：长度 2–40、含字母/数字、不含 URL scheme、
// 不是站点 host 本身或其主体、不是纯标点。
func candidateNameUsable(title, host string) bool {
	n := len([]rune(title))
	if n < 2 || n > 60 {
		return false
	}
	lower := strings.ToLower(title)
	if strings.Contains(lower, "://") {
		return false
	}
	hasAlnum := false
	for _, r := range title {
		if isAlnumRune(r) {
			hasAlnum = true
			break
		}
	}
	if !hasAlnum {
		return false
	}
	if host != "" {
		if lower == host {
			return false
		}
		hostBody := host
		if i := strings.Index(hostBody, "."); i > 0 {
			hostBody = hostBody[:i]
		}
		if lower == hostBody {
			return false
		}
	}
	return true
}

func isAlnumRune(r rune) bool {
	// unicode.IsLetter 覆盖 CJK（「禅道」算有字母），同时把 em-dash / emoji 这类
	// 符号排除在外——它们码点大于 127 但不是字母。
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}
