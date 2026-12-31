package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/scanner/webscan"
)

// 敏感规则运营层（独立实现）：持久化规则的 CRUD、启停、正则测试、扫描器动态
// 规则刷新、结果统计与命中原文/上下文回查。
//
// 数据流：
//   - sensitive_rules 表是规则唯一事实源；NewSensitiveRuleService / InitSensitiveRules
//     尽力建表、幂等写入内置规则并把启用的规则下发到 webscan 动态规则集。
//   - 每次 CRUD / 启停成功后刷新扫描器规则（失败只记日志，不回滚已落库的规则；
//     可调用 RefreshSensitiveRules / POST /api/sensitive-rules/refresh 重试）。
//   - 扫描结果仍写 scan_results(type='sensitive')，data 追加受限的 context / line /
//     body_excerpt / body_truncated / body_size 字段，本服务只做统计与回查。
//
// 限制：
//   - worker 角色不持有数据库连接，无法在进程内加载 DB 规则；自定义规则只在持有
//     数据库的控制面（master/all）进程内生效，worker 节点继续使用内置/配置规则。
//   - 动态规则集是进程内状态，多实例部署时各自刷新（重启或调用 refresh 接口即可同步）。
const (
	SensitiveRuleNameMaxLen        = 64
	SensitivePatternMaxLen         = 1024
	SensitiveRuleDescMaxLen        = 500
	SensitiveRuleCategoryMaxLen    = 32
	SensitiveRuleTestMaxBytes      = 64 * 1024
	SensitiveRuleTestMaxMatches    = 20
	SensitiveRuleTestValueMaxBytes = 200
	SensitiveRuleStatsDefaultDays  = 30
	SensitiveRuleStatsMaxDays      = 3650
	SensitiveRuleTopURLs           = 10
	SensitiveRuleDefaultColor      = "#2f54eb"
	SensitiveRuleDefaultCategory   = "custom"
	SensitiveRuleDefaultSeverity   = "medium"
)

var (
	// ErrSensitiveRuleInvalid 表示请求参数/规则定义不合法（HTTP 400）。
	ErrSensitiveRuleInvalid = errors.New("敏感规则参数不合法")
	// ErrSensitiveRuleNotFound 表示规则不存在（HTTP 404）。
	ErrSensitiveRuleNotFound = errors.New("敏感规则不存在")
	// ErrSensitiveRuleDuplicate 表示规则名称已存在（HTTP 409）。
	ErrSensitiveRuleDuplicate = errors.New("敏感规则名称已存在")
	// ErrSensitiveRuleBuiltin 表示对内置规则执行了受保护操作（删除/改名，HTTP 403/409）。
	ErrSensitiveRuleBuiltin = errors.New("内置规则不允许删除或改名，可以停用")
	// ErrSensitiveResultNotFound 表示敏感结果不存在或不属于指定任务（HTTP 404）。
	ErrSensitiveResultNotFound = errors.New("敏感信息结果不存在")
)

var sensitiveRuleColorRe = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)

// SensitiveRulePatch 是创建/更新规则的请求体（字段缺省表示不修改；创建时 name、pattern 必填）。
type SensitiveRulePatch struct {
	Name        *string `json:"name"`
	Pattern     *string `json:"pattern"`
	Severity    *string `json:"severity"`
	Color       *string `json:"color"`
	Category    *string `json:"category"`
	Description *string `json:"description"`
	Enabled     *bool   `json:"enabled"`
}

// BuiltinSensitiveRules 返回内置敏感规则种子（独立编写的常见敏感模式）。
// 每次调用返回新副本，调用方修改不会污染种子；builtin=true，默认启用。
// service 初始化时按 name ON CONFLICT DO NOTHING 幂等落库，不覆盖运营台的启停/修改。
func BuiltinSensitiveRules() []*repo.SensitiveRule {
	return []*repo.SensitiveRule{
		{
			Name:        "builtin_aws_access_key_id",
			Pattern:     `\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`,
			Severity:    "high",
			Color:       "#fa8c16",
			Category:    "cloud",
			Description: "AWS Access Key ID（AKIA/ASIA/AIDA/AROA 前缀加 16 位大写字母数字）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_alibaba_access_key_id",
			Pattern:     `\bLTAI[0-9A-Za-z]{12,28}\b`,
			Severity:    "high",
			Color:       "#fa8c16",
			Category:    "cloud",
			Description: "阿里云 AccessKey ID（LTAI 前缀）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_tencent_cloud_secret_id",
			Pattern:     `\bAKID[0-9A-Za-z]{30,44}\b`,
			Severity:    "high",
			Color:       "#fa8c16",
			Category:    "cloud",
			Description: "腾讯云 SecretId（AKID 前缀）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_google_api_key",
			Pattern:     `\bAIza[0-9A-Za-z_\-]{35}\b`,
			Severity:    "high",
			Color:       "#fa8c16",
			Category:    "cloud",
			Description: "Google API Key（AIza 前缀加 35 位字符）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_private_key_block",
			Pattern:     `-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
			Severity:    "critical",
			Color:       "#cf1322",
			Category:    "key_material",
			Description: "PEM 私钥块起始标记（RSA/EC/OpenSSH/PGP 等）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_jwt",
			Pattern:     `\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`,
			Severity:    "medium",
			Color:       "#1677ff",
			Category:    "token",
			Description: "JWT（三段式 base64url，常见于前端源码或调试页）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_db_connection_string",
			Pattern:     `(?i)\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|oracle|clickhouse|jdbc:[a-z0-9]+)://[^\s'"@/:<>]+:[^\s'"@<>]+@[^\s'"<>]+`,
			Severity:    "critical",
			Color:       "#cf1322",
			Category:    "database",
			Description: "带账号密码的数据库/消息队列连接串（user:password@host）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_hardcoded_password",
			Pattern:     `(?i)\b(?:password|passwd|pwd|passphrase)\s*(?:=|:=|:)\s*["'][^"'\s]{6,}["']`,
			Severity:    "high",
			Color:       "#fa541c",
			Category:    "credential",
			Description: "源码/配置中的硬编码密码赋值（键名 password/passwd/pwd/passphrase + 引号字符串）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_bearer_token",
			Pattern:     `(?i)\bAuthorization\s*[:=]\s*["']?Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*`,
			Severity:    "high",
			Color:       "#722ed1",
			Category:    "token",
			Description: "Authorization 请求头/赋值中写死的 Bearer token（20 位以上）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_github_token",
			Pattern:     `\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b`,
			Severity:    "critical",
			Color:       "#531dab",
			Category:    "token",
			Description: "GitHub 个人访问令牌（ghp_/gho_/ghu_/ghs_/ghr_ 或 github_pat_）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_slack_webhook",
			Pattern:     `https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`,
			Severity:    "high",
			Color:       "#13c2c2",
			Category:    "token",
			Description: "Slack Incoming Webhook URL（可直接向频道发消息）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_openai_style_secret_key",
			Pattern:     `\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b`,
			Severity:    "high",
			Color:       "#13c2c2",
			Category:    "token",
			Description: "sk- 前缀 API 密钥（OpenAI 等行业常见格式）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_stripe_secret_key",
			Pattern:     `\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b`,
			Severity:    "critical",
			Color:       "#722ed1",
			Category:    "token",
			Description: "Stripe 线上密钥（sk_live_/rk_live_ 前缀）",
			Enabled:     true,
			Builtin:     true,
		},
		{
			Name:        "builtin_cn_id_card",
			Pattern:     `\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`,
			Severity:    "medium",
			Color:       "#eb2f96",
			Category:    "pii",
			Description: "中国大陆 18 位居民身份证号（出生日期段加校验位形态）",
			Enabled:     true,
			Builtin:     true,
		},
	}
}

// CompileSensitivePattern 校验并编译敏感规则表达式。
// 拒绝：空、超过 SensitivePatternMaxLen 字节、无法编译、能匹配空字符串（必然海量误报）。
// Go regexp 是 RE2 实现，匹配时间与输入长度线性相关，无回溯爆炸；再配合请求体
// 大小上限（SensitiveRuleTestMaxBytes）与匹配条数上限（SensitiveRuleTestMaxMatches）。
func CompileSensitivePattern(pattern string) (*regexp.Regexp, error) {
	// 纯空白表达式同样视为空：编译虽然能通过，但对扫描与试跑都没有意义。
	if strings.TrimSpace(pattern) == "" {
		return nil, fmt.Errorf("%w: 匹配表达式不能为空", ErrSensitiveRuleInvalid)
	}
	if len(pattern) > SensitivePatternMaxLen {
		return nil, fmt.Errorf("%w: 匹配表达式过长（上限 %d 字节）", ErrSensitiveRuleInvalid, SensitivePatternMaxLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("%w: 匹配表达式无法编译: %v", ErrSensitiveRuleInvalid, err)
	}
	if re.MatchString("") {
		return nil, fmt.Errorf("%w: 匹配表达式不能匹配空字符串", ErrSensitiveRuleInvalid)
	}
	return re, nil
}

// ValidateSensitiveRule 校验并规范化规则字段（原地修改 severity 为小写、补默认色/分类）。
// base 非空表示更新：此时允许 pattern 保持不变（仍会重新校验）。
func ValidateSensitiveRule(rule *repo.SensitiveRule) error {
	if rule == nil {
		return fmt.Errorf("%w: 规则不能为空", ErrSensitiveRuleInvalid)
	}
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" {
		return fmt.Errorf("%w: 规则名称不能为空", ErrSensitiveRuleInvalid)
	}
	if utf8.RuneCountInString(rule.Name) > SensitiveRuleNameMaxLen {
		return fmt.Errorf("%w: 规则名称过长（上限 %d 个字符）", ErrSensitiveRuleInvalid, SensitiveRuleNameMaxLen)
	}
	for _, r := range rule.Name {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: 规则名称不能包含控制字符", ErrSensitiveRuleInvalid)
		}
	}

	rule.Pattern = strings.TrimSpace(rule.Pattern)
	if _, err := CompileSensitivePattern(rule.Pattern); err != nil {
		return err
	}

	rule.Severity = strings.ToLower(strings.TrimSpace(rule.Severity))
	if rule.Severity == "" {
		rule.Severity = SensitiveRuleDefaultSeverity
	}
	switch rule.Severity {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("%w: severity 只能是 critical/high/medium/low/info", ErrSensitiveRuleInvalid)
	}

	rule.Color = strings.TrimSpace(rule.Color)
	if rule.Color == "" {
		rule.Color = SensitiveRuleDefaultColor
	}
	if !sensitiveRuleColorRe.MatchString(rule.Color) {
		return fmt.Errorf("%w: color 需为 #RGB、#RRGGBB 或 #RRGGBBAA", ErrSensitiveRuleInvalid)
	}

	rule.Category = strings.TrimSpace(rule.Category)
	if rule.Category == "" {
		rule.Category = SensitiveRuleDefaultCategory
	}
	if utf8.RuneCountInString(rule.Category) > SensitiveRuleCategoryMaxLen {
		return fmt.Errorf("%w: 分类过长（上限 %d 个字符）", ErrSensitiveRuleInvalid, SensitiveRuleCategoryMaxLen)
	}
	for _, r := range rule.Category {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: 分类不能包含控制字符", ErrSensitiveRuleInvalid)
		}
	}

	rule.Description = strings.TrimSpace(rule.Description)
	if utf8.RuneCountInString(rule.Description) > SensitiveRuleDescMaxLen {
		return fmt.Errorf("%w: 描述过长（上限 %d 个字符）", ErrSensitiveRuleInvalid, SensitiveRuleDescMaxLen)
	}
	return nil
}

// BuildSensitiveRule 把请求补丁合并到基准规则（base=nil 表示新建）并完成校验。
// 内置规则（base.Builtin）不允许改名；builtin 标记只由种子写入，请求不能设置。
func BuildSensitiveRule(patch SensitiveRulePatch, base *repo.SensitiveRule) (*repo.SensitiveRule, error) {
	var rule repo.SensitiveRule
	if base != nil {
		rule = *base
	} else {
		rule.Severity = SensitiveRuleDefaultSeverity
		rule.Color = SensitiveRuleDefaultColor
		rule.Category = SensitiveRuleDefaultCategory
		rule.Enabled = true
	}
	if patch.Name != nil {
		name := strings.TrimSpace(*patch.Name)
		if base != nil && base.Builtin && name != base.Name {
			return nil, fmt.Errorf("%w: 内置规则不允许改名", ErrSensitiveRuleBuiltin)
		}
		rule.Name = name
	}
	if patch.Pattern != nil {
		rule.Pattern = *patch.Pattern
	}
	if patch.Severity != nil {
		rule.Severity = *patch.Severity
	}
	if patch.Color != nil {
		rule.Color = *patch.Color
	}
	if patch.Category != nil {
		rule.Category = *patch.Category
	}
	if patch.Description != nil {
		rule.Description = *patch.Description
	}
	if patch.Enabled != nil {
		rule.Enabled = *patch.Enabled
	}
	if err := ValidateSensitiveRule(&rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

// SensitivePatternTestMatch 是一次测试匹配（value 截断到 200 字节；start/end 为字节偏移）。
type SensitivePatternTestMatch struct {
	Value string `json:"value"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// SensitivePatternTestResult 是 POST /sensitive-rules/test 的响应体。
type SensitivePatternTestResult struct {
	Matched    bool                        `json:"matched"`
	Count      int                         `json:"count"`
	Truncated  bool                        `json:"truncated"`
	Pattern    string                      `json:"pattern"`
	Matches    []SensitivePatternTestMatch `json:"matches"`
	DurationMS int64                       `json:"duration_ms"`
}

// TestSensitivePattern 用 Go regexp 在受限文本上测试规则：文本上限 64KB、
// 最多返回 20 条命中（超过时 truncated=true）。不访问数据库、不加载/修改扫描器规则。
func TestSensitivePattern(pattern, text string) (*SensitivePatternTestResult, error) {
	pattern = strings.TrimSpace(pattern)
	re, err := CompileSensitivePattern(pattern)
	if err != nil {
		return nil, err
	}
	if len(text) > SensitiveRuleTestMaxBytes {
		return nil, fmt.Errorf("%w: 待测文本过长（上限 %d 字节）", ErrSensitiveRuleInvalid, SensitiveRuleTestMaxBytes)
	}
	start := time.Now()
	locs := re.FindAllStringIndex(text, SensitiveRuleTestMaxMatches+1)
	truncated := len(locs) > SensitiveRuleTestMaxMatches
	if truncated {
		locs = locs[:SensitiveRuleTestMaxMatches]
	}
	res := &SensitivePatternTestResult{
		Pattern:   pattern,
		Matched:   len(locs) > 0,
		Count:     len(locs),
		Truncated: truncated,
		Matches:   make([]SensitivePatternTestMatch, 0, len(locs)),
	}
	for _, loc := range locs {
		res.Matches = append(res.Matches, SensitivePatternTestMatch{
			Value: truncateSensitiveRunes(text[loc[0]:loc[1]], SensitiveRuleTestValueMaxBytes),
			Start: loc[0],
			End:   loc[1],
		})
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// SensitivePatternStat 是按规则（pattern）聚合的统计行。
type SensitivePatternStat struct {
	Pattern    string `json:"pattern"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	Severity   string `json:"severity"`
	Color      string `json:"color"`
	Builtin    bool   `json:"builtin"`
	Configured bool   `json:"configured"`
	Hits       int64  `json:"hits"`
	Matches    int64  `json:"matches"`
}

// SensitiveSeverityStat 是按严重级别聚合的统计行。
type SensitiveSeverityStat struct {
	Severity string `json:"severity"`
	Hits     int64  `json:"hits"`
	Matches  int64  `json:"matches"`
}

// SensitiveURLStat 是按 URL 聚合的统计行（Top N）。
type SensitiveURLStat struct {
	URL     string `json:"url"`
	Hits    int64  `json:"hits"`
	Matches int64  `json:"matches"`
}

// SensitiveRuleStats 是 GET /sensitive-rules/stats 的响应体。
type SensitiveRuleStats struct {
	TotalHits    int64                   `json:"total_hits"`
	TotalMatches int64                   `json:"total_matches"`
	ByPattern    []SensitivePatternStat  `json:"by_pattern"`
	BySeverity   []SensitiveSeverityStat `json:"by_severity"`
	TopURLs      []SensitiveURLStat      `json:"top_urls"`
	Days         int                     `json:"days"`
	ProjectID    int64                   `json:"project_id"`
	TaskID       string                  `json:"task_id"`
}

// ClampSensitiveStatsDays 规范化统计天数：<=0 取默认 30，>3650 截到 3650。
func ClampSensitiveStatsDays(days int) int {
	if days <= 0 {
		return SensitiveRuleStatsDefaultDays
	}
	if days > SensitiveRuleStatsMaxDays {
		return SensitiveRuleStatsMaxDays
	}
	return days
}

// BuildSensitiveRuleStats 把仓储分组结果与规则元数据合并成统计响应（纯函数）：
// 按规则表补齐 name/category/severity/color/builtin（规则已删除则 Configured=false），
// 三个维度都按 hits 降序、key 升序排列，TopURLs 截到 topN 条。
func BuildSensitiveRuleStats(raw *repo.SensitiveStatsRaw, rules []*repo.SensitiveRule, topN int) *SensitiveRuleStats {
	if topN <= 0 {
		topN = SensitiveRuleTopURLs
	}
	stats := &SensitiveRuleStats{
		ByPattern:  make([]SensitivePatternStat, 0),
		BySeverity: make([]SensitiveSeverityStat, 0),
		TopURLs:    make([]SensitiveURLStat, 0),
	}
	if raw == nil {
		return stats
	}
	ruleByName := make(map[string]*repo.SensitiveRule, len(rules))
	for _, rule := range rules {
		if rule != nil {
			ruleByName[rule.Name] = rule
		}
	}

	for _, g := range raw.ByPattern {
		ps := SensitivePatternStat{
			Pattern:  g.Key,
			Name:     g.Key,
			Severity: "unknown",
			Hits:     g.Hits,
			Matches:  g.Matches,
		}
		if rule, ok := ruleByName[g.Key]; ok {
			ps.Name = rule.Name
			ps.Category = rule.Category
			ps.Severity = rule.Severity
			ps.Color = rule.Color
			ps.Builtin = rule.Builtin
			ps.Configured = true
		}
		stats.ByPattern = append(stats.ByPattern, ps)
	}
	sort.SliceStable(stats.ByPattern, func(i, j int) bool {
		if stats.ByPattern[i].Hits != stats.ByPattern[j].Hits {
			return stats.ByPattern[i].Hits > stats.ByPattern[j].Hits
		}
		return stats.ByPattern[i].Pattern < stats.ByPattern[j].Pattern
	})

	for _, g := range raw.BySeverity {
		stats.BySeverity = append(stats.BySeverity, SensitiveSeverityStat{Severity: g.Key, Hits: g.Hits, Matches: g.Matches})
	}
	sort.SliceStable(stats.BySeverity, func(i, j int) bool {
		if stats.BySeverity[i].Hits != stats.BySeverity[j].Hits {
			return stats.BySeverity[i].Hits > stats.BySeverity[j].Hits
		}
		return stats.BySeverity[i].Severity < stats.BySeverity[j].Severity
	})

	urls := make([]SensitiveURLStat, 0, len(raw.ByURL))
	for _, g := range raw.ByURL {
		urls = append(urls, SensitiveURLStat{URL: g.Key, Hits: g.Hits, Matches: g.Matches})
	}
	sort.SliceStable(urls, func(i, j int) bool {
		if urls[i].Hits != urls[j].Hits {
			return urls[i].Hits > urls[j].Hits
		}
		return urls[i].URL < urls[j].URL
	})
	if len(urls) > topN {
		urls = urls[:topN]
	}
	stats.TopURLs = append(stats.TopURLs, urls...)

	// 总量口径：hits 取各 severity 之和（缺失时退化为 pattern 之和）；
	// matches 取各 pattern 之和（缺失时退化为 severity 之和），避免两处重复相加。
	for _, g := range raw.ByPattern {
		stats.TotalMatches += g.Matches
	}
	if len(raw.ByPattern) == 0 {
		for _, g := range raw.BySeverity {
			stats.TotalMatches += g.Matches
		}
	}
	for _, g := range raw.BySeverity {
		stats.TotalHits += g.Hits
	}
	if len(raw.BySeverity) == 0 {
		for _, g := range raw.ByPattern {
			stats.TotalHits += g.Hits
		}
	}
	return stats
}

// SensitiveEvidence 是 GET /sensitive-results/:result_id/body 的响应体：
// 命中原文（matches）、首个命中上下文（context/line）与响应体原文快照
// （body_excerpt，上限 256KB；body_truncated 表示是否被截断，body_size 为截断前长度）。
// 历史结果若没有 context/body_excerpt，这两个字段为空串、body_captured=false。
type SensitiveEvidence struct {
	ResultID          string    `json:"result_id"`
	TaskID            string    `json:"task_id"`
	URL               string    `json:"url"`
	Target            string    `json:"target"`
	Type              string    `json:"type"`
	Pattern           string    `json:"pattern"`
	Severity          string    `json:"severity"`
	Location          string    `json:"location"`
	Matches           []string  `json:"matches"`
	Context           string    `json:"context"`
	Line              int       `json:"line"`
	BodyExcerpt       string    `json:"body_excerpt"`
	BodyTruncated     bool      `json:"body_truncated"`
	BodySize          int       `json:"body_size"`
	BodyCaptured      bool      `json:"body_captured"`
	CaptureLimitBytes int       `json:"capture_limit_bytes"`
	CreatedAt         time.Time `json:"created_at"`
}

func sensitiveEvidenceString(data map[string]interface{}, key string) string {
	if data == nil {
		return ""
	}
	if v, ok := data[key].(string); ok {
		return v
	}
	return ""
}

func sensitiveEvidenceInt(data map[string]interface{}, key string) int {
	if data == nil {
		return 0
	}
	switch v := data[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}

func sensitiveEvidenceBool(data map[string]interface{}, key string) bool {
	if data == nil {
		return false
	}
	if v, ok := data[key].(bool); ok {
		return v
	}
	return false
}

func sensitiveEvidenceStrings(data map[string]interface{}, key string) []string {
	out := make([]string, 0)
	if data == nil {
		return out
	}
	switch v := data[key].(type) {
	case []string:
		out = append(out, v...)
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// BuildSensitiveEvidence 把 scan_results.data 的 JSON 对象转换为回查响应（纯函数）。
// 额外做一次长度防御：body_excerpt 超过 256KB 时截断并置 body_truncated=true。
func BuildSensitiveEvidence(resultID, taskID string, data map[string]interface{}, createdAt time.Time) *SensitiveEvidence {
	ev := &SensitiveEvidence{
		ResultID:          resultID,
		TaskID:            taskID,
		URL:               sensitiveEvidenceString(data, "url"),
		Target:            sensitiveEvidenceString(data, "target"),
		Type:              sensitiveEvidenceString(data, "type"),
		Pattern:           sensitiveEvidenceString(data, "pattern"),
		Severity:          sensitiveEvidenceString(data, "severity"),
		Location:          sensitiveEvidenceString(data, "location"),
		Matches:           sensitiveEvidenceStrings(data, "matches"),
		Context:           sensitiveEvidenceString(data, "context"),
		Line:              sensitiveEvidenceInt(data, "line"),
		BodyExcerpt:       sensitiveEvidenceString(data, "body_excerpt"),
		BodyTruncated:     sensitiveEvidenceBool(data, "body_truncated"),
		BodySize:          sensitiveEvidenceInt(data, "body_size"),
		CaptureLimitBytes: webscan.SensitiveBodyStoreLimit,
		CreatedAt:         createdAt,
	}
	if len(ev.BodyExcerpt) > webscan.SensitiveBodyStoreLimit {
		ev.BodyExcerpt = truncateSensitiveRunes(ev.BodyExcerpt, webscan.SensitiveBodyStoreLimit)
		ev.BodyTruncated = true
	}
	ev.BodyCaptured = ev.BodyExcerpt != ""
	return ev
}

// truncateSensitiveRunes 按字节上限截断字符串且不切断 UTF-8 字符。
func truncateSensitiveRunes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// SensitiveRuleService 是敏感规则运营层服务。
type SensitiveRuleService struct {
	rules   repo.SensitiveRuleRepo
	refresh func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error)
}

// 每个仓储实例只做一次内置种子写入；用 map 而非 sync.Once，测试注入新假仓储时仍会种子。
var (
	sensitiveRuleSeedMu     sync.Mutex
	sensitiveRuleSeededRepo = make(map[repo.SensitiveRuleRepo]bool)
)

// NewSensitiveRuleService 创建服务并尽力初始化：Default() 可用时建表、写入内置种子、
// 把启用规则加载到 webscan 动态规则集。数据库尚未初始化时静默跳过，不 panic，
// 后续首次调用（或 InitSensitiveRules / RefreshSensitiveRules）会重试。
func NewSensitiveRuleService() *SensitiveRuleService {
	s := &SensitiveRuleService{}
	s.initBestEffort()
	return s
}

// NewSensitiveRuleServiceWithRepo 用指定仓储构造服务（不自动初始化、不访问 Default()），
// 主要供单测注入假仓储或嵌入方显式控制初始化时机。
func NewSensitiveRuleServiceWithRepo(r repo.SensitiveRuleRepo) *SensitiveRuleService {
	return &SensitiveRuleService{rules: r}
}

func (s *SensitiveRuleService) repoOrNil() repo.SensitiveRuleRepo {
	if s != nil && s.rules != nil {
		return s.rules
	}
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return nil
	}
	return r.SensitiveRules()
}

func (s *SensitiveRuleService) requireRepo() (repo.SensitiveRuleRepo, error) {
	r := s.repoOrNil()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r, nil
}

func (s *SensitiveRuleService) initBestEffort() {
	r := s.repoOrNil()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.ensureSeeded(ctx, r); err != nil {
		log.Printf("[sensitive-rules] 初始化未完成（首次调用时会重试）: %v", err)
		return
	}
	s.tryRefresh(ctx, r)
}

// ensureSeeded 确保表存在并幂等写入内置规则（每个仓储实例只写一次，失败下次重试）。
func (s *SensitiveRuleService) ensureSeeded(ctx context.Context, r repo.SensitiveRuleRepo) error {
	if err := r.EnsureSchema(ctx); err != nil {
		return err
	}
	sensitiveRuleSeedMu.Lock()
	defer sensitiveRuleSeedMu.Unlock()
	if sensitiveRuleSeededRepo[r] {
		return nil
	}
	if _, err := r.SeedBuiltin(ctx, BuiltinSensitiveRules()); err != nil {
		return err
	}
	sensitiveRuleSeededRepo[r] = true
	return nil
}

func (s *SensitiveRuleService) refreshFunc() func(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) {
	if s != nil && s.refresh != nil {
		return s.refresh
	}
	return refreshSensitivePatterns
}

// tryRefresh 刷新扫描器动态规则；失败只记日志（规则已落库，不回滚），
// 返回刷新后的启用规则数（失败时为 0）。
func (s *SensitiveRuleService) tryRefresh(ctx context.Context, r repo.SensitiveRuleRepo) int {
	n, err := s.refreshFunc()(ctx, r)
	if err != nil {
		log.Printf("[sensitive-rules] 刷新扫描器动态规则失败: %v", err)
		return 0
	}
	log.Printf("[sensitive-rules] 扫描器动态规则已刷新: %d 条", n)
	return n
}

// refreshSensitivePatterns 从仓储读取规则并下发到 webscan：
//   - 有启用规则：彻底替换为启用的规则子集（停用的即刻不再命中）；
//   - 无启用规则但规则表非空（全部停用）：安装空规则集，停止敏感匹配；
//   - 规则表为空（被清空且尚未重新种子）：回退到内置/配置规则，避免检测能力凭空消失。
func refreshSensitivePatterns(ctx context.Context, r repo.SensitiveRuleRepo) (int, error) {
	enabled, err := r.ListEnabled(ctx)
	if err != nil {
		return 0, err
	}
	if len(enabled) == 0 {
		all, err := r.List(ctx, repo.SensitiveRuleFilter{})
		if err != nil {
			return 0, err
		}
		if len(all) == 0 {
			webscan.ClearDynamicSensitivePatterns()
			return 0, nil
		}
	}
	patterns := make([]webscan.DynamicSensitivePattern, 0, len(enabled))
	for _, rule := range enabled {
		if rule == nil {
			continue
		}
		typ := strings.TrimSpace(rule.Category)
		if typ == "" {
			typ = "sensitive"
		}
		patterns = append(patterns, webscan.DynamicSensitivePattern{
			Name:     rule.Name,
			Pattern:  rule.Pattern,
			Type:     typ,
			Severity: rule.Severity,
		})
	}
	return webscan.SetDynamicSensitivePatterns(patterns)
}

// InitSensitiveRules 是推荐在控制面启动初始化阶段调用的入口：建表、幂等写入内置规则、
// 把启用规则加载到扫描器，并返回生效规则数。可安全重复调用。
func InitSensitiveRules(ctx context.Context) (int, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return 0, errors.New("数据层未初始化")
	}
	s := &SensitiveRuleService{}
	sr := r.SensitiveRules()
	if err := s.ensureSeeded(ctx, sr); err != nil {
		return 0, err
	}
	return refreshSensitivePatterns(ctx, sr)
}

// RefreshSensitiveRules 从默认仓储重新加载启用规则到 webscan 动态规则集，
// 返回生效规则数。供 CRUD 之外的场景（启动/重试/多实例同步）显式刷新。
func RefreshSensitiveRules(ctx context.Context) (int, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return 0, errors.New("数据层未初始化")
	}
	s := &SensitiveRuleService{}
	sr := r.SensitiveRules()
	if err := s.ensureSeeded(ctx, sr); err != nil {
		return 0, err
	}
	return refreshSensitivePatterns(ctx, sr)
}

// ListRules 按条件列出规则（search 匹配名称/描述/分类/表达式，category 精确匹配）。
func (s *SensitiveRuleService) ListRules(ctx context.Context, search string, enabled *bool, category string) ([]*repo.SensitiveRule, error) {
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return nil, err
	}
	rules, err := r.List(ctx, repo.SensitiveRuleFilter{
		Search:   strings.TrimSpace(search),
		Enabled:  enabled,
		Category: strings.TrimSpace(category),
	})
	if err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []*repo.SensitiveRule{}
	}
	return rules, nil
}

// CreateRule 新建自定义规则（builtin=false，名称/表达式必填且校验），成功后刷新扫描器。
func (s *SensitiveRuleService) CreateRule(ctx context.Context, patch SensitiveRulePatch) (*repo.SensitiveRule, error) {
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return nil, err
	}
	rule, err := BuildSensitiveRule(patch, nil)
	if err != nil {
		return nil, err
	}
	rule.Builtin = false
	if err := r.Create(ctx, rule); err != nil {
		return nil, err
	}
	s.tryRefresh(ctx, r)
	return rule, nil
}

// UpdateRule 更新规则（补丁缺省字段保持不变）；内置规则不允许改名（返回
// ErrSensitiveRuleBuiltin），但允许改表达式/严重级别/颜色/描述/启停。成功后刷新扫描器。
func (s *SensitiveRuleService) UpdateRule(ctx context.Context, id int64, patch SensitiveRulePatch) (*repo.SensitiveRule, error) {
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return nil, err
	}
	existing, err := r.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	rule, err := BuildSensitiveRule(patch, existing)
	if err != nil {
		return nil, err
	}
	if existing.Builtin {
		rule.Builtin = true
		rule.Name = existing.Name
	}
	if err := r.Update(ctx, rule); err != nil {
		return nil, err
	}
	s.tryRefresh(ctx, r)
	return rule, nil
}

// ToggleRule 启停规则；enabled 为 nil 时取反。成功后刷新扫描器。
func (s *SensitiveRuleService) ToggleRule(ctx context.Context, id int64, enabled *bool) (*repo.SensitiveRule, error) {
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return nil, err
	}
	existing, err := r.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	target := !existing.Enabled
	if enabled != nil {
		target = *enabled
	}
	updated, err := r.SetEnabled(ctx, id, target)
	if err != nil {
		return nil, err
	}
	s.tryRefresh(ctx, r)
	return updated, nil
}

// DeleteRule 删除自定义规则；内置规则禁止删除（返回 ErrSensitiveRuleBuiltin，只能停用）。
// 成功后刷新扫描器。
func (s *SensitiveRuleService) DeleteRule(ctx context.Context, id int64) error {
	r, err := s.requireRepo()
	if err != nil {
		return err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return err
	}
	existing, err := r.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if existing.Builtin {
		return ErrSensitiveRuleBuiltin
	}
	if err := r.Delete(ctx, id); err != nil {
		return err
	}
	s.tryRefresh(ctx, r)
	return nil
}

// Refresh 重新从仓储加载启用规则到扫描器，返回生效规则数。
func (s *SensitiveRuleService) Refresh(ctx context.Context) (int, error) {
	r, err := s.requireRepo()
	if err != nil {
		return 0, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return 0, err
	}
	return s.refreshFunc()(ctx, r)
}

// GetStats 聚合最近 days 天 type='sensitive' 的扫描结果，可按 project_id / task_id 过滤。
func (s *SensitiveRuleService) GetStats(ctx context.Context, projectID int64, taskID string, days int) (*SensitiveRuleStats, error) {
	if projectID < 0 {
		return nil, fmt.Errorf("%w: project_id 不合法", ErrSensitiveRuleInvalid)
	}
	taskID = strings.TrimSpace(taskID)
	if taskID != "" && !repo.ValidID(taskID) {
		return nil, fmt.Errorf("%w: task_id 不合法", ErrSensitiveRuleInvalid)
	}
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := s.ensureSeeded(ctx, r); err != nil {
		return nil, err
	}
	days = ClampSensitiveStatsDays(days)
	raw, err := r.Stats(ctx, repo.SensitiveStatFilter{ProjectID: projectID, TaskID: taskID, Days: days})
	if err != nil {
		return nil, err
	}
	rules, listErr := r.List(ctx, repo.SensitiveRuleFilter{})
	if listErr != nil {
		// 规则元数据缺失不影响聚合结果：pattern 以原始键展示，Configured=false。
		log.Printf("[sensitive-rules] 读取规则元数据失败（统计继续）: %v", listErr)
		rules = nil
	}
	stats := BuildSensitiveRuleStats(raw, rules, SensitiveRuleTopURLs)
	stats.Days = days
	stats.ProjectID = projectID
	stats.TaskID = taskID
	return stats, nil
}

// GetSensitiveResultBody 返回一条敏感结果的命中原文/上下文回查数据。
// resultID 必须是合法的 24 位十六进制 ID；taskID 非空时结果必须属于该任务，
// 否则一律 ErrSensitiveResultNotFound（不泄露其它任务的结果是否存在）。
func (s *SensitiveRuleService) GetSensitiveResultBody(ctx context.Context, resultID, taskID string) (*SensitiveEvidence, error) {
	resultID = strings.TrimSpace(resultID)
	taskID = strings.TrimSpace(taskID)
	if !repo.ValidID(resultID) {
		return nil, ErrSensitiveResultNotFound
	}
	if taskID != "" && !repo.ValidID(taskID) {
		return nil, ErrSensitiveResultNotFound
	}
	r, err := s.requireRepo()
	if err != nil {
		return nil, err
	}
	if err := r.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	stored, err := r.GetSensitiveResult(ctx, resultID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrSensitiveResultNotFound
		}
		return nil, err
	}
	if stored == nil {
		return nil, ErrSensitiveResultNotFound
	}
	if taskID != "" && stored.TaskID != taskID {
		return nil, ErrSensitiveResultNotFound
	}
	var data map[string]interface{}
	if len(stored.Data) > 0 {
		if err := json.Unmarshal(stored.Data, &data); err != nil {
			return nil, fmt.Errorf("解析敏感结果数据失败: %w", err)
		}
	}
	ev := BuildSensitiveEvidence(stored.ID, stored.TaskID, data, stored.CreatedAt)
	// 同一页面的后续命中不重复保存 body_excerpt：从同任务同 URL 的其它敏感结果回查。
	if ev.BodyExcerpt == "" && ev.URL != "" && stored.TaskID != "" {
		if excerpt, truncated, findErr := r.FindSensitiveBodyExcerpt(ctx, stored.TaskID, ev.URL); findErr == nil && excerpt != "" {
			if len(excerpt) > webscan.SensitiveBodyStoreLimit {
				excerpt = truncateSensitiveRunes(excerpt, webscan.SensitiveBodyStoreLimit)
				truncated = true
			}
			ev.BodyExcerpt = excerpt
			ev.BodyTruncated = truncated
			if ev.BodySize == 0 {
				ev.BodySize = len(excerpt)
			}
			ev.BodyCaptured = true
		}
	}
	return ev, nil
}
