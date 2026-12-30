package service

// 词表发布链（2026-12-28 路径；2026-12-30 扩子域）：dict_learning 晋升热词 →
// 聚合成候选（语义分类 ＋ 置信度）→ 人工审批 → poc_publish 队列推模板仓 →
// 模板同步回灌 dictionaries 表。两类词表同一套链路、开关、凭据、工作克隆与
// git 链（publishToRepo），只是 kind / 目标目录 / 分类规则不同：
//
//	path      —— dicts/dirscan/<分类>.txt，事实源 site_routes（独立站点数）
//	subdomain —— dicts/subdomain/<分类>.txt，事实源 dict_learning_roots（独立根域数）
//
//	path 命中  → dict_learning 计频晋升 → 候选审批 → 模板仓 dicts/ → 同步回灌 → 全平台扫描可用
//
// 闸门对齐指纹链：poc_publish.enabled 默认关（硬规则 4：对外推送默认关闭）、
// 只能手动触发、动作写 operation_logs（handler 层）。发布只认 approved 候选；
// 驳回同时回写 dict_learning.denied——热词不再喂扫描，闭环不留尾巴。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/riverqueue/river"
)

// ---------------------------------------------------------------------------
// 分类与评分（纯函数，单测覆盖）
// ---------------------------------------------------------------------------

// dictPathCategoryRules 语义分类规则：按序匹配，先命中先得。顺序即优先级——
// actuator 要在 api 之前（/actuator/env 不是普通 api）、点文件配置在 admin 之前。
var dictPathCategoryRules = []struct {
	category string
	weight   int // 评分权重（30 分满档）
	match    func(seg0, full string) bool
}{
	{"backup", 27, func(_, full string) bool {
		for _, suffix := range []string{".bak", ".old", ".zip", ".tar", ".tgz", ".sql", ".7z", ".rar", ".save", ".swp", ".dump"} {
			if strings.HasSuffix(full, suffix) || strings.HasSuffix(full, suffix+".gz") {
				return true
			}
		}
		return strings.Contains(full, "backup") || strings.Contains(full, "webroot") || strings.HasSuffix(full, "~")
	}},
	{"actuator", 30, func(_, full string) bool {
		return strings.HasPrefix(full, "/actuator") || strings.Contains(full, "heapdump") ||
			strings.Contains(full, "jolokia") || full == "/env" || strings.HasPrefix(full, "/logfile")
	}},
	{"config", 30, func(_, full string) bool {
		for _, p := range []string{"/.env", "/.git", "/.svn", "/.hg", "/.DS_Store", "/web.xml", "/application.yml",
			"/application.properties", "/docker-compose", "/crossdomain.xml", "/robots.txt"} {
			if strings.HasPrefix(full, p) {
				return true
			}
		}
		return segIs("config", seg0Of(full)) || segIs("conf", seg0Of(full)) || segIs("settings", seg0Of(full))
	}},
	{"admin", 30, func(seg0, _ string) bool {
		for _, p := range []string{"admin", "manage", "manager", "management", "console", "dashboard",
			"login", "logout", "sso", "system", "backend", "control", "portal", "phpmyadmin", "adminer"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"api", 18, func(seg0, _ string) bool {
		for _, p := range []string{"api", "v1", "v2", "v3", "rest", "graphql", "gql", "rpc", "json", "service", "services"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"upload", 21, func(seg0, _ string) bool {
		for _, p := range []string{"upload", "uploads", "file", "files", "download", "downloads", "attachment", "attachments", "media"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"dev", 18, func(seg0, full string) bool {
		for _, p := range []string{"debug", "test", "dev", "swagger", "docs", "phpinfo", "metrics", "profiler"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return strings.HasPrefix(full, "/api-docs") || strings.HasPrefix(full, "/swagger")
	}},
}

// segIs 段相等比较（path 已随 dict_learning 小写化；防御性再 EqualFold）。
func segIs(want, seg string) bool {
	return strings.EqualFold(seg, want)
}

// seg0Of 取路径首段（空路径返回空串）。
func seg0Of(path string) string {
	segments := strings.Split(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(path)), "/"), "/")
	if len(segments) == 0 {
		return ""
	}
	return segments[0]
}

// DictPathCategory 语义分类：admin/api/actuator/config/backup/upload/dev/misc。
// path 已是 dict_learning 归一化形态（前导 /，最多 3 段，无特殊字符）。
func DictPathCategory(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" || path == "/" {
		return "misc"
	}
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	seg0 := segments[0]
	for _, rule := range dictPathCategoryRules {
		if rule.match(seg0, path) {
			return rule.category
		}
	}
	return "misc"
}

// DictPathScore 置信度 0-100：任务命中数（30）＋ 独立站点数（40）＋ 分类权重（30）。
// 任务数与站点数双口径——单站点重复扫描的虚高被站点数压住，孤站高频也不给高分。
func DictPathScore(hits, hostCount int, category string) int {
	hitsPart := 30 * minInt(hits, 10) / 10
	hostsPart := 40 * minInt(hostCount, 20) / 20
	weight := 10 // misc 兜底
	for _, rule := range dictPathCategoryRules {
		if rule.category == category {
			weight = rule.weight
			break
		}
	}
	return minInt(100, hitsPart+hostsPart+weight)
}

// ---------------------------------------------------------------------------
// 子域标签：语义分类与评分（2026-12-30，与路径分类同构）
// ---------------------------------------------------------------------------

// dictSubdomainCategoryRules 子域标签语义分类：环境词独立成类（env 类词表对
// 隐藏测试/预发环境价值最高）；顺序即优先级。
var dictSubdomainCategoryRules = []struct {
	category string
	weight   int
	words    map[string]bool
}{
	{"env", 30, wordSet("dev", "test", "testing", "uat", "sit", "staging", "stage", "pre", "preprod",
		"prod", "production", "online", "demo", "beta", "gray", "canary", "sandbox", "qa", "lab", "rc", "alpha")},
	{"api", 24, wordSet("api", "apis", "rest", "graphql", "gql", "rpc", "grpc", "gateway", "gw",
		"openapi", "swagger", "api-docs", "service", "services", "soa", "micro")},
	{"admin", 30, wordSet("admin", "administrator", "manage", "manager", "console", "dashboard",
		"portal", "sso", "cas", "auth", "login", "vpn", "jump", "jumpserver", "bastion",
		"ops", "opscenter", "internal", "intranet", "corp", "boss", "backend")},
	{"app", 18, wordSet("app", "apps", "m", "mobile", "h5", "wap", "mini", "miniapp", "weixin", "wx",
		"mp", "xcx", "pad", "ios", "android", "download", "dl")},
	{"ops", 26, wordSet("git", "gitlab", "gitea", "svn", "jenkins", "ci", "cd", "harbor", "nexus",
		"registry", "prometheus", "grafana", "kibana", "elastic", "es", "monitor", "zabbix",
		"nagios", "ntp", "ansible", "salt", "puppet", "terraform", "vault", "rancher", "k8s", "kubernetes")},
	{"data", 22, wordSet("db", "database", "mysql", "pg", "postgres", "postgresql", "redis", "mongo",
		"mongodb", "kafka", "mq", "rabbitmq", "rocketmq", "clickhouse", "cassandra", "neo4j",
		"hadoop", "spark", "flink", "hive", "hbase", "bigdata", "data", "dw", "etl", "bi",
		"superset", "metabase", "minio", "nas", "ceph")},
}

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// DictSubdomainCategory 子域标签语义分类：env/api/admin/app/ops/data/misc。
// 标签已是 ExtractSubdomainLabel 的小写形态；支持 env-api 之类的连字符复合词
// 按段匹配（任一段命中即归类，首段优先）。
func DictSubdomainCategory(label string) string {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" {
		return "misc"
	}
	segments := strings.Split(label, "-")
	for _, rule := range dictSubdomainCategoryRules {
		for _, seg := range segments {
			if rule.words[seg] {
				return rule.category
			}
		}
	}
	return "misc"
}

// DictSubdomainScore 置信度 0-100：任务数（30）＋ 独立根域数（40）＋ 分类权重（30）。
// 独立根域数是子域词表的核心价值信号——api 出现在 20 个根域下比 1 个根域下
// 更值得进公共词表；单根域高频可能只是该站点的私有命名。
func DictSubdomainScore(hits, rootCount int, category string) int {
	hitsPart := 30 * minInt(hits, 10) / 10
	rootsPart := 40 * minInt(rootCount, 20) / 20
	weight := 10 // misc 兜底
	for _, rule := range dictSubdomainCategoryRules {
		if rule.category == category {
			weight = rule.weight
			break
		}
	}
	return minInt(100, hitsPart+rootsPart+weight)
}

// ---------------------------------------------------------------------------
// 发布建议（2026-12-30 用户拍板）：机器算档、人工拍板——算法只给建议与理由，
// 批准权在人工（发布是对外推送，证据先于结论）。
// ---------------------------------------------------------------------------

// 发布建议三档。
const (
	AdvicePublish = "publish" // 建议发布（一键处理的自动批准档）
	AdviceReview  = "review"  // 待酌（人工逐条看）
	AdviceDiscard = "discard" // 建议放弃（一键处理的自动驳回档，同时拉黑扫描热词）
)

// dictAdviceGenericity 通用性分（0-45）：独立站点/根域数是词表公共价值的核心。
func dictAdviceGenericity(hostCount int) int {
	switch {
	case hostCount >= 10:
		return 45
	case hostCount >= 5:
		return 38
	case hostCount >= 3:
		return 30
	case hostCount == 2:
		return 15
	default:
		return 0
	}
}

// dictAdviceCredibility 可信度分（0-20）：任务数——多任务重复观察才是稳定信号。
func dictAdviceCredibility(hits int) int {
	switch {
	case hits >= 5:
		return 20
	case hits >= 3:
		return 14
	case hits == 2:
		return 8
	default:
		return 0
	}
}

// dictAdviceSemantic 语义价值分（0-25）：高价值分类（隐藏面/敏感文件/管理入口/
// 环境命名）给满档；misc 是兜底分类，公共价值最低。
func dictAdviceSemantic(kind, category string) int {
	high := map[string]bool{"backup": true, "actuator": true, "config": true, "admin": true, "env": true}
	mid := map[string]bool{"dev": true, "ops": true, "data": true}
	low := map[string]bool{"api": true, "upload": true, "app": true}
	switch {
	case high[category]:
		return 25
	case mid[category]:
		return 20
	case low[category]:
		return 18
	default:
		return 6 // misc
	}
}

// dictAdviceIncremental 增量价值分（0-10）：子域词已在内置 subdomains 词表 =
// 发上去是重复条目，零增量；路径无内置比对口径，按分类非 misc 给满。
func dictAdviceIncremental(kind, category string, inBuiltin bool) int {
	if kind == repo.DictKindSubdomain {
		if inBuiltin {
			return 0
		}
		return 10
	}
	if category == "misc" {
		return 2
	}
	return 10
}

// dictAdviceHardExclusion 硬性排除：命中即 discard（发上去要么没用要么有害）。
// 返回空串表示不命中。
func dictAdviceHardExclusion(kind, value string, hostCount int, inBuiltin bool) string {
	if hostCount <= 1 {
		return "仅 1 个" + map[string]string{repo.DictKindSubdomain: "根域", repo.DictKindPath: "站点"}[kind] + "（私有命名，发布等于泄露目标画像）"
	}
	trimmed := strings.TrimPrefix(value, "/")
	if trimmed == "" {
		return "空值"
	}
	allDigits := true
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "纯数字（ID/端口类，无爆破价值）"
	}
	if len(trimmed) >= 32 && !strings.ContainsAny(trimmed, "-_./") {
		return "≥32 位无分隔串（哈希/随机命名）"
	}
	if kind == repo.DictKindSubdomain && inBuiltin {
		return "已在内置 subdomains 词表（零增量）"
	}
	return ""
}

// DictPublishAdvice 计算一条候选的发布建议：advice 三档 + 可解释理由串。
// score = 通用性45 + 可信度20 + 语义价值25 + 增量价值10；
// publish ≥70；硬排或 <35 discard；其余 review。
func DictPublishAdvice(kind, value string, hits, hostCount int, category string, inBuiltin bool) (advice, reason string) {
	if hard := dictAdviceHardExclusion(kind, value, hostCount, inBuiltin); hard != "" {
		return AdviceDiscard, hard
	}
	score := dictAdviceGenericity(hostCount) + dictAdviceCredibility(hits) +
		dictAdviceSemantic(kind, category) + dictAdviceIncremental(kind, category, inBuiltin)

	unit := map[string]string{repo.DictKindSubdomain: "根域", repo.DictKindPath: "站点"}[kind]
	factor := fmt.Sprintf("%d %s × %d 任务 × %s", hostCount, unit, hits, category)
	if kind == repo.DictKindSubdomain {
		if inBuiltin {
			factor += " · 已内置"
		} else {
			factor += " · 非内置"
		}
	}
	switch {
	case score >= 70:
		return AdvicePublish, factor + "，建议发布"
	case score < 35:
		return AdviceDiscard, factor + fmt.Sprintf("（%d 分）偏弱", score)
	default:
		return AdviceReview, factor + fmt.Sprintf("（%d 分）待酌", score)
	}
}

// builtinSubdomainWords 读内置 subdomains 词表（字典库同步副本）做子域增量查重；
// 读不到返回空集（跳过查重，不阻断生成）。
func builtinSubdomainWords(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	r := repo.Default()
	if r == nil {
		return out
	}
	dict, err := r.Dictionaries().GetByName(ctx, "subdomains")
	if err != nil {
		return out
	}
	values, err := r.Dictionaries().ListEntriesForExpand(ctx, dict.ID.Hex(), 100000)
	if err != nil {
		return out
	}
	for _, v := range values {
		out[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return out
}

// buildSubdomainWordlistFile 组子域词表文件内容：小写 → 去重 → 排序 →
// 纯标签一行一个（无注释行，子域爆破器不识别注释；空串/非法标签丢弃——
// 词表要的是可拼接的爆破词位置，不是完整域名）。
func buildSubdomainWordlistFile(cands []*repo.DictPathCandidate) string {
	seen := map[string]bool{}
	lines := make([]string, 0, len(cands))
	for _, c := range cands {
		v := strings.ToLower(strings.TrimSpace(c.Value))
		if v == "" || !dictLabelRe.MatchString(v) {
			continue
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		lines = append(lines, v)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// buildDictWordlistFile 组词表文件内容：归一化 → 去重 → 排序 → 纯路径一行一个。
// 词表不写注释行（spray 词表不识别注释，# 会当路径爆破）。
func buildDictWordlistFile(cands []*repo.DictPathCandidate) string {
	seen := map[string]bool{}
	lines := make([]string, 0, len(cands))
	for _, c := range cands {
		p := strings.TrimSpace(c.Value)
		if p == "" || p == "/" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		lines = append(lines, p)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// ---------------------------------------------------------------------------
// 候选生成与审批
// ---------------------------------------------------------------------------

// DictPublishCandidateService 路径候选的生成与审批编排。
type DictPublishCandidateService struct{}

func NewDictPublishCandidateService() *DictPublishCandidateService {
	return &DictPublishCandidateService{}
}

// DictPublishGenerateSummary 一轮候选生成的回执。
type DictPublishGenerateSummary struct {
	Promoted int `json:"promoted"` // 参与本轮的晋升热词数
	Upserted int `json:"upserted"` // 写入/刷新的候选行数
}

// Generate 聚合晋升热词生成/刷新候选。kind 选词表类型（path/subdomain）。
// 纯增量幂等：重复跑只刷新统计，不动任何已有审批状态。
func (s *DictPublishCandidateService) Generate(ctx context.Context, kind string) (*DictPublishGenerateSummary, error) {
	if kind != repo.DictKindSubdomain {
		kind = repo.DictKindPath
	}
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	entries, err := r.DictLearning().PromotedEntries(ctx, kind, 2000)
	if err != nil {
		return nil, fmt.Errorf("读取晋升热词失败: %w", err)
	}
	summary := &DictPublishGenerateSummary{Promoted: len(entries)}
	if len(entries) == 0 {
		return summary, nil
	}
	values := make([]string, len(entries))
	for i, e := range entries {
		values[i] = e.Value
	}

	var cands []*repo.DictPathCandidate
	if kind == repo.DictKindSubdomain {
		// 子域：独立根域数来自 dict_learning_roots（学习侧顺带记录的 (标签, 根域) 观测）。
		stats, err := r.DictLearning().RootStats(ctx, kind, values)
		if err != nil {
			return nil, fmt.Errorf("聚合根域分布失败: %w", err)
		}
		// 增量查重：内置 subdomains 词表（字典库同步副本）读不到就跳过查重。
		builtin := builtinSubdomainWords(ctx)
		cands = make([]*repo.DictPathCandidate, 0, len(entries))
		for _, e := range entries {
			st := stats[e.Value]
			if st == nil {
				st = &repo.DictRootStats{}
			}
			category := DictSubdomainCategory(e.Value)
			advice, reason := DictPublishAdvice(kind, e.Value, e.Hits, st.RootCount, category, builtin[strings.ToLower(e.Value)])
			cands = append(cands, &repo.DictPathCandidate{
				Kind:        kind,
				Value:       e.Value,
				Category:    category,
				Hits:        e.Hits,
				HostCount:   st.RootCount, // 子域语义：独立根域数
				Score:       DictSubdomainScore(e.Hits, st.RootCount, category),
				SampleHosts: st.Samples,
				Advice:      advice,
				AdviceReason: reason,
			})
		}
	} else {
		stats, err := r.DictPathCandidates().PathStats(ctx, values)
		if err != nil {
			return nil, fmt.Errorf("聚合站点命中失败: %w", err)
		}
		cands = make([]*repo.DictPathCandidate, 0, len(entries))
		for _, e := range entries {
			st := stats[e.Value]
			if st == nil {
				st = &repo.DictPathStats{}
			}
			category := DictPathCategory(e.Value)
			advice, reason := DictPublishAdvice(kind, e.Value, e.Hits, st.HostCount, category, false)
			cands = append(cands, &repo.DictPathCandidate{
				Kind:        kind,
				Value:       e.Value,
				Category:    category,
				Hits:        e.Hits,
				HostCount:   st.HostCount,
				Score:       DictPathScore(e.Hits, st.HostCount, category),
				SampleHosts: st.Samples,
				Advice:      advice,
				AdviceReason: reason,
			})
		}
	}
	upserted, err := r.DictPathCandidates().UpsertBatch(ctx, cands)
	if err != nil {
		return nil, fmt.Errorf("写入候选失败: %w", err)
	}
	summary.Upserted = int(upserted)
	return summary, nil
}

// List 候选分页列表（kind 选词表类型）。
func (s *DictPublishCandidateService) List(ctx context.Context, kind, status, category string, page, pageSize int) ([]*repo.DictPathCandidate, int64, error) {
	if kind != repo.DictKindSubdomain {
		kind = repo.DictKindPath
	}
	r := repo.Default()
	if r == nil {
		return nil, 0, fmt.Errorf("数据层未初始化")
	}
	return r.DictPathCandidates().List(ctx, kind, status, category, pageSize, (page-1)*pageSize)
}

// Approve 批量批准。
func (s *DictPublishCandidateService) Approve(ctx context.Context, ids []int64) (int, error) {
	return s.setStatus(ctx, ids, "approved")
}

// Reject 批量驳回：候选置 rejected，同时按 kind 回写 dict_learning.denied=true
// ——驳回的词不再进扫描热词；管理员可在学习面板手动恢复。
func (s *DictPublishCandidateService) Reject(ctx context.Context, ids []int64) (int, error) {
	return s.setStatus(ctx, ids, "rejected")
}

func (s *DictPublishCandidateService) setStatus(ctx context.Context, ids []int64, status string) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	values, err := r.DictPathCandidates().SetStatus(ctx, ids, status)
	if err != nil {
		return 0, err
	}
	if status == "rejected" && len(values) > 0 {
		// 一次审批可能混到两种 kind（虽然前端按页签切换，防御性按 kind 分组）；
		// 各拉黑各的 dict_learning 行。
		denied := map[string][]string{}
		for _, v := range values {
			k := v.Kind
			if k != repo.DictKindSubdomain {
				k = repo.DictKindPath
			}
			denied[k] = append(denied[k], v.Value)
		}
		for k, vs := range denied {
			if _, err := r.DictLearning().SetDeniedByValue(ctx, k, vs, true); err != nil {
				// 候选已驳回、热词拉黑失败：不掩盖审批结论，只记告警。
				log.Printf("[DictPublish] 驳回回写 dict_learning.denied 失败（kind=%s）: %v", k, err)
			}
		}
	}
	return len(values), nil
}

// ApplyAdvice 按建议一键处理（2026-12-30 用户拍板：发布＋放弃双批量）——
// 批准全部「发布」档 pending、驳回全部「放弃」档 pending（驳回复用拉黑闭环），
// 「待酌」档留给人工。每次调用写一条操作日志（handler 层）。
func (s *DictPublishCandidateService) ApplyAdvice(ctx context.Context, kind string) (approved, rejected int, err error) {
	if kind != repo.DictKindSubdomain {
		kind = repo.DictKindPath
	}
	r := repo.Default()
	if r == nil {
		return 0, 0, fmt.Errorf("数据层未初始化")
	}
	pubIDs, err := r.DictPathCandidates().PendingIDsByAdvice(ctx, kind, AdvicePublish)
	if err != nil {
		return 0, 0, err
	}
	if len(pubIDs) > 0 {
		if _, err := r.DictPathCandidates().SetStatus(ctx, pubIDs, "approved"); err != nil {
			return 0, 0, err
		}
		approved = len(pubIDs)
	}
	disIDs, err := r.DictPathCandidates().PendingIDsByAdvice(ctx, kind, AdviceDiscard)
	if err != nil {
		return approved, 0, err
	}
	if len(disIDs) > 0 {
		// 复用 setStatus 的驳回闭环（按行 kind 回写 dict_learning.denied）。
		if n, err := s.setStatus(ctx, disIDs, "rejected"); err != nil {
			return approved, 0, err
		} else {
			rejected = n
		}
	}
	return approved, rejected, nil
}

// CountsByStatus 按类别统计各状态计数（UI 徽标）。
func (s *DictPublishCandidateService) CountsByStatus(ctx context.Context, kind string) (map[string]int64, error) {
	if kind != repo.DictKindSubdomain {
		kind = repo.DictKindPath
	}
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	return r.DictPathCandidates().CountsByStatus(ctx, kind)
}

// Logs 最近发布记录。
func (s *DictPublishCandidateService) Logs(ctx context.Context, limit int) ([]*repo.DictPublishLog, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	return r.DictPublishLog().Recent(ctx, limit)
}

// ---------------------------------------------------------------------------
// 发布（复用 poc_publish 队列与 publishToRepo git 链）
// ---------------------------------------------------------------------------

// DictPublishJobKind 发布队列作业类型（与 PoC / 指纹发布共用 poc_publish 队列）。
const DictPublishJobKind = "dict_publish_paths"

// DictPublishArgs 发布词表的队列载荷。Category 为空表示发布全部已批准分类；
// WordKind 选词表类型（path/subdomain，空值按 path——旧入队作业没有该字段）。
type DictPublishArgs struct {
	WordKind string `json:"kind,omitempty"`
	Category string `json:"category"`
}

// wordKindOf 归一化载荷词表类型。
func wordKindOf(k string) string {
	if k == repo.DictKindSubdomain {
		return repo.DictKindSubdomain
	}
	return repo.DictKindPath
}

// Kind 实现 river.Job 接口。
func (DictPublishArgs) Kind() string { return DictPublishJobKind }

// DictPublishResult 一轮发布的结论。
type DictPublishResult struct {
	Published     int      `json:"published"` // 推送成功的分类数
	Skipped       int      `json:"skipped"`   // 内容与远端一致而跳过的分类数
	Paths         []string `json:"paths"`     // 涉及的模板仓路径
	SkippedReason string   `json:"skipped_reason,omitempty"`
}

// PublishDictWords 把已批准候选写进模板仓 dicts/{dirscan,subdomain}/<分类>.txt。
// wordKind 选词表类型；Category 为空发布全部分类；每个分类一次独立 commit
// （publishToRepo 单文件语义），失败中断后续分类（River 重试时已推送的分类
// 因内容一致自动跳过）。
func (s *IntelPublishService) PublishDictWords(ctx context.Context, wordKind, category string) (*DictPublishResult, error) {
	wordKind = wordKindOf(wordKind)
	res := &DictPublishResult{}
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		res.SkippedReason = "功能关闭（poc_publish.enabled=false，硬规则 4：对外推送默认关闭）"
		s.recordDictPublish(ctx, category, "", 0, "skipped", "", res.SkippedReason)
		return res, nil
	}
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	cands, err := r.DictPathCandidates().ApprovedByCategory(ctx, wordKind, category)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		res.SkippedReason = "没有已批准的词表候选（先在模板工坊生成并审批）"
		s.recordDictPublish(ctx, category, "", 0, "skipped", "", res.SkippedReason)
		return res, nil
	}

	// 按分类分组（category 非空时只有一组）。
	groups := map[string][]*repo.DictPathCandidate{}
	for _, c := range cands {
		groups[c.Category] = append(groups[c.Category], c)
	}
	cats := make([]string, 0, len(groups))
	for cat := range groups {
		cats = append(cats, cat)
	}
	sort.Strings(cats)

	for _, cat := range cats {
		group := groups[cat]
		var content string
		var relPath, message string
		if wordKind == repo.DictKindSubdomain {
			content = buildSubdomainWordlistFile(group)
			relPath = "dicts/subdomain/" + cat + ".txt"
			message = "dicts: subdomain " + cat + "（4zreark learned 人工审批）"
		} else {
			content = buildDictWordlistFile(group)
			relPath = "dicts/dirscan/" + cat + ".txt"
			message = "dicts: dirscan " + cat + "（4zreark learned 人工审批）"
		}
		ids := make([]int64, len(group))
		for i, c := range group {
			ids[i] = c.ID
		}
		commit, err := s.publishToRepo(ctx, publishTarget{
			cfg:      cfg,
			dirKey:   "dicts",
			filePath: relPath,
			content:  content,
			message:  message,
		})
		if err != nil {
			s.recordDictPublish(ctx, cat, relPath, len(group), "failed", "", err.Error())
			return nil, fmt.Errorf("发布 %s 失败: %w", relPath, err)
		}
		logID, lerr := s.recordDictPublish(ctx, cat, relPath, len(group), dictPublishLogStatus(commit), commit, "")
		if lerr != nil {
			log.Printf("[DictPublish] 发布记录写入失败: %v", lerr)
		}
		// commit 为空 = 远端已有相同内容（此前发布过）：同样标记 published，
		// 让候选状态收敛，重跑不产生脏 pending。
		if merr := repo.Default().DictPathCandidates().MarkPublished(ctx, ids, logID); merr != nil {
			log.Printf("[DictPublish] 候选标记 published 失败（category=%s）: %v", cat, merr)
		}
		if commit == "" {
			res.Skipped++
		} else {
			res.Published++
		}
		res.Paths = append(res.Paths, relPath)
		log.Printf("[DictPublish] 分类 %s：%d 条 → %s commit=%s", cat, len(group), relPath, shortPublishSHA(commit))
	}
	return res, nil
}

// dictPublishLogStatus 依 commit 是否为空判发布日志状态（空 = 内容一致跳过）。
func dictPublishLogStatus(commit string) string {
	if commit == "" {
		return "skipped"
	}
	return "published"
}

// recordDictPublish 发布结论落日志（失败不外抛，对齐指纹链口径）。
func (s *IntelPublishService) recordDictPublish(
	ctx context.Context, category, path string, entryCount int, status, commit, errMsg string,
) (int64, error) {
	r := repo.Default()
	if r == nil {
		log.Printf("[DictPublish] 发布记录写入失败（数据层未就绪）: %s %s", category, status)
		return 0, fmt.Errorf("数据层未就绪")
	}
	id, err := r.DictPublishLog().Add(ctx, category, path, entryCount, status, commit, errMsg)
	if err != nil {
		log.Printf("[DictPublish] 发布记录写入失败: %v", err)
	}
	return id, err
}

// dictPublishWorker poc_publish 队列的词表发布 worker（与 PoC / 指纹发布
// worker 同队列串行，共用一份工作克隆的 git 互斥锁）。
type dictPublishWorker struct {
	river.WorkerDefaults[DictPublishArgs]
	pub *IntelPublishService
}

// Work 实现 river.Worker：跳过是结论不是失败，取消作业避免退避循环。
func (w *dictPublishWorker) Work(ctx context.Context, job *river.Job[DictPublishArgs]) error {
	res, err := w.pub.PublishDictWords(ctx, job.Args.WordKind, job.Args.Category)
	if err != nil {
		return err
	}
	if res.Published == 0 && len(res.Paths) == 0 && res.SkippedReason != "" {
		return river.JobCancel(fmt.Errorf("发布跳过: %s", res.SkippedReason))
	}
	return nil
}

// EnqueueDictPublish 入队一次词表发布（手动触发入口；wordKind 空 = path）。
func (q *PocPublishQueue) EnqueueDictPublish(ctx context.Context, wordKind, category string) error {
	_, err := q.client.Insert(ctx, DictPublishArgs{WordKind: wordKindOf(wordKind), Category: category}, &river.InsertOpts{
		Queue: PocPublishQueueName,
	})
	return err
}

// sampleHostsPreview 解析候选的样例站点 jsonb（列表 DTO 用；坏数据返回空数组）。
func sampleHostsPreview(raw string) []map[string]any {
	if strings.TrimSpace(raw) == "" {
		return []map[string]any{}
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []map[string]any{}
	}
	return out
}
