// scorer.go — 泄露命中上下文打分（0-100 启发式）。
//
// 设计说明：这是纯启发式评分（加权求和 + 夹逼），不是机器学习模型，也没有
// 厂商侧验证——只回答「这个命中值不值得人工看一眼」。权重档位借鉴了开源
// 密钥扫描器的上下文评分思路（变量名档位 / 敏感路径 / 文档降噪 / 占位符
// 识别都是该领域的通用做法），阈值与权重由本仓库自定。
//
// 打分口径（各档位互斥的只取最高，其余累加，最终夹到 [0,100]）：
//
//	+40/+30/+20/+15  变量名或上下文含 api_key / secret / token / key（取最高档）
//	+20              命中路径是敏感配置（.env*、config.*、application.*、settings.py、
//	                  docker-compose.yml、config/ conf/ deploy/ k8s/ 目录）
//	+20              片段中出现任一 LLM API 端点 host（密钥与端点同现是强上下文）
//	+20              片段含 sk-/ak- 凭据前缀或 ≥20 位连续随机串
//	-30              路径疑似文档/示例（readme、docs/、example、sample、.md、.rst）
//	-20              路径疑似测试/演示（/test、fixture、mock、demo）
//	-45              值疑似占位符（your_api_key、xxx、<placeholder>、模板变量、空串、示例值）
//	-25              路径疑似构建/锁文件产物（.lock、dist/、.min.js、.map）
//
// 使用方：监控轮（service_run.go）在入库与通知前打分——低于阈值（Settings.MinScore，
// 默认 70）的命中照常入库（score 照存）但不通知、计入 filtered_noise；
// 交互检索（service/github_leak_service.go）结果带 score 供人工排序研判。
package githubleak

import (
	"regexp"
	"strings"
)

// DefaultMinScore 打分阈值默认值：低于该分的命中不通知（照常入库）。
const DefaultMinScore = 70

// maxScoreFragmentBytes 打分上下文片段总长上限：text-match 片段短（≤240 字符），
// blob 补扫片段是全文（≤1MB），评分只看证据密度，截断到 8KB 足够且防大文件
// 拖慢逐条评分。
const maxScoreFragmentBytes = 8192

// maxScoreReasons 评分理由条数上限（理由随 findings 落库，防失控）。
const maxScoreReasons = 16

// 关键词档位（取最高档，避免同一词多档叠加）。
const (
	scoreTierAPIKey  = 40
	scoreTierSecret  = 30
	scoreTierToken   = 20
	scoreTierKey     = 15
	scorePathConfig  = 20
	scoreEndpoint    = 20
	scoreValueShape  = 20
	scorePathDocs    = -30
	scorePathTest    = -20
	scorePlaceholder = -45
	scorePathBuild   = -25
)

var (
	// keyWordBoundary "key" 档位的词边界：monkey/keyboard 不算，secret_key/api_key 算
	//（前面档位优先命中时本档不会执行）。
	keyWordBoundary = regexp.MustCompile(`(?:^|[^a-z0-9])key(?:[^a-z0-9]|$)`)
	// valuePrefixShape sk-/ak- 凭据前缀：要求前缀前是非字母数字（task-/weak- 不算）
	// 且后随一个字母数字（裸 "sk-" 说明行也不算）。
	valuePrefixShape = regexp.MustCompile(`(?:^|[^a-z0-9])(sk|ak)-[a-z0-9]`)
	// longRandomRun ≥20 位连续字母数字：真实密钥/哈希的常见形态，人类单词几乎
	// 不会这么长（URL 路径偶有误报，属启发式可接受误差）。
	longRandomRun = regexp.MustCompile(`[a-z0-9]{20,}`)
	// 占位符形态：示例 key、xxx、<placeholder> 类尖括号、模板变量、赋值空值、
	// 值本身是 example/sample 等示例词。
	placeholderYourKey  = regexp.MustCompile(`(?i)your[_-]?api[_-]?key`)
	placeholderAngled   = regexp.MustCompile(`(?i)<[^<>\n]{0,40}(placeholder|your|api[_-]?key|token|secret)[^<>\n]{0,40}>`)
	placeholderTemplate = regexp.MustCompile(`(?i)(\{\{[^{}\n]{0,60}\}\}|\$\{[^{}\n]{0,60}\})`)
	placeholderEmptyVal = regexp.MustCompile(`(?im)(api[_-]?key|secret|token|password)["']?\s*[:=]\s*["']{0,2}\s*$`)
	placeholderValue    = regexp.MustCompile(`(?im)(api[_-]?key|secret|token|password|credential)["']?\s*[:=]\s*["']?(example|sample|dummy|fake|placeholder|changeme|xxx+|<[^>\n]{0,40}>)["']?`)
	placeholderXXX      = regexp.MustCompile(`(?:^|[^a-z0-9])xxx(?:[^a-z0-9]|$)`)
)

// ScoreFinding 按命中上下文打 0-100 分并给出逐条中文理由。
// 参数：path 命中文件路径；fragment 命中片段证据（多片段先用 JoinScoreFragments
// 拼接）；keyword 检索词/规则查询与源码字段名（证据之一）；endpoints LLM API
// 端点 host 清单（githubsearch.LLMEndpoints()，nil 时跳过端点同现加分）。
func ScoreFinding(path, fragment, keyword string, endpoints []string) (int, []string) {
	score := 0
	reasons := make([]string, 0, 4)
	add := func(delta int, reason string) {
		score += delta
		reasons = append(reasons, reason)
	}

	// 片段证据：剥掉 GitHub text-match 的 <em> 高亮标记与 HTML 实体再分析，
	// 否则 "api_<em>key</em>" 会把词切断导致档位漏判。
	evidence := strings.ToLower(cleanFragmentMarkup(fragment))
	context := strings.ToLower(cleanFragmentMarkup(keyword)) + "\n" + evidence

	// 1. 变量名/上下文密钥词档位（取最高档）。
	switch {
	case strings.Contains(context, "api_key") || strings.Contains(context, "apikey") || strings.Contains(context, "api-key"):
		add(scoreTierAPIKey, "上下文含 api_key 类变量名（+40）")
	case strings.Contains(context, "secret"):
		add(scoreTierSecret, "上下文含 secret（+30）")
	case strings.Contains(context, "token"):
		add(scoreTierToken, "上下文含 token（+20）")
	case keyWordBoundary.MatchString(context):
		add(scoreTierKey, "上下文含 key（+15）")
	}

	// 2. 命中路径是敏感配置。
	if isSensitiveConfigPath(path) {
		add(scorePathConfig, "命中路径是敏感配置文件（+20）")
	}

	// 3. 片段与 LLM API 端点同现（多端点同现只加一次）。
	for _, host := range endpoints {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" && strings.Contains(evidence, host) {
			add(scoreEndpoint, "片段中出现 LLM API 端点 "+host+"（+20）")
			break
		}
	}

	// 4. 候选值形态：凭据前缀或长随机串。
	if valuePrefixShape.MatchString(evidence) || longRandomRun.MatchString(evidence) {
		add(scoreValueShape, "片段含凭据前缀（sk-/ak-）或 ≥20 位随机串（+20）")
	}

	// 5. 降分：文档/示例、测试/演示路径。
	if isDocumentationPath(path) {
		add(scorePathDocs, "路径疑似文档/示例（−30）")
	}
	if isTestishPath(path) {
		add(scorePathTest, "路径疑似测试/演示（−20）")
	}

	// 6. 降分：值疑似占位符。
	if isPlaceholderValue(fragment) {
		add(scorePlaceholder, "值疑似占位符/示例（−45）")
	}

	// 7. 降分：构建/锁文件产物。
	if isBuildArtifactPath(path) {
		add(scorePathBuild, "路径疑似构建/锁文件产物（−25）")
	}

	return clampScore(score), capReasons(reasons)
}

// JoinScoreFragments 把多条命中片段拼成打分上下文（换行连接、截断到
// maxScoreFragmentBytes）。监控轮与交互检索共用，保证打分口径一致。
func JoinScoreFragments(fragments []string) string {
	joined := strings.Join(fragments, "\n")
	if len(joined) > maxScoreFragmentBytes {
		joined = joined[:maxScoreFragmentBytes]
	}
	return joined
}

func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

// capReasons 理由条数封顶（单测同时覆盖超长截断由 sanitizeScoreReasons 兜底）。
func capReasons(reasons []string) []string {
	if len(reasons) > maxScoreReasons {
		return reasons[:maxScoreReasons]
	}
	return reasons
}

// sanitizeScoreReasons 入库防御：理由去空白/控制字符、单条截断 200 字节
// （rune 安全）、条数封顶。scorer.go 产出的理由本身受控，这里兜底防御
// 其它调用方直塞 Candidate 的场景。
func sanitizeScoreReasons(reasons []string) []string {
	if len(reasons) == 0 {
		return nil
	}
	out := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		reason = strings.TrimSpace(reason)
		if reason == "" || containsControl(reason) {
			continue
		}
		if runes := []rune(reason); len(runes) > 100 {
			reason = string(runes[:100])
		}
		out = append(out, reason)
		if len(out) == maxScoreReasons {
			break
		}
	}
	return out
}

// cleanFragmentMarkup 剥离 GitHub text-match 的 <em> 标记与常见 HTML 实体。
func cleanFragmentMarkup(fragment string) string {
	fragment = strings.ReplaceAll(fragment, "<em>", "")
	fragment = strings.ReplaceAll(fragment, "</em>", "")
	replacer := strings.NewReplacer("&quot;", `"`, "&amp;", "&", "&lt;", "<", "&gt;", ">", "&#39;", "'", "&apos;", "'")
	return replacer.Replace(fragment)
}

// isSensitiveConfigPath 命中路径是否为敏感配置（.env*、config.*、application.*、
// settings.py、docker-compose.yml、config/ conf/ deploy/ k8s/ 目录）。
func isSensitiveConfigPath(p string) bool {
	lower := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(p), "/"))
	if lower == "" {
		return false
	}
	for _, dir := range []string{"config/", "conf/", "deploy/", "k8s/"} {
		if strings.Contains(lower, dir) {
			return true
		}
	}
	name := lower
	if i := strings.LastIndexByte(lower, '/'); i >= 0 {
		name = lower[i+1:]
	}
	switch {
	case strings.HasSuffix(name, ".env"): // .env / .env.local / .env.production
		return true
	case strings.HasPrefix(name, "config."):
		switch {
		case strings.HasSuffix(name, ".yaml"), strings.HasSuffix(name, ".yml"),
			strings.HasSuffix(name, ".json"), strings.HasSuffix(name, ".toml"),
			strings.HasSuffix(name, ".ini"):
			return true
		}
	case name == "application.yml" || name == "application.yaml" || name == "application.properties":
		return true
	case name == "settings.py":
		return true
	case name == "docker-compose.yml" || name == "docker-compose.yaml":
		return true
	}
	return false
}

// isDocumentationPath 路径疑似文档/示例（降分）。
func isDocumentationPath(p string) bool {
	lower := strings.ToLower(p)
	if lower == "" {
		return false
	}
	if strings.Contains(lower, "readme") || strings.Contains(lower, "docs/") ||
		strings.Contains(lower, "example") || strings.Contains(lower, "sample") {
		return true
	}
	return strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".mdx") ||
		strings.HasSuffix(lower, ".rst")
}

// isTestishPath 路径疑似测试/演示（降分）：测试目录（/test、/tests）与测试
// 文件命名（_test.go、.test.js、-test.py）都算；latest/contest 这类子串不误伤。
func isTestishPath(p string) bool {
	lower := strings.ToLower(p)
	if lower == "" {
		return false
	}
	if strings.Contains(lower, "/test") || strings.Contains(lower, "fixture") ||
		strings.Contains(lower, "mock") || strings.Contains(lower, "demo") {
		return true
	}
	return strings.Contains(lower, "_test.") || strings.Contains(lower, ".test.") ||
		strings.Contains(lower, "-test.")
}

// isBuildArtifactPath 路径疑似生成/锁文件产物（降分）。
func isBuildArtifactPath(p string) bool {
	lower := strings.ToLower(p)
	if lower == "" {
		return false
	}
	return strings.HasSuffix(lower, ".lock") || strings.Contains(lower, "dist/") ||
		strings.HasSuffix(lower, ".min.js") || strings.HasSuffix(lower, ".map")
}

// isPlaceholderValue 值疑似占位符：your_api_key、xxx、<placeholder> 类尖括号、
// 模板变量（{{...}}/${...}）、赋值空值（KEY= / KEY=""——「空串」占位）、值本身
// 是 example/sample 等示例词。注意：调用方没传片段（无值证据）不算占位符——
// 只丢证据分不倒扣，避免把关键词档位整档抹掉。文档语料里 "example" 一词常见，
// 所以示例词只在赋值位触发（见 placeholderValue 的 [: =] 前置要求），避免误伤
// 真实密钥旁的注释。
func isPlaceholderValue(fragment string) bool {
	cleaned := cleanFragmentMarkup(fragment)
	for _, re := range []*regexp.Regexp{
		placeholderYourKey, placeholderAngled, placeholderTemplate,
		placeholderEmptyVal, placeholderValue,
	} {
		if re.MatchString(cleaned) {
			return true
		}
	}
	// 裸 xxx（词边界）：xxx / xxxxx 一类手写占位。
	return placeholderXXX.MatchString(strings.ToLower(cleaned))
}
