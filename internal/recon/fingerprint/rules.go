package fingerprint

import (
	_ "embed"
	"log"
	"strings"
	"sync"
)

// 来源标识。指纹规则源四类：模板仓（fingers-template）+ fingers_http
// 快照（出厂兜底 + 运行期热更新）+ 种子/手工 + 指纹候选人工确认（learned）。
const (
	SourceCustom = "custom"
	// fingers 引擎自维护 HTTP 指纹（chainreactors/fingers resources/ 的规范化
	// 数据翻译，出厂快照钉在 c1ayooo/fingers 镜像）——4zrcin/cyber-harness
	// 同引擎同源。运行期经 kernel fingers 仓同步热更新（SyncFingersSnapshot）。
	SourceFingers = "fingers"
	// 模板仓（4zrecon-template fingers/ 的 regexps 规则，kernel 翻译入库，
	// 随 commit 同步自动更新）。
	SourceTemplate = "fingers-template"
	// 指纹候选人工确认后转正（ConfirmCandidate）：被动学习从 sites.icon_mmh3
	// 聚类出未覆盖图标簇，管理员确认前只是候选表里的一行、不参与匹配。
	// 硬规则 13（为什么自研候选管道）：已调研 NebulaFinger / EHole /
	// FingerprintHub / Pyxis / FingerScan 等，均只做「现成规则匹配」或人工
	// 规则仓维护，无从流量自动产出可复用规则的成熟实现；NebulaFinger 的
	// 动态指纹捕获仍在 TODO 且无 LICENSE——只借鉴 favicon 聚类思路，不引代码。
	SourceLearned = "learned"
)

// Rule 一条指纹规则(未编译形态,来源解析/种子的产物)。
type Rule struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	Expression string `json:"expression"`
	Enabled    bool   `json:"enabled"`
	Source     string `json:"source"`
	RuleHash   string `json:"rule_hash"`
	CreatedAt  string `json:"created_at,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// DefaultSeedsDir is kept for callers that want to load extra seed rules from a
// directory (see LoadSeedRulesDir). DefaultRules itself uses the embedded seeds,
// so it works from any working directory.
const DefaultSeedsDir = "configs/fingerprint-seeds"

// LoadSeedRulesDir loads extra seed rules from dir. It is optional; the bundled
// seeds are already embedded and loaded by DefaultRules.
func LoadSeedRulesDir(dir string) ([]Rule, []error) { return loadSeedRulesFromDir(dir) }

var (
	defaultOnce    sync.Once
	defaultRules   []CompiledRule
	defaultRuleSet []Rule
	defaultInfo    string
)

// fingers 出厂快照：c1ayooo/fingers resources/fingers_http.json.gz 的规范化
// 数据（gzip JSON），离线开箱即用。
var (
	//go:embed snapshots/fingers_http.json.gz
	fingersHTTPSnapshotGZ []byte
)

// DefaultRules 内置规则集:fingers_http 出厂快照(fingers 库自维护 HTTP 指纹,
// 约 3.7k 条)+ 内置种子,进程内一次编译常驻。
// 匹配是纯内存计算,数千条规则对一次观测在毫秒级。
func DefaultRules() []CompiledRule {
	defaultOnce.Do(loadDefaultRules)
	return defaultRules
}

// DefaultRuleSet 返回未编译的内置规则集（落库/审计/同步用）。
// 返回的是副本，调用方可以按 name 合并或改 Source，不会污染匹配用的编译缓存。
func DefaultRuleSet() []Rule {
	defaultOnce.Do(loadDefaultRules)
	out := make([]Rule, len(defaultRuleSet))
	copy(out, defaultRuleSet)
	return out
}

// DefaultRulesInfo 规则集描述(日志/状态展示用)。
func DefaultRulesInfo() string {
	defaultOnce.Do(loadDefaultRules)
	return defaultInfo
}

func loadDefaultRules() {
	var rules []Rule
	snapshotSkipped := 0
	// fingers_http 出厂快照（c1ayooo/fingers resources/，与镜像数据同一翻译器）。
	part, stats, err := ParseFingersHTTP(fingersHTTPSnapshotGZ)
	if err != nil {
		log.Printf("[fingerprint] fingers_http 快照解析失败: %v", err)
	} else {
		snapshotSkipped += stats.PatternsSkipped
		rules = append(rules, part...)
	}
	seedRules, seedErrs := loadEmbeddedSeedRules()
	rules = append(rules, seedRules...)
	for _, e := range seedErrs {
		log.Printf("[fingerprint] %v", e)
	}
	defaultRuleSet = append([]Rule(nil), rules...)

	compiled := make([]CompiledRule, 0, len(rules))
	compileSkipped := 0
	for _, r := range rules {
		if !r.Enabled && r.Source == SourceCustom {
			continue
		}
		expr, err := ParseExpression(r.Expression)
		if err != nil {
			compileSkipped++
			continue
		}
		compiled = append(compiled, CompiledRule{
			ID:         r.ID,
			Name:       r.Name,
			Category:   r.Category,
			Expression: r.Expression,
			Expr:       expr,
		})
	}
	defaultRules = compiled
	defaultInfo = "fingers 生态快照 " + itoa(len(rules)-len(seedRules)) + " 条(跳过 " +
		itoa(snapshotSkipped+compileSkipped) + ") + 种子 " + itoa(len(seedRules)) + " 条,编译生效 " +
		itoa(len(compiled)) + " 条"
	log.Printf("[fingerprint] 规则集就绪: %s", defaultInfo)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// isBlankSeedName 空名判断的语义别名(种子加载用)。
func isBlankSeedName(s string) bool { return strings.TrimSpace(s) == "" }
