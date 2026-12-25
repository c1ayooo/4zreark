package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/c1ayooo/4zreark/internal/kernel"
	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
	"github.com/c1ayooo/4zreark/repo"
)

// T10：指纹规则同步。随二进制发布的内置规则集（fingers_http 出厂快照 + 种子）
// 与模板仓 fingers/ 规则都从这里落进 fingerprint_rules.expression / rule_hash，
// 供治理域与匹配缓存共用。
//
// 来源隔离：
//   - fingers_http 快照 -> source='fingers'（SyncEmbedded 出厂兜底，
//     SyncFingersSnapshot 运行期热更新）
//   - 模板仓规则 -> source='fingers-template'（SyncTemplateFingers）
//   - 内置种子 -> source='seed'
//   - 指纹候选人工确认 -> source='learned'（ConfirmCandidate）
//   - 用户 custom / 旧版导入的规则永远不会被覆盖或删除（repo 的 upsert
//     只更新同 source 的行，清理也只删当前 source）。

type FpSyncStats struct {
	Source   string `json:"source"`
	Rules    int    `json:"rules"`    // 合并后的规则数
	Imported int    `json:"imported"` // 实际写入/更新的行数
	Skipped  int    `json:"skipped"`
	Merged   int    `json:"merged"` // 同名规则合并数
}

type fpSyncGroup struct {
	source      string
	upstreamURL string
	contentHash string
	skipped     int
	rules       []repo.FpSyncRule
	merged      int
}

type FingerprintSyncService struct{}

func NewFingerprintSyncService() *FingerprintSyncService { return &FingerprintSyncService{} }

// SyncEmbedded 把内置规则集写入 PG。幂等：重复执行只更新同源规则。
func (s *FingerprintSyncService) SyncEmbedded(ctx context.Context) ([]FpSyncStats, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	groups := groupEmbeddedRules(reconfp.DefaultRuleSet())

	out := make([]FpSyncStats, 0, len(groups))
	syncRepo := r.FingerprintSync()
	for _, g := range groups {
		imported, err := syncRepo.ImportUpstream(ctx, g.source, g.upstreamURL, g.contentHash, g.rules, g.skipped)
		if err != nil {
			return out, err
		}
		out = append(out, FpSyncStats{
			Source:   g.source,
			Rules:    len(g.rules),
			Imported: imported,
			Skipped:  g.skipped,
			Merged:   g.merged,
		})
	}
	// 治理域规则缓存 60s TTL，同步后立即失效。
	NewFingerprintService().Invalidate()
	return out, nil
}

// SyncSeedRules 只把内置种子（source='seed'）落库，不碰 fingers 快照与模板仓来源。
//
// 为什么单独开一个入口：种子是内置规则集里唯一没有其他入库路径的组——模板仓
// 规则由 kernel 模板同步循环经 SyncTemplateFingers 入库，fingers 快照钉在二进制
// 里、内容不变，由治理页的 SyncEmbedded 按需全量同步。种子若不落库，规则在内存
// 里照样参与匹配，但扫描器按规则名写命中、映射不到 rule_id，命中只能被丢弃；
// 治理页也看不到、改不了这些规则。
//
// repo.ImportUpstream 的 upsert 带 `WHERE source = EXCLUDED.source` 守卫，
// 同名规则若已被其他来源占用不会被覆盖，因此这里按 name 冲突自然退让是安全的。
func (s *FingerprintSyncService) SyncSeedRules(ctx context.Context) (FpSyncStats, error) {
	r := repo.Default()
	if r == nil {
		return FpSyncStats{}, errors.New("数据层未初始化")
	}
	for _, g := range groupEmbeddedRules(reconfp.DefaultRuleSet()) {
		if g.source != "seed" {
			continue
		}
		imported, err := r.FingerprintSync().ImportUpstream(
			ctx, g.source, g.upstreamURL, g.contentHash, g.rules, g.skipped)
		if err != nil {
			return FpSyncStats{Source: g.source, Rules: len(g.rules)}, err
		}
		NewFingerprintService().Invalidate()
		return FpSyncStats{
			Source: g.source, Rules: len(g.rules), Imported: imported,
			Skipped: g.skipped, Merged: g.merged,
		}, nil
	}
	return FpSyncStats{Source: "seed"}, nil
}

// SyncTemplateFingers 把模板仓（4zrecon-template）tree/fingers 的 regexps 指纹
// 翻译入库（source='fingers-template'）。treeDir 是 kernel source.Manager 的
// tree/ 目录；翻译与 DSL 校验在 kernel.FingerRulesFromTree，同名合并复用
// groupEmbeddedRules。幂等：模板 commit（聚合哈希）没变就零写入。
func (s *FingerprintSyncService) SyncTemplateFingers(ctx context.Context, treeDir string) (FpSyncStats, error) {
	r := repo.Default()
	if r == nil {
		return FpSyncStats{}, errors.New("数据层未初始化")
	}
	rules, convSkipped, err := kernel.FingerRulesFromTree(treeDir)
	if err != nil {
		return FpSyncStats{}, err
	}
	if len(rules) == 0 {
		return FpSyncStats{Source: reconfp.SourceTemplate}, nil
	}
	groups := groupEmbeddedRules(rules)
	var g *fpSyncGroup
	for i := range groups {
		if groups[i].source == reconfp.SourceTemplate {
			g = &groups[i]
			break
		}
	}
	if g == nil || len(g.rules) == 0 {
		return FpSyncStats{Source: reconfp.SourceTemplate}, nil
	}
	// 哈希守卫：同一棵树重复导入零写入（source.Manager 的 tick 会频繁触发）。
	metas, err := r.FingerprintSync().ListSources(ctx)
	if err != nil {
		return FpSyncStats{}, err
	}
	for _, m := range metas {
		if m.Name == reconfp.SourceTemplate && m.ContentHash == g.contentHash {
			return FpSyncStats{Source: g.source, Rules: len(g.rules)}, nil
		}
	}
	imported, ierr := r.FingerprintSync().ImportUpstream(
		ctx, g.source, g.upstreamURL, g.contentHash, g.rules, g.skipped)
	if ierr != nil {
		return FpSyncStats{Source: g.source}, ierr
	}
	NewFingerprintService().Invalidate()
	return FpSyncStats{
		Source: g.source, Rules: len(g.rules), Imported: imported,
		Skipped: convSkipped + g.skipped, Merged: g.merged,
	}, nil
}

// SyncFingersSnapshot 把运行期同步下来的 fingers_http 快照（c1ayooo/fingers
// resources/fingers_http.json.gz，kernel fingers 仓同步回调传入的文件字节）入库，
// source='fingers'。出厂快照（go:embed）由 SyncEmbedded 落库，那是「发版才更新」
// 的兜底基线；本入口接 kernel 的 fingers 仓同步，让 fingers 库规则随 commit 热更新。
// 哈希守卫与模板仓同款：内容没变零写入。ImportUpstream 按 name 幂等 upsert 且
// 只动同 source 行，custom / learned / 模板仓规则不受影响。
func (s *FingerprintSyncService) SyncFingersSnapshot(ctx context.Context, gz []byte, upstreamURL string) (FpSyncStats, error) {
	r := repo.Default()
	if r == nil {
		return FpSyncStats{}, errors.New("数据层未初始化")
	}
	sum := sha256.Sum256(gz)
	contentHash := hex.EncodeToString(sum[:])
	// 哈希守卫：同一份快照重复入库零写入（source.Manager 的 tick 会频繁触发）。
	metas, err := r.FingerprintSync().ListSources(ctx)
	if err != nil {
		return FpSyncStats{}, err
	}
	for _, m := range metas {
		if m.Name == reconfp.SourceFingers && m.ContentHash == contentHash {
			log.Printf("[kernel] fingers 快照与库内一致，跳过入库（%s）", upstreamURL)
			return FpSyncStats{Source: reconfp.SourceFingers}, nil
		}
	}
	rules, stats, err := reconfp.ParseFingersHTTP(gz)
	if err != nil {
		return FpSyncStats{}, fmt.Errorf("解析 fingers 快照失败: %w", err)
	}
	log.Printf("[kernel] fingers 快照解析: 规则 %d 条（跳过 %d）", len(rules), stats.PatternsSkipped)
	if len(rules) == 0 {
		return FpSyncStats{Source: reconfp.SourceFingers}, fmt.Errorf("fingers 快照解析结果为空，拒绝入库")
	}
	// 复用内置规则集的分组：按 name 合并 OR、算 rule_hash；fingers 来源单独成组。
	groups := groupEmbeddedRules(rules)
	var g *fpSyncGroup
	for i := range groups {
		if groups[i].source == reconfp.SourceFingers {
			g = &groups[i]
			break
		}
	}
	if g == nil || len(g.rules) == 0 {
		log.Printf("[kernel] fingers 快照分组异常: 解析 %d 条但 fingers 组为空（来源集合：%v）",
			len(rules), len(groups))
		return FpSyncStats{Source: reconfp.SourceFingers}, fmt.Errorf("fingers 快照未产生可入库的 fingers 组")
	}
	imported, ierr := r.FingerprintSync().ImportUpstream(
		ctx, reconfp.SourceFingers, upstreamURL, contentHash,
		g.rules, g.skipped+stats.PatternsSkipped)
	if ierr != nil {
		return FpSyncStats{Source: reconfp.SourceFingers}, ierr
	}
	NewFingerprintService().Invalidate()
	return FpSyncStats{
		Source:   reconfp.SourceFingers,
		Rules:    len(g.rules),
		Imported: imported,
		Skipped:  g.skipped + stats.PatternsSkipped,
		Merged:   g.merged,
	}, nil
}

// groupEmbeddedRules 按来源分组并按 name 合并表达式。
// 同名的多条规则合并成一条 OR 表达式，避免 fingerprint_rules.name 唯一约束
// 让后面的规则被静默丢弃。来源集合随内置规则集动态生成（fingers 生态各源 + 种子）。
func groupEmbeddedRules(raw []reconfp.Rule) []fpSyncGroup {
	const sourceSeed = "seed"

	var order []string
	index := map[string]*fpSyncGroup{}
	seen := map[string]map[string]bool{}
	groupFor := func(source string) *fpSyncGroup {
		if g, ok := index[source]; ok {
			return g
		}
		upstream := "embedded://" + source + "-snapshot"
		if source == sourceSeed {
			upstream = "embedded://fingerprint-seeds"
		}
		g := &fpSyncGroup{source: source, upstreamURL: upstream}
		index[source] = g
		seen[source] = map[string]bool{}
		order = append(order, source)
		return g
	}

	for _, r := range raw {
		if !r.Enabled {
			continue
		}
		// 快照源（fingers_http / 模板仓）按来源名成组；
		// 种子与未知来源统归种子组，保证 SyncSeedRules 继续拿到种子组。
		src := r.Source
		switch src {
		case reconfp.SourceFingers, reconfp.SourceTemplate:
		default:
			src = sourceSeed
		}
		g := groupFor(src)

		name := strings.TrimSpace(r.Name)
		expr := strings.TrimSpace(r.Expression)
		if name == "" || expr == "" {
			g.skipped++
			continue
		}
		// rule_hash 对 name 做了小写归一，合并也必须按大小写不敏感来分组，
		// 否则 "FastSpring" 与 "fastspring" 会撞 fingerprint_rule_hash_uq。
		nameKey := strings.ToLower(name)

		if seen[g.source][nameKey] {
			// 同名：把新表达式 OR 进已有规则
			for i := range g.rules {
				if strings.EqualFold(g.rules[i].Name, name) {
					g.rules[i].Expression = "(" + g.rules[i].Expression + ") || (" + expr + ")"
					g.rules[i].RuleHash = fpRuleHash(g.rules[i].Name, g.rules[i].Expression)
					break
				}
			}
			g.merged++
			continue
		}
		seen[g.source][nameKey] = true
		g.rules = append(g.rules, repo.FpSyncRule{
			Name:       name,
			Category:   r.Category,
			Expression: expr,
			RuleHash:   fpRuleHash(name, expr),
		})
	}

	out := make([]fpSyncGroup, 0, len(order))
	for _, src := range order {
		g := index[src]
		if len(g.rules) == 0 {
			continue
		}
		g.contentHash = fpContentHash(g.rules)
		out = append(out, *g)
	}
	return out
}

func fpRuleHash(name, expression string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name)) + "\x00" + strings.TrimSpace(expression)))
	return hex.EncodeToString(sum[:])
}

func fpContentHash(rules []repo.FpSyncRule) string {
	h := sha256.New()
	for _, r := range rules {
		h.Write([]byte(r.RuleHash))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
