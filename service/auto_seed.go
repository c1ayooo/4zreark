package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

const autoSeedSettingPrefix = "project.auto_seed."

// AutoSeedEnabled 项目级「子域自动入种子」开关：缺键默认开启。
func AutoSeedEnabled(ctx context.Context, projectID int64) (bool, error) {
	r := repo.Default()
	if r == nil {
		return false, errors.New("数据层未初始化")
	}
	enabled := true
	found, err := r.Settings().Get(ctx, autoSeedSettingKey(projectID), &enabled)
	if err != nil {
		return false, fmt.Errorf("读取子域自动入种子开关失败: %w", err)
	}
	if !found {
		return true, nil
	}
	return enabled, nil
}

func autoSeedSettingKey(projectID int64) string {
	return fmt.Sprintf("%s%d", autoSeedSettingPrefix, projectID)
}

func SetAutoSeedEnabled(ctx context.Context, projectID int64, enabled bool) error {
	r := repo.Default()
	if r == nil {
		return errors.New("数据层未初始化")
	}
	if err := r.Settings().Set(ctx, autoSeedSettingKey(projectID), enabled); err != nil {
		return fmt.Errorf("保存子域自动入种子开关失败: %w", err)
	}
	return nil
}

// autoSeedCandidates 只收已有 domain 种子的同根子域；新根域仍走发现候选人工确认。
// 返回去重、归一化后的候选；已有种子（任意 enabled 状态）不重复创建。
func autoSeedCandidates(records []repo.RawRecord, seeds []*repo.Seed) []string {
	domainSeeds := make([]string, 0, len(seeds))
	existing := make(map[string]bool, len(seeds))
	for _, seed := range seeds {
		if seed.Kind != "domain" {
			continue
		}
		root := normalizeDiscoverDomain(seed.Value)
		if root == "" {
			continue
		}
		domainSeeds = append(domainSeeds, root)
		existing[root] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	for _, rec := range records {
		if subdomain, ok := rec.Evidence["subdomain"].(bool); !ok || !subdomain {
			continue
		}
		host := normalizeDiscoverDomain(rec.Host)
		if host == "" || existing[host] || seen[host] {
			continue
		}
		for _, root := range domainSeeds {
			if host == root || strings.HasSuffix(host, "."+root) {
				seen[host] = true
				out = append(out, host)
				break
			}
		}
	}
	return out
}

// autoSeedSameRootCandidateIDs 从待确认候选里挑出"已有启用 domain 种子同根"
// 的域名候选 ID。新根域不接收，继续留在候选池人工确认；根域本身已经存在，
// 不重复转正。通配符形态（*.foo.meituan.com）先归一为 foo.meituan.com 再判断；
// 是否泛解析由 AcceptCandidates 在做转正前统一判定并拒绝。
func autoSeedSameRootCandidateIDs(candidates []repo.AssetCandidate, seeds []*repo.Seed) []int64 {
	roots := make([]string, 0, len(seeds))
	seenRoot := map[string]bool{}
	for _, seed := range seeds {
		if seed == nil || !seed.Enabled || seed.Kind != "domain" {
			continue
		}
		root := normalizeDiscoverDomain(seed.Value)
		if root == "" || seenRoot[root] {
			continue
		}
		seenRoot[root] = true
		roots = append(roots, root)
	}
	if len(roots) == 0 {
		return nil
	}
	ids := make([]int64, 0)
	for _, c := range candidates {
		if c.Kind != "domain" {
			continue
		}
		host := normalizeDiscoverDomain(c.Value)
		if host == "" {
			continue
		}
		for _, root := range roots {
			if host == root || !strings.HasSuffix(host, "."+root) {
				continue
			}
			ids = append(ids, c.ID)
			break
		}
	}
	return ids
}

// autoAcceptSameRootCandidates 把"已有启用 domain 种子同根"的 pending 候选自动
// 转正：建种子、入资产并入收集队列。受项目级「子域自动入种子」开关约束；
// 泛解析候选在 AcceptCandidates 内被拒绝，不会建种子/入资产。新根域保持 pending。
func (s *DiscoveryService) autoAcceptSameRootCandidates(ctx context.Context, projectID int64) (int64, error) {
	enabled, err := AutoSeedEnabled(ctx, projectID)
	if err != nil || !enabled {
		return 0, err
	}
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据层未初始化")
	}
	seeds, err := r.Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return 0, fmt.Errorf("读取项目种子失败: %w", err)
	}
	pending, err := r.AssetCandidates().ListCandidates(ctx, projectID, string(repo.CandidatePending), 5000)
	if err != nil {
		return 0, fmt.Errorf("读取待确认候选失败: %w", err)
	}
	ids := autoSeedSameRootCandidateIDs(pending, seeds)
	if len(ids) == 0 {
		return 0, nil
	}
	updated, err := s.AcceptCandidates(ctx, projectID, ids)
	if err != nil {
		return updated, err
	}
	if updated > 0 {
		log.Printf("[AutoSeed] 发现候选同根自动入种子：%d 个（project=%d，泛解析根域已剔除）", updated, projectID)
	}
	return updated, nil
}

// PromoteSubdomainSeeds 把扫描侧发现的同根子域幂等写入种子库。
// 资产导入与这里各自再做一次泛解析判定（缓存去重），防止不同调用方绕过否决。
func PromoteSubdomainSeeds(ctx context.Context, projectID int64, records []repo.RawRecord) (int, error) {
	enabled, err := AutoSeedEnabled(ctx, projectID)
	if err != nil || !enabled {
		return 0, err
	}
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据层未初始化")
	}
	seeds, err := r.Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return 0, fmt.Errorf("读取项目种子失败: %w", err)
	}
	candidates := autoSeedCandidates(records, seeds)
	created := 0
	var firstErr error
	for _, host := range candidates {
		if IsWildcardRoot(ctx, host) {
			continue
		}
		seed := &repo.Seed{
			ProjectID: projectID, Kind: "domain", Value: host, Enabled: true,
			Capability: map[string]any{"source": "discovered"},
		}
		if err := r.Seeds().CreateSeed(ctx, seed); err != nil {
			if errors.Is(err, repo.ErrDuplicate) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		created++
	}
	if created > 0 {
		log.Printf("[AutoSeed] 子域自动入种子：新增 %d 个（project=%d）", created, projectID)
	}
	return created, firstErr
}
