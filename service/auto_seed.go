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
