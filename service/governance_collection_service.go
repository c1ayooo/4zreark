package service

import (
	"context"
	"errors"

	"github.com/c1ayooo/4zreark/repo"
)

// 治理域「采集目标」的服务层入口：采集目标合并表（种子 / 企业候选 / 发现候选）
// 与种子启停。MCP 工具与采集目标页共用这一层，MCP 侧不直接触碰仓储细节
//（与 governance_service.go 的分工口径一致：服务层包一层，SQL 留在 repo）。
// 底层仓储 ListTargets / SetSeedEnabled 见 repo/collection_targets_repo.go 与
// repo/cycle_repo.go，写路径仍是各源既有接口（seed:write / digital:write / asset:write）。

// ListCollectionTargets 返回一页采集目标合并视图。
// f.Src 传 seed / enterprise / discovery 只取单源；留空取全部三源。
func (s *GovernanceService) ListCollectionTargets(ctx context.Context, f repo.CollectionTargetFilter) ([]*repo.CollectionTarget, int64, error) {
	store := repo.NewCollectionRepo()
	if store == nil {
		return nil, 0, errors.New("数据层未初始化")
	}
	return store.ListTargets(ctx, f)
}

// SetSeedEnabled 启停种子。停用后计划保留但不再展开批次，重新启用即恢复原定节奏。
func (s *GovernanceService) SetSeedEnabled(ctx context.Context, id int64, enabled bool) error {
	seeds, _, err := s.stores()
	if err != nil {
		return err
	}
	return seeds.SetSeedEnabled(ctx, id, enabled)
}
