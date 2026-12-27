package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// 集团层服务（docs/contracts/arl-baseline.md §2：ARL-Next asset_group → project_groups，
// P2 资产域；§8 不变量：集团只做归集与汇总，不参与授权，权限仍挂项目）。
//
// 工作区口径：workspaces 是多租户遗留（契约 §2 核注），现有前端不传 workspace_id，
// 因此这里把空值默认为零 oid（'000000000000000000000000'，与 projects.workspace_id
// 的落库默认一致）——既兼容现状，又保证仓储层每条 SQL 都带 workspace_id 约束、
// 不留「空串 = 全量」的逃生口（AGENTS.md 硬规则 7 的工作区版）。

// 哨兵错误：api 层用 errors.Is 映射状态码（同 ErrVerificationInput 的用法）。
var (
	// ErrGroupInput 请求参数不合法（名称/描述/工作区/批量清单），api 层映射 400。
	ErrGroupInput = errors.New("集团参数错误")
	// ErrGroupNotFound 集团不存在或不属于当前工作区，api 层映射 404（跨工作区读写一律 404）。
	ErrGroupNotFound = errors.New("集团不存在")
	// ErrGroupDuplicate 同工作区同名集团已存在，api 层映射业务码 1005。
	ErrGroupDuplicate = errors.New("同名集团已存在")
	// ErrGroupNotEmpty 集团下仍有项目、拒绝删除，api 层映射 400。
	ErrGroupNotEmpty = errors.New("集团下仍有资产组")
)

// nilWorkspaceID 零 oid：遗留单租户数据的默认工作区。
const nilWorkspaceID = "000000000000000000000000"

// 集团名称与描述的长度上限：名称进唯一索引与下拉框，超长只会把 UI 撑破；
// 描述是备注不是文档。
const (
	groupNameMaxLen        = 128
	groupDescriptionMaxLen = 2000
	// assignBatchLimit 单次改派上限：批量接口的防滥用闸，与前端表格多选规模匹配。
	assignBatchLimit = 200
)

// ProjectGroupService 集团服务。
type ProjectGroupService struct{}

func NewProjectGroupService() *ProjectGroupService { return &ProjectGroupService{} }

// normalizeWorkspace 校验并归一 workspace_id：空值回退零 oid，非法值拒绝。
func normalizeWorkspace(workspaceID string) (string, error) {
	ws := strings.TrimSpace(workspaceID)
	if ws == "" {
		return nilWorkspaceID, nil
	}
	if _, err := oid.ObjectIDFromHex(ws); err != nil {
		return "", fmt.Errorf("%w：workspace_id %q 不是合法的 24 位十六进制", ErrGroupInput, workspaceID)
	}
	return ws, nil
}

// groupRepo 取集团仓储。
func (s *ProjectGroupService) groupRepo() (repo.ProjectGroupRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.ProjectGroups(), nil
}

// validateGroupName 校验名称与描述（创建与更新共用）。
func validateGroupName(name, description string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("%w：集团名称不能为空", ErrGroupInput)
	}
	if len([]rune(name)) > groupNameMaxLen {
		return "", "", fmt.Errorf("%w：集团名称过长（最多 %d 字）", ErrGroupInput, groupNameMaxLen)
	}
	if len([]rune(description)) > groupDescriptionMaxLen {
		return "", "", fmt.Errorf("%w：集团描述过长（最多 %d 字）", ErrGroupInput, groupDescriptionMaxLen)
	}
	return name, strings.TrimSpace(description), nil
}

// List 集团列表（分页，带旗下项目计数）。
func (s *ProjectGroupService) List(ctx context.Context, workspaceID string, page, pageSize int) ([]*repo.ProjectGroup, int64, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, 0, err
	}
	r, err := s.groupRepo()
	if err != nil {
		return nil, 0, err
	}
	items, total, err := r.List(ctx, ws, page, pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询集团列表失败: %w", err)
	}
	return items, total, nil
}

// Get 集团详情。
func (s *ProjectGroupService) Get(ctx context.Context, workspaceID string, id int64) (*repo.ProjectGroup, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	r, err := s.groupRepo()
	if err != nil {
		return nil, err
	}
	g, err := r.Get(ctx, ws, id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrGroupNotFound // 跨工作区与不存在同形 404，不泄露存在性
		}
		return nil, fmt.Errorf("查询集团失败: %w", err)
	}
	return g, nil
}

// Create 建集团；同工作区同名拒绝。
func (s *ProjectGroupService) Create(ctx context.Context, workspaceID, name, description string) (*repo.ProjectGroup, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	name, description, err = validateGroupName(name, description)
	if err != nil {
		return nil, err
	}
	r, err := s.groupRepo()
	if err != nil {
		return nil, err
	}
	g, err := r.Create(ctx, ws, name, description)
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：%s", ErrGroupDuplicate, name)
		}
		return nil, fmt.Errorf("创建集团失败: %w", err)
	}
	return g, nil
}

// Update 改集团名称与描述。
func (s *ProjectGroupService) Update(ctx context.Context, workspaceID string, id int64, name, description string) (*repo.ProjectGroup, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	name, description, err = validateGroupName(name, description)
	if err != nil {
		return nil, err
	}
	r, err := s.groupRepo()
	if err != nil {
		return nil, err
	}
	g, err := r.Update(ctx, ws, id, name, description)
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：%s", ErrGroupDuplicate, name)
		}
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrGroupNotFound
		}
		return nil, fmt.Errorf("更新集团失败: %w", err)
	}
	return g, nil
}

// Delete 删除集团。
//
// 删除策略（二选一定案）：**拒绝删除非空集团**，不做隐式解绑。理由：
//  1. 解绑是隐式破坏——一次误点把 N 个项目的分组关系静默清空且无法恢复；
//     改派（/assign 到别的集团）才是显式操作，意图可追溯；
//  2. 与数据库层兜底一致：projects.group_id 的 FK 是 NO ACTION，非空删除本来
//     就会被拒绝，service 层拒绝只是把同一约束提前成一句可读的中文；
//  3. 无竞态：仓储层同事务锁集团行后计数（repo/project_group_repo.go Delete），
//     计数与新挂入并发窗口由 FK 在提交时兜底。
func (s *ProjectGroupService) Delete(ctx context.Context, workspaceID string, id int64) error {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return err
	}
	r, err := s.groupRepo()
	if err != nil {
		return err
	}
	// 先查计数把数量放进报错文案；仓储层删除时还会在同一事务里再校验一次，
	// 两道检查之间新挂进来的项目由 FK 拒绝（23503 → ErrGroupNotEmpty）。
	n, err := r.CountProjects(ctx, ws, id)
	if err != nil {
		return fmt.Errorf("查询集团旗下资产组失败: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("%w（共 %d 个），请先解绑或改派后再删除", ErrGroupNotEmpty, n)
	}
	if err := r.Delete(ctx, ws, id); err != nil {
		if errors.Is(err, repo.ErrGroupNotEmpty) {
			return ErrGroupNotEmpty
		}
		if errors.Is(err, repo.ErrNotFound) {
			return ErrGroupNotFound
		}
		return fmt.Errorf("删除集团失败: %w", err)
	}
	return nil
}

// Assign 把一批项目改派到集团，返回（成功改派数，失败的项目 ID）。
// 单个项目失败（不存在 / 跨工作区）不中断整批：批量操作里一条 404 拖垮全部
// 重试成本太高，失败明细回给前端逐条提示。
func (s *ProjectGroupService) Assign(ctx context.Context, workspaceID string, groupID int64, projectIDs []int64) (int, []int64, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return 0, nil, err
	}
	if len(projectIDs) == 0 {
		return 0, nil, fmt.Errorf("%w：project_ids 不能为空", ErrGroupInput)
	}
	if len(projectIDs) > assignBatchLimit {
		return 0, nil, fmt.Errorf("%w：单次最多改派 %d 个资产组（收到 %d 个）", ErrGroupInput, assignBatchLimit, len(projectIDs))
	}
	r, err := s.groupRepo()
	if err != nil {
		return 0, nil, err
	}
	// 集团必须先存在于当前工作区，否则整批拒绝（比逐条失败更明确）。
	if _, err := r.Get(ctx, ws, groupID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return 0, nil, ErrGroupNotFound
		}
		return 0, nil, fmt.Errorf("查询集团失败: %w", err)
	}

	assigned := 0
	failed := []int64{}
	seen := make(map[int64]bool, len(projectIDs))
	for _, pid := range projectIDs {
		if pid <= 0 || seen[pid] {
			failed = append(failed, pid)
			continue
		}
		seen[pid] = true
		if err := r.SetProjectGroup(ctx, ws, pid, groupID); err != nil {
			failed = append(failed, pid)
			continue
		}
		assigned++
	}
	return assigned, failed, nil
}
