package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 集团层仓储（docs/contracts/arl-baseline.md §2：ARL-Next asset_group → project_groups）。
// DDL 见 docs/sql/migration_project_groups.sql。
//
// 红线（契约 §8 ＋ AGENTS.md 硬规则 7）：集团只做归集与汇总、不参与授权；本文件
// 每条查询都带 workspace_id 约束，跨工作区读写一律 ErrNotFound（对外 404），
// 不提供「空 workspace_id = 全量」的口径——workspaces 是多租户遗留（契约 §2 核注），
// 逃生口一旦存在就会被上游遗漏传参时放大成跨租户泄露。

// ErrGroupNotEmpty 集团下仍有项目，拒绝删除。service 层翻成中文业务错误。
var ErrGroupNotEmpty = errors.New("project group not empty")

// ProjectGroup 一条集团记录。ProjectCount 由查询侧统计，不落库。
type ProjectGroup struct {
	ID           int64     `json:"id"`
	WorkspaceID  string    `json:"workspace_id"`
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	ProjectCount int64     `json:"project_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ProjectGroupProject 集团旗下项目的轻量视图：列表与改派只用到 id/code/name，
// 不复用大而全的 repo.Project（那是资产列表的口径，带一堆计数列）。
type ProjectGroupProject struct {
	ID      int64  `json:"id"`
	Code    string `json:"code"`
	Name    string `json:"name"`
	GroupID int64  `json:"group_id"`
}

// ProjectGroupRepo 集团仓储对外接口。
type ProjectGroupRepo interface {
	// Create 建集团；同工作区同名返回 ErrDuplicate。
	Create(ctx context.Context, workspaceID, name, description string) (*ProjectGroup, error)
	// Get 单条；跨工作区或不存在返回 ErrNotFound。
	Get(ctx context.Context, workspaceID string, id int64) (*ProjectGroup, error)
	// Update 全量更新名称与描述；跨工作区或不存在返回 ErrNotFound，同名冲突返回 ErrDuplicate。
	Update(ctx context.Context, workspaceID string, id int64, name, description string) (*ProjectGroup, error)
	// Delete 删除集团；旗下仍有项目返回 ErrGroupNotEmpty（与 FK NO ACTION 兜底一致），
	// 跨工作区或不存在返回 ErrNotFound。
	Delete(ctx context.Context, workspaceID string, id int64) error
	// List 按工作区分页列出集团，带旗下项目计数；按 id 降序（新建在前）。
	List(ctx context.Context, workspaceID string, page, pageSize int) ([]*ProjectGroup, int64, error)
	// CountProjects 集团旗下项目数（删除前校验用）。
	CountProjects(ctx context.Context, workspaceID string, id int64) (int64, error)
	// SetProjectGroup 把项目改派到集团；groupID == 0 表示解绑。
	// 项目或集团不存在、或两者不同工作区时返回 ErrNotFound。
	SetProjectGroup(ctx context.Context, workspaceID string, projectID, groupID int64) error
	// ListProjectsByGroup 分页列出集团旗下项目；跨工作区或集团不存在返回 ErrNotFound。
	ListProjectsByGroup(ctx context.Context, workspaceID string, groupID int64, page, pageSize int) ([]*ProjectGroupProject, int64, error)
}

type projectGroupRepo struct{ r *Repo }

// ProjectGroups 返回集团仓储。
func (r *Repo) ProjectGroups() ProjectGroupRepo { return &projectGroupRepo{r: r} }

// projectGroupColumns 与 scanProjectGroup 严格同序；带 g. 别名，供 SELECT 用。
const projectGroupColumns = `g.id, g.workspace_id, g.name, g.description,
       (SELECT count(*) FROM projects p WHERE p.group_id = g.id) AS project_count,
       g.created_at, g.updated_at`

// projectGroupReturning 仅供 INSERT 的 RETURNING 用：INSERT 无别名，RETURNING
// 里引用不了 SELECT 的 g.（首次带库测试实测 42P01），改用表本名；新插入的集团
// 不可能有项目挂在上面，count 恒为 0。列序与上面严格一致。
// UPDATE 的 RETURNING 则相反：带 g. 别名时只能引用别名，直接复用
// projectGroupColumns（Update 撞表本名实测 42P01）。
const projectGroupReturning = `id, workspace_id, name, description,
       0 AS project_count,
       created_at, updated_at`

func scanProjectGroup(row pgx.Row) (*ProjectGroup, error) {
	var g ProjectGroup
	if err := row.Scan(&g.ID, &g.WorkspaceID, &g.Name, &g.Description,
		&g.ProjectCount, &g.CreatedAt, &g.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &g, nil
}

// mapGroupDup 把 (workspace_id, name) 唯一索引冲突翻成 ErrDuplicate。
func mapGroupDup(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrDuplicate
	}
	return err
}

func (r *projectGroupRepo) Create(ctx context.Context, workspaceID, name, description string) (*ProjectGroup, error) {
	row := r.r.pool.QueryRow(ctx, `
INSERT INTO project_groups (workspace_id, name, description)
VALUES ($1, $2, $3)
RETURNING `+projectGroupReturning, workspaceID, name, description)
	g, err := scanProjectGroup(row)
	if err != nil {
		return nil, mapGroupDup(err)
	}
	return g, nil
}

func (r *projectGroupRepo) Get(ctx context.Context, workspaceID string, id int64) (*ProjectGroup, error) {
	return scanProjectGroup(r.r.pool.QueryRow(ctx, `
SELECT `+projectGroupColumns+` FROM project_groups g
WHERE g.id = $1 AND g.workspace_id = $2`, id, workspaceID))
}

func (r *projectGroupRepo) Update(ctx context.Context, workspaceID string, id int64, name, description string) (*ProjectGroup, error) {
	row := r.r.pool.QueryRow(ctx, `
UPDATE project_groups g SET name = $3, description = $4, updated_at = now()
WHERE g.id = $1 AND g.workspace_id = $2
RETURNING `+projectGroupColumns, id, workspaceID, name, description)
	g, err := scanProjectGroup(row)
	if err != nil {
		return nil, mapGroupDup(err)
	}
	return g, nil
}

func (r *projectGroupRepo) Delete(ctx context.Context, workspaceID string, id int64) error {
	// 事务里先锁集团行再计数：锁行顺带完成存在性 ＋ 工作区校验（跨工作区即 ErrNotFound）；
	// SetProjectGroup 改 projects.group_id 不碰集团行，计数与删除之间的并发改派
	// 由 FK NO ACTION 在提交时兜底（下方 23503 映射），这里提前拒绝是为了给出可读错误。
	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启删除集团事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.QueryRow(ctx,
		`SELECT id FROM project_groups WHERE id = $1 AND workspace_id = $2 FOR UPDATE`,
		id, workspaceID).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("锁定集团: %w", err)
	}

	var n int64
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM projects WHERE group_id = $1`, id).Scan(&n); err != nil {
		return fmt.Errorf("统计集团旗下资产组: %w", err)
	}
	if n > 0 {
		return ErrGroupNotEmpty
	}

	tag, err := tx.Exec(ctx,
		`DELETE FROM project_groups WHERE id = $1 AND workspace_id = $2`, id, workspaceID)
	if err != nil {
		var pgErr *pgconn.PgError
		// 并发窗口里项目刚被挂上：FK（NO ACTION）拒绝删除，翻成同样的业务错误。
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return ErrGroupNotEmpty
		}
		return fmt.Errorf("删除集团: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (r *projectGroupRepo) List(ctx context.Context, workspaceID string, page, pageSize int) ([]*ProjectGroup, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM project_groups WHERE workspace_id = $1`, workspaceID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计集团: %w", err)
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT `+projectGroupColumns+` FROM project_groups g
WHERE g.workspace_id = $1
ORDER BY g.id DESC
LIMIT $2 OFFSET $3`, workspaceID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询集团列表: %w", err)
	}
	defer rows.Close()

	out := make([]*ProjectGroup, 0, pageSize)
	for rows.Next() {
		g, err := scanProjectGroup(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, total, rows.Err()
}

func (r *projectGroupRepo) CountProjects(ctx context.Context, workspaceID string, id int64) (int64, error) {
	var n int64
	// 双条件：项目必须在同一工作区，且挂在目标集团下。
	err := r.r.pool.QueryRow(ctx, `
SELECT count(*) FROM projects p
JOIN project_groups g ON g.id = p.group_id
WHERE p.group_id = $1 AND g.workspace_id = $2 AND p.workspace_id = g.workspace_id`,
		id, workspaceID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("统计集团旗下资产组: %w", err)
	}
	return n, nil
}

func (r *projectGroupRepo) SetProjectGroup(ctx context.Context, workspaceID string, projectID, groupID int64) error {
	// 双 EXISTS 把项目、集团、工作区三者锁在同一断言里：
	// 任一不存在或不同工作区，UPDATE 都影响 0 行 → ErrNotFound（对外 404）。
	var tag pgconn.CommandTag
	var err error
	if groupID <= 0 {
		tag, err = r.r.pool.Exec(ctx, `
UPDATE projects p SET group_id = NULL, updated_at = now()
WHERE p.id = $1 AND p.workspace_id = $2`, projectID, workspaceID)
	} else {
		tag, err = r.r.pool.Exec(ctx, `
UPDATE projects p SET group_id = $3, updated_at = now()
WHERE p.id = $1 AND p.workspace_id = $2
  AND EXISTS (SELECT 1 FROM project_groups g WHERE g.id = $3 AND g.workspace_id = $2)`,
			projectID, workspaceID, groupID)
	}
	if err != nil {
		return fmt.Errorf("改派资产组集团: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *projectGroupRepo) ListProjectsByGroup(ctx context.Context, workspaceID string, groupID int64, page, pageSize int) ([]*ProjectGroupProject, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	// 先验集团归属：不存在/跨工作区直接 ErrNotFound，不返回空列表冒充成功。
	if _, err := r.Get(ctx, workspaceID, groupID); err != nil {
		return nil, 0, err
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM projects WHERE group_id = $1 AND workspace_id = $2`,
		groupID, workspaceID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计集团旗下资产组: %w", err)
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT p.id, p.code, p.name, p.group_id
  FROM projects p
 WHERE p.group_id = $1 AND p.workspace_id = $2
 ORDER BY p.id
 LIMIT $3 OFFSET $4`, groupID, workspaceID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询集团旗下资产组: %w", err)
	}
	defer rows.Close()

	out := make([]*ProjectGroupProject, 0, pageSize)
	for rows.Next() {
		var p ProjectGroupProject
		if err := rows.Scan(&p.ID, &p.Code, &p.Name, &p.GroupID); err != nil {
			return nil, 0, err
		}
		out = append(out, &p)
	}
	return out, total, rows.Err()
}
