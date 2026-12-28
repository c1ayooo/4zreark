package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/c1ayooo/4zreark/models"

	"github.com/jackc/pgx/v5"
)

// 资产组详情页聚合读模型（契约 docs/contracts/project-detail.md）：
// 头部关键数字、采集进度条四阶段、最近任务、巡航摘要、端口聚合。
// 全部只读；四个阶段各自一张表、各自判定状态，不做跨表 JOIN——
// 企业采集、发现轮与信息收集任务彼此并行，串成一个 JOIN 既慢又会在
// 某张表缺行时把其它阶段一起抹掉。

// CollectionOverviewCounts 是详情页头部一行五个数字。
type CollectionOverviewCounts struct {
	Sites     int64 `json:"sites"`
	Domains   int64 `json:"domains"`
	Endpoints int64 `json:"endpoints"`
	Vulns     int64 `json:"vulns"`
	Pending   int64 `json:"pending"`
}

// GetCollectionOverviewCounts 头部五个计数一次取齐。
//
// 口径：domains＝站点按 host 去重（与资产搜索 kind=domain 的 total 一致）；
// endpoints＝site_endpoints 经站点归属（与 GetProjectCollectionState 同口径）；
// vulns＝漏洞表没有 project_id，经 task_id → tasks.project_id 关联（与 vulnWhere 一致）；
// pending＝发现候选待处理 ＋ 企业域名候选待确认。
func (r *Repo) GetCollectionOverviewCounts(ctx context.Context, projectID int64) (*CollectionOverviewCounts, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	var c CollectionOverviewCounts
	err := r.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM sites x WHERE x.project_id = $1),
		       (SELECT count(*) FROM (SELECT 1 FROM sites x WHERE x.project_id = $1 GROUP BY x.host) t),
		       (SELECT count(*) FROM site_endpoints e JOIN sites x ON x.id = e.site_id WHERE x.project_id = $1),
		       (SELECT count(*) FROM vulnerabilities v
		         WHERE v.task_id IN (SELECT t.id FROM tasks t WHERE t.project_id = $1)),
		       (SELECT count(*) FROM asset_candidates c WHERE c.project_id = $1 AND c.status = 'pending')
		         + (SELECT count(*) FROM enterprise_candidates c WHERE c.project_id = $1 AND c.status = 'candidate')`,
		projectID).Scan(&c.Sites, &c.Domains, &c.Endpoints, &c.Vulns, &c.Pending)
	if err != nil {
		return nil, fmt.Errorf("统计资产组规模失败: %w", err)
	}
	return &c, nil
}

// EnterpriseStageStats 企业征信阶段：enterprise_jobs 按状态计数 ＋ 实体总数 ＋ 最近一条作业。
type EnterpriseStageStats struct {
	Running    int64
	Done       int64
	Error      int64
	Canceled   int64
	Entities   int64
	LastStatus string
	LastError  string
	LastAt     *time.Time
}

// GetEnterpriseStageStats 取企业采集阶段统计；项目没有采集任务时各计数为 0、LastAt 为 nil。
func (r *Repo) GetEnterpriseStageStats(ctx context.Context, projectID int64) (*EnterpriseStageStats, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	var s EnterpriseStageStats
	err := r.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE j.status = 'running'),
		       count(*) FILTER (WHERE j.status = 'done'),
		       count(*) FILTER (WHERE j.status = 'error'),
		       count(*) FILTER (WHERE j.status = 'canceled'),
		       coalesce((SELECT count(*) FROM enterprise_entities e WHERE e.project_id = $1), 0),
		       coalesce((SELECT j2.status FROM enterprise_jobs j2 WHERE j2.project_id = $1
		                  ORDER BY j2.created_at DESC LIMIT 1), ''),
		       coalesce((SELECT j2.error FROM enterprise_jobs j2 WHERE j2.project_id = $1
		                  ORDER BY j2.created_at DESC LIMIT 1), ''),
		       (SELECT j2.created_at FROM enterprise_jobs j2 WHERE j2.project_id = $1
		          ORDER BY j2.created_at DESC LIMIT 1)
		  FROM enterprise_jobs j
		 WHERE j.project_id = $1`, projectID).
		Scan(&s.Running, &s.Done, &s.Error, &s.Canceled, &s.Entities, &s.LastStatus, &s.LastError, &s.LastAt)
	if err != nil {
		return nil, fmt.Errorf("统计企业采集阶段失败: %w", err)
	}
	return &s, nil
}

// ICPStageStats 备案阶段：icp_queries 按状态计数 ＋ 备案域名总数 ＋ 最近一条查询。
type ICPStageStats struct {
	Running    int64
	Done       int64
	Error      int64
	Filings    int64
	LastStatus string
	LastError  string
	LastAt     *time.Time
}

// GetICPStageStats 取备案查询阶段统计。
func (r *Repo) GetICPStageStats(ctx context.Context, projectID int64) (*ICPStageStats, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	var s ICPStageStats
	err := r.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE q.status IN ('queued', 'running')),
		       count(*) FILTER (WHERE q.status = 'done'),
		       count(*) FILTER (WHERE q.status = 'error'),
		       coalesce((SELECT count(*) FROM icp_filings f WHERE f.project_id = $1), 0),
		       coalesce((SELECT q2.status FROM icp_queries q2 WHERE q2.project_id = $1
		                  ORDER BY q2.created_at DESC LIMIT 1), ''),
		       coalesce((SELECT q2.error FROM icp_queries q2 WHERE q2.project_id = $1
		                  ORDER BY q2.created_at DESC LIMIT 1), ''),
		       (SELECT q2.created_at FROM icp_queries q2 WHERE q2.project_id = $1
		          ORDER BY q2.created_at DESC LIMIT 1)
		  FROM icp_queries q
		 WHERE q.project_id = $1`, projectID).
		Scan(&s.Running, &s.Done, &s.Error, &s.Filings, &s.LastStatus, &s.LastError, &s.LastAt)
	if err != nil {
		return nil, fmt.Errorf("统计备案查询阶段失败: %w", err)
	}
	return &s, nil
}

// DiscoveryStageStats 测绘引擎阶段：发现轮（discovery_runs）＋ 种子收集队列（seed_collection_jobs）。
// 发现轮是同步 HTTP 调用、落库只记完成结果，所以「进行中」只能从收集队列的活跃作业判断。
type DiscoveryStageStats struct {
	Runs          int64
	ActiveCollect int64
	Candidates    int64
	LastNewCount  int64
	LastError     string
	LastAt        *time.Time
}

// GetDiscoveryStageStats 取测绘引擎阶段统计。
func (r *Repo) GetDiscoveryStageStats(ctx context.Context, projectID int64) (*DiscoveryStageStats, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	var s DiscoveryStageStats
	err := r.pool.QueryRow(ctx, `
		SELECT coalesce((SELECT count(*) FROM discovery_runs d WHERE d.project_id = $1), 0),
		       coalesce((SELECT count(*) FROM seed_collection_jobs j
		                  WHERE j.project_id = $1 AND j.status IN ('queued', 'running')), 0),
		       coalesce((SELECT count(*) FROM asset_candidates c WHERE c.project_id = $1), 0),
		       coalesce((SELECT d2.new_count FROM discovery_runs d2 WHERE d2.project_id = $1
		                  ORDER BY d2.ran_at DESC LIMIT 1), 0),
		       coalesce((SELECT d2.error FROM discovery_runs d2 WHERE d2.project_id = $1
		                  ORDER BY d2.ran_at DESC LIMIT 1), ''),
		       (SELECT d2.ran_at FROM discovery_runs d2 WHERE d2.project_id = $1
		          ORDER BY d2.ran_at DESC LIMIT 1)`,
		projectID).
		Scan(&s.Runs, &s.ActiveCollect, &s.Candidates, &s.LastNewCount, &s.LastError, &s.LastAt)
	if err != nil {
		return nil, fmt.Errorf("统计发现轮阶段失败: %w", err)
	}
	return &s, nil
}

// TaskStageStats 子域阶段：本组信息收集任务按状态计数 ＋ 进行中任务的当前模块 ＋ 最近一条任务的状态与错误。
type TaskStageStats struct {
	Pending       int64
	Running       int64
	Completed     int64
	Failed        int64
	CurrentModule string
	LastStatus    string
	LastError     string
	LastAt        *time.Time
}

// GetTaskStageStats 取信息收集任务阶段统计。「最近一条」按 updated_at 倒序取——
// 运行中的任务更新最勤，跑完的就不再动，所以它就是用户眼里「当前这一轮」。
func (r *Repo) GetTaskStageStats(ctx context.Context, projectID int64) (*TaskStageStats, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	var s TaskStageStats
	err := r.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE t.status = 'pending'),
		       count(*) FILTER (WHERE t.status = 'running'),
		       count(*) FILTER (WHERE t.status = 'completed'),
		       count(*) FILTER (WHERE t.status = 'failed'),
		       coalesce((SELECT coalesce(t2.progress_details->>'current_module', '') FROM tasks t2
		                  WHERE t2.project_id = $1 AND t2.status = 'running'
		                  ORDER BY t2.created_at DESC LIMIT 1), ''),
		       coalesce((SELECT t2.status FROM tasks t2 WHERE t2.project_id = $1
		                  ORDER BY t2.updated_at DESC LIMIT 1), ''),
		       coalesce((SELECT CASE WHEN t2.status = 'failed' THEN t2.last_error ELSE '' END FROM tasks t2
		                  WHERE t2.project_id = $1
		                  ORDER BY t2.updated_at DESC LIMIT 1), ''),
		       (SELECT max(t2.updated_at) FROM tasks t2 WHERE t2.project_id = $1)
		  FROM tasks t
		 WHERE t.project_id = $1`, projectID).
		Scan(&s.Pending, &s.Running, &s.Completed, &s.Failed, &s.CurrentModule, &s.LastStatus, &s.LastError, &s.LastAt)
	if err != nil {
		return nil, fmt.Errorf("统计信息收集任务阶段失败: %w", err)
	}
	return &s, nil
}

// CollectionTaskRow 是进度条「子域」阶段列出的任务摘要（不含目标，只给名字 / 状态 / 进度）。
type CollectionTaskRow struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Status        string     `json:"status"`
	Progress      int        `json:"progress"`
	CurrentModule string     `json:"current_module"`
	CreatedAt     time.Time  `json:"created_at"`
	StartedAt     *time.Time `json:"started_at"`
}

// ListRecentTasks 本组最近 limit 条任务（创建时间倒序）。
func (r *Repo) ListRecentTasks(ctx context.Context, projectID int64, limit int) ([]*CollectionTaskRow, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	if limit <= 0 || limit > 50 {
		limit = 5
	}
	rows, err := r.pool.Query(ctx, `
		SELECT t.id, t.name, t.type, t.status, t.progress,
		       coalesce(t.progress_details->>'current_module', ''),
		       t.created_at, t.started_at
		  FROM tasks t
		 WHERE t.project_id = $1
		 ORDER BY t.created_at DESC
		 LIMIT $2`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("读取资产组任务失败: %w", err)
	}
	defer rows.Close()
	out := []*CollectionTaskRow{}
	for rows.Next() {
		var (
			row     CollectionTaskRow
			created time.Time
		)
		if err := rows.Scan(&row.ID, &row.Name, &row.Type, &row.Status, &row.Progress,
			&row.CurrentModule, &created, &row.StartedAt); err != nil {
			return nil, err
		}
		row.CreatedAt = timeFromPG(&created)
		out = append(out, &row)
	}
	return out, rows.Err()
}

// ListCruisesByProject 某资产组的全部巡航（更新时间倒序）。巡航与资产组一对多，
// 详情页头部按钮与巡航弹窗都按列表处理；GET /cruises 不支持按资产组过滤，这里单独给一条。
func (r *Repo) ListCruisesByProject(ctx context.Context, projectID int64) ([]*models.CruiseTask, error) {
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	rows, err := r.pool.Query(ctx,
		`select `+cruiseColumns+` from cruise_tasks where project_id = $1 order by updated_at desc`, projectID)
	if err != nil {
		return nil, fmt.Errorf("读取资产组巡航失败: %w", err)
	}
	defer rows.Close()
	out := []*models.CruiseTask{}
	for rows.Next() {
		c, err := scanCruise(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ProjectPortRow 是「端口」页签的一行：按 (port, scheme) 聚合本组站点的入口。
type ProjectPortRow struct {
	Port     int        `json:"port"`
	Scheme   string     `json:"scheme"`
	Hosts    int64      `json:"hosts"`
	Sites    int64      `json:"sites"`
	LastSeen *time.Time `json:"last_seen"`
}

// ListProjectPorts 按端口聚合本组入口，主机数倒序。
// portPrefix 是端口号前缀（纯数字，空串不过滤），由处理器清洗后传入。
func (r *Repo) ListProjectPorts(ctx context.Context, projectID int64, portPrefix string, page, pageSize int) ([]*ProjectPortRow, int64, error) {
	if r == nil || r.pool == nil {
		return nil, 0, errUninitialized()
	}
	page, pageSize = vulnPage(page, pageSize)
	if pageSize > 100 {
		pageSize = 100
	}
	where := `s.project_id = $1`
	args := []any{projectID}
	if portPrefix != "" {
		args = append(args, portPrefix+"%")
		where += fmt.Sprintf(" AND e.port::text LIKE $%d", len(args))
	}
	// LIKE 里的 % _ 在前缀里不会出现（处理器只放行数字），不必转义。
	base := fmt.Sprintf(`FROM site_endpoints e JOIN sites s ON s.id = e.site_id WHERE %s`, where)

	var total int64
	if err := r.pool.QueryRow(ctx,
		`SELECT count(*) FROM (SELECT e.port, e.scheme `+base+` GROUP BY e.port, e.scheme) t`,
		args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计端口失败: %w", err)
	}

	args = append(args, pageSize, (page-1)*pageSize)
	stmt := fmt.Sprintf(`
		SELECT e.port, e.scheme, count(DISTINCT e.host), count(DISTINCT e.site_id), max(e.last_seen_at)
		  %s
		 GROUP BY e.port, e.scheme
		 ORDER BY count(DISTINCT e.host) DESC, e.port ASC, e.scheme ASC
		 LIMIT $%d OFFSET $%d`, base, len(args)-1, len(args))
	rows, err := r.pool.Query(ctx, stmt, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询端口失败: %w", err)
	}
	defer rows.Close()
	out := []*ProjectPortRow{}
	for rows.Next() {
		var row ProjectPortRow
		if err := rows.Scan(&row.Port, &row.Scheme, &row.Hosts, &row.Sites, &row.LastSeen); err != nil {
			return nil, 0, err
		}
		out = append(out, &row)
	}
	return out, total, rows.Err()
}

// ProjectExists 判断资产组是否存在。计数查询对不存在的项目只会得到全 0，
// 聚合接口先查一次，才能把「资产组不存在」如实回成 404 而不是一组 0。
func (r *Repo) ProjectExists(ctx context.Context, projectID int64) (bool, error) {
	if r == nil || r.pool == nil {
		return false, errUninitialized()
	}
	var one int
	err := r.pool.QueryRow(ctx, `SELECT 1 FROM projects WHERE id = $1`, projectID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("读取资产组失败: %w", err)
	}
	return true, nil
}
