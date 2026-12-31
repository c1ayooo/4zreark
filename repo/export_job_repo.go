package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/c1ayooo/4zreark/oid"
)

// ExportJobRepo 导出中心异步任务仓储。
//
// 运行期幂等建表：新库未跑 migration_export_jobs.sql 也能工作；建表结果按 *Repo
// 连接池缓存（失败不缓存，下次调用重试）。建表语句与迁移文件保持一致，运行期不写
// schema_migrations。任务 ID 为 24 位十六进制 oid，与既有 task/conversation 一致。
type ExportJobRepo struct {
	r *Repo
}

// 导出任务种类 / 状态常量（与迁移里的 CHECK 约束一一对应）。
const (
	ExportKindTask   = "task"
	ExportKindAssets = "assets"

	ExportStatusQueued    = "queued"
	ExportStatusRunning   = "running"
	ExportStatusSucceeded = "succeeded"
	ExportStatusFailed    = "failed"

	// ExportFailedRetention 失败记录保留时长：失败任务没有可下载文件，过期清理
	// 只回收历史行，避免表无限增长。
	ExportFailedRetention = 7 * 24 * time.Hour
)

// ExportJob 是一条异步导出任务。FilePath 只服务端使用，不参与 JSON 输出。
type ExportJob struct {
	ID         string          `json:"id"`
	ProjectID  int64           `json:"project_id"`
	Kind       string          `json:"kind"`
	Params     json.RawMessage `json:"params,omitempty"`
	Status     string          `json:"status"`
	Progress   int             `json:"progress"`
	FileName   string          `json:"file_name"`
	FileSize   int64           `json:"file_size"`
	Error      string          `json:"error"`
	CreatedBy  string          `json:"created_by"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	ExpiresAt  *time.Time      `json:"expires_at,omitempty"`
	FilePath   string          `json:"-"`
}

// ExportJobFilter 列表过滤条件。Kinds 为 nil 表示不过滤；非 nil 空切片表示无可见类型。
type ExportJobFilter struct {
	ProjectID int64
	CreatedBy string
	Status    string
	Kinds     []string
	Page      int
	PageSize  int
}

var exportJobsSchemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS export_jobs (
		id          char(24)    PRIMARY KEY,
		project_id  bigint,
		kind        text        NOT NULL CHECK (kind IN ('task', 'assets')),
		params      jsonb       NOT NULL DEFAULT '{}'::jsonb,
		status      text        NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
		progress    integer     NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
		file_name   text        NOT NULL DEFAULT '',
		file_path   text        NOT NULL DEFAULT '',
		file_size   bigint      NOT NULL DEFAULT 0,
		error       text        NOT NULL DEFAULT '',
		created_by  text        NOT NULL DEFAULT '',
		created_at  timestamptz NOT NULL DEFAULT now(),
		started_at  timestamptz,
		finished_at timestamptz,
		expires_at  timestamptz
	)`,
	`CREATE INDEX IF NOT EXISTS export_jobs_created_at_idx ON export_jobs (created_at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS export_jobs_project_id_idx ON export_jobs (project_id, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS export_jobs_created_by_idx ON export_jobs (created_by, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS export_jobs_status_idx ON export_jobs (status, created_at)`,
	`CREATE INDEX IF NOT EXISTS export_jobs_expires_at_idx ON export_jobs (expires_at) WHERE expires_at IS NOT NULL`,
}

// exportJobColumns 是统一 SELECT 列，project_id 的 NULL 折叠成 0。
const exportJobColumns = `id, COALESCE(project_id, 0), kind, params, status, progress, file_name, file_path, file_size, "error", created_by, created_at, started_at, finished_at, expires_at`

var (
	exportJobsEnsureCache sync.Map // map[*Repo]*exportJobsEnsureSlot
)

type exportJobsEnsureSlot struct {
	mu   sync.Mutex
	done bool
}

// NewExportJobRepo 构造导出任务仓储。构造无副作用（不解析 Default()），
// 每次查询时取当前默认连接池，重复构造等价。
func NewExportJobRepo() *ExportJobRepo { return &ExportJobRepo{} }

// ExportJobs 取绑定到指定仓储的连接池的导出任务仓储。
func (r *Repo) ExportJobs() *ExportJobRepo { return &ExportJobRepo{r: r} }

func (j *ExportJobRepo) root() (*Repo, error) {
	if j != nil && j.r != nil && j.r.pool != nil {
		return j.r, nil
	}
	r := Default()
	if r == nil || r.pool == nil {
		return nil, errUninitialized()
	}
	return r, nil
}

// EnsureExportJobsSchema 运行期幂等建表/建索引；已建过的连接池只执行一次。
// 失败不置 done，下一次调用会重试。
func (j *ExportJobRepo) EnsureExportJobsSchema(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	r, err := j.root()
	if err != nil {
		return err
	}
	slotAny, _ := exportJobsEnsureCache.LoadOrStore(r, &exportJobsEnsureSlot{})
	slot := slotAny.(*exportJobsEnsureSlot)
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.done {
		return nil
	}
	for _, stmt := range exportJobsSchemaStatements {
		if _, err := r.pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("初始化导出任务表失败: %w", err)
		}
	}
	slot.done = true
	return nil
}

// EnsureExportJobsSchema 包级便捷入口：对默认仓储幂等建表。
func EnsureExportJobsSchema(ctx context.Context) error {
	return NewExportJobRepo().EnsureExportJobsSchema(ctx)
}

// Create 插入一条导出任务。未填的 ID / 状态 / 参数 / 创建时间补默认值。
func (j *ExportJobRepo) Create(ctx context.Context, job *ExportJob) error {
	if job == nil {
		return errors.New("导出任务为空")
	}
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return err
	}
	r, err := j.root()
	if err != nil {
		return err
	}
	if job.ID == "" {
		job.ID = oid.NewObjectID().Hex()
	}
	if job.Status == "" {
		job.Status = ExportStatusQueued
	}
	if len(job.Params) == 0 {
		job.Params = json.RawMessage(`{}`)
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	job.Progress = clampExportProgress(job.Progress)
	_, err = r.pool.Exec(ctx, `INSERT INTO export_jobs
		(id, project_id, kind, params, status, progress, file_name, file_path, file_size, "error", created_by, created_at, started_at, finished_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		job.ID, int64OrNull(job.ProjectID), job.Kind, string(job.Params), job.Status, job.Progress,
		job.FileName, job.FilePath, job.FileSize, job.Error, job.CreatedBy,
		job.CreatedAt.UTC(), timeToPGPtr(job.StartedAt), timeToPGPtr(job.FinishedAt), timeToPGPtr(job.ExpiresAt))
	if err != nil {
		return fmt.Errorf("写入导出任务失败: %w", err)
	}
	return nil
}

func clampExportProgress(p int) int {
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

type exportJobScanner interface {
	Scan(dest ...any) error
}

func scanExportJob(row exportJobScanner) (*ExportJob, error) {
	var (
		job    ExportJob
		params []byte
	)
	if err := row.Scan(&job.ID, &job.ProjectID, &job.Kind, &params, &job.Status, &job.Progress,
		&job.FileName, &job.FilePath, &job.FileSize, &job.Error, &job.CreatedBy,
		&job.CreatedAt, &job.StartedAt, &job.FinishedAt, &job.ExpiresAt); err != nil {
		return nil, err
	}
	job.Params = append(json.RawMessage(nil), params...)
	return &job, nil
}

// Get 按 ID 取单条；不存在（含非法 ID）返回 ErrNotFound。
func (j *ExportJobRepo) Get(ctx context.Context, id string) (*ExportJob, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return nil, err
	}
	r, err := j.root()
	if err != nil {
		return nil, err
	}
	job, err := scanExportJob(r.pool.QueryRow(ctx, `SELECT `+exportJobColumns+` FROM export_jobs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("读取导出任务失败: %w", err)
	}
	return job, nil
}

// List 按过滤条件分页查询，最新创建的在前；返回当页数据与总数。
func (j *ExportJobRepo) List(ctx context.Context, f ExportJobFilter) ([]*ExportJob, int64, error) {
	if f.Kinds != nil && len(f.Kinds) == 0 {
		return []*ExportJob{}, 0, nil
	}
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return nil, 0, err
	}
	r, err := j.root()
	if err != nil {
		return nil, 0, err
	}
	where := make([]string, 0, 4)
	args := make([]any, 0, 8)
	if f.ProjectID > 0 {
		args = append(args, f.ProjectID)
		where = append(where, fmt.Sprintf("project_id = $%d", len(args)))
	}
	if f.CreatedBy != "" {
		args = append(args, f.CreatedBy)
		where = append(where, fmt.Sprintf("created_by = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	if len(f.Kinds) > 0 {
		args = append(args, f.Kinds)
		where = append(where, fmt.Sprintf("kind = ANY($%d)", len(args)))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	var total int64
	if err := r.pool.QueryRow(ctx, `SELECT count(*) FROM export_jobs`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计导出任务失败: %w", err)
	}
	page, pageSize := clampPage(f.Page, f.PageSize)
	args = append(args, pageSize, (page-1)*pageSize)
	limitPos, offsetPos := len(args)-1, len(args)
	rows, err := r.pool.Query(ctx, `SELECT `+exportJobColumns+` FROM export_jobs`+whereSQL+
		fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`, limitPos, offsetPos), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("查询导出任务失败: %w", err)
	}
	defer rows.Close()
	out := make([]*ExportJob, 0, pageSize)
	for rows.Next() {
		job, err := scanExportJob(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("扫描导出任务失败: %w", err)
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("遍历导出任务失败: %w", err)
	}
	return out, total, nil
}

// MarkRunning 条件迁移 queued→running（进度 20），并清空上一次的文件与错误信息。
// 返回 false 表示任务已不在 queued（被删除或已被处理），调用方应跳过。
func (j *ExportJobRepo) MarkRunning(ctx context.Context, id string, progress int) (bool, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return false, err
	}
	r, err := j.root()
	if err != nil {
		return false, err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE export_jobs
		SET status = 'running', progress = $2, started_at = now(), finished_at = NULL, expires_at = NULL,
		    file_name = '', file_path = '', file_size = 0, "error" = ''
		WHERE id = $1 AND status = 'queued'`, id, clampExportProgress(progress))
	if err != nil {
		return false, fmt.Errorf("更新导出任务状态失败: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// UpdateProgress 只在 running 状态更新进度，避免终态被回写。
func (j *ExportJobRepo) UpdateProgress(ctx context.Context, id string, progress int) (bool, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return false, err
	}
	r, err := j.root()
	if err != nil {
		return false, err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE export_jobs SET progress = $2 WHERE id = $1 AND status = 'running'`,
		id, clampExportProgress(progress))
	if err != nil {
		return false, fmt.Errorf("更新导出进度失败: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// MarkSucceeded 只在 running 状态落成功结果（进度 100、文件元信息、过期时间）。
func (j *ExportJobRepo) MarkSucceeded(ctx context.Context, id, fileName, filePath string, fileSize int64, expiresAt time.Time) (bool, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return false, err
	}
	r, err := j.root()
	if err != nil {
		return false, err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE export_jobs
		SET status = 'succeeded', progress = 100, file_name = $2, file_path = $3, file_size = $4,
		    expires_at = $5, finished_at = now(), "error" = ''
		WHERE id = $1 AND status = 'running'`,
		id, fileName, filePath, fileSize, timeToPG(expiresAt))
	if err != nil {
		return false, fmt.Errorf("更新导出任务成功状态失败: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// MarkFailed 把 queued/running 任务置为 failed；清空文件元信息，保留进度供排查。
func (j *ExportJobRepo) MarkFailed(ctx context.Context, id, errMsg string) (bool, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return false, err
	}
	r, err := j.root()
	if err != nil {
		return false, err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE export_jobs
		SET status = 'failed', "error" = $2, finished_at = now(),
		    file_name = '', file_path = '', file_size = 0, expires_at = NULL
		WHERE id = $1 AND status IN ('running', 'queued')`, id, errMsg)
	if err != nil {
		return false, fmt.Errorf("更新导出任务失败状态失败: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// RecoverInterrupted 服务启动恢复：单控制面假设下，仍处于 running 的任务都是上次
// 进程中断遗留，统一标 failed（新作业可重试）；queued 由调用方重新入队。
func (j *ExportJobRepo) RecoverInterrupted(ctx context.Context, errMsg string) (int64, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return 0, err
	}
	r, err := j.root()
	if err != nil {
		return 0, err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE export_jobs
		SET status = 'failed', "error" = $1, finished_at = now(),
		    file_name = '', file_path = '', file_size = 0, expires_at = NULL
		WHERE status = 'running'`, errMsg)
	if err != nil {
		return 0, fmt.Errorf("恢复中断的导出任务失败: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Delete 删除任务行；running 禁止删除（条件更新保证与 worker 竞争安全）。
// 返回 false 表示未删除（不存在或正在运行）。
func (j *ExportJobRepo) Delete(ctx context.Context, id string) (bool, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return false, err
	}
	r, err := j.root()
	if err != nil {
		return false, err
	}
	tag, err := r.pool.Exec(ctx, `DELETE FROM export_jobs WHERE id = $1 AND status <> 'running'`, id)
	if err != nil {
		return false, fmt.Errorf("删除导出任务失败: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// CountPendingByUser 统计某创建者排队中 + 运行中的任务数（每用户并发/积压上限用）。
func (j *ExportJobRepo) CountPendingByUser(ctx context.Context, createdBy string) (int64, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return 0, err
	}
	r, err := j.root()
	if err != nil {
		return 0, err
	}
	var n int64
	err = r.pool.QueryRow(ctx, `SELECT count(*) FROM export_jobs
		WHERE created_by = $1 AND status IN ('queued', 'running')`, createdBy).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("统计待处理导出任务失败: %w", err)
	}
	return n, nil
}

// ListByStatus 按状态取任务（启动恢复/兜底重排 queued 用），先创建的在前。
func (j *ExportJobRepo) ListByStatus(ctx context.Context, status string, limit int) ([]*ExportJob, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return nil, err
	}
	r, err := j.root()
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > 500 {
		limit = 200
	}
	rows, err := r.pool.Query(ctx, `SELECT `+exportJobColumns+` FROM export_jobs
		WHERE status = $1 ORDER BY created_at ASC, id ASC LIMIT $2`, status, limit)
	if err != nil {
		return nil, fmt.Errorf("按状态查询导出任务失败: %w", err)
	}
	defer rows.Close()
	out := make([]*ExportJob, 0)
	for rows.Next() {
		job, err := scanExportJob(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描导出任务失败: %w", err)
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历导出任务失败: %w", err)
	}
	return out, nil
}

// ListExpired 取可清理的历史任务：成功且已过期的（含待删除文件），或失败超过保留期
// ExportFailedRetention 的记录。只返回元信息，文件由服务层校验路径后删除。
func (j *ExportJobRepo) ListExpired(ctx context.Context, now time.Time, limit int) ([]*ExportJob, error) {
	if err := j.EnsureExportJobsSchema(ctx); err != nil {
		return nil, err
	}
	r, err := j.root()
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > 1000 {
		limit = 200
	}
	failedBefore := now.UTC().Add(-ExportFailedRetention)
	rows, err := r.pool.Query(ctx, `SELECT `+exportJobColumns+` FROM export_jobs
		WHERE (status = 'succeeded' AND expires_at IS NOT NULL AND expires_at <= $1)
		   OR (status = 'failed' AND finished_at IS NOT NULL AND finished_at <= $2)
		ORDER BY COALESCE(expires_at, finished_at) ASC, id ASC
		LIMIT $3`, now.UTC(), failedBefore, limit)
	if err != nil {
		return nil, fmt.Errorf("查询过期导出任务失败: %w", err)
	}
	defer rows.Close()
	out := make([]*ExportJob, 0)
	for rows.Next() {
		job, err := scanExportJob(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描导出任务失败: %w", err)
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历导出任务失败: %w", err)
	}
	return out, nil
}
