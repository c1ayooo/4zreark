package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

// TaskProgressResult 是「任务进度矩阵」聚合所需的精简结果事实。
// 只取 type/source/data/created_at，避免把 tags、project 等无关列读出来。
type TaskProgressResult struct {
	ID        string
	Type      string
	Source    string
	Data      map[string]interface{}
	CreatedAt time.Time
}

// GetTaskForProgress 读取进度矩阵所需的任务快照（复用 taskRepo 的列与扫描逻辑，
// id 不存在时返回 ErrNotFound，与任务详情接口语义一致）。
func (r *Repo) GetTaskForProgress(ctx context.Context, taskID string) (*models.Task, error) {
	if r == nil || r.pool == nil {
		return nil, errors.New("数据层未初始化")
	}
	return scanTask(r.pool.QueryRow(ctx, "select "+taskColumns+" from tasks where id = $1", taskID))
}

// ListTaskProgressResults 一次查询取回任务下最新的精简结果集（按 created_at 倒序），
// 不做逐目标/逐阶段查询。内部多取一条用于判定是否被截断；truncated=true 表示
// 该任务的结果条数超过 maxResults，只聚合了最新的 maxResults 条。
//
// 依赖已有索引 scan_results_task_type_idx (task_id, type, created_at DESC) 的前导列
// task_id 过滤，避免全表扫描。
func (r *Repo) ListTaskProgressResults(ctx context.Context, taskID string, maxResults int) ([]TaskProgressResult, bool, error) {
	if r == nil || r.pool == nil {
		return nil, false, errors.New("数据层未初始化")
	}
	if maxResults <= 0 {
		return nil, false, fmt.Errorf("maxResults 必须为正数，当前为 %d", maxResults)
	}
	rows, err := r.pool.Query(ctx,
		`select id, type, coalesce(source, ''), data, created_at
		   from scan_results
		  where task_id = $1
		  order by created_at desc, id desc
		  limit $2`,
		taskID, maxResults+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	out := make([]TaskProgressResult, 0, min(maxResults+1, 1024))
	for rows.Next() {
		var (
			item    TaskProgressResult
			rawData []byte
		)
		if err := rows.Scan(&item.ID, &item.Type, &item.Source, &rawData, &item.CreatedAt); err != nil {
			return nil, false, err
		}
		item.Data = decodeResultData(rawData)
		item.CreatedAt = item.CreatedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(out) > maxResults
	if truncated {
		out = out[:maxResults]
	}
	return out, truncated, nil
}
