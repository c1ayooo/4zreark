package repo

// 指纹发布日志（2026-12-25）：learned 规则回灌模板仓的每次动作一行（排队 /
// 发布成功 / 跳过 / 失败），与 PoC 发布的 poc_publish.last_result 互不覆盖——
// 指纹按规则名离散，日志按行追加才能给每条规则显示自己的状态。

import (
	"context"
	"time"
)

// FpPublishLog 一条指纹发布记录。
type FpPublishLog struct {
	ID        int64     `json:"id"`
	RuleName  string    `json:"rule_name"`
	Status    string    `json:"status"` // queued | published | skipped | failed
	Commit    string    `json:"commit,omitempty"`
	Path      string    `json:"path,omitempty"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// FingerprintPublishLogRepo 指纹发布日志仓储。
type FingerprintPublishLogRepo interface {
	// Add 追加一条记录（不更新历史行：发布是离散事件，历史即证据）。
	Add(ctx context.Context, ruleName, status, commit, path, errMsg string) (int64, error)
	// Recent 最近的发布记录（指纹库页映射规则状态用）。
	Recent(ctx context.Context, limit int) ([]*FpPublishLog, error)
}

type fingerprintPublishLogRepo struct{ r *Repo }

// FingerprintPublishLog 返回指纹发布日志仓储。
func (r *Repo) FingerprintPublishLog() FingerprintPublishLogRepo {
	return &fingerprintPublishLogRepo{r: r}
}

func (r *fingerprintPublishLogRepo) Add(ctx context.Context, ruleName, status, commit, path, errMsg string) (int64, error) {
	var id int64
	err := r.r.pool.QueryRow(ctx, `
INSERT INTO fingerprint_publish_log (rule_name, status, commit, path, error)
VALUES ($1, $2, $3, $4, $5)
RETURNING id`, ruleName, status, commit, path, errMsg).Scan(&id)
	return id, err
}

func (r *fingerprintPublishLogRepo) Recent(ctx context.Context, limit int) ([]*FpPublishLog, error) {
	if limit < 1 || limit > 200 {
		limit = 100
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT id, rule_name, status, coalesce(commit, ''), coalesce(path, ''),
       coalesce(error, ''), created_at
  FROM fingerprint_publish_log
 ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*FpPublishLog, 0, limit)
	for rows.Next() {
		var l FpPublishLog
		if err := rows.Scan(&l.ID, &l.RuleName, &l.Status, &l.Commit, &l.Path, &l.Error, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}
