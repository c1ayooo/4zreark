package vulnverify

// 默认执行器与任务台账存储接口。

import "context"

// JobStore 任务台账（SQL 实现见 service/vuln_verify_service.go；测试用内存实现见 _test）。
// DB 不可用时服务以内存去重降级运行（Store=nil）。
type JobStore interface {
	// EnqueueJob 台账登记 + 去重判定：recheckDays 内已有 hit/miss、或已有
	// queued/running 的同 (target, product) 返回 false（不去重也入队会重复打目标）。
	EnqueueJob(ctx context.Context, task Task, recheckDays int) (queued bool, err error)
	// FinishJob 任务完结。
	FinishJob(task Task, status, vulnID, errMsg string, templateIDs []string) error
}
