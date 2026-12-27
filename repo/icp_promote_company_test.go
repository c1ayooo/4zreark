package repo

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// TestPromoteICPFilingsCompanySeeds 主办单位回灌：PromoteICPFilings 在插
// domain 种子的同时，把 distinct unit_name 也插成 company 种子（去重靠
// seeds 唯一约束），打通 ICP 结果 → 企业树展开这条线。依赖 PG，走 skip 模式。
func TestPromoteICPFilingsCompanySeeds(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 独立查询任务 + 固定项目外键约束由 schema 保证；用临时 project 行避免污染。
	var projectID int64
	if err := r.pool.QueryRow(ctx, `
insert into projects (name, code) values ($1, $2) returning id`,
		"icp-promote-test", fmt.Sprintf("icp-test-%d", time.Now().UnixNano())).Scan(&projectID); err != nil {
		t.Fatalf("创建测试资产组失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = r.pool.Exec(cctx, `delete from seeds where project_id = $1`, projectID)
		_, _ = r.pool.Exec(cctx, `delete from icp_filings where project_id = $1`, projectID)
		_, _ = r.pool.Exec(cctx, `delete from icp_queries where project_id = $1`, projectID)
		_, _ = r.pool.Exec(cctx, `delete from projects where id = $1`, projectID)
	})

	q, err := r.CreateICPQuery(ctx, projectID, "测试单位", 1, 40, true, 24)
	if err != nil {
		t.Fatalf("创建查询任务失败: %v", err)
	}
	// 同一单位多行（多域名），验证 distinct unit_name 去重。
	filings := []ICPFilingInput{
		{Domain: "a-example.cn", UnitName: "测试科技有限公司"},
		{Domain: "b-example.cn", UnitName: "测试科技有限公司 "},
		{Domain: "c-example.cn", UnitName: "另一家网络股份有限公司"},
	}
	if _, err := r.InsertICPFilings(ctx, q.ID, projectID, filings); err != nil {
		t.Fatalf("写快照失败: %v", err)
	}

	res, err := r.PromoteICPFilings(ctx, q.ID, projectID, 0)
	if err != nil {
		t.Fatalf("PromoteICPFilings 失败: %v", err)
	}
	if res.Domains != 3 || res.Created != 3 {
		t.Fatalf("domain 种子统计不符: %+v", res)
	}
	if res.Companies != 2 {
		t.Fatalf("company 种子应新增 2（两家单位去重），实际 %d", res.Companies)
	}

	// 幂等：重复调用 company 种子不再新增。
	res2, err := r.PromoteICPFilings(ctx, q.ID, projectID, 0)
	if err != nil {
		t.Fatalf("重复 PromoteICPFilings 失败: %v", err)
	}
	if res2.Companies != 0 || res2.Created != 0 {
		t.Fatalf("重复调用应零新增: %+v", res2)
	}
}
