package repo

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/oid"
)

// 企业关联 ICP 备案检索的带库验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过，风格照
// project_group_repo_test.go）。压三条关联规则（主办单位 / 备案号 / 备案域名）的
// OR 语义、空条件不回落成项目全量、以及项目隔离。
func TestListEnterpriseICPFilings(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	marker := fmt.Sprintf("eicp-%d", time.Now().UnixNano())
	unit := "示例科技有限公司-" + marker
	other := "别家公司-" + marker

	// 清场：备案快照随查询任务级联删除（icp_filings.query_id ON DELETE CASCADE），
	// 所以只需删 icp_queries 与项目。
	cleanup := func() {
		bg := context.Background()
		_, _ = r.pool.Exec(bg, `DELETE FROM icp_queries WHERE query LIKE $1`, marker+"%")
		_, _ = r.pool.Exec(bg, `DELETE FROM projects WHERE code LIKE $1`, marker+"%")
	}
	cleanup()
	t.Cleanup(cleanup)

	var p1, p2 int64
	for i, id := range []*int64{&p1, &p2} {
		code := fmt.Sprintf("%s-p%d", marker, i+1)
		if err := r.pool.QueryRow(ctx, `INSERT INTO projects (code, name) VALUES ($1,$1) RETURNING id`, code).Scan(id); err != nil {
			t.Fatalf("建资产组失败: %v", err)
		}
	}

	query1, query2 := oid.NewObjectID().Hex(), oid.NewObjectID().Hex()
	for _, q := range []struct {
		id        string
		projectID int64
	}{{query1, p1}, {query2, p2}} {
		if _, err := r.pool.Exec(ctx, `INSERT INTO icp_queries (id, project_id, query, status) VALUES ($1,$2,$3,'done')`,
			q.id, q.projectID, marker); err != nil {
			t.Fatalf("建备案查询失败: %v", err)
		}
	}

	// 夹具：6 条快照。1/3/4/6 与「示例科技」关联（主办单位 / 备案号 / 备案域名 / 主办单位），
	// 2 与 5 不关联——5 的主办单位与备案号都是空串，用来验证空值不会被误判成命中。
	if _, err := r.InsertICPFilings(ctx, query1, p1, []ICPFilingInput{
		{Domain: "a.example.test", MainLicence: "京ICP备12345678号", ServiceLicence: "京ICP备12345678号-1", UnitName: unit},
		{Domain: "b.example.test", MainLicence: "京ICP备99999999号", ServiceLicence: "京ICP备99999999号-1", UnitName: other},
		{Domain: "c.example.test", MainLicence: "京ICP备12345678号", ServiceLicence: "京ICP备12345678号-2", UnitName: other},
		{Domain: "D-Entity.test", MainLicence: "沪ICP备1号", ServiceLicence: "沪ICP备1号-1", UnitName: other},
		{Domain: "e.example.test", MainLicence: "", ServiceLicence: "", UnitName: ""},
		{Domain: "f.example.test", MainLicence: "", ServiceLicence: "", UnitName: unit},
	}); err != nil {
		t.Fatalf("写备案快照失败: %v", err)
	}
	// 另一个项目里有同名主办单位的快照：项目隔离的对照。
	if _, err := r.InsertICPFilings(ctx, query2, p2, []ICPFilingInput{
		{Domain: "z.other.test", MainLicence: "京ICP备12345678号", ServiceLicence: "京ICP备12345678号-9", UnitName: unit},
	}); err != nil {
		t.Fatalf("写对照快照失败: %v", err)
	}

	full := EnterpriseICPFilter{ProjectID: p1, UnitName: unit, Licences: []string{"京ICP备12345678号"}, Domains: []string{"d-entity.TEST"}}

	items, total, err := r.ListEnterpriseICPFilings(ctx, full, 1, 50)
	if err != nil {
		t.Fatalf("查询失败: %v", err)
	}
	if total != 4 || len(items) != 4 {
		t.Fatalf("三条关联规则 OR 起来应命中 4 条，实际 total=%d len=%d", total, len(items))
	}
	got := make([]string, 0, len(items))
	for _, it := range items {
		got = append(got, it.Domain)
		if it.ProjectID != p1 {
			t.Fatalf("混入其它资产组的备案: %+v", it)
		}
	}
	// 返回的是库里原样保存的域名（匹配时才小写），顺序按域名排序。
	if want := "a.example.test,c.example.test,D-Entity.test,f.example.test"; strings.Join(got, ",") != want {
		t.Fatalf("关联备案不符（应按域名排序且不含空主办单位的 e 与资产组外的 z）: %v", got)
	}

	// 分页：同一条件第 1 页 3 条、第 2 页 1 条，total 恒为 4。
	if _, total, err = r.ListEnterpriseICPFilings(ctx, full, 1, 3); err != nil || total != 4 {
		t.Fatalf("第 1 页 total 应为 4: %d %v", total, err)
	}
	if page2, total, err := r.ListEnterpriseICPFilings(ctx, full, 2, 3); err != nil || total != 4 || len(page2) != 1 || page2[0].Domain != "f.example.test" {
		t.Fatalf("第 2 页不符: %+v total=%d err=%v", page2, total, err)
	}
	if beyond, total, err := r.ListEnterpriseICPFilings(ctx, full, 9, 3); err != nil || total != 4 || len(beyond) != 0 {
		t.Fatalf("越界页应为空: %+v total=%d err=%v", beyond, total, err)
	}

	// 单条规则各自成立（备案快照随查询任务级联删除，清场只需删 icp_queries）。
	cases := []struct {
		name string
		f    EnterpriseICPFilter
		want int64
	}{
		{"主办单位", EnterpriseICPFilter{ProjectID: p1, UnitName: unit}, 2},
		{"备案号", EnterpriseICPFilter{ProjectID: p1, Licences: []string{"京ICP备12345678号"}}, 2},
		{"备案域名（大小写不敏感）", EnterpriseICPFilter{ProjectID: p1, Domains: []string{"D-ENTITY.test"}}, 1},
	}
	for _, c := range cases {
		if _, n, err := r.ListEnterpriseICPFilings(ctx, c.f, 1, 50); err != nil || n != c.want {
			t.Fatalf("按%s关联应命中 %d 条，实际 %d（err=%v）", c.name, c.want, n, err)
		}
	}

	// 空条件不回落成项目全量；缺 project_id 报错。
	if items, n, err := r.ListEnterpriseICPFilings(ctx, EnterpriseICPFilter{ProjectID: p1}, 1, 50); err != nil || n != 0 || len(items) != 0 {
		t.Fatalf("空关联条件应返回空集: %+v n=%d err=%v", items, n, err)
	}
	if _, _, err := r.ListEnterpriseICPFilings(ctx, EnterpriseICPFilter{UnitName: unit}, 1, 50); err == nil {
		t.Fatal("缺 project_id 应报错")
	}

	// 项目隔离：另一个项目只看到自己的那条。
	if items, n, err := r.ListEnterpriseICPFilings(ctx, EnterpriseICPFilter{ProjectID: p2, UnitName: unit}, 1, 50); err != nil || n != 1 || len(items) != 1 || items[0].Domain != "z.other.test" {
		t.Fatalf("资产组隔离不符: %+v n=%d err=%v", items, n, err)
	}

	// 批量计数与单条查询同一口径：一页企业的关联备案数一次查回，顺序与入参一致。
	filters := []EnterpriseICPFilter{
		full,                             // 主办单位 / 备案号 / 备案域名三条都命中：4
		{ProjectID: p1, UnitName: other}, // 主办单位 = 别家公司：b、c、d
		{ProjectID: p1, Domains: []string{"D-ENTITY.test"}}, // 备案域名（大小写不敏感）：d
		{ProjectID: p1}, // 没有关联条件：0，不回落成项目全量
		{ProjectID: p1, UnitName: "不存在的企业-" + marker},    // 没有命中：0
		{ProjectID: p1, Licences: []string{"沪ICP备1号-1"}}, // 网站备案号（service_licence）：d
	}
	counts, err := r.CountEnterpriseICPFilings(ctx, p1, filters)
	if err != nil {
		t.Fatalf("批量统计失败: %v", err)
	}
	if want := []int64{4, 3, 1, 0, 0, 1}; !reflect.DeepEqual(counts, want) {
		t.Fatalf("批量计数应为 %v，实际 %v", want, counts)
	}
	// 逐条对照：每个企业的计数都与单条查询的 total 相等。
	for i, f := range filters {
		if _, n, err := r.ListEnterpriseICPFilings(ctx, f, 1, 1); err != nil || n != counts[i] {
			t.Errorf("第 %d 个企业的批量计数 %d 与单条查询 total=%d 不一致（err=%v）", i, counts[i], n, err)
		}
	}
	// 项目隔离同样成立；filters 里的 ProjectID 不参与，统一按参数的 project_id。
	if counts, err = r.CountEnterpriseICPFilings(ctx, p2, []EnterpriseICPFilter{{ProjectID: p1, UnitName: unit}}); err != nil || !reflect.DeepEqual(counts, []int64{1}) {
		t.Fatalf("批量计数的资产组隔离不符: %v err=%v", counts, err)
	}
	// 空入参不查库、返回空切片；缺 project_id 与未初始化仓储报错。
	if counts, err = r.CountEnterpriseICPFilings(ctx, p1, nil); err != nil || counts == nil || len(counts) != 0 {
		t.Fatalf("空 filters 应返回空切片，得到 %#v err=%v", counts, err)
	}
	if _, err = r.CountEnterpriseICPFilings(ctx, 0, filters); err == nil {
		t.Fatal("缺 project_id 应报错")
	}
	var uninit *Repo
	if _, err = uninit.CountEnterpriseICPFilings(ctx, p1, filters); err == nil || !strings.Contains(err.Error(), "未初始化") {
		t.Fatalf("批量计数的未初始化仓储应报未初始化错误，实际 %v", err)
	}

	// 未初始化仓储的防御分支（errUninitialized 每次新建错误，按文案断言）。
	var nilRepo *Repo
	if _, _, err := nilRepo.ListEnterpriseICPFilings(ctx, full, 1, 50); err == nil || !strings.Contains(err.Error(), "未初始化") {
		t.Fatalf("未初始化仓储应报未初始化错误，实际 %v", err)
	}
}
