package repo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// 合并表查询拼装的纯单测（不连库）：只有可读的源进 UNION、筛选参数顺序与占位符编号、
// 分页夹取、非法源报错。带库的端到端验证在 TestListCollectionTargets（缺 ZRE_PG_PASSWORD 跳过）。
func TestBuildTargetsQuery(t *testing.T) {
	all, err := buildTargetsQuery(CollectionTargetFilter{})
	if err != nil {
		t.Fatalf("全量查询拼装失败: %v", err)
	}
	for _, want := range []string{"from seeds s", "from enterprise_candidates c", "from asset_candidates a", "union all"} {
		if !strings.Contains(all.listSQL, want) {
			t.Fatalf("全量查询应包含 %q：\n%s", want, all.listSQL)
		}
	}
	// 种子的能力配置随行带出（详情抽屉用）；候选分支以 null::jsonb 占位，三个分支列数一致
	if !strings.Contains(all.listSQL, "s.created_at as created_at, null::timestamptz as decided_at, s.capability") {
		t.Fatalf("种子分支应带出 capability：\n%s", all.listSQL)
	}
	if n := strings.Count(all.listSQL, "null::jsonb"); n != 2 {
		t.Fatalf("企业候选与发现候选两个分支应以 null::jsonb 占位，实得 %d 处：\n%s", n, all.listSQL)
	}
	if strings.Contains(all.countSQL, "limit") {
		t.Fatalf("count 语句不应带 limit：\n%s", all.countSQL)
	}
	if !strings.Contains(all.listSQL, "order by created_at desc, src, src_id desc") {
		t.Fatalf("分页语句应带稳定排序：\n%s", all.listSQL)
	}
	// 无筛选、默认分页：只有 limit / offset 两个参数
	if len(all.args) != 2 || all.args[0] != 10 || all.args[1] != 0 {
		t.Fatalf("默认分页参数应为 [10 0]，实得 %v", all.args)
	}
	if !strings.HasSuffix(strings.TrimSpace(all.listSQL), "limit $1 offset $2") {
		t.Fatalf("无筛选时分页占位符应为 $1/$2：\n%s", all.listSQL)
	}

	// 只放开发现候选：查询里连 seeds / enterprise_candidates 都不出现
	onlyDiscovery, err := buildTargetsQuery(CollectionTargetFilter{Sources: []CollectionTargetSrc{TargetSrcDiscovery}})
	if err != nil {
		t.Fatalf("单源查询拼装失败: %v", err)
	}
	if !strings.Contains(onlyDiscovery.listSQL, "from asset_candidates a") {
		t.Fatalf("应包含 asset_candidates：\n%s", onlyDiscovery.listSQL)
	}
	for _, ban := range []string{"from seeds s", "from enterprise_candidates c", "union all"} {
		if strings.Contains(onlyDiscovery.listSQL, ban) {
			t.Fatalf("只读发现候选时不应出现 %q：\n%s", ban, onlyDiscovery.listSQL)
		}
	}

	// Sources 顺序打乱、含重复：仍按 AllTargetSrcs 固定顺序输出且去重
	reordered, err := buildTargetsQuery(CollectionTargetFilter{
		Sources: []CollectionTargetSrc{TargetSrcDiscovery, TargetSrcSeed, TargetSrcDiscovery},
	})
	if err != nil {
		t.Fatalf("多源查询拼装失败: %v", err)
	}
	if i, j := strings.Index(reordered.listSQL, "from seeds s"), strings.Index(reordered.listSQL, "from asset_candidates a"); i < 0 || j < 0 || i > j {
		t.Fatalf("UNION 分支应按 AllTargetSrcs 顺序（种子在发现候选前）：\n%s", reordered.listSQL)
	}
	if strings.Contains(reordered.listSQL, "from enterprise_candidates c") {
		t.Fatalf("未放开的源不应出现：\n%s", reordered.listSQL)
	}
	if n := strings.Count(reordered.listSQL, "from seeds s"); n != 1 {
		t.Fatalf("重复的源应去重，seeds 分支出现 %d 次", n)
	}

	// 全套筛选：Src 优先于 Sources；占位符从 where 参数之后连续编号
	full, err := buildTargetsQuery(CollectionTargetFilter{
		ProjectID: 7,
		Src:       "seed",
		Sources:   []CollectionTargetSrc{TargetSrcDiscovery},
		Status:    "enabled",
		Keyword:   `  a%b_c\d  `,
		Page:      3,
		PageSize:  25,
	})
	if err != nil {
		t.Fatalf("全套筛选拼装失败: %v", err)
	}
	if !strings.Contains(full.listSQL, "from seeds s") || strings.Contains(full.listSQL, "from asset_candidates a") {
		t.Fatalf("Src 非空时应只查该源、忽略 Sources：\n%s", full.listSQL)
	}
	for _, want := range []string{"project_id = $1", "src = $2", "status = $3", "value ILIKE '%' || $4 || '%'"} {
		if !strings.Contains(full.listSQL, want) {
			t.Fatalf("缺少筛选片段 %q：\n%s", want, full.listSQL)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(full.listSQL), "limit $5 offset $6") {
		t.Fatalf("分页占位符应延续 where 游标为 $5/$6：\n%s", full.listSQL)
	}
	// 关键词去首尾空白并转义 LIKE 通配符；offset = (page-1)*size
	wantArgs := []any{int64(7), "seed", "enabled", `a\%b\_c\\d`, 25, 50}
	if len(full.args) != len(wantArgs) {
		t.Fatalf("参数个数 = %d, want %d: %v", len(full.args), len(wantArgs), full.args)
	}
	for i := range wantArgs {
		if full.args[i] != wantArgs[i] {
			t.Fatalf("参数[%d] = %v, want %v（全部 %v）", i, full.args[i], wantArgs[i], full.args)
		}
	}

	// 分页夹取：page<1 回 1；size 不在 1..100 回默认 10
	clamped, _ := buildTargetsQuery(CollectionTargetFilter{Page: 0, PageSize: 500})
	if len(clamped.args) != 2 || clamped.args[0] != 10 || clamped.args[1] != 0 {
		t.Fatalf("分页应夹取为 [10 0]，实得 %v", clamped.args)
	}

	// 非法源：Src 与 Sources 两条路径都报 ErrInvalidTargetSrc
	if _, err := buildTargetsQuery(CollectionTargetFilter{Src: "bogus"}); !errors.Is(err, ErrInvalidTargetSrc) {
		t.Fatalf("非法 Src 应报 ErrInvalidTargetSrc，实得 %v", err)
	}
	if _, err := buildTargetsQuery(CollectionTargetFilter{Sources: []CollectionTargetSrc{"bogus"}}); !errors.Is(err, ErrInvalidTargetSrc) {
		t.Fatalf("非法 Sources 应报 ErrInvalidTargetSrc，实得 %v", err)
	}
	// 仓储在未连库时返回 ErrNotFound 而不是 panic
	if _, _, err := (*CollectionRepo)(nil).ListTargets(context.Background(), CollectionTargetFilter{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("空仓储应返回 ErrNotFound，实得 %v", err)
	}
}

// 采集目标合并表的带库验证（缺 ZRE_PG_PASSWORD 跳过，风格照 enterprise_icp_repo_test.go）：
// 三源 UNION 的字段映射、按可读源 / 项目 / 状态筛选、分页总数，以及种子启停对合并表状态列的
// 联动与 ErrNotFound。
func TestListCollectionTargets(t *testing.T) {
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

	marker := fmt.Sprintf("tgt-%d", time.Now().UnixNano())
	// 三张源表都挂 projects(id) ON DELETE CASCADE，删项目即清场
	cleanup := func() {
		_, _ = r.pool.Exec(context.Background(), `DELETE FROM projects WHERE code LIKE $1`, marker+"%")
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
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := r.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("夹具写入失败: %v (%s)", err, sql)
		}
	}
	domain := marker + ".example.com"
	var seedID int64
	if err := r.pool.QueryRow(ctx,
		`INSERT INTO seeds (project_id, kind, value, capability, enabled) VALUES ($1,'domain',$2,'{"probe":true}'::jsonb,true) RETURNING id`, p1, domain).Scan(&seedID); err != nil {
		t.Fatalf("建种子失败: %v", err)
	}
	mustExec(`INSERT INTO enterprise_candidates (project_id, domain, site, icp, entity_name, status) VALUES ($1,$2,'https://app.example.com','京ICP备12345678号','示例集团','candidate')`, p1, domain)
	mustExec(`INSERT INTO asset_candidates (project_id, kind, value, source, confidence, status) VALUES ($1,'domain',$2,'engine',85,'pending')`, p1, domain)
	mustExec(`INSERT INTO seeds (project_id, kind, value, enabled) VALUES ($1,'cidr',$2,false)`, p2, "10.0.0.0/24")

	c := NewCollectionRepo()
	if c == nil {
		t.Fatal("CollectionRepo 未初始化")
	}

	// 全量：三源各一行，字段映射正确
	items, total, err := c.ListTargets(ctx, CollectionTargetFilter{ProjectID: p1, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("ListTargets 失败: %v", err)
	}
	if total != 3 || len(items) != 3 {
		t.Fatalf("项目 %d 下应聚合出三源共 3 行，实得 total=%d len=%d", p1, total, len(items))
	}
	bySrc := map[CollectionTargetSrc]*CollectionTarget{}
	for _, it := range items {
		bySrc[it.Src] = it
		if it.ProjectID != p1 || it.ID == "" {
			t.Fatalf("行 %s 的 project_id / id 映射错误: %+v", it.Src, it)
		}
	}
	if s := bySrc[TargetSrcSeed]; s == nil || s.Value != domain || s.Status != "enabled" || s.Kind != "domain" || s.DecidedAt != nil {
		t.Fatalf("种子行映射错误: %+v", s)
	} else if probe, ok := s.Capability["probe"].(bool); !ok || !probe {
		// 种子的能力配置随行带出（详情抽屉用）
		t.Fatalf("种子行应带出 capability.probe=true，实得 %v", s.Capability)
	}
	if e := bySrc[TargetSrcEnterprise]; e == nil || e.EntityName != "示例集团" || e.Kind != "domain" || e.Status != "candidate" {
		t.Fatalf("企业候选行映射错误: %+v", e)
	} else if e.Capability != nil {
		t.Fatalf("企业候选行不应有 capability，实得 %v", e.Capability)
	} else if e.Evidence != "https://app.example.com 京ICP备12345678号" {
		// 证据＝站点 ＋ 备案号，与 GET /enterprise-entities/candidates 的 evidence 同算式
		t.Fatalf("企业候选行 evidence 映射错误，实得 %q", e.Evidence)
	}
	if d := bySrc[TargetSrcDiscovery]; d == nil || d.Source != "engine" || d.Confidence != 85 || d.Status != "pending" {
		t.Fatalf("发现候选行映射错误: %+v", d)
	}

	// 只放开发现候选：种子与企业候选不出行（user/viewer 口径），total 同步收敛
	items, total, err = c.ListTargets(ctx, CollectionTargetFilter{
		ProjectID: p1, Sources: []CollectionTargetSrc{TargetSrcDiscovery}, Page: 1, PageSize: 50,
	})
	if err != nil {
		t.Fatalf("按可读源筛选失败: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Src != TargetSrcDiscovery {
		t.Fatalf("只放开发现候选应只剩 1 行，实得 total=%d items=%+v", total, items)
	}

	// 单源 + 关键字 + 状态：只命中种子段；关键字里的点不当作通配符
	items, total, err = c.ListTargets(ctx, CollectionTargetFilter{Src: "seed", Keyword: marker, Status: "enabled", Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("按 src 筛选失败: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Src != TargetSrcSeed || items[0].Value != domain {
		t.Fatalf("src=seed&status=enabled 应只命中启用的域名种子，实得 total=%d items=%+v", total, items)
	}

	// 项目隔离：p2 只看到自己那条停用的网段种子
	items, total, err = c.ListTargets(ctx, CollectionTargetFilter{ProjectID: p2, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("按项目筛选失败: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].ProjectID != p2 || items[0].Status != "disabled" {
		t.Fatalf("项目隔离失败: total=%d items=%+v", total, items)
	}

	// 分页：size=2 时 total 不变、当前页截断，两页拼起来不重不漏
	page1, total, err := c.ListTargets(ctx, CollectionTargetFilter{ProjectID: p1, Page: 1, PageSize: 2})
	if err != nil || total != 3 || len(page1) != 2 {
		t.Fatalf("分页第一页异常: err=%v total=%d len=%d", err, total, len(page1))
	}
	page2, _, err := c.ListTargets(ctx, CollectionTargetFilter{ProjectID: p1, Page: 2, PageSize: 2})
	if err != nil || len(page2) != 1 {
		t.Fatalf("分页第二页异常: err=%v len=%d", err, len(page2))
	}
	seen := map[string]bool{}
	for _, it := range append(append([]*CollectionTarget{}, page1...), page2...) {
		key := string(it.Src) + ":" + it.ID
		if seen[key] {
			t.Fatalf("翻页出现重复行 %s", key)
		}
		seen[key] = true
	}

	// 种子启停：停用后合并表状态翻转；不存在的 id 返回 ErrNotFound
	seeds := r.Seeds()
	if err := seeds.SetSeedEnabled(ctx, seedID, false); err != nil {
		t.Fatalf("SetSeedEnabled(false) 失败: %v", err)
	}
	items, _, err = c.ListTargets(ctx, CollectionTargetFilter{Src: "seed", Keyword: marker, ProjectID: p1, Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if len(items) != 1 || items[0].Status != "disabled" {
		t.Fatalf("停用后状态未翻转: %+v", items)
	}
	if err := seeds.SetSeedEnabled(ctx, seedID, true); err != nil {
		t.Fatalf("SetSeedEnabled(true) 失败: %v", err)
	}
	if err := seeds.SetSeedEnabled(ctx, 0, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在的种子应返回 ErrNotFound，实得 %v", err)
	}
}
