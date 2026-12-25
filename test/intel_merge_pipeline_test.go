package test

// 统一情报实体的端到端（契约 §C.1 / §C.2 / §C.4 / §C.5 / §C.6）：
//
//	造一条内核 CVE 夹具 → 归并成实体（VP 编号 / 别名 / KEV / 紧迫度）
//	→ 重复归并幂等 → 哨兵 verified 产物接入（载体 / 快照 / L1 / T4）
//	→ 重复接入不追加快照与审计 → 研判落库与读取 → 离线案件导出。
//
// 夹具用带时间戳的 CVE 编号，全程自建自清，不碰共享开发库里的真实数据。
// 快照文件写在临时目录（t.Chdir），不给仓库目录留垃圾。

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

const zzSentinelTemplate = `id: zz-sentinel-adopt-test
info:
  name: zz sentinel adopt test
  author: zztest
  severity: high
  classification:
    cve-id:
      - {{CVE}}
  tags: zztest,intrusive-test
http:
  - method: GET
    path:
      - "{{BaseURL}}/zz-marker"
    matchers:
      - type: word
        words:
          - "zz-marker-token"
`

func TestIntelUnifiedEntityPipeline(t *testing.T) {
	r := openTestRepo(t)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	t.Chdir(t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cve := fmt.Sprintf("CVE-2099-ZZT%d", time.Now().UnixNano()%1000000000)
	key := "cve:" + cve
	seedCVE := cve + "S"
	// 自清：别名、审计、快照、载体、研判、实体、内核夹具行。
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		for _, k := range []string{key, "cve:" + seedCVE} {
			var id int64
			_ = r.Pool().QueryRow(cctx, `SELECT id FROM vuln_intel WHERE unique_key = $1`, k).Scan(&id)
			if id == 0 {
				continue
			}
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_poc_audits WHERE poc_id IN (SELECT id FROM vuln_intel_pocs WHERE intel_id = $1)`, id)
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_poc_snapshots WHERE poc_id IN (SELECT id FROM vuln_intel_pocs WHERE intel_id = $1)`, id)
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_pocs WHERE intel_id = $1`, id)
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_analysis WHERE vuln_intel_id = $1`, id)
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel_aliases WHERE intel_id = $1`, id)
			_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_intel WHERE id = $1`, id)
		}
		_, _ = r.Pool().Exec(cctx, `DELETE FROM vuln_cves WHERE cve_id IN ($1, $2)`, cve, seedCVE)
	})

	// ---- 内核夹具行：KEV 在野 + CVSS 9.8。
	published := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := r.Pool().Exec(ctx, `
		INSERT INTO vuln_cves (cve_id, source, title, description, severity, cvss_score,
		                       kev, kev_date_added, published_at)
		VALUES ($1, 'kev', 'KEV: 2026-12-23', 'zz test description', 'CRITICAL', 9.8, true, $2, $2)`,
		cve, published); err != nil {
		t.Fatalf("写内核夹具失败: %v", err)
	}

	// ---- 归并：新建实体。
	merge := service.NewIntelMergeService()
	res, err := merge.MergeOne(ctx, cve, "")
	if err != nil {
		t.Fatalf("归并失败: %v", err)
	}
	if res.Created != 1 || res.Merged != 0 || res.Errors != 0 {
		t.Fatalf("首次归并应新建 1 个实体: %+v", res)
	}
	row, err := r.Intels().GetByUniqueKey(ctx, key)
	if err != nil {
		t.Fatalf("读实体失败: %v", err)
	}
	if !strings.HasPrefix(row.VPID, fmt.Sprintf("VP-%d-", time.Now().Year())) {
		t.Fatalf("实体应拿到本年 VP 编号: %q", row.VPID)
	}
	// KEV 行的标题在内核里只有日期 → 退回 CVE 编号；严重度取内核大写 CRITICAL；
	// 紧迫度 = 30×KEV + 20×(9.8/10) = 49.6 → 50。
	if row.Title != cve || row.Severity != "critical" {
		t.Fatalf("标题 / 严重度不符: title=%q severity=%q", row.Title, row.Severity)
	}
	// vuln_intel.cvss_score 是 real（float32），9.8 读回来带浮点尾数，按容差比。
	if !row.Kev || math.Abs(row.CVSSScore-9.8) > 1e-3 || row.Maturity != "T0" || row.Urgency != 50 {
		t.Fatalf("实体字段不符: kev=%v cvss=%v maturity=%q urgency=%d", row.Kev, row.CVSSScore, row.Maturity, row.Urgency)
	}
	if row.FirstSeenAt.IsZero() || !row.FirstSeenAt.Equal(published) {
		t.Fatalf("首次收录应取内核 published_at: %v", row.FirstSeenAt)
	}
	aliases, err := r.IntelAliases().ListByIntelID(ctx, row.ID)
	if err != nil || len(aliases) != 1 || aliases[0].IDType != "cve" || aliases[0].IDValue != cve {
		t.Fatalf("别名应恰好是 (cve, %s): %+v err=%v", cve, aliases, err)
	}

	// ---- 归并不能抹掉「命中我方」加分：紧迫度在库里按公式现算（含命中项）。
	// 曾经把 Go 侧按「未命中」算的值写回，有命中的实体每被归并碰一次就丢 10 分。
	hitUser := fmt.Sprintf("zzt%021d", time.Now().UnixNano()) // user_id 是 24 位字符
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = r.Pool().Exec(cctx, `DELETE FROM watch_hits WHERE user_id = $1`, hitUser)
	})
	if err := r.IntelMatch().ReplaceUserWordHits(ctx, hitUser, []repo.WatchHitInsert{
		{UserID: hitUser, IntelID: row.ID, MatchType: "word", Slug: "zz", Word: "zz", Evidence: "zz 夹具命中"},
	}); err != nil {
		t.Fatalf("写词库命中失败: %v", err)
	}
	if err := r.IntelMatch().RecomputeUrgency(ctx, []int64{row.ID}); err != nil {
		t.Fatalf("重算紧迫度失败: %v", err)
	}
	if fresh, _ := r.Intels().GetByUniqueKey(ctx, key); fresh.Urgency != 60 {
		t.Fatalf("有命中时紧迫度 = %d, want 60（50 + 10×命中我方）", fresh.Urgency)
	}

	// ---- 重复归并：幂等，不产生第二个实体。
	res2, err := merge.MergeOne(ctx, cve, "")
	if err != nil {
		t.Fatalf("重复归并失败: %v", err)
	}
	if res2.Created != 0 || res2.Merged != 1 {
		t.Fatalf("重复归并应并入既有实体: %+v", res2)
	}
	if fresh, _ := r.Intels().GetByUniqueKey(ctx, key); fresh.Urgency != 60 {
		t.Fatalf("归并把「命中我方」加分抹掉了: urgency=%d, want 60", fresh.Urgency)
	}
	// 撤掉夹具命中：后面的紧迫度断言回到无命中口径。
	if err := r.IntelMatch().ReplaceUserWordHits(ctx, hitUser, nil); err != nil {
		t.Fatalf("清夹具命中失败: %v", err)
	}
	if err := r.IntelMatch().RecomputeUrgency(ctx, []int64{row.ID}); err != nil {
		t.Fatalf("重算紧迫度失败: %v", err)
	}
	var same int64
	if err := r.Pool().QueryRow(ctx, `SELECT count(*) FROM vuln_intel WHERE cve = $1`, cve).Scan(&same); err != nil || same != 1 {
		t.Fatalf("同一 CVE 只应有一个实体: count=%d err=%v", same, err)
	}
	// 字段合并只朝更严走：内核 CRITICAL 不能被更轻的档位拉低。
	if fresh, _ := r.Intels().GetByUniqueKey(ctx, key); fresh.Severity != "critical" {
		t.Fatalf("重复归并把严重度拉低了: %q", fresh.Severity)
	}
	// 裸标题回填：实体建立时内核标题是「KEV: 日期」占位 → 退回 CVE 编号；内核
	// 目录随后补了真实短描述，SyncKernelSignals 应把它带回实体。
	if _, err := r.Pool().Exec(ctx, `UPDATE vuln_cves SET title = 'zz kernel real title' WHERE cve_id = $1`, cve); err != nil {
		t.Fatalf("更新内核标题失败: %v", err)
	}
	// 信号同步按预算分批（生产走 intel_signal 队列）：这里只给一小段预算，验证
	// 行数少的 KEV / 标题回填段一定先做——EPSS 段可能带着开发库的首次到位积压。
	if _, _, err := r.IntelMerge().SyncKernelSignals(ctx, 3*time.Second); err != nil {
		t.Fatalf("SyncKernelSignals: %v", err)
	}
	if fresh, _ := r.Intels().GetByUniqueKey(ctx, key); fresh.Title != "zz kernel real title" {
		t.Fatalf("裸标题应回填内核短描述: %q", fresh.Title)
	}

	// ---- 哨兵 verified 产物接入：载体 → 快照 → L1 → 验真 → T4。
	artifactID := time.Now().UnixNano()
	adopt, err := service.AdoptSentinelArtifact(ctx, service.SentinelArtifactInput{
		ArtifactID: artifactID, TemplateID: "zz-sentinel-adopt-test",
		Content: strings.ReplaceAll(zzSentinelTemplate, "{{CVE}}", cve),
		Title:   "zz 哨兵接入测试", Severity: "high", CVEs: []string{cve},
		Repo: "zz/zz", VerifiedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("哨兵产物接入失败: %v", err)
	}
	if adopt.VPID != row.VPID || !adopt.Created || !adopt.Verified || !adopt.Changed {
		t.Fatalf("接入结果不符: %+v", adopt)
	}
	// L1 对这份模板的结论取决于规则；无论 pass 与否，verified 载体都应把实体抬到 T4。
	if adopt.Maturity != "T4" {
		t.Fatalf("verified 载体应把实体晋级到 T4: %+v", adopt)
	}
	pocs, total, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Page: 1, PageSize: 10})
	if err != nil || total != 1 || pocs[0].Origin != "sentinel" || !pocs[0].Verified {
		t.Fatalf("载体行不符: total=%d err=%v", total, err)
	}
	// 带筛选条件的列表：占位符编号必须跟着前插的 intel_id 后移（回归线——
	// 曾经 kind = $1 拿实体 id 去比文本列，详情页与报文推演恒 500）。
	if _, n, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Kind: "nuclei_yaml", Page: 1, PageSize: 10}); err != nil || n != 1 {
		t.Fatalf("按 kind=nuclei_yaml 筛选应命中 1: n=%d err=%v", n, err)
	}
	if _, n, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Kind: "script", Purpose: "verify", Page: 1, PageSize: 10}); err != nil || n != 0 {
		t.Fatalf("按 kind=script 筛选应命中 0: n=%d err=%v", n, err)
	}
	if _, n, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Kind: "nuclei_yaml", Purpose: "verify", AuditState: "pass", Page: 1, PageSize: 10}); err != nil || n != 1 {
		t.Fatalf("三条件叠加应命中 1: n=%d err=%v", n, err)
	}
	snaps, err := r.IntelPocs().ListSnapshots(ctx, adopt.PocID)
	if err != nil || len(snaps) != 1 || snaps[0].FileCount != 1 {
		t.Fatalf("应恰有 1 份快照: %+v err=%v", snaps, err)
	}
	fresh, _ := r.Intels().GetByUniqueKey(ctx, key)
	// 紧迫度 = 30×KEV + 20×(9.8/10) + 25（T4）= 74.6 → 75。
	if fresh.Maturity != "T4" || fresh.Urgency != 75 {
		t.Fatalf("晋级后实体不符: maturity=%q urgency=%d", fresh.Maturity, fresh.Urgency)
	}

	// ---- 重复接入同一份内容：不追加快照、不追加审计行。
	auditsBefore, _ := r.IntelAudits().ListByPoc(ctx, adopt.PocID)
	adopt2, err := service.AdoptSentinelArtifact(ctx, service.SentinelArtifactInput{
		ArtifactID: artifactID, TemplateID: "zz-sentinel-adopt-test",
		Content: strings.ReplaceAll(zzSentinelTemplate, "{{CVE}}", cve),
		CVEs:    []string{cve}, VerifiedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("重复接入失败: %v", err)
	}
	auditsAfter, _ := r.IntelAudits().ListByPoc(ctx, adopt.PocID)
	if adopt2.Changed || adopt2.Created || adopt2.PocID != adopt.PocID || len(auditsAfter) != len(auditsBefore) {
		t.Fatalf("重复接入应幂等: before=%d after=%d res=%+v", len(auditsBefore), len(auditsAfter), adopt2)
	}
	if snaps2, _ := r.IntelPocs().ListSnapshots(ctx, adopt.PocID); len(snaps2) != 1 {
		t.Fatalf("重复接入不应追加快照: %d", len(snaps2))
	}

	// ---- 批量归档：没有 GitHub 仓库载体时是 no-op（本地载体接入时已带快照）。
	arch, err := service.NewIntelPocService().ArchiveEntity(ctx, row.VPID, 5)
	if err != nil || arch.Archived != 0 || arch.Maturity != "T4" {
		t.Fatalf("批量归档结果不符: %+v err=%v", arch, err)
	}

	// ---- 研判落库与读取。
	before, err := service.NewIntelReportService().GetReport(ctx, row.VPID)
	if err == nil || before != nil {
		t.Fatalf("未研判时读取应返回 ErrNotFound: %+v err=%v", before, err)
	}
	if err := r.IntelAnalyses().UpsertAnalysis(ctx, row.ID, repo.IntelAnalysisUpsert{
		ReportMD: "## 1. 漏洞原理\n\nzz 测试报告", QualityScore: 88, PoisonRisk: 5,
		SummaryZh: "zz 摘要", Model: "zz-model", Usage: []byte(`{"calls":1}`),
		Evidence: []repo.IntelAnalysisEvidence{{Quote: "zz test description", SourceURL: "https://example.invalid", Found: true}},
	}); err != nil {
		t.Fatalf("研判落库失败: %v", err)
	}
	report, err := service.NewIntelReportService().GetReport(ctx, row.VPID)
	if err != nil || report == nil || !strings.Contains(report.ReportMD, "漏洞原理") {
		t.Fatalf("研判读取失败: %+v err=%v", report, err)
	}
	if report.QualityScore == nil || *report.QualityScore != 88 || report.PoisonRisk != 5 || len(report.Evidence) != 1 {
		t.Fatalf("研判字段不符: %+v", report)
	}
	if fresh, _ = r.Intels().GetByUniqueKey(ctx, key); fresh.AiQualityScore != 88 || fresh.SummaryZh != "zz 摘要" {
		t.Fatalf("研判应回写实体质量分与摘要: score=%d summary=%q", fresh.AiQualityScore, fresh.SummaryZh)
	}

	// ---- 离线案件导出。
	name, body, err := service.NewIntelCaseService().ExportCase(ctx, row.VPID)
	if err != nil || !strings.HasSuffix(name, ".zip") || len(body) == 0 {
		t.Fatalf("案件导出失败: name=%q len=%d err=%v", name, len(body), err)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("导出不是合法 zip: %v", err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		got[f.Name] = buf.String()
	}
	for _, want := range []string{"report.md", "entity.json", "aliases.json", "audits.json", "DISCLAIMER.txt"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("案件包缺 %s: %v", want, keysOf(got))
		}
	}
	if !strings.Contains(got["report.md"], "AI 生成内容") || !strings.Contains(got["report.md"], "zz 测试报告") {
		t.Fatalf("report.md 应带 AI 标识与研判正文: %q", got["report.md"])
	}
	var artifactFile bool
	for k, v := range got {
		if strings.HasPrefix(k, "artifacts/poc-") && strings.Contains(v, "zz-sentinel-adopt-test") {
			artifactFile = true
		}
	}
	if !artifactFile {
		t.Fatalf("案件包应含已归档载体源码: %v", keysOf(got))
	}

	// ---- 内核没有的 CVE：按 seed 新建实体，重复调用复用同一个。
	seeded, err := merge.EnsureCVEEntity(ctx, seedCVE, service.EntitySeed{
		Title: "zz seed 实体", Severity: "高危", Source: "sentinel", SourceName: "代码审计哨兵",
	})
	if err != nil || seeded.VPID == "" || seeded.Title != "zz seed 实体" || seeded.Severity != "high" {
		t.Fatalf("seed 新建实体不符: %+v err=%v", seeded, err)
	}
	again, err := merge.EnsureCVEEntity(ctx, seedCVE, service.EntitySeed{Title: "zz seed 实体"})
	if err != nil || again.ID != seeded.ID || again.VPID != seeded.VPID {
		t.Fatalf("重复 EnsureCVEEntity 应复用同一实体: %+v vs %+v", again, seeded)
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
