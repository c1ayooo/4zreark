package test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 回归：流水线识别出的技术栈必须从资产域入口落成事实行。
//
// 此前执行器在并入资产前把 RawRecord.Tech 剥空（声称由探活复核补写），ImportRecords 里
// 依赖 Tech / Fingerprints 的三处写入——fingerprint_hits、sites.tech、tech_status='done'——
// 一处都不执行，fingerprint_hits 全库恒 0 行。这里锁住四件事：
//  1. Tech / Fingerprints 非空即写命中行、合并技术栈、置 tech_status='done'；
//  2. 规则名按 lower(name) 匹配：流水线报的名字大小写不固定，也要能映射到规则库；
//     大小写变体的同名规则（fingers 与 fingers-template 各一条）各记一行；
//  3. 规则库没有的名字（如 OpenResty）计入 UnmatchedRules 并进 SkippedRuleNames，
//     资产本身照常落库、技术栈照常可见；
//  4. 未匹配数必须按键精确计算：一个键命中两行、另一个键一行没有时，行数恰好等于
//     键数，「键数 − 行数」的推断会漏报（见用例「多命中掩盖缺口」）。
func TestImportRecordsWritesFingerprintHits(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	// 三个名字：两个只差大小写（模拟 fingers / fingers-template 跨源并存），第三个独立。
	nameLower := "fpingest-nginx-" + suffix
	nameUpper := "FPINGEST-NGINX-" + suffix
	nameTomcat := "fpingest-tomcat-" + suffix
	// 规则库里不存在的名字：扫描器硬编码 header 表会报 OpenResty，规则库没有对应规则。
	nameMissing := "FPINGEST-OpenResty-" + suffix

	project, err := service.NewAssetService().CreateProject(ctx, repo.ProjectInput{
		Code: "fpingest" + suffix, Name: "fingerprint ingest test",
	})
	if err != nil {
		t.Fatalf("创建测试资产组失败: %v", err)
	}
	t.Cleanup(func() {
		for _, name := range []string{nameLower, nameUpper, nameTomcat} {
			_ = r.Fingerprints().DeleteRule(context.Background(), name)
		}
		_, _ = r.Pool().Exec(context.Background(),
			`DELETE FROM fingerprint_hits WHERE site_id IN (SELECT id FROM sites WHERE project_id = $1)`, project.ID)
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM raw_records WHERE project_id = $1`, project.ID)
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM sites WHERE project_id = $1`, project.ID)
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM projects WHERE id = $1`, project.ID)
		service.NewFingerprintService().Invalidate()
	})

	for _, name := range []string{nameLower, nameUpper, nameTomcat} {
		if err := r.Fingerprints().UpsertRule(ctx, &repo.FpRule{
			ID: oid.NewObjectID().Hex(), Name: name, Enabled: true, DSLVersion: 2,
			Condition: &repo.Condition{Type: "title", Op: "contains", Value: "FPIngestMarker" + suffix},
			Source:    "test",
		}); err != nil {
			t.Fatalf("写入规则 %s 失败: %v", name, err)
		}
	}

	siteState := func(host string) (siteID int64, tech []string, techStatus string) {
		t.Helper()
		var techRaw []byte
		err := r.Pool().QueryRow(ctx,
			`SELECT id, tech::text, tech_status FROM sites WHERE project_id = $1 AND host = $2`,
			project.ID, host).Scan(&siteID, &techRaw, &techStatus)
		if err != nil {
			t.Fatalf("读取站点 %s 失败: %v", host, err)
		}
		_ = json.Unmarshal(techRaw, &tech)
		if tech == nil {
			tech = []string{}
		}
		return siteID, tech, techStatus
	}
	hitNames := func(siteID int64) []string {
		t.Helper()
		rows, err := r.Pool().Query(ctx, `
			SELECT coalesce(fr.name, '(规则已删)'), coalesce(fh.evidence->>'source', '')
			  FROM fingerprint_hits fh LEFT JOIN fingerprint_rules fr ON fr.id = fh.rule_id
			 WHERE fh.site_id = $1 ORDER BY fr.name`, siteID)
		if err != nil {
			t.Fatalf("读取命中失败: %v", err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var name, src string
			if err := rows.Scan(&name, &src); err != nil {
				t.Fatal(err)
			}
			out = append(out, name+"|"+src)
		}
		// 排序在 Go 侧做：库的 collation 随镜像变（C 下大写在前，en_US.utf8 按码点），断言不依赖它。
		sort.Strings(out)
		return out
	}

	t.Run("命中写库并翻 tech_status", func(t *testing.T) {
		host := "hit-" + suffix + ".example.com"
		// 流水线报的名字大小写与规则库不一致：大写变体 + 一个全大写的技术栈名。
		res, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200,
				Tech: []string{nameUpper, strings.ToUpper(nameTomcat)},
				// Fingerprints 是规则名；同一个产品以两种写法各出现一次也只算一个键。
				Fingerprints: []string{nameUpper, strings.ToLower(nameTomcat), " " + nameLower + " "}},
		})
		if err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		// 键 = {fpingest-nginx-*, fpingest-tomcat-*}；nginx 键命中大小写两条规则，tomcat 一条。
		if res.FingerprintHits != 3 {
			t.Errorf("FingerprintHits = %d，期望 3（大小写变体各一行 + tomcat）", res.FingerprintHits)
		}
		if res.UnmatchedRules != 0 {
			t.Errorf("UnmatchedRules = %d，期望 0", res.UnmatchedRules)
		}
		siteID, tech, status := siteState(host)
		if status != "done" {
			t.Errorf("tech_status = %q，期望 done", status)
		}
		for _, want := range []string{nameUpper, strings.ToUpper(nameTomcat)} {
			if !slices.Contains(tech, want) {
				t.Errorf("sites.tech 应包含流水线报的技术栈 %q，实际 %v", want, tech)
			}
		}
		got := hitNames(siteID)
		want := []string{nameLower + "|scan", nameTomcat + "|scan", nameUpper + "|scan"}
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("命中行 = %v，期望 %v（扫描侧写入，evidence.source=scan）", got, want)
		}
	})

	t.Run("未收录规则名不影响资产落库", func(t *testing.T) {
		host := "missing-" + suffix + ".example.com"
		res, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200,
				// 子域 / 探活分支只填 Tech、不填 Fingerprints：技术栈名回退做映射键。
				Tech: []string{nameMissing}},
		})
		if err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		if res.FingerprintHits != 0 {
			t.Errorf("FingerprintHits = %d，期望 0（规则库没有该名字）", res.FingerprintHits)
		}
		if res.UnmatchedRules != 1 {
			t.Errorf("UnmatchedRules = %d，期望 1", res.UnmatchedRules)
		}
		if !slices.Contains(res.SkippedRuleNames, strings.ToLower(nameMissing)) {
			t.Errorf("SkippedRuleNames 应包含归一后的未收录名 %q，实际 %v", strings.ToLower(nameMissing), res.SkippedRuleNames)
		}
		siteID, tech, status := siteState(host)
		if status != "done" {
			t.Errorf("tech_status = %q，期望 done（识别跑过且有技术栈）", status)
		}
		if !slices.Contains(tech, nameMissing) {
			t.Errorf("sites.tech 仍应保留流水线报的技术栈 %q，实际 %v", nameMissing, tech)
		}
		if got := hitNames(siteID); len(got) != 0 {
			t.Errorf("未收录的名字不得伪造命中行，实际 %v", got)
		}
	})

	t.Run("多命中不掩盖缺口", func(t *testing.T) {
		host := "mixed-" + suffix + ".example.com"
		res, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{
			{Host: host, Port: 443, Protocol: "https", StatusCode: 200,
				// 两个键：nginx 键命中两行（大小写变体），openresty 键一行都没有。
				// 行数 2 == 键数 2，按「键数 − 行数」推断会得到「没有缺口」。
				Fingerprints: []string{nameUpper, nameMissing}},
		})
		if err != nil {
			t.Fatalf("导入站点失败: %v", err)
		}
		if res.FingerprintHits != 2 {
			t.Errorf("FingerprintHits = %d，期望 2", res.FingerprintHits)
		}
		if res.UnmatchedRules != 1 {
			t.Errorf("UnmatchedRules = %d，期望 1（行数等于键数时也必须报出缺口）", res.UnmatchedRules)
		}
		if !slices.Contains(res.SkippedRuleNames, strings.ToLower(nameMissing)) {
			t.Errorf("SkippedRuleNames 应包含 %q，实际 %v", strings.ToLower(nameMissing), res.SkippedRuleNames)
		}
	})

	t.Run("重复导入幂等", func(t *testing.T) {
		host := "idem-" + suffix + ".example.com"
		// 只带规则名、不带技术栈：规则名同样要进 sites.tech 并翻 tech_status，
		// 否则命中表有行、技术栈却空着。
		rec := repo.RawRecord{Host: host, Port: 443, Protocol: "https", StatusCode: 200,
			Fingerprints: []string{nameTomcat}}
		for i := 0; i < 2; i++ {
			if _, err := repo.NewAssetRepo().ImportRecords(ctx, project.ID, "scan", []repo.RawRecord{rec}); err != nil {
				t.Fatalf("第 %d 次导入失败: %v", i+1, err)
			}
		}
		siteID, tech, status := siteState(host)
		if got := hitNames(siteID); len(got) != 1 {
			t.Errorf("同站点同规则重复导入应仍为 1 行，实际 %v", got)
		}
		if !slices.Contains(tech, nameTomcat) {
			t.Errorf("只带规则名的记录也应把规则名合并进 sites.tech，实际 %v", tech)
		}
		if status != "done" {
			t.Errorf("tech_status = %q，期望 done", status)
		}
	})
}
