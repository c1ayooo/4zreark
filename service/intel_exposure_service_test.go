package service

import (
	"context"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 排查语句离线单测：规则拼装与语法自检均为纯函数，全程不碰库、不出网。

func TestValidateExposureQuery(t *testing.T) {
	valid := []struct{ engine, q string }{
		{ExposureEngineFofa, `cve="CVE-2024-1234"`},
		{ExposureEngineFofa, `title="GitLab" && country="CN"`},
		{ExposureEngineFofa, `title="a" || body="b"`},
		{ExposureEngineFofa, `product="Apache HTTP Server"`},
		{ExposureEngineHunter, `web.title="GitLab"`},
		{ExposureEngineHunter, `app.name="Shiro" && country="CN"`},
		{ExposureEngineFofa, `  title="GitLab"  `}, // 首尾空白容忍
	}
	for _, c := range valid {
		if ok, note := validateExposureQuery(c.engine, c.q); !ok {
			t.Fatalf("应通过校验 %q: %s", c.q, note)
		}
	}

	invalid := []struct{ engine, q, why string }{
		{ExposureEngineFofa, "", "空"},
		{ExposureEngineFofa, `cve='CVE-2024-1'`, "单引号"},
		{ExposureEngineFofa, `cve=CVE-2024-1`, "未加引号"},
		{ExposureEngineFofa, `evil="x"`, "白名单外字段"},
		{ExposureEngineHunter, `cve="CVE-2024-1"`, "鹰图无 cve 字段"},
		{ExposureEngineFofa, `title=""`, "取值为空"},
		{ExposureEngineFofa, `title="x"; DROP TABLE vuln_intel--`, "分号"},
		{ExposureEngineFofa, `title="x") || (body="y"`, "括号"},
		{ExposureEngineFofa, `title="x" & body="y"`, "裸 & 连接"},
		{ExposureEngineFofa, `title="x" &&  `, "悬空连接词"},
		{"", `cve="x"`, "引擎枚举"},
		{"bing", `cve="x"`, "引擎枚举"},
		{ExposureEngineFofa, `title="` + strings.Repeat("长", 300) + `"`, "取值超长"},
		{ExposureEngineFofa, `title="` + strings.Repeat("a", 600) + `"`, "语句超长"},
		{ExposureEngineFofa, "title=\"x\"\n&& body=\"y\"", "控制字符"},
	}
	for _, c := range invalid {
		if ok, _ := validateExposureQuery(c.engine, c.q); ok {
			t.Fatalf("应拒绝（%s）: %q", c.why, c.q)
		}
	}
}

func TestBuildExposureQueries(t *testing.T) {
	row := &repo.IntelRow{
		ID:       7,
		VPID:     "VP-2026-000042",
		CVE:      "CVE-2026-12345",
		Title:    "Apache HTTP Server 路径遍历漏洞",
		Affected: []string{"Apache HTTP Server 2.4.49"},
	}
	qs := buildExposureQueries(row)

	var fofaCve, fofaTitle, hunterTitle bool
	for _, q := range qs {
		if q.Model != exposureModelTag {
			t.Fatalf("规则拼装语句的 model 应为 %q: %+v", exposureModelTag, q)
		}
		if !q.SyntaxValid {
			t.Fatalf("规则产物应全部通过自检: %+v", q)
		}
		switch {
		case q.Engine == ExposureEngineFofa && strings.HasPrefix(q.Query, `cve="CVE-2026-12345"`):
			fofaCve = true
		case q.Engine == ExposureEngineFofa && strings.HasPrefix(q.Query, `title="Apache HTTP Server`):
			fofaTitle = true
		case q.Engine == ExposureEngineHunter && strings.HasPrefix(q.Query, `web.title="Apache HTTP Server`):
			hunterTitle = true
		}
	}
	if !fofaCve || !fofaTitle || !hunterTitle {
		t.Fatalf("应产出 FOFA CVE / FOFA title / 鹰图 web.title 三类语句: %+v", qs)
	}
}

func TestBuildExposureQueriesDegradesGracefully(t *testing.T) {
	// 纯中文标题、无 CVE、无富化：不硬造语句。
	row := &repo.IntelRow{ID: 1, Title: "某系统存在安全隐患的公告", Maturity: "T0"}
	if qs := buildExposureQueries(row); len(qs) != 0 {
		t.Fatalf("无可提取信息时应产出 0 条，实际 %+v", qs)
	}

	// 只有标题里的 CVE 字样（cve 列未回填）：仍应产出 CVE 语句。
	row2 := &repo.IntelRow{ID: 2, Title: "关于 CVE-2025-99999 的预警提示"}
	qs2 := buildExposureQueries(row2)
	if len(qs2) != 1 || qs2[0].Query != `cve="CVE-2025-99999"` {
		t.Fatalf("标题中的 CVE 应被提取: %+v", qs2)
	}

	// 版本号被剥离、产品词保留；Log4j2 的内嵌数字不触界。
	kw := exposureProductKeyword("Chrome 129 Use-After-Free 漏洞", nil)
	if kw != "Chrome Use-After-Free" {
		t.Fatalf("标题关键词提取不符: %q", kw)
	}
	if kw := exposureProductKeyword("Apache Log4j2 RCE", nil); kw != "Apache Log4j2 RCE" {
		t.Fatalf("Log4j2 内嵌数字应保留: %q", kw)
	}
	if kw := exposureProductKeyword("纯中文标题没有产品名", []string{"Valkey 8.1.0 及以下版本"}); kw != "Valkey" {
		t.Fatalf("应优先取富化影响面: %q", kw)
	}
}

func TestExposureGeneratePersists(t *testing.T) {
	row := &repo.IntelRow{
		ID:     9,
		VPID:   "VP-2026-000009",
		CVE:    "CVE-2026-100",
		Title:  "Acme Gate RCE",
		Source: "oscs",
	}
	var capturedID int64
	var captured []repo.IntelExposureUpsert
	s := NewIntelExposureService()
	s.getIntel = func(context.Context, string) (*repo.IntelRow, error) { return row, nil }
	s.replace = func(_ context.Context, intelID int64, qs []repo.IntelExposureUpsert) error {
		capturedID = intelID
		captured = qs
		return nil
	}
	s.list = func(_ context.Context, intelID int64, onlyValid bool) ([]*repo.IntelExposureRow, error) {
		if onlyValid {
			t.Fatal("返回全部行（含未过校验留痕），onlyValid 应为 false")
		}
		rows := make([]*repo.IntelExposureRow, 0, len(captured))
		for _, q := range captured {
			rows = append(rows, &repo.IntelExposureRow{
				IntelID: intelID, Engine: q.Engine, Query: q.Query,
				SyntaxValid: q.SyntaxValid, InvalidNote: q.InvalidNote, Model: q.Model,
			})
		}
		return rows, nil
	}

	rows, err := s.GenerateExposureQueries(context.Background(), "VP-2026-000009")
	if err != nil {
		t.Fatalf("生成失败: %v", err)
	}
	if capturedID != 9 {
		t.Fatalf("应按实体 ID 写入，实际 %d", capturedID)
	}
	if len(rows) == 0 || len(rows) != len(captured) {
		t.Fatalf("应回读全部语句: %d/%d", len(rows), len(captured))
	}
	for _, q := range captured {
		if !q.SyntaxValid {
			t.Fatalf("规则产物应全部通过自检: %+v", q)
		}
	}
}

func TestExposureRunScheduled(t *testing.T) {
	// 默认关闭：settings 无该键即 no-op，不扫描。
	s := NewIntelExposureService()
	s.loadSettings = func(context.Context) (map[string]string, error) { return map[string]string{}, nil }
	s.listRecent = func(context.Context, int) ([]*repo.IntelRow, error) {
		t.Fatal("开关关闭不应扫描")
		return nil, nil
	}
	if n, err := s.RunScheduled(context.Background(), 10); err != nil || n != 0 {
		t.Fatalf("默认关闭应 no-op: n=%d err=%v", n, err)
	}

	// 开启：只处理尚无语句的实体；读设置失败要透传错误。
	recent := []*repo.IntelRow{
		{ID: 1, VPID: "VP-2026-000001", CVE: "CVE-2026-1", Title: "Acme RCE"},
		{ID: 2, VPID: "VP-2026-000002", Title: "无产品词无编号"}, // 生成 0 条也算「处理过」
	}
	replaces := 0
	s2 := NewIntelExposureService()
	s2.loadSettings = func(context.Context) (map[string]string, error) {
		return map[string]string{intelSettingExposureEnabled: "true"}, nil
	}
	s2.listRecent = func(context.Context, int) ([]*repo.IntelRow, error) { return recent, nil }
	s2.list = func(_ context.Context, intelID int64, _ bool) ([]*repo.IntelExposureRow, error) {
		if intelID == 1 {
			return []*repo.IntelExposureRow{{IntelID: 1, Query: `cve="x"`, SyntaxValid: true}}, nil
		}
		return nil, nil
	}
	s2.replace = func(_ context.Context, intelID int64, qs []repo.IntelExposureUpsert) error {
		replaces++
		if len(qs) != 0 && intelID == 2 {
			t.Fatalf("无信息实体应换入 0 条，实际 %+v", qs)
		}
		return nil
	}
	n, err := s2.RunScheduled(context.Background(), 10)
	if err != nil {
		t.Fatalf("RunScheduled 失败: %v", err)
	}
	// ID=1 已有语句跳过；ID=2 无既有语句 → 生成（0 条）并换入。
	if replaces != 1 || n != 1 {
		t.Fatalf("应只为缺失实体换入一次: replaces=%d done=%d", replaces, n)
	}

	// 设置读取失败：透传错误。
	s3 := NewIntelExposureService()
	s3.loadSettings = func(context.Context) (map[string]string, error) { return nil, context.DeadlineExceeded }
	if _, err := s3.RunScheduled(context.Background(), 10); err == nil {
		t.Fatal("设置读取失败应透传错误")
	}
}
