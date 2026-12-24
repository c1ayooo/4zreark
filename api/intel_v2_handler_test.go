package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/c1ayooo/4zreark/repo"

	"github.com/gin-gonic/gin"
)

func testGinContext(t *testing.T, url string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	if url != "" {
		c.Request = httptest.NewRequest(http.MethodGet, url, nil)
	}
	return c, w
}

// TestTierToMaturity P02 分层芯片 → maturity/min_maturity/hunting 的翻译表
// （契约 §B.1：repo 不消费 Tier，翻译放调用侧）。
func TestTierToMaturity(t *testing.T) {
	cases := []struct {
		tier             string
		maturity, minMat string
		hunting          bool
	}{
		{"all", "", "", false},
		{"", "", "", false},
		{"t4", "T4", "", false},
		{"t2t4", "", "T2", false},
		{"t0", "T0", "", false},
		{"hunting", "", "", true},
		{"unknown-tier", "", "", false},
	}
	for _, tc := range cases {
		m1, m2, hunting := tierToMaturity(tc.tier)
		if m1 != tc.maturity || m2 != tc.minMat || hunting != tc.hunting {
			t.Errorf("tierToMaturity(%q) = (%q,%q,%v), want (%q,%q,%v)",
				tc.tier, m1, m2, hunting, tc.maturity, tc.minMat, tc.hunting)
		}
	}
}

// TestResolveArchivePath 快照文件路径的白名单校验：拒绝 ..、绝对路径与盘符
// 形式（硬规则 2），合法相对路径落在 base 内。
func TestResolveArchivePath(t *testing.T) {
	const base = "/tmp/archives/abc"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"普通相对路径", "a/b.yaml", base + "/a/b.yaml"},
		{"当前目录段", "a/./b.yaml", base + "/a/b.yaml"},
		{"带点文件名", "a/b.1.yaml", base + "/a/b.1.yaml"},
		{"上级目录", "../x", ""},
		{"纯上跳", "..", ""},
		{"夹带上跳", "a/../../b", ""},
		{"绝对路径", "/etc/passwd", ""},
		{"盘符", "C:\\x", ""},
		{"反斜杠段", `a\b.yaml`, ""}, // Windows 语义分隔符，跨平台歧义一律拒绝
		{"空", "", ""},
		{"点", ".", ""},
	}
	for _, tc := range cases {
		got := resolveArchivePath(base, tc.in)
		if got != tc.want {
			t.Errorf("resolveArchivePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestPageParams 分页参数：默认 10、上限 100、非法回落（契约 §D）。
func TestPageParams(t *testing.T) {
	cases := []struct {
		url        string
		page, size int
	}{
		{"/", 1, 10},
		{"/?page=0", 1, 10},
		{"/?page=2&page_size=50", 2, 50},
		{"/?page_size=500", 1, 10},
		{"/?page=-3&page_size=0", 1, 10},
		{"/?page=abc&page_size=xyz", 1, 10},
	}
	for _, tc := range cases {
		c, _ := testGinContext(t, tc.url)
		page, size := pageParams(c)
		if page != tc.page || size != tc.size {
			t.Errorf("pageParams(%q) = (%d,%d), want (%d,%d)", tc.url, page, size, tc.page, tc.size)
		}
	}
}

// TestIntelEntityJSON 统一实体行 → 响应体：空值字段不输出占位假数据
// （vp_id/kev_date_added/epss 等只在有值时出现），mine_hit 与别名按入参落。
func TestIntelEntityJSON(t *testing.T) {
	empty := &repo.IntelRow{ID: 7, Title: "t", Severity: "high", AiQualityScore: -1}
	out := intelEntityJSON(empty, false, nil, repo.IntelPocCounts{})
	for _, absent := range []string{"vp_id", "kev_date_added", "epss", "epss_percentile", "first_seen_at", "ai_quality_score", "alias_ids", "enriched_at", "cvss_score"} {
		if _, ok := out[absent]; ok {
			t.Errorf("空行不应输出 %s", absent)
		}
	}
	if out["maturity"] != "" || out["urgency"] != 0 || out["mine_hit"] != false {
		t.Errorf("扩展列口径不对: %v", out)
	}
	// artifact_counts 全零也输出（前端不必判空）。
	ac, ok := out["artifact_counts"].(gin.H)
	if !ok || ac["archived"] != 0 {
		t.Errorf("artifact_counts 应恒输出: %v", out["artifact_counts"])
	}

	full := &repo.IntelRow{
		ID: 7, VPID: "VP-2026-000001", Maturity: "T2", Urgency: 55,
		Kev: true, Epss: 0.9, EpssSet: true, EpssPercentile: 0.97,
		AiQualityScore: 88, PoisonRisk: 10,
		CVSSScore: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L", CWEs: []int{89}, Affected: []string{"nvm:1.1.0"},
	}
	aliases := []repo.IntelAlias{{IDType: "cve", IDValue: "CVE-2026-1", Source: "nvd"}}
	// 没有 enriched_at（内核归并的实体）也要带出 CVSS / CWE / affected。
	out = intelEntityJSON(full, true, aliases, repo.IntelPocCounts{NucleiYAML: 2, Archived: 1})
	if out["vp_id"] != "VP-2026-000001" || out["epss"] != 0.9 ||
		out["epss_percentile"] != 0.97 || out["ai_quality_score"] != 88 ||
		out["mine_hit"] != true {
		t.Errorf("扩展列缺失或不符: %v", out)
	}
	if out["cvss_score"] != 9.8 || out["cvss_vector"] != "CVSS:3.1/AV:N/AC:L" {
		t.Errorf("CVSS 不应锁在 enriched_at 后面: %v", out["cvss_score"])
	}
	if _, ok := out["enriched_at"]; ok {
		t.Errorf("无富化的行不应输出 enriched_at: %v", out)
	}
	if ac, ok = out["artifact_counts"].(gin.H); !ok || ac["nuclei_yaml"] != 2 || ac["archived"] != 1 {
		t.Errorf("artifact_counts 不符: %v", out["artifact_counts"])
	}
	aliasList, ok := out["alias_ids"].([]gin.H)
	if !ok || len(aliasList) != 1 || aliasList[0]["id_type"] != "cve" {
		t.Errorf("alias_ids 不符: %v", out["alias_ids"])
	}
}

// TestMapIntelErrNotFound 未找到 → 404（契约 §0.2-2）。
func TestMapIntelErrNotFound(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, w := testGinContext(t, "/")
	mapIntelErr(c, repo.ErrNotFound)
	if w.Code != http.StatusNotFound {
		t.Errorf("ErrNotFound 应映射 404，得到 %d", w.Code)
	}
}
