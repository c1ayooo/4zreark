package repo

import "testing"

func TestNormalizeICPDomainAndPerson(t *testing.T) {
	if got := normalizeICPOwnerDomain(" WWW.Example.COM. "); got != "example.com" {
		t.Errorf("normalizeICPOwnerDomain = %q", got)
	}
	cases := []struct{ in, want string }{
		{" 张三 ", "张三"},
		{"张三 丰", "张三 丰"},
		{"未知", ""},
		{"-", ""},
		{"张", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizePersonName(c.in); got != c.want {
			t.Errorf("normalizePersonName(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}

// 最长后缀匹配：更具体的域名备案优先。
func TestApplyICPOwnersLongestSuffix(t *testing.T) {
	sites := []relationSite{
		{ID: 1, Host: "api.example.com"},
		{ID: 2, Host: "a.example.com"},
		{ID: 3, Host: "other.org"},
	}
	owners := map[string]icpOwner{
		"example.com":   {Unit: "acme corp", Person: "张三"},
		"a.example.com": {Unit: "acme sub", Person: "李四"},
	}
	applyICPOwners(sites, owners)
	if sites[0].ICPUnit != "acme corp" || sites[0].ICPPerson != "张三" {
		t.Errorf("api.example.com 应匹配父域备案，实际 %+v", sites[0])
	}
	if sites[1].ICPUnit != "acme sub" || sites[1].ICPPerson != "李四" {
		t.Errorf("a.example.com 应匹配更具体的备案，实际 %+v", sites[1])
	}
	if sites[2].ICPUnit != "" || sites[2].ICPPerson != "" {
		t.Errorf("other.org 无备案不应被赋值，实际 %+v", sites[2])
	}
}

func TestBuildRelationPairsICP(t *testing.T) {
	r1, r2, r3, r4, r5 := int64(1), int64(2), int64(3), int64(4), int64(5)
	sites := []relationSite{
		{ID: 1, ProjectID: 1, Host: "a.cn", ICPUnit: "Acme 公司", RecordID: &r1},
		{ID: 2, ProjectID: 1, Host: "b.cn", ICPUnit: "acme 公司", RecordID: &r2},
		{ID: 3, ProjectID: 1, Host: "c.cn", ICPPerson: "张三", RecordID: &r3},
		{ID: 4, ProjectID: 1, Host: "d.cn", ICPPerson: " 张三 ", RecordID: &r4},
		{ID: 5, ProjectID: 1, Host: "e.cn", ICPUnit: "acme 公司", ICPPerson: "张三"},                // 无证据
		{ID: 6, ProjectID: 2, Host: "f.cn", ICPUnit: "acme 公司", ICPPerson: "张三", RecordID: &r5}, // 跨项目
	}
	got := map[string]map[[2]int64]float64{}
	for _, p := range buildRelationPairs(sites) {
		if p.Left.ID >= p.Right.ID {
			t.Errorf("边方向错误: %s %d->%d", p.Type, p.Left.ID, p.Right.ID)
		}
		if p.Left.RecordID == nil || p.Right.RecordID == nil {
			t.Errorf("边缺少证据: %+v", p)
		}
		if got[p.Type] == nil {
			got[p.Type] = map[[2]int64]float64{}
		}
		got[p.Type][[2]int64{p.Left.ID, p.Right.ID}] = p.Confidence
	}
	if _, ok := got["same_icp_owner"][[2]int64{1, 2}]; !ok {
		t.Errorf("缺少 same_icp_owner 1-2（实际 %v）", got["same_icp_owner"])
	}
	if _, ok := got["same_person"][[2]int64{3, 4}]; !ok {
		t.Errorf("缺少 same_person 3-4（实际 %v）", got["same_person"])
	}
	if len(got["same_icp_owner"]) != 1 {
		t.Errorf("same_icp_owner 应只有 1 条（无证据/跨项目不参与），实际 %v", got["same_icp_owner"])
	}
	if len(got["same_person"]) != 1 {
		t.Errorf("same_person 应只有 1 条，实际 %v", got["same_person"])
	}
	// 占位负责人不产生 same_person
	placeholder := []relationSite{
		{ID: 11, ProjectID: 1, Host: "x.cn", ICPPerson: "未知", RecordID: &r1},
		{ID: 12, ProjectID: 1, Host: "y.cn", ICPPerson: "未知", RecordID: &r2},
	}
	for _, p := range buildRelationPairs(placeholder) {
		if p.Type == "same_person" {
			t.Errorf("占位负责人不应产生 same_person 边: %+v", p)
		}
	}
}
