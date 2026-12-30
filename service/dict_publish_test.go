package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 语义分类：只锁关键边界（先命中先得的优先级 + misc 兜底）。
func TestDictPathCategory(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/actuator/env", "actuator"},  // actuator 先于 api（前缀命中）
		{"/api/v1/user", "api"},        // 普通 api
		{"/api-docs", "dev"},           // api-docs 归 dev（文档类）
		{"/admin/login", "admin"},      // 管理面
		{"/manager/html", "admin"},     // tomcat 管理面
		{"/.env", "config"},            // 点文件配置
		{"/.git/config", "config"},     // git 配置
		{"/web.xml", "config"},         // 配置文件
		{"/backup.zip", "backup"},      // 备份后缀
		{"/wwwroot.tar.gz", "backup"},  // 压缩备份
		{"/upload/avatar", "upload"},   // 上传
		{"/debug/pprof", "dev"},        // 调试
		{"/swagger/index.html", "dev"}, // 文档
		{"/phpinfo", "dev"},            // phpinfo（文件段由 dict_learning 预先丢弃）
		{"/portal/home", "admin"},      // portal 归管理面
		{"/random/path", "misc"},       // 兜底
		{"/", "misc"},                  // 根路径
		{"", "misc"},                   // 空串
	}
	for _, tc := range cases {
		if got := DictPathCategory(tc.path); got != tc.want {
			t.Errorf("DictPathCategory(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// 置信度：双口径（任务数 × 站点数）+ 分类权重，封顶 100。
func TestDictPathScore(t *testing.T) {
	cases := []struct {
		name      string
		hits      int
		hostCount int
		category  string
		wantMin   int
		wantMax   int
	}{
		{"孤站高频不给高分", 20, 1, "misc", 30 + 2 + 10, 30 + 2 + 10},
		{"多站低频中高分", 2, 15, "admin", 6 + 30 + 30, 6 + 30 + 30},
		{"满口径封顶", 50, 99, "actuator", 100, 100},
		{"全新候选保底", 0, 0, "misc", 10, 10},
	}
	for _, tc := range cases {
		got := DictPathScore(tc.hits, tc.hostCount, tc.category)
		if got < tc.wantMin || got > tc.wantMax {
			t.Errorf("%s: DictPathScore(%d,%d,%s) = %d, want [%d,%d]",
				tc.name, tc.hits, tc.hostCount, tc.category, got, tc.wantMin, tc.wantMax)
		}
	}
	if DictPathScore(10, 20, "admin") != 100 {
		t.Errorf("满口径 admin 应封顶 100, got %d", DictPathScore(10, 20, "admin"))
	}
}

// 词表文件：纯路径一行一个（无注释行——spray 词表把 # 当路径）、去重、排序、
// 前导斜杠归一、末尾换行。
func TestBuildDictWordlistFile(t *testing.T) {
	cands := []*repo.DictPathCandidate{
		{Value: "/api/v1"},
		{Value: "admin"}, // 缺前导斜杠 → 归一
		{Value: "/api/v1"},
		{Value: "/actuator/env"},
		{Value: "/"},
		{Value: "   "},
	}
	got := buildDictWordlistFile(cands)
	want := "/actuator/env\n/admin\n/api/v1\n"
	if got != want {
		t.Errorf("buildDictWordlistFile = %q, want %q", got, want)
	}
	if strings.Contains(got, "#") {
		t.Errorf("词表不应包含注释行: %q", got)
	}
	if !strings.HasSuffix(got, "\n") {
		t.Errorf("词表应以换行结尾")
	}
}

// 子域标签语义分类：环境词 / 复合词段匹配 / misc 兜底。
func TestDictSubdomainCategory(t *testing.T) {
	cases := []struct {
		label string
		want  string
	}{{"dev", "env"}, {"staging", "env"}, {"pre-api", "env"}, // 复合词任一段命中，env 优先
		{"uat", "env"}, {"api", "api"}, {"api-gateway", "api"}, {"swagger", "api"},
		{"admin", "admin"}, {"sso-login", "admin"}, {"git", "ops"}, {"jenkins", "ops"},
		{"grafana", "ops"}, {"redis", "data"}, {"kafka", "data"}, {"app", "app"},
		{"h5", "app"}, {"shop", "misc"}, {"www", "misc"}, {"", "misc"}, {"a-b-c", "misc"},
	}
	for _, tc := range cases {
		if got := DictSubdomainCategory(tc.label); got != tc.want {
			t.Errorf("DictSubdomainCategory(%q) = %q, want %q", tc.label, got, tc.want)
		}
	}
}

// 子域置信度：独立根域数权重高于任务数；misc 权重兜底。
func TestDictSubdomainScore(t *testing.T) {
	single := DictSubdomainScore(3, 1, "misc")
	spread := DictSubdomainScore(3, 20, "misc")
	if spread <= single {
		t.Errorf("同任务数下，20 根域得分（%d）应高于 1 根域（%d）", spread, single)
	}
	envHigh := DictSubdomainScore(3, 5, "env")
	envMisc := DictSubdomainScore(3, 5, "misc")
	if envHigh <= envMisc {
		t.Errorf("同观测下，env 类得分（%d）应高于 misc（%d）", envHigh, envMisc)
	}
	if got := DictSubdomainScore(100, 100, "env"); got != 100 {
		t.Errorf("封顶应为 100，得到 %d", got)
	}
}

// 子域词表内容：纯标签一行一个、去重排序、非法标签丢弃（对比路径词表的前导 /）。
func TestBuildSubdomainWordlistFile(t *testing.T) {
	cands := []*repo.DictPathCandidate{
		{Value: "api"}, {Value: "API"}, // 大小写归一去重
		{Value: "dev-test"}, {Value: "  shop  "}, // 空白修剪
		{Value: ""}, {Value: "a_b"}, // 下划线非法（dictLabelRe 不收）
		{Value: "zz-last"},
	}
	content := buildSubdomainWordlistFile(cands)
	want := "api\ndev-test\nshop\nzz-last\n"
	if content != want {
		t.Errorf("词表内容不符：\n%q\nwant:\n%q", content, want)
	}
	if strings.Contains(content, "/") {
		t.Errorf("子域词表不应含路径分隔符: %q", content)
	}
}
