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
