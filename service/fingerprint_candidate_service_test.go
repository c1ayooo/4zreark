package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 候选分析的纯函数单测：字面量排除集合与名称建议。
// 聚类/入库路径需要数据库，集成验证走浏览器验收与 apply_all 幂等重放。

func TestExtractIconRuleLiterals(t *testing.T) {
	exprs := []string{
		`icon_hash=="1234567890"`,                      // 模板仓翻译形态（==）
		`icon_md5="abc" && body="word"`,                // 手工形态（=）+ 干扰子句
		`header="server"="nginx" || iconhash == "777"`, // 无下划线别名 + 空格
		`body~="favicon.ico"`,                          // 非 icon 字段，不收
		`title="Icon"`,                                 // 值里出现 icon 字样，不算
		``,                                             // 空表达式
	}
	got := extractIconRuleLiterals(exprs)
	want := map[string]bool{"1234567890": true, "abc": true, "777": true}
	for k := range want {
		if !got[k] {
			t.Fatalf("字面量 %q 未被提取：got %v", k, got)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("提取集合不准：want %v，got %v", want, got)
	}
}

func TestExtractIconRuleLiteralsNotConfusedByTilde(t *testing.T) {
	// ~= 是正则操作符，图标哈希不会用正则写；不能被当成等值字面量收进来。
	got := extractIconRuleLiterals([]string{`icon_hash~="12.*3"`})
	if len(got) != 0 {
		t.Fatalf("~= 不应提取字面量：got %v", got)
	}
}

func TestSuggestCandidateName(t *testing.T) {
	cases := []struct {
		name    string
		samples []repo.FpCandidateSite
		want    string
	}{
		{
			name: "取最长的可用标题",
			samples: []repo.FpCandidateSite{
				{ID: 1, Host: "a.example.com", Title: "禅"},
				{ID: 2, Host: "b.example.com", Title: "禅道项目管理系统"},
			},
			want: "禅道项目管理系统",
		},
		{
			name:    "标题等于 host 主体时不用（域名回显不是产品名）",
			samples: []repo.FpCandidateSite{{ID: 1, Host: "gitlab.corp.cn", Title: "GitLab"}},
			want:    "",
		},
		{
			name:    "host 本身的标题丢弃",
			samples: []repo.FpCandidateSite{{ID: 1, Host: "gitlab.corp.cn", Title: "gitlab"}},
			want:    "",
		},
		{
			name:    "带 scheme 的标题丢弃",
			samples: []repo.FpCandidateSite{{ID: 1, Host: "a.com", Title: "https://a.com 登录"}},
			want:    "",
		},
		{
			name:    "纯标点丢弃",
			samples: []repo.FpCandidateSite{{ID: 1, Host: "a.com", Title: "—— ——"}},
			want:    "",
		},
		{
			name:    "空样例给空名",
			samples: []repo.FpCandidateSite{},
			want:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := suggestCandidateName(tc.samples); got != tc.want {
				t.Fatalf("want %q，got %q", tc.want, got)
			}
		})
	}
}

func TestSuggestCandidateNameTruncatesLongTitles(t *testing.T) {
	long := ""
	for i := 0; i < 30; i++ {
		long += "测试字"
	}
	got := suggestCandidateName([]repo.FpCandidateSite{{ID: 1, Host: "a.com", Title: long}})
	if n := len([]rune(got)); n > 40 {
		t.Fatalf("超长标题未截断：len=%d", n)
	}
}
