package service

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 企业测绘向导单测：只覆盖不依赖数据库的分支（参数校验、编码生成、类型解析）。
// 涉及建项目/种子/集团的编排走集成测试（test/，需要 ZRE_PG_PASSWORD）。

// TestWizardResolveTaskType 首扫类型解析：默认 collection、白名单放行、
// 漏洞类拒绝——漏洞模块默认关闭（AGENTS.md 硬规则 4）的向导侧闸门。
func TestWizardResolveTaskType(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want models.TaskType
		ok   bool
	}{
		{"空值回退 collection", "", models.TaskTypeCollection, true},
		{"空白字符同样回退", "  ", models.TaskTypeCollection, true},
		{"显式 collection", "collection", models.TaskTypeCollection, true},
		{"大小写归一", "SubDomain", models.TaskTypeSubdomain, true},
		{"前端历史值 service_detect", "service_detect", models.TaskTypeServiceDetect, true},
		{"漏洞扫描拒绝", "vuln_scan", "", false},
		{"full 拒绝（含漏洞模块）", "full", "", false},
		{"custom 拒绝（可拼出漏洞模块）", "custom", "", false},
		{"未知类型拒绝", "nuclear_strike", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := wizardResolveTaskType(tc.raw)
			if tc.ok {
				if err != nil {
					t.Fatalf("期望放行，得到错误: %v", err)
				}
				if got != tc.want {
					t.Fatalf("期望 %s，得到 %s", tc.want, got)
				}
				return
			}
			if !errors.Is(err, ErrWizardInput) {
				t.Fatalf("期望 ErrWizardInput，得到: %v", err)
			}
			if !strings.Contains(err.Error(), tc.raw) {
				t.Fatalf("错误信息应回显原始输入 %q，得到: %v", tc.raw, err)
			}
		})
	}
}

// TestCreateGroupFromCandidatesValidation 参数校验先于一切数据库访问：
// repo 未初始化（单测环境）时非法入参必须返回 ErrWizardInput 而不是「数据层未初始化」。
func TestCreateGroupFromCandidatesValidation(t *testing.T) {
	if repo.Default() != nil {
		t.Skip("repo 已初始化（集成环境），跳过纯校验用例")
	}
	svc := NewEnterpriseService()
	cases := []struct {
		name string
		in   EnterpriseWizardInput
	}{
		{"名称为空", EnterpriseWizardInput{Name: "  ", CandidateIDs: []int64{1}}},
		{"名称超长", EnterpriseWizardInput{Name: strings.Repeat("长", 121), CandidateIDs: []int64{1}}},
		{"候选清单为空", EnterpriseWizardInput{Name: "ok"}},
		{"候选超上限", EnterpriseWizardInput{Name: "ok", CandidateIDs: make([]int64, wizardCandidateLimit+1)}},
		{"首扫类型不在白名单", EnterpriseWizardInput{
			Name: "ok", CandidateIDs: []int64{1},
			FirstScan: &EnterpriseWizardFirstScan{Enabled: true, TaskType: "vuln_scan"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.CreateGroupFromCandidates(t.Context(), tc.in, "tester", "127.0.0.1")
			if !errors.Is(err, ErrWizardInput) {
				t.Fatalf("期望 ErrWizardInput，得到: %v", err)
			}
		})
	}
}

// TestWizardProjectCode 生成的项目编码必须能通过 CreateProject 的编码校验：
// ^[A-Za-z0-9_-]{1,64}$，且同名称两次生成不撞码（随机后缀）。
func TestWizardProjectCode(t *testing.T) {
	pattern := regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	for _, name := range []string{
		"小米集团",                    // 纯中文 → wiz 前缀
		"Acme Corp Holdings 2024", // ASCII → 清洗成可读前缀
		strings.Repeat("x", 100),  // 超长截断
		"---",                     // 清洗后为空 → wiz 前缀
	} {
		code := wizardProjectCode(name)
		if !pattern.MatchString(code) {
			t.Fatalf("编码 %q（名称 %q）不满足资产组编码规则", code, name)
		}
	}
	if code := wizardProjectCode("Acme Corp"); !strings.HasPrefix(code, "acme-corp-") {
		t.Fatalf("ASCII 名称应清洗成可读前缀，得到 %q", code)
	}
	if wizardProjectCode("小米") == wizardProjectCode("小米") {
		t.Fatalf("两次生成不应得到相同编码（随机后缀失效）")
	}
}
