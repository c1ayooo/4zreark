package kernel

// fingerimport_test.go：regexps → DSL 转换的离线单测（fixture 树，不连库、
// 不碰网络）。覆盖：字面量 =、正则 ~、同字段 OR、跨字段 AND、多子句 OR、
// favicon 映射、version 捕获组保留、非法/空规则跳过计数。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
)

const fingerFixtureYAML = `- name: acme-cms
  rule:
    - regexps:
        header: ["acme-server"]
        body: ["powered by acme", "acme\\.js"]
    - regexps:
        favicon:
          md5: ["0123456789abcdef0123456789abcdef"]
- name: ver-probe
  rule:
    - regexps:
        version: ["Server: acme/([0-9.]+)"]
- name: bad-rule
  rule:
    - regexps:
        body: ["unbalanced(?:"]
- name: empty-rule
  rule:
    - regexps:
        body: [""]
`

func writeFingerFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "fingers", "http")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cms.yaml"), []byte(fingerFixtureYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestFingerRulesFromTree(t *testing.T) {
	root := writeFingerFixture(t)
	rules, skipped, err := FingerRulesFromTree(root)
	if err != nil {
		t.Fatalf("转换失败: %v", err)
	}
	if skipped != 2 {
		t.Fatalf("非法与空规则应各跳过 1 条，实际 skipped=%d", skipped)
	}
	if len(rules) != 2 {
		t.Fatalf("应翻译出 2 条规则，实际 %d: %+v", len(rules), rules)
	}

	byName := map[string]reconfp.Rule{}
	for _, r := range rules {
		byName[r.Name] = r
		if r.Source != reconfp.SourceTemplate {
			t.Fatalf("来源应为 %s: %+v", reconfp.SourceTemplate, r)
		}
		if !strings.Contains(r.Category, "http/") {
			t.Fatalf("分类应带协议前缀: %+v", r)
		}
		// 翻译器内部已用本包解析器校验；这里再防回归。
		if _, err := reconfp.ParseExpression(r.Expression); err != nil {
			t.Fatalf("表达式应可通过解析器: %q: %v", r.Expression, err)
		}
	}

	acme := byName["acme-cms"]
	if acme.Name == "" {
		t.Fatal("缺 acme-cms")
	}
	// 字面量走 =；带正则元字符的走 ~= 且反斜杠在字面量内翻倍；
	// 同字段（body 两个值）OR；跨字段（header/body）AND；两个子句 OR。
	if !strings.Contains(acme.Expression, `header="acme-server"`) {
		t.Fatalf("header 字面量条件缺失: %q", acme.Expression)
	}
	if !strings.Contains(acme.Expression, `body="powered by acme"`) {
		t.Fatalf("body 字面量条件缺失: %q", acme.Expression)
	}
	if !strings.Contains(acme.Expression, `body~="acme\\.js"`) {
		t.Fatalf("正则条件缺失（字面量内反斜杠应翻倍）: %q", acme.Expression)
	}
	if !strings.Contains(acme.Expression, `icon_md5="0123456789abcdef0123456789abcdef"`) {
		t.Fatalf("favicon md5 映射缺失: %q", acme.Expression)
	}
	if strings.Count(acme.Expression, "||") < 2 || !strings.Contains(acme.Expression, "&&") {
		t.Fatalf("OR/AND 结构不符: %q", acme.Expression)
	}

	ver := byName["ver-probe"]
	if !strings.Contains(ver.Expression, `banner~="Server: acme/([0-9.]+)"`) {
		t.Fatalf("version 捕获组应保留为 banner 正则: %q", ver.Expression)
	}
}
