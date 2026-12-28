package kernel

// 模板仓 fingers/ 规则 → 本地 DSL 指纹的入库桥（4zrcin/cyber-harness 同源规则的
// 4zreark 落地）。4zrecon 的 finger.LoadDir 读 tree/fingers/<协议>/<分类>.yaml
// （regexps 格式，4zrcin 模板仓同一格式）；regexps → DSL 的翻译自 4zrecon
// v0.2.0 起由内核 finger.RuleToDSL 提供（自本文件同名函数下沉；正则/字面量的
// 分流改用 finger 包 matcher 同款 hasRegexMeta——含反斜杠的转义类值按正则处理，
// 与内核匹配语义一致），本文件只做 NUL 清洗与 reconfp 解析器逐条校验——非法
// 规则跳过计数，绝不带病入库。编排在 service（SyncTemplateFingers）。

import (
	"fmt"
	"strings"

	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
	"github.com/c1ayooo/4zrecon/finger"
)

// FingerRulesFromTree 读模板树 treeDir（source.Manager 的 tree/ 目录，其下应有
// fingers/ 子树），翻译并校验后返回可入库规则。skipped = 空规则、空表达式或
// 翻译后 DSL 校验不通过而被丢弃的条数。
func FingerRulesFromTree(treeDir string) (rules []reconfp.Rule, skipped int, err error) {
	set, lerr := finger.LoadDir(treeDir)
	if lerr != nil {
		return nil, 0, fmt.Errorf("读取模板树指纹失败: %w", lerr)
	}
	for _, fr := range set.Rules {
		// PG text 不能存 0x00：真实模板数据里出现过带 NUL 字节的规则
		//（mariadb），入库前剥掉，剥完为空则按无效规则跳过。
		name := strings.ReplaceAll(fr.Name, "\x00", "")
		if strings.TrimSpace(name) == "" {
			skipped++
			continue
		}
		expr := strings.ReplaceAll(finger.RuleToDSL(fr), "\x00", "")
		if expr == "" {
			skipped++
			continue
		}
		if _, perr := reconfp.ParseExpression(expr); perr != nil {
			skipped++
			continue
		}
		rules = append(rules, reconfp.Rule{
			Name:       name,
			Category:   fr.Category(),
			Expression: expr,
			Enabled:    true,
			Source:     reconfp.SourceTemplate,
		})
	}
	return rules, skipped, nil
}
