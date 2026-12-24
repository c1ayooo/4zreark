package kernel

// 模板仓 fingers/ 规则 → 本地 DSL 指纹的入库桥（4zrcin/cyber-harness 同源规则的
// 4zreark 落地）。4zrecon 的 finger.LoadDir 读 tree/fingers/<协议>/<分类>.yaml
// （regexps 格式，4zrcin 模板仓同一格式）；本文件把每条 finger.Rule 翻译成
// 4zreark 的表达式 DSL，并用 reconfp 自己的解析器逐条校验——非法规则跳过计数，
// 绝不带病入库。编排在 service（SyncTemplateFingers），这里只做格式转换。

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
		expr := strings.ReplaceAll(fingerRuleToDSL(fr), "\x00", "")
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

// fingerRuleToDSL 把一条 regexps 规则翻成 DSL。语义对齐 4zrecon finger 的匹配：
// 子句之间 OR（命中即停）；子句内字段 AND、同字段多个值 OR。字段映射对齐
// finger 包的 clauseText：header→header、body→body、regexp/version→banner
// （状态行/横幅）、vuln→body（漏洞标记）、favicon.md5→icon_md5、
// favicon.mmh3→icon_hash。正则形态的值用 ~=（捕获组即版本），纯字面量用 =。
// 返回空串表示没有任何可翻译内容。
func fingerRuleToDSL(fr *finger.Rule) string {
	if len(fr.Rules) == 0 {
		return ""
	}
	clauses := make([]string, 0, len(fr.Rules))
	for i := range fr.Rules {
		cl := &fr.Rules[i]
		if cl.Regexps == nil {
			continue
		}
		// 同一 DSL 字段可能来自多个 regexps 键（banner←regexp+version，
		// body←body+vuln），先归并再成组，保证「同字段 OR」语义不丢。
		values := map[string][]string{}
		var order []string
		collect := func(field string, vs []string) {
			var clean []string
			for _, v := range vs {
				if v = strings.TrimSpace(v); v != "" {
					clean = append(clean, v)
				}
			}
			if len(clean) == 0 {
				return
			}
			if _, ok := values[field]; !ok {
				order = append(order, field)
			}
			values[field] = append(values[field], clean...)
		}
		collect("header", cl.Regexps.Header)
		collect("body", cl.Regexps.Body)
		collect("body", cl.Regexps.Vuln)
		collect("banner", cl.Regexps.Regexp)
		collect("banner", cl.Regexps.Version)
		if fav := cl.Regexps.Favicon; fav != nil {
			collect("icon_md5", fav.MD5)
			collect("icon_hash", fav.MMH3)
		}

		conds := make([]string, 0, len(order))
		for _, field := range order {
			vs := values[field]
			ops := make([]string, 0, len(vs))
			for _, v := range vs {
				ops = append(ops, fingerFieldCond(field, v))
			}
			if len(ops) == 1 {
				conds = append(conds, ops[0])
				continue
			}
			conds = append(conds, "("+strings.Join(ops, "||")+")")
		}
		if len(conds) == 0 {
			continue
		}
		if len(conds) == 1 {
			clauses = append(clauses, conds[0])
			continue
		}
		clauses = append(clauses, "("+strings.Join(conds, "&&")+")")
	}
	if len(clauses) == 0 {
		return ""
	}
	return strings.Join(clauses, "||")
}

// fingerFieldCond 单值条件。含正则元字符的值视为正则（~=，首个捕获组即版本），
// 纯字面量走大小写不敏感包含（=）——与 4zrecon finger 的 hasRegexMeta 分流一致。
func fingerFieldCond(field, value string) string {
	if strings.ContainsAny(value, `\.^$*+?()[]{}|`) {
		return field + `~=` + dslLiteral(value)
	}
	return field + `=` + dslLiteral(value)
}

// dslLiteral 把任意值编码成 DSL 双引号字面量。tokenize 对字面量内的 `\X` 做
// 「反斜杠吃掉下一个字符」处理，所以原值里的 `\` 要翻倍、`"` 要转义，
// 其余字符（含单引号）原样保留。
func dslLiteral(value string) string {
	v := strings.ReplaceAll(value, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return `"` + v + `"`
}
