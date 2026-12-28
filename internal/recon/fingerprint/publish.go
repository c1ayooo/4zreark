package fingerprint

// DSL → regexps 翻译（指纹反哺发布用，2026-12-25）：把本库 fingerprint_rules
// 的 reconkit 表达式翻译成模板仓 fingers/ 的 regexps 子句，与内核 finger.RuleToDSL
// （regexps → DSL，4zrecon v0.2.0 起）互为镜像（字段映射按 match.go 的既定语义反向）。
//
// 语义对齐（4zrecon finger match.go）：rule 内 clause 之间 OR；clause 内字段
// 之间 AND；同字段多值 OR。因此 DSL 的 || 分裂成多个 clause，&& 合并进同一
// clause 的不同字段。
//
// 有意不翻的子句（返回错误，调用方按原因跳过该规则）：
//   - != 与 !（regexps 无否定形态，负向语义翻过去会静默变味）；
//   - >= / <=（status/port 数值比较，regexps 无数值语义）；
//   - regexps 不支持的字段（cookie/cert/content_type/path/banner/port/protocol/
//     body_hash 等——模板仓 fingers/ 只有 header/body/title/server/favicon）；
//   - 同一 clause 内同字段出现两次（fingers 同字段多值是 OR，翻过去会把
//     AND 静默放宽成 OR）。
//
// 操作符映射：=（包含）→ 值原样（regexps 值是正则，字面量即子串匹配）；
// ==（精确）→ ^\Qvalue\E$ 锚定（元字符转义）；~=（正则）→ 值原样。

import (
	"fmt"
	"regexp"
	"strings"
)

// FingersField 翻译产物的一个字段：regexps 字段名 + 值列表。
// Field 取模板仓侧的名字（favicon 走 Favicon 对象，其余是字符串列表键）。
type FingersField struct {
	Field  string // body / title / server / header / favicon-mmh3 / favicon-md5
	Values []string
}

// FingersClause 一个 clause：字段之间 AND。
type FingersClause struct {
	Fields []FingersField
}

// DSL 字段 → 模板仓 regexps 字段。icon_hash/icon_md5 是 fingerimport 正向
// 映射（favicon.mmh3/md5 → icon_*）的镜像；等值哈希匹配在 match.go 里对
// favicon 字段是全等语义，值原样放行。
var fingersFieldMap = map[string]string{
	"icon_hash": "favicon-mmh3",
	"icon_md5":  "favicon-md5",
	"body":      "body",
	"title":     "title",
	"server":    "server",
	"header":    "header",
}

var fingersMetaRe = regexp.MustCompile(`[\\\.\+\*\?\(\)\[\]\{\}\^\$\|]`)

func fingersExact(v string) string { return "^" + fingersMetaRe.ReplaceAllString(v, "\\$0") + "$" }

// ExpressionToFingersClauses 把解析后的 DSL 表达式翻译成 regexps 子句集合。
func ExpressionToFingersClauses(expr Expr) ([]FingersClause, error) {
	return fingersClauses(expr)
}

func fingersClauses(expr Expr) ([]FingersClause, error) {
	switch e := expr.(type) {
	case *OrExpr:
		left, err := fingersClauses(e.Left)
		if err != nil {
			return nil, err
		}
		right, err := fingersClauses(e.Right)
		if err != nil {
			return nil, err
		}
		return append(left, right...), nil
	case *AndExpr:
		// && 语义 = 同一 clause 内字段 AND：两侧各自收敛后合并字段。
		left, err := fingersClauses(e.Left)
		if err != nil {
			return nil, err
		}
		right, err := fingersClauses(e.Right)
		if err != nil {
			return nil, err
		}
		if len(left) != 1 || len(right) != 1 {
			// 两侧若本身是 || 展开的多 clause，(A||B) && C 会变成笛卡尔积——
			// 表达式里出现这种组合时直接拒绝，保持语义不静默走样。
			return nil, fmt.Errorf("括号下的 || 与 && 混用无法保语义翻译，请在模板仓手工拆分")
		}
		return mergeFingersClauses(left[0], right[0])
	case *NotExpr:
		return nil, fmt.Errorf("!（负向条件）无法翻译成 regexps")
	case *FieldCond:
		f, err := fingersField(e)
		if err != nil {
			return nil, err
		}
		return []FingersClause{{Fields: []FingersField{f}}}, nil
	default:
		return nil, fmt.Errorf("未知表达式节点，无法翻译")
	}
}

func fingersField(cond *FieldCond) (FingersField, error) {
	name, ok := fingersFieldMap[cond.Field]
	if !ok {
		return FingersField{}, fmt.Errorf("字段 %q 模板仓 regexps 不支持", cond.Field)
	}
	switch cond.Op {
	case "=", "~=":
		return FingersField{Field: name, Values: []string{cond.Value}}, nil
	case "==":
		return FingersField{Field: name, Values: []string{fingersExact(cond.Value)}}, nil
	default:
		return FingersField{}, fmt.Errorf("操作符 %q 无法翻译成 regexps", cond.Op)
	}
}

// mergeFingersClauses 把 && 两侧的字段合并进一个 clause。同字段两次出现时
// 拒绝：fingers 同字段多值是 OR，合并会把 AND 语义静默放宽。
func mergeFingersClauses(a, b FingersClause) ([]FingersClause, error) {
	seen := map[string]string{}
	fields := make([]FingersField, 0, len(a.Fields)+len(b.Fields))
	for _, f := range append(append([]FingersField{}, a.Fields...), b.Fields...) {
		if prev, ok := seen[f.Field]; ok && prev != strings.Join(f.Values, "\x00") {
			return nil, fmt.Errorf("同一子句里字段 %q 出现两次且值不同（fingers 同字段多值是 OR，无法保 AND 语义）", f.Field)
		}
		seen[f.Field] = strings.Join(f.Values, "\x00")
	}
	for _, f := range append(append([]FingersField{}, a.Fields...), b.Fields...) {
		if seen[f.Field] == "" {
			continue
		}
		fields = append(fields, FingersField{Field: f.Field, Values: strings.Split(seen[f.Field], "\x00")})
		delete(seen, f.Field)
	}
	return []FingersClause{{Fields: fields}}, nil
}
