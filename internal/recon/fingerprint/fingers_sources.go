package fingerprint

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// fingers 出厂快照的翻译适配器（翻译规则数据文件，不引运行时库）。
//
// 数据来自 c1ayooo/fingers 镜像 resources/fingers_http.json.gz——fingers 库
// 自维护的 HTTP 指纹（regexps/favicon/version），即 4zrcin/cyber-harness
// 同引擎同源的规则集。指纹规则源只有三类：模板仓（fingers-template）、
// 本出厂快照、种子/手工规则。
//
// fingers_http 上游语义对照（读 fingers 库实现确认）：
// rule 条目间 OR，条目内字段 AND，同字段多值 OR；
// favicon.mmh3 → icon_hash==、favicon.md5 → icon_md5==。

// fingersPinnedCommit 出厂快照钉在 c1ayooo/fingers 镜像的固定 commit
// （4zrcin/cyber-harness 同引擎同源，go.mod 同样 replace 到该镜像）。
// 快照随二进制发布，升级 = 换快照文件并同步更新此值。
const fingersPinnedCommit = "e870395e898422e43e271ec08f47ff2ccb4003ee"

// gunzipIfCompressed 适配 .json.gz 快照：内容是 gzip 就解压。
func gunzipIfCompressed(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("gzip 解压失败: %w", err)
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, 64<<20))
}

// quoteExprString DSL 字符串字面量转义（引号与反斜杠）。
func quoteExprString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// ---------------------------------------------------------------------------
// fingers_http（fingers 库自维护的 HTTP 指纹）
// ---------------------------------------------------------------------------

type fingersFavicon struct {
	MD5  []string `json:"md5"`
	MMH3 []string `json:"mmh3"`
}

type fingersHTTPRule struct {
	// Regexps 的值通常是 []string，但 favicon 键的值是对象——用 RawMessage 兼容
	Regexps map[string]json.RawMessage `json:"regexps"`
	Favicon *fingersFavicon            `json:"favicon"`
}

type fingersHTTPFingerprint struct {
	Name string            `json:"name"`
	Rule []fingersHTTPRule `json:"rule"`
}

// ParseFingersHTTP 翻译 fingers_http.json.gz。
// 条目间 OR；条目内字段 AND；同字段多值 OR。
func ParseFingersHTTP(data []byte) ([]Rule, WappalyzerImportStats, error) {
	raw, err := gunzipIfCompressed(data)
	if err != nil {
		return nil, WappalyzerImportStats{}, err
	}
	var parsed []fingersHTTPFingerprint
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, WappalyzerImportStats{}, fmt.Errorf("解析 fingers_http 指纹失败: %w", err)
	}
	stats := WappalyzerImportStats{}
	byName := map[string][]string{}
	for _, fp := range parsed {
		if fp.Name == "" || len(fp.Rule) == 0 {
			stats.Skipped++
			continue
		}
		for _, r := range fp.Rule {
			expr := fingersRuleExpr(r)
			if expr == "" {
				continue
			}
			byName[fp.Name] = append(byName[fp.Name], "("+expr+")")
		}
	}
	return buildRulesFromOrGroups(SourceFingers, byName, &stats), stats, nil
}

func fingersRuleExpr(r fingersHTTPRule) string {
	var andParts []string
	favicon := r.Favicon
	for _, field := range []string{"body", "header", "title"} {
		rawPats, ok := r.Regexps[field]
		if !ok {
			continue
		}
		var pats []string
		if err := json.Unmarshal(rawPats, &pats); err != nil || len(pats) == 0 {
			continue
		}
		ors := make([]string, 0, len(pats))
		for _, p := range pats {
			ors = append(ors, fmt.Sprintf("%s ~= %s", field, quoteExprString(p)))
		}
		andParts = append(andParts, "("+strings.Join(ors, " || ")+")")
	}
	// favicon 对象有时是 regexps 的一个键（上游数据两种形态都有）
	if rawFav, ok := r.Regexps["favicon"]; ok && favicon == nil {
		var fav fingersFavicon
		if err := json.Unmarshal(rawFav, &fav); err == nil {
			favicon = &fav
		}
	}
	if favicon != nil {
		if len(favicon.MMH3) > 0 {
			ors := make([]string, 0, len(favicon.MMH3))
			for _, h := range favicon.MMH3 {
				ors = append(ors, fmt.Sprintf("icon_hash == %s", quoteExprString(h)))
			}
			andParts = append(andParts, "("+strings.Join(ors, " || ")+")")
		}
		if len(favicon.MD5) > 0 {
			ors := make([]string, 0, len(favicon.MD5))
			for _, h := range favicon.MD5 {
				ors = append(ors, fmt.Sprintf("icon_md5 == %s", quoteExprString(h)))
			}
			andParts = append(andParts, "("+strings.Join(ors, " || ")+")")
		}
	}
	return strings.Join(andParts, " && ")
}

// buildRulesFromOrGroups 同名条目合并为 OR 表达式，并逐条做 DSL 校验。
func buildRulesFromOrGroups(source string, byName map[string][]string, stats *WappalyzerImportStats) []Rule {
	rules := make([]Rule, 0, len(byName))
	for name, groups := range byName {
		expr := strings.Join(groups, " || ")
		if _, err := ParseExpression(expr); err != nil {
			stats.Invalid++
			continue
		}
		rules = append(rules, Rule{
			Name:       name,
			Expression: expr,
			Enabled:    true,
			Source:     source,
		})
		stats.Imported++
	}
	return rules
}

// WappalyzerImportStats 一次翻译的统计（入库时随来源元数据落库）。
// 名称是沿用至今的导出标识符（改名会牵连调用方），现在服务的是
// fingers_http 出厂快照的翻译口径。
type WappalyzerImportStats struct {
	TechnologiesTotal   int      `json:"technologies_total"`
	TechnologiesSkipped int      `json:"technologies_skipped"`
	PatternsSkipped     int      `json:"patterns_skipped"`
	SkipSamples         []string `json:"skip_samples,omitempty"` // 前 5 条跳过原因（技术名+原因）

	// fingers 生态适配器使用的通用计数（同名合并后的口径）
	Imported int `json:"imported"`
	Skipped  int `json:"skipped"`
	Invalid  int `json:"invalid"`
}
