package webscan

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

// 敏感信息命中的原文快照与上下文限制。
//
// 命中原文（Matches）与上下文片段都是敏感数据，只允许随敏感结果写入
// scan_results.data 的受限字段，并经治理权限（governance:read）接口回查；
// 不写日志、不进导出包。响应体原文快照上限 256KB：既足够人工复核常见页面，
// 又避免把大文件/流式响应无上限落盘。
const (
	// SensitiveBodyStoreLimit 是随敏感结果保存的响应体原文上限（字节）。
	SensitiveBodyStoreLimit = 256 * 1024
	// SensitiveContextRadius 是命中上下文片段在命中词两侧各取的字节数。
	SensitiveContextRadius = 160
	// SensitiveContextMaxBytes 是单个上下文片段压缩空白后的最大字节数。
	SensitiveContextMaxBytes = 480
)

// DynamicSensitivePattern 是运营台下发的敏感规则（scanner 包不依赖 service/repo，
// 由 service 层从数据库读取后转换成本类型传入）。
type DynamicSensitivePattern struct {
	Name     string
	Pattern  string
	Type     string
	Severity string
}

// 动态敏感规则集：由运营台（sensitive_rules 表）维护，进程内线程安全替换。
// 语义：
//   - 未加载（dynamicLoaded=false）：沿用既有 getSensitivePatterns()（配置/内置+HaE）。
//   - 已加载且非空：完全以动态规则为准（停用某条规则即刻不再命中）。
//   - 已加载且为空（启用规则为 0 但运营台有规则）：清空规则集，不做敏感匹配
//     （仅保留 Server / X-Powered-By 等信息类 finding），停用全部规则即停止扫描。
var (
	dynamicSensitiveMu      sync.RWMutex
	dynamicSensitiveLoaded  bool
	dynamicSensitivePattern map[string]*SensitivePattern
)

// SetDynamicSensitivePatterns 编译并整体替换动态敏感规则集，返回生效规则数。
// 任意一条规则名称为空或正则无法编译时整体失败，原有规则集保持不变。
// 传入空切片（非 nil）表示安装空规则集（全部规则被停用）。
func SetDynamicSensitivePatterns(patterns []DynamicSensitivePattern) (int, error) {
	if patterns == nil {
		return 0, fmt.Errorf("敏感规则列表不能为 nil")
	}
	compiled := make(map[string]*SensitivePattern, len(patterns))
	for _, p := range patterns {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return 0, fmt.Errorf("敏感规则名称不能为空")
		}
		if _, dup := compiled[name]; dup {
			return 0, fmt.Errorf("敏感规则名称重复: %s", name)
		}
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return 0, fmt.Errorf("敏感规则 %s 正则编译失败: %w", name, err)
		}
		typ := strings.TrimSpace(p.Type)
		if typ == "" {
			typ = "sensitive"
		}
		sev := strings.TrimSpace(p.Severity)
		if sev == "" {
			sev = "medium"
		}
		compiled[name] = &SensitivePattern{
			Name:     name,
			Pattern:  p.Pattern,
			Type:     typ,
			Severity: sev,
			Regex:    re,
		}
	}
	dynamicSensitiveMu.Lock()
	dynamicSensitivePattern = compiled
	dynamicSensitiveLoaded = true
	dynamicSensitiveMu.Unlock()
	return len(compiled), nil
}

// ClearDynamicSensitivePatterns 移除动态规则集，回退到内置/配置规则。
// 用于规则表为空（例如被清空）时恢复出厂检测能力。
func ClearDynamicSensitivePatterns() {
	dynamicSensitiveMu.Lock()
	dynamicSensitivePattern = nil
	dynamicSensitiveLoaded = false
	dynamicSensitiveMu.Unlock()
}

// ActiveSensitivePatternCount 返回当前生效的敏感规则数量（含回退到内置时）。
func ActiveSensitivePatternCount() int {
	return len(activeSensitivePatterns())
}

// activeSensitivePatterns 返回当前扫描应使用的规则集副本。
func activeSensitivePatterns() map[string]*SensitivePattern {
	dynamicSensitiveMu.RLock()
	if dynamicSensitiveLoaded {
		out := make(map[string]*SensitivePattern, len(dynamicSensitivePattern))
		for k, v := range dynamicSensitivePattern {
			out[k] = v
		}
		dynamicSensitiveMu.RUnlock()
		return out
	}
	dynamicSensitiveMu.RUnlock()
	base := getSensitivePatterns()
	out := make(map[string]*SensitivePattern, len(base))
	for k, v := range base {
		out[k] = v
	}
	return out
}

// sensitiveBodyExcerpt 生成受限的响应体原文快照：先截断到 SensitiveBodyStoreLimit，
// 再把非法 UTF-8 替换为 '?' 并再次截断，保证结果始终是合法 UTF-8 且不超过上限。
func sensitiveBodyExcerpt(body string) (excerpt string, truncated bool) {
	truncated = len(body) > SensitiveBodyStoreLimit
	excerpt = truncateSensitiveUTF8(body, SensitiveBodyStoreLimit)
	excerpt = truncateSensitiveUTF8(strings.ToValidUTF8(excerpt, "?"), SensitiveBodyStoreLimit)
	return excerpt, truncated
}

// sensitiveContextSnippet 返回命中位置 [start,end) 两侧各 SensitiveContextRadius
// 字节的上下文片段：对齐 UTF-8 字符边界、压缩连续空白（含换行）、限长。
func sensitiveContextSnippet(body string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if start > len(body) {
		start = len(body)
	}
	if end < start {
		end = start
	}
	if end > len(body) {
		end = len(body)
	}
	from := start - SensitiveContextRadius
	if from < 0 {
		from = 0
	}
	to := end + SensitiveContextRadius
	if to > len(body) {
		to = len(body)
	}
	// 对齐 UTF-8 字符边界：from 向后，to 向前（保证不切断多字节字符）。
	for from < len(body) && !utf8.RuneStart(body[from]) {
		from++
	}
	for to > from && to < len(body) && !utf8.RuneStart(body[to]) {
		to--
	}
	if from >= to {
		return ""
	}
	snippet := strings.Join(strings.Fields(body[from:to]), " ")
	return truncateSensitiveUTF8(snippet, SensitiveContextMaxBytes)
}

// truncateSensitiveUTF8 把字符串截断到不超过 maxBytes 字节，且不切断多字节字符。
func truncateSensitiveUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
