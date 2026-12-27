package githubleak

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// status.go — 命中处置状态机（研判工作台）。
//
// 四态沿用库内既有词汇（store.go 建表 CHECK 与 ValidStatus，勿改字面量）：
//
//	new            待研判（工作台语境的 pending）
//	triaged        已确认（confirmed：真实泄露，进入处置/轮换流程）
//	false_positive 误报（标记后自动建指纹前缀静默，处置完结可被保留期清理）
//	resolved       已处置（含忽略办结；处置完结可被保留期清理）
//
// 合法流转（唯一事实源 statusTransitions）：
//
//	new            → triaged | false_positive | resolved   研判落判
//	triaged        → false_positive | resolved | new       纠错 / 办结 / 回退重判
//	false_positive → new                                   回退重判（终态不可直接改判他态）
//	resolved       → new                                   回退重判（终态不可直接改判他态）
//
// 终态守卫（防迟到覆盖）：Store.UpdateFindingStatus 用
// `WHERE status = ANY(该目标状态的合法来源集合)` 条件更新实现 CAS——迟到/并发
// 的写请求在库内状态漂移后必然不命中（返回 ErrStatusConflict），需要改判终态
// 必须显式先回退 new。false_positive/resolved 同时是保留期清理（PurgeExpired）
// 的对象，被静默覆盖会导致清理口径与人工判断脱节。

// ErrStatusConflict 状态已被并发/迟到的处置更新改变（CAS 不命中）。
// 处理器层映射为 HTTP 409，提示刷新后重试。
var ErrStatusConflict = errors.New("github leak finding status changed concurrently")

// statusTransitions 目标状态 → 允许的来源状态集合（即 SQL 条件更新的白名单）。
var statusTransitions = map[string][]string{
	StatusNew:           {StatusTriaged, StatusFalsePositive, StatusResolved},
	StatusTriaged:       {StatusNew},
	StatusFalsePositive: {StatusNew, StatusTriaged},
	StatusResolved:      {StatusNew, StatusTriaged},
}

// TransitionFromStates 返回变更为 to 状态时库内允许的当前状态集合。
func TransitionFromStates(to string) []string {
	return statusTransitions[to]
}

// CanTransition 判断 from → to 是否为合法流转。
func CanTransition(from, to string) bool {
	for _, allowed := range statusTransitions[to] {
		if allowed == from {
			return true
		}
	}
	return false
}

// StatusLabel 状态的界面中文文案。
func StatusLabel(status string) string {
	switch status {
	case StatusNew:
		return "待研判"
	case StatusTriaged:
		return "已确认"
	case StatusFalsePositive:
		return "误报"
	case StatusResolved:
		return "已处置"
	}
	return status
}

// ValidateStatusTransition 校验流转合法性；非法流转返回可直接展示的中文错误。
func ValidateStatusTransition(from, to string) error {
	from, to = strings.ToLower(strings.TrimSpace(from)), strings.ToLower(strings.TrimSpace(to))
	if !ValidStatus(from) {
		return fmt.Errorf("命中当前状态「%s」不在状态机内，无法处置", from)
	}
	if !ValidStatus(to) {
		return fmt.Errorf("未知的目标状态「%s」（可选：new/triaged/false_positive/resolved）", to)
	}
	if from == to {
		return fmt.Errorf("状态未变化（当前已是「%s」）", StatusLabel(from))
	}
	if !CanTransition(from, to) {
		return fmt.Errorf("不允许从「%s」直接改为「%s」：请先回退为「待研判」再改判",
			StatusLabel(from), StatusLabel(to))
	}
	return nil
}

// maxStatusChangedBy / maxStatusReason 处置审计字段上限（轻量列方案：不加事件表）。
const (
	maxStatusChangedBy = 100
	maxStatusReason    = 500
)

// sanitizeStatusMeta 审计字段清洗：去控制字符、去首尾空白、按 rune 边界截断。
// changed_by 来自会话用户名、reason 来自人工输入，都不该携带控制字符进库。
func sanitizeStatusMeta(value string, limit int) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	value = strings.TrimSpace(value)
	if len(value) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(value[cut]) {
			cut--
		}
		value = value[:cut]
	}
	return value
}
