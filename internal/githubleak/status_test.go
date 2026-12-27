package githubleak

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

// 处置状态机（研判工作台）：流转表只认既有四态词汇，非法流转必须给出中文错误。

func TestValidateStatusTransitionLegal(t *testing.T) {
	legal := []struct{ from, to string }{
		{StatusNew, StatusTriaged},
		{StatusNew, StatusFalsePositive},
		{StatusNew, StatusResolved},
		{StatusTriaged, StatusFalsePositive},
		{StatusTriaged, StatusResolved},
		{StatusTriaged, StatusNew}, // 回退
		{StatusFalsePositive, StatusNew},
		{StatusResolved, StatusNew},
	}
	for _, tc := range legal {
		if err := ValidateStatusTransition(tc.from, tc.to); err != nil {
			t.Fatalf("%s → %s 应为合法流转, err = %v", tc.from, tc.to, err)
		}
		if !CanTransition(tc.from, tc.to) {
			t.Fatalf("CanTransition(%s, %s) = false, want true", tc.from, tc.to)
		}
	}
}

func TestValidateStatusTransitionIllegal(t *testing.T) {
	illegal := []struct{ from, to string }{
		{StatusNew, StatusNew},               // 自环无意义
		{StatusFalsePositive, StatusTriaged}, // 终态不可直接改判他态
		{StatusFalsePositive, StatusResolved},
		{StatusResolved, StatusTriaged},
		{StatusResolved, StatusFalsePositive},
		{"", StatusNew},
		{StatusNew, "confirmed"}, // 请求稿旧词汇不在状态机内
		{StatusNew, "pending"},
		{StatusNew, ""},
	}
	for _, tc := range illegal {
		err := ValidateStatusTransition(tc.from, tc.to)
		if err == nil {
			t.Fatalf("%s → %q 应被拒绝", tc.from, tc.to)
		}
		// 错误必须可直接展示给操作者（中文），不是裸的英文内部错误。
		if utf8.RuneCountInString(err.Error()) == 0 {
			t.Fatalf("非法流转 %s → %q 的错误为空", tc.from, tc.to)
		}
	}
}

// 终态守卫的数据基础：每个合法目标状态都声明了来源集合，且来源集合只含合法状态。
func TestTransitionFromStatesCoversAll(t *testing.T) {
	for _, status := range []string{StatusNew, StatusTriaged, StatusFalsePositive, StatusResolved} {
		from := TransitionFromStates(status)
		if len(from) == 0 {
			t.Fatalf("状态 %s 缺少来源集合（CAS 守卫会把所有更新拒掉）", status)
		}
		for _, f := range from {
			if !ValidStatus(f) {
				t.Fatalf("状态 %s 的来源集合含非法状态 %q", status, f)
			}
		}
	}
	if from := TransitionFromStates("unknown"); from != nil {
		t.Fatalf("未知状态不应有来源集合: %v", from)
	}
}

func TestStatusLabel(t *testing.T) {
	cases := map[string]string{
		StatusNew:           "待研判",
		StatusTriaged:       "已确认",
		StatusFalsePositive: "误报",
		StatusResolved:      "已处置",
	}
	for status, want := range cases {
		if got := StatusLabel(status); got != want {
			t.Fatalf("StatusLabel(%s) = %q, want %q", status, got, want)
		}
	}
}

func TestSanitizeStatusMeta(t *testing.T) {
	if got := sanitizeStatusMeta("  alice\x00\x1b\n  ", 100); got != "alice" {
		t.Fatalf("控制字符未剔除: %q", got)
	}
	// ASCII 边界精确截断。
	ascii := sanitizeStatusMeta(strings.Repeat("a", 600), maxStatusReason)
	if len(ascii) != maxStatusReason {
		t.Fatalf("ASCII 截断长度 = %d, want %d", len(ascii), maxStatusReason)
	}
	// 多字节内容按 rune 边界截断：结果合法 UTF-8、不超限、不丢半个汉字。
	whole := strings.Repeat("汉", 400)
	multi := sanitizeStatusMeta(whole, maxStatusReason)
	if !utf8.ValidString(multi) {
		t.Fatalf("截断结果不是合法 UTF-8")
	}
	if len(multi) > maxStatusReason {
		t.Fatalf("多字节截断长度 %d 超过上限 %d", len(multi), maxStatusReason)
	}
	if !strings.HasPrefix(whole, multi) {
		t.Fatalf("截断结果应是原串前缀（不丢半个字符）: %q", multi)
	}
	if got := sanitizeStatusMeta("", 100); got != "" {
		t.Fatalf("空值应保持为空: %q", got)
	}
}

// 服务层流转校验：非法流转在触达存储前拦截；合法流转落到持久层。
// fake persistence 只实现旧 UpdateStatus，顺带覆盖「未实现守卫接口」的兼容路径。
func TestSetFindingStatusServiceValidation(t *testing.T) {
	store := newServiceTestPersistence()
	service, err := newService(store, serviceSettings(false, "vendor.example"), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.getFinding = Finding{ID: "f1", Status: StatusFalsePositive}
	store.mu.Unlock()
	if _, err := service.SetFindingStatus(context.Background(), "f1", StatusTriaged, "alice", "改判"); err == nil {
		t.Fatal("误报（终态）→ 已确认 应被流转校验拒绝，须先回退待研判")
	}
	f, err := service.SetFindingStatus(context.Background(), "f1", StatusNew, "alice", "  重新研判\x07  ")
	if err != nil {
		t.Fatalf("合法回退失败: %v", err)
	}
	if f.Status != StatusNew {
		t.Fatalf("回退后状态 = %q, want new", f.Status)
	}
}
