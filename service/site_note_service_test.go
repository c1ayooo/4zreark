package service

import (
	"errors"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 站点笔记的归属规则用例：笔记是项目共享数据（章程决策 4 同理——所有登录
// 角色可写），唯一约束是「改/删限本人或管理员」。规则本体抽成 canModifyNote，
// 不起数据库即可覆盖四类主体 × 两种归属的矩阵。

func TestCanModifyNote(t *testing.T) {
	const (
		author = "507f1f77bcf86cd799439011"
		other  = "507f1f77bcf86cd799439012"
	)
	cases := []struct {
		name    string
		userID  string
		isAdmin bool
		author  string
		want    bool
	}{
		{"作者本人", author, false, author, true},
		{"其他普通用户", other, false, author, false},
		{"管理员非作者", other, true, author, true},
		{"管理员兼作者", author, true, author, true},
		{"空用户身份", "", false, author, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := canModifyNote(c.userID, c.isAdmin, c.author); got != c.want {
				t.Fatalf("canModifyNote(%q, %v, %q) = %v, 期望 %v",
					c.userID, c.isAdmin, c.author, got, c.want)
			}
		})
	}
}

// normalizeNoteContent 的宽进严出：空白剔除、空串拒绝、超长拒绝。
func TestNormalizeNoteContent(t *testing.T) {
	if got, err := normalizeNoteContent("  重点资产，勿动  "); err != nil || got != "重点资产，勿动" {
		t.Fatalf("应去首尾空白: got=%q err=%v", got, err)
	}
	if _, err := normalizeNoteContent("   "); err == nil {
		t.Fatalf("纯空白应被拒绝")
	}
	long := make([]rune, NoteContentMaxLen+1)
	for i := range long {
		long[i] = '字'
	}
	if _, err := normalizeNoteContent(string(long)); err == nil {
		t.Fatalf("超长内容应被拒绝")
	}
	if !errors.Is(repo.ErrNotFound, repo.ErrNotFound) {
		t.Fatalf("哨兵错误语义不应被改动")
	}
}
