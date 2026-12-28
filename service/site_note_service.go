package service

// 站点笔记：站点详情页的协作者笔记。项目共享数据——所有登录角色可读可写，
// 不做用户隔离（区别于关注清单/订阅规则那类个人数据，章程 §2.7 的按用户
// 隔离不适用于这里）；只有「改自己的、删自己的」这一条归属约束，管理员豁免。
// 作者落 user_id + 用户名快照（author_name），改名后历史署名不变。

import (
	"context"
	"errors"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// NoteContentMaxLen 单条笔记长度上限。协作备注不是文档，超长请走报告导出。
const NoteContentMaxLen = 2000

// ErrNoteForbidden 非本人且非管理员时改/删笔记的错误（handler 映射 403）。
var ErrNoteForbidden = errors.New("只能修改或删除自己发表的笔记")

// canModifyNote 改/删笔记的归属判定：本人或管理员。抽成纯函数是为了
// 不起数据库就能测这条规则（service 方法本体要查仓储拿作者归属）。
func canModifyNote(userID string, isAdmin bool, authorID string) bool {
	if isAdmin {
		return true
	}
	return userID != "" && userID == authorID
}

// SiteNoteService 站点笔记业务编排。
type SiteNoteService struct{}

func NewSiteNoteService() *SiteNoteService { return &SiteNoteService{} }

func (s *SiteNoteService) repo() (repo.SiteNoteRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.SiteNotes(), nil
}

// normalizeNoteContent 清洗笔记内容：去首尾空白、拒绝空串与超长。
func normalizeNoteContent(content string) (string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return "", errors.New("笔记内容不能为空")
	}
	if len([]rune(content)) > NoteContentMaxLen {
		return "", errors.New("笔记内容过长（上限 2000 字）")
	}
	return content, nil
}

// ListNotes 站点笔记列表（全部登录角色可读）。
func (s *SiteNoteService) ListNotes(ctx context.Context, siteID int64) ([]*repo.SiteNote, int64, error) {
	r, err := s.repo()
	if err != nil {
		return nil, 0, err
	}
	return r.ListBySite(ctx, siteID)
}

// CreateNote 新增笔记。作者由处理器从登录态传入（userID + username）。
// 站点不存在透传 repo.ErrNotFound（handler 映射 404）。
func (s *SiteNoteService) CreateNote(ctx context.Context, siteID int64, userID, authorName, content string) (*repo.SiteNote, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	content, err = normalizeNoteContent(content)
	if err != nil {
		return nil, err
	}
	return r.Create(ctx, siteID, userID, authorName, content)
}

// UpdateNote 改笔记：本人或管理员。不存在透传 repo.ErrNotFound。
func (s *SiteNoteService) UpdateNote(ctx context.Context, noteID int64, userID string, isAdmin bool, content string) (*repo.SiteNote, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	content, err = normalizeNoteContent(content)
	if err != nil {
		return nil, err
	}
	note, err := r.GetByID(ctx, noteID)
	if err != nil {
		return nil, err
	}
	if !canModifyNote(userID, isAdmin, note.UserID) {
		return nil, ErrNoteForbidden
	}
	return r.Update(ctx, noteID, content)
}

// DeleteNote 删笔记：本人或管理员。不存在透传 repo.ErrNotFound。
func (s *SiteNoteService) DeleteNote(ctx context.Context, noteID int64, userID string, isAdmin bool) error {
	r, err := s.repo()
	if err != nil {
		return err
	}
	note, err := r.GetByID(ctx, noteID)
	if err != nil {
		return err
	}
	if !canModifyNote(userID, isAdmin, note.UserID) {
		return ErrNoteForbidden
	}
	return r.Delete(ctx, noteID)
}
