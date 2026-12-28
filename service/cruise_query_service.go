package service

import (
	"context"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/models"
)

// ListCruisesByProject 按资产组列巡航，供 MCP 巡航查询工具与后续按资产组筛选复用。
// 仓储没有 project 维度的列表查询（repo/cruise_repo.go 的 List 只按 workspace/search），
// 而巡航表量级小（一个资产组通常个位数），这里全量取回内存过滤，保证 total 与
// 翻页语义准确；将来若把过滤下沉到 repo，只改取数不改语义。
func (s *CruiseService) ListCruisesByProject(projectID int64, page, pageSize int, search string) ([]models.CruiseTask, int64, error) {
	store, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	all, err := store.ListAll(ctx)
	if err != nil {
		return nil, 0, err
	}

	kw := strings.ToLower(strings.TrimSpace(search))
	filtered := make([]*models.CruiseTask, 0, len(all))
	for _, c := range all {
		if c.ProjectID != projectID {
			continue
		}
		if kw != "" &&
			!strings.Contains(strings.ToLower(c.Name), kw) &&
			!strings.Contains(strings.ToLower(c.Description), kw) {
			continue
		}
		filtered = append(filtered, c)
	}

	total := int64(len(filtered))
	start := (page - 1) * pageSize
	if start < 0 || start > len(filtered) {
		start = 0
	}
	end := start + pageSize
	if end > len(filtered) {
		end = len(filtered)
	}
	out := make([]models.CruiseTask, 0, end-start)
	for _, c := range filtered[start:end] {
		out = append(out, *c)
	}
	return out, total, nil
}
