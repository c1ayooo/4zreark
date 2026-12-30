package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// 增量审计的 carried_over 继承（契约 sentinel-audit §6）：
//
//	上一 completed 会话中，与本次变更面（base..sha 的 git diff --name-only）
//	不相交、且其 (language, category) 不在本次计划单元里的 completed 链路，
//	整行继承到当前会话（verdict/确认结论原样带上，不重跑）。
//	出现在新计划里的单元会完整重审，不做双重记录；与变更面相交的链路不继承
//	（宁可重审，不可拿旧结论盖住受影响代码）。

// carryOverChains 执行继承，返回继承的链路数。
func (s *SentinelAuditService) carryOverChains(ctx context.Context, sess *repo.AuditSession, units []*repo.AuditUnit) (int, error) {
	prev, err := s.store.GetPreviousCompletedAuditSession(ctx, sess.RepoID, sess.ID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return 0, nil // 没有可继承的历史会话，全量跑
		}
		return 0, err
	}
	changed, err := s.source.ChangedFiles(ctx, sess.RepoID, sess.BaseSHA, sess.SHA, 500)
	if err != nil {
		return 0, err
	}
	changedSet := make(map[string]bool, len(changed))
	for _, p := range changed {
		changedSet[strings.TrimSpace(p)] = true
	}

	planSet := make(map[string]bool, len(units))
	for _, u := range units {
		planSet[auditUnitKey(u.Language, u.Category)] = true
	}

	// 上一会话的单元表：链路 → (language, category)。会话单元数受
	// auditMaxPlanUnits 约束，一页足够。
	prevUnits, _, err := s.store.ListAuditUnits(ctx, prev.ID, 1, 200)
	if err != nil {
		return 0, err
	}
	unitByID := make(map[int64]*repo.AuditUnit, len(prevUnits))
	for _, u := range prevUnits {
		unitByID[u.ID] = u
	}

	prevChains, err := s.store.ListCompletedChains(ctx, prev.ID)
	if err != nil {
		return 0, err
	}

	carried := 0
	carriedUnits := map[string]*repo.AuditUnit{}
	for _, ch := range prevChains {
		u := unitByID[ch.UnitID]
		if u == nil {
			continue
		}
		affected, err := auditChainTouchesChangedFiles(ch, changedSet)
		if err != nil || affected {
			continue // 节点解析失败按受影响处理：宁重勿漏
		}
		if planSet[auditUnitKey(u.Language, u.Category)] {
			continue
		}
		key := auditUnitKey(u.Language, u.Category)
		cu, ok := carriedUnits[key]
		if !ok {
			cu = &repo.AuditUnit{
				SessionID:       sess.ID,
				Language:        u.Language,
				Category:        u.Category,
				RiskDescription: u.RiskDescription,
				ReasoningBasis:  u.ReasoningBasis,
				Priority:        u.Priority,
				Status:          "carried_over",
			}
			uid, err := s.store.CreateAuditUnit(ctx, cu)
			if err != nil {
				return carried, err
			}
			cu.ID = uid
			carriedUnits[key] = cu
		}
		nc := *ch
		nc.ID = 0
		nc.SessionID = sess.ID
		nc.UnitID = cu.ID
		nc.FindingID = nil // finding 归属上一会话上下文；本会话重新确认才落新发现
		if _, err := s.store.CreateAuditChain(ctx, &nc); err != nil {
			return carried, err
		}
		carried++
	}
	return carried, nil
}

// auditChainTouchesChangedFiles 判断链路节点是否触及变更面。
func auditChainTouchesChangedFiles(ch *repo.AuditChain, changedSet map[string]bool) (bool, error) {
	if len(changedSet) == 0 || len(ch.Nodes) == 0 {
		return false, nil
	}
	var nodes []AuditNode
	if err := json.Unmarshal(ch.Nodes, &nodes); err != nil {
		return true, err
	}
	for _, n := range nodes {
		if changedSet[strings.TrimSpace(n.Path)] {
			return true, nil
		}
	}
	return false, nil
}

func auditUnitKey(lang, category string) string {
	return strings.ToLower(lang) + "|" + strings.ToLower(category)
}
