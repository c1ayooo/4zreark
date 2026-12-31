package service

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// RelationService 关系图谱（G5）：重建与查询。
type RelationService struct{}

func NewRelationService() *RelationService { return &RelationService{} }

func (s *RelationService) repo() (repo.RelationRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.Relations(), nil
}

// 关系图谱是派生视图，只在触发点（探活批次结案、任务完成）节流重建——此前只有
// 探活批次一条触发链，从不下探测的任务（如纯子域收集）完成后图谱一直是空的，
// 用户打开关系页只见「还没有关系边」。
const relationRebuildInterval = time.Hour

var (
	relationRebuildMu   sync.Mutex
	relationLastRebuild = map[int64]time.Time{}
)

// RebuildRelationsIfDue 项目关系图谱节流自动重建：每项目每小时最多一次，异步执行、
// 失败只记日志（图谱重建失败不影响主链路）。探活批次结案（probe_executor）与
// 信息收集任务完成（task_executor）两条链都走这里，共享同一份节流状态。
func RebuildRelationsIfDue(projectID int64) {
	if projectID <= 0 {
		return
	}
	relationRebuildMu.Lock()
	if last, ok := relationLastRebuild[projectID]; ok && time.Since(last) < relationRebuildInterval {
		relationRebuildMu.Unlock()
		return
	}
	relationLastRebuild[projectID] = time.Now()
	relationRebuildMu.Unlock()
	GoSafe("relation-rebuild", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		counts, err := NewRelationService().Rebuild(ctx, projectID)
		if err != nil {
			log.Printf("[Relation] 项目 %d 图谱自动重建失败: %v", projectID, err)
			return
		}
		if counts["edges"] > 0 || counts["nodes"] > 0 {
			log.Printf("[Relation] 项目 %d 图谱已自动重建: %v", projectID, counts)
		}
	})
}

// Rebuild 重建项目（0=全部）的关系边。
func (s *RelationService) Rebuild(ctx context.Context, projectID int64) (map[string]int64, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	return r.Rebuild(ctx, projectID)
}

// Graph 查询图谱（边 + 去重后的节点）。
func (s *RelationService) Graph(ctx context.Context, projectID int64, typ string, limit int) (*repo.RelationGraph, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	return r.List(ctx, projectID, typ, limit)
}

// AttackPaths 基于当前关系图谱生成“边缘入口 → 核心资产”的攻击路径建议。
// 路径为启发式优先级推荐，不是已证实的攻击链。
func (s *RelationService) AttackPaths(ctx context.Context, projectID int64, limit int) ([]repo.AttackPath, error) {
	graph, err := s.Graph(ctx, projectID, "", 5000)
	if err != nil {
		return nil, err
	}
	return repo.BuildAttackPaths(graph.Nodes, graph.Edges, limit), nil
}

func (s *RelationService) Status(ctx context.Context, projectID int64) (*repo.RelationIndexStatus, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	return r.Status(ctx, projectID)
}

// EdgeEvidence 取一条关系边的证据行（图谱证据抽屉用）。
func (s *RelationService) EdgeEvidence(ctx context.Context, relationID int64) ([]repo.RelationEvidenceRow, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	return r.EdgeEvidence(ctx, relationID)
}
