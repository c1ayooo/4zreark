package repo

import (
	"fmt"
	"sort"
	"strings"
)

// 攻击路径推荐（文章第 13 章「关联编排 / 攻击路径」）。
//
// 图谱里已有同 IP、同证书、同证书组织、同 JS/body/cookie 指纹、API 引用、
// 环境兄弟域、同 ICP 主体/负责人等边；这里把关系图变成可读的"从边缘入口到
// 核心资产"的路径建议：
//   - 入口：测试/预发/灰度/内部等环境域名（envHostSibling 命中，或标题含环境词）；
//   - 目标：管理后台/管控台/办公/人事/财务/审批/支付/登录等关键词命中的资产；
//   - 路径：沿关系边最多展开 3 跳，优先强关联（环境兄弟、API 引用、证书、同源指纹）；
//   - 每条路径给出得分与中文解释，按得分从高到低排序。
//
// 这是基于关联证据的"优先级建议"，不是已证实的攻击链；实际利用仍需人工验证。

const (
	attackPathDefaultLimit = 20
	attackPathMaxLimit     = 100
	attackPathMaxDepth     = 3
	attackPathBranchCap    = 12
)

// AttackPathStep 路径上的一跳（关系边）。
type AttackPathStep struct {
	RelationID int64        `json:"relation_id"`
	Type       string       `json:"type"`
	Key        string       `json:"key"`
	Confidence float64      `json:"confidence"`
	From       RelationNode `json:"from"`
	To         RelationNode `json:"to"`
}

// AttackPath 一条攻击路径建议。
type AttackPath struct {
	ID       string           `json:"id"`
	From     RelationNode     `json:"from"`
	To       RelationNode     `json:"to"`
	Steps    []AttackPathStep `json:"steps"`
	Score    float64          `json:"score"`
	Priority string           `json:"priority"` // high / medium / low
	Reasons  []string         `json:"reasons"`
}

// attackPivotWeight 不同关系边作为"横向/纵向跳板"的权重。
var attackPivotWeight = map[string]float64{
	"env_sibling":    1.5,
	"api_ref":        1.4,
	"redirect":       1.2,
	"same_cert":      1.2,
	"same_person":    1.15,
	"same_cert_org":  1.1,
	"same_icp_owner": 1.0,
	"same_js":        1.0,
	"same_body":      0.95,
	"same_cookie":    0.9,
	"same_ip":        0.9,
	"same_icon":      0.8,
	"same_c_segment": 0.65,
	"same_fp":        0.55,
	"domain_parent":  0.45,
	"cname":          0.45,
}

var attackEdgeLabel = map[string]string{
	"domain_parent":  "父子域",
	"same_ip":        "同 IP",
	"same_cert":      "同证书",
	"same_icon":      "同图标",
	"same_fp":        "同技术栈",
	"same_c_segment": "同 C 段",
	"redirect":       "跳转关系",
	"cname":          "CNAME",
	"api_ref":        "API 引用",
	"same_cert_org":  "同证书组织",
	"env_sibling":    "环境兄弟域",
	"same_body":      "同响应体",
	"same_cookie":    "同 Cookie 集",
	"same_js":        "同 JS 框架",
	"same_icp_owner": "同 ICP 主体",
	"same_person":    "同 ICP 负责人",
}

func attackEdgeLabelCN(typ string) string {
	if l, ok := attackEdgeLabel[typ]; ok {
		return l
	}
	return typ
}

func attackPivotScore(typ string, confidence float64) float64 {
	if confidence <= 0 {
		confidence = 0.5
	}
	w, ok := attackPivotWeight[typ]
	if !ok {
		w = 0.6
	}
	return confidence * w
}

// isWeakEntryHost 判断是否为边缘/测试类入口（测试、预发、灰度、内部环境）。
func isWeakEntryHost(host, title string) bool {
	if envHostSibling(host) != "" {
		return true
	}
	t := strings.ToLower(host + " " + title)
	for _, kw := range []string{"测试", "预发", "灰度", "内部", "沙箱", "演示", "uat", "sandbox", "staging", "internal", "demo"} {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

// isHighValueTarget 判断是否为高价值/核心资产（管理后台、管控台、办公/财务/审批/支付/登录等）。
func isHighValueTarget(host, title string) bool {
	h := strings.ToLower(host)
	t := strings.ToLower(host + " " + title)
	if strings.Contains(t, "管理") || strings.Contains(t, "后台") || strings.Contains(t, "运维") ||
		strings.Contains(t, "控制台") || strings.Contains(t, "财务") || strings.Contains(t, "审批") ||
		strings.Contains(t, "支付") || strings.Contains(t, "登录") || strings.Contains(t, "人事") ||
		strings.Contains(t, "报表") || strings.Contains(t, "门户") {
		return true
	}
	// host 按非字母数字切成 token，避免 "oa" 命中 "load" 这类子串误报。
	tokens := strings.FieldsFunc(h, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for _, tok := range tokens {
		switch tok {
		case "admin", "manage", "manager", "console", "backend", "backoffice", "ops",
			"oa", "erp", "crm", "hr", "finance", "approval", "report", "gateway", "gw",
			"sso", "auth", "iam", "oauth", "login", "pay", "payment", "payments", "billing", "dashboard":
			return true
		}
	}
	for _, kw := range []string{"user-center", "order-center", "payment-center", "admin-", "-admin", "manage-", "-manage"} {
		if strings.Contains(h, kw) {
			return true
		}
	}
	return false
}

// BuildAttackPaths 基于关系图谱（节点 + 边）生成攻击路径建议。纯函数，便于单测。
func BuildAttackPaths(nodes []RelationNode, edges []RelationEdge, limit int) []AttackPath {
	if limit <= 0 {
		limit = attackPathDefaultLimit
	}
	if limit > attackPathMaxLimit {
		limit = attackPathMaxLimit
	}
	nodeByID := make(map[int64]RelationNode, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	for _, e := range edges {
		nodeByID[e.Left.ID] = e.Left
		nodeByID[e.Right.ID] = e.Right
	}
	if len(nodeByID) == 0 || len(edges) == 0 {
		return []AttackPath{}
	}

	type adjEdge struct {
		to     RelationNode
		edge   RelationEdge
		weight float64
	}
	adj := map[int64][]adjEdge{}
	for _, e := range edges {
		l, lok := nodeByID[e.Left.ID]
		r, rok := nodeByID[e.Right.ID]
		if !lok || !rok || e.Left.ID == e.Right.ID {
			continue
		}
		w := attackPivotScore(e.Type, e.Confidence)
		adj[l.ID] = append(adj[l.ID], adjEdge{to: r, edge: e, weight: w})
		adj[r.ID] = append(adj[r.ID], adjEdge{to: l, edge: e, weight: w})
	}
	for id := range adj {
		list := adj[id]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].weight != list[j].weight {
				return list[i].weight > list[j].weight
			}
			return list[i].to.ID < list[j].to.ID
		})
		adj[id] = list
	}

	entries := make([]RelationNode, 0)
	for _, n := range nodeByID {
		if isWeakEntryHost(n.Host, n.Title) {
			entries = append(entries, n)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	if len(entries) == 0 {
		return []AttackPath{}
	}

	seen := map[string]bool{}
	paths := make([]AttackPath, 0)
	maxPaths := limit * 4
	if maxPaths < 40 {
		maxPaths = 40
	}

	var walk func(cur RelationNode, nodesPath []RelationNode, steps []AttackPathStep, sum float64, visited map[int64]bool)
	walk = func(cur RelationNode, nodesPath []RelationNode, steps []AttackPathStep, sum float64, visited map[int64]bool) {
		if len(paths) >= maxPaths || len(steps) >= attackPathMaxDepth {
			return
		}
		neighbors := adj[cur.ID]
		if len(neighbors) > attackPathBranchCap {
			neighbors = neighbors[:attackPathBranchCap]
		}
		for _, ne := range neighbors {
			if visited[ne.to.ID] {
				continue
			}
			nextStep := AttackPathStep{
				RelationID: ne.edge.ID,
				Type:       ne.edge.Type,
				Key:        ne.edge.Key,
				Confidence: ne.edge.Confidence,
				From:       cur,
				To:         ne.to,
			}
			nextNodes := append(append([]RelationNode{}, nodesPath...), ne.to)
			nextSteps := append(append([]AttackPathStep{}, steps...), nextStep)
			nextSum := sum + ne.weight
			entry := nextNodes[0]
			if isHighValueTarget(ne.to.Host, ne.to.Title) {
				ids := make([]string, 0, len(nextNodes))
				for _, n := range nextNodes {
					ids = append(ids, fmt.Sprintf("%d", n.ID))
				}
				key := strings.Join(ids, ">")
				if !seen[key] {
					seen[key] = true
					score := nextSum
					// 多跳路径略加分（更长的关联链需要更强的人工核实，也给排序留区分度）。
					if len(nextSteps) > 1 {
						score += 0.1 * float64(len(nextSteps)-1)
					}
					priority := "low"
					if score >= 3.2 {
						priority = "high"
					} else if score >= 2.2 {
						priority = "medium"
					}
					reasons := make([]string, 0, len(nextSteps)+2)
					reasons = append(reasons, "入口为测试/预发/灰度/内部等边缘环境资产")
					for _, st := range nextSteps {
						reasons = append(reasons, fmt.Sprintf("%s —%s→ %s", st.From.Host, attackEdgeLabelCN(st.Type), st.To.Host))
					}
					reasons = append(reasons, "终点命中管理/管控/办公/财务/审批/支付/登录等高价值特征")
					paths = append(paths, AttackPath{
						ID:       key,
						From:     entry,
						To:       ne.to,
						Steps:    nextSteps,
						Score:    score,
						Priority: priority,
						Reasons:  reasons,
					})
				}
			}
			if len(nextSteps) < attackPathMaxDepth {
				visited[ne.to.ID] = true
				walk(ne.to, nextNodes, nextSteps, nextSum, visited)
				delete(visited, ne.to.ID)
			}
			if len(paths) >= maxPaths {
				return
			}
		}
	}

	for _, entry := range entries {
		visited := map[int64]bool{entry.ID: true}
		walk(entry, []RelationNode{entry}, nil, 0, visited)
		if len(paths) >= maxPaths {
			break
		}
	}

	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Score != paths[j].Score {
			return paths[i].Score > paths[j].Score
		}
		if len(paths[i].Steps) != len(paths[j].Steps) {
			return len(paths[i].Steps) < len(paths[j].Steps)
		}
		return paths[i].ID < paths[j].ID
	})
	if len(paths) > limit {
		paths = paths[:limit]
	}
	for i := range paths {
		paths[i].Score = float64(int(paths[i].Score*100+0.5)) / 100
	}
	return paths
}
