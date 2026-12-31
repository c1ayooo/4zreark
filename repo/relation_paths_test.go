package repo

import "testing"

func TestAttackPathHeuristics(t *testing.T) {
	if !isWeakEntryHost("test-api.example.com", "") {
		t.Error("test-api 应识别为边缘入口")
	}
	if !isWeakEntryHost("oa.example.com", "内部测试系统") {
		t.Error("标题含环境词应识别为边缘入口")
	}
	if isWeakEntryHost("api.example.com", "开放平台") {
		t.Error("api.example.com 不应识别为边缘入口")
	}
	for _, h := range []string{"admin.example.com", "ops.example.com", "pay.example.com", "payments.example.com", "user-center.example.com", "oa.example.com"} {
		if !isHighValueTarget(h, "") {
			t.Errorf("%s 应识别为高价值目标", h)
		}
	}
	for _, h := range []string{"api.example.com", "cdn.example.com", "static.example.com"} {
		if isHighValueTarget(h, "") {
			t.Errorf("%s 不应识别为高价值目标", h)
		}
	}
}

func TestBuildAttackPaths(t *testing.T) {
	n1 := RelationNode{ID: 1, Host: "test-api.example.com", Value: "test-api.example.com"}
	n2 := RelationNode{ID: 2, Host: "api.example.com", Value: "api.example.com"}
	n3 := RelationNode{ID: 3, Host: "admin.example.com", Value: "admin.example.com"}
	n4 := RelationNode{ID: 4, Host: "payments.example.com", Value: "payments.example.com"}
	edges := []RelationEdge{
		{ID: 11, Type: "env_sibling", Key: "api.example.com", Confidence: 0.9, Left: n1, Right: n2},
		{ID: 12, Type: "same_cert", Key: "cert-1", Confidence: 0.95, Left: n2, Right: n3},
		{ID: 13, Type: "same_js", Key: "vue", Confidence: 0.7, Left: n3, Right: n4},
	}
	paths := BuildAttackPaths([]RelationNode{n1, n2, n3, n4}, edges, 10)
	if len(paths) != 2 {
		t.Fatalf("期望 2 条路径，实际 %d: %+v", len(paths), paths)
	}
	byTarget := map[int64]AttackPath{}
	for _, p := range paths {
		byTarget[p.To.ID] = p
	}
	adminPath, ok := byTarget[3]
	if !ok || adminPath.From.ID != 1 || len(adminPath.Steps) != 2 {
		t.Fatalf("缺少 test-api→api→admin 路径，实际 %+v", paths)
	}
	if adminPath.Steps[0].Type != "env_sibling" || adminPath.Steps[1].Type != "same_cert" {
		t.Errorf("步进边类型顺序不符: %+v", adminPath.Steps)
	}
	if len(adminPath.Reasons) < 4 {
		t.Errorf("应包含入口/每跳/终点原因: %v", adminPath.Reasons)
	}
	payPath, ok := byTarget[4]
	if !ok || len(payPath.Steps) != 3 {
		t.Fatalf("缺少 3 跳 path 到 payments，实际 %+v", paths)
	}
	if payPath.Priority != "high" {
		t.Errorf("3 跳路径得分应判 high，实际 %.2f/%s", payPath.Score, payPath.Priority)
	}
	if paths[0].Score < paths[1].Score {
		t.Errorf("路径应按得分降序: %.2f < %.2f", paths[0].Score, paths[1].Score)
	}
}

func TestBuildAttackPathsLimitAndEmpty(t *testing.T) {
	n1 := RelationNode{ID: 1, Host: "uat.example.com"}
	n2 := RelationNode{ID: 2, Host: "console.example.com"}
	e := []RelationEdge{{ID: 9, Type: "same_cert", Confidence: 0.9, Left: n1, Right: n2}}
	if got := BuildAttackPaths([]RelationNode{n1, n2}, e, 1); len(got) != 1 {
		t.Fatalf("limit=1 应只返回 1 条，实际 %d", len(got))
	}
	if got := BuildAttackPaths(nil, nil, 0); len(got) != 0 {
		t.Fatalf("空图应返回空，实际 %v", got)
	}
	// 无边缘入口 → 无路径
	if got := BuildAttackPaths([]RelationNode{{ID: 2, Host: "api.example.com"}, {ID: 3, Host: "admin.example.com"}},
		[]RelationEdge{{ID: 1, Type: "same_cert", Confidence: 0.9, Left: RelationNode{ID: 2, Host: "api.example.com"}, Right: RelationNode{ID: 3, Host: "admin.example.com"}}}, 10); len(got) != 0 {
		t.Fatalf("无边缘入口不应产生路径，实际 %v", got)
	}
	// 无高价值目标 → 无路径
	if got := BuildAttackPaths([]RelationNode{{ID: 1, Host: "test.example.com"}, {ID: 2, Host: "api.example.com"}},
		[]RelationEdge{{ID: 1, Type: "same_cert", Confidence: 0.9, Left: RelationNode{ID: 1, Host: "test.example.com"}, Right: RelationNode{ID: 2, Host: "api.example.com"}}}, 10); len(got) != 0 {
		t.Fatalf("无高价值目标不应产生路径，实际 %v", got)
	}
}
