package test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// dns_history：同 (项目, 主机, IP, 源) 重复写入合并首见/末见窗口；跨源、
// 跨 IP 各自成行；按主机 / 按 IP 都能查回；非法输入静默跳过。
// worker 上传回放链路（scan_results.data.dns_history，JSON 往返后的 []any
// 形态）与直写链路口径一致——worker 不连库，回放是它到库的唯一通路。
func TestDNSHistoryUpsertMergesWindow(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	project, err := service.NewAssetService().CreateProject(ctx, repo.ProjectInput{
		Code: fmt.Sprintf("dnshist%d", time.Now().UnixNano()),
		Name: "dns history test",
	})
	if err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	t.Cleanup(func() {
		// dns_history.project_id 外键 ON DELETE CASCADE，删项目即清数据
		_, _ = r.Pool().Exec(context.Background(), `DELETE FROM projects WHERE id = $1`, project.ID)
	})

	assets := repo.NewAssetRepo()
	first := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	last := time.Date(2021, 6, 1, 0, 0, 0, 0, time.UTC)

	// 两次写入同一 (主机, IP, 源)：先只给末见，再给更早的首见 → 合并
	n, err := assets.UpsertDNSHistory(ctx, project.ID, []repo.DNSHistoryInput{
		{Host: "WWW.Example.com.", IP: "203.0.113.10", Source: "alienvault_otx", LastSeen: &last},
	})
	if err != nil || n != 1 {
		t.Fatalf("首次写入: n=%d err=%v", n, err)
	}
	if n, err = assets.UpsertDNSHistory(ctx, project.ID, []repo.DNSHistoryInput{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "alienvault_otx", FirstSeen: &first},
	}); err != nil || n != 1 {
		t.Fatalf("二次写入: n=%d err=%v", n, err)
	}

	rows, err := assets.ListDNSHistory(ctx, project.ID, "example.com.", 50)
	if err != nil {
		t.Fatalf("按主机查询失败: %v", err)
	}
	var merged *repo.DNSHistory
	for _, h := range rows {
		if h.IP == "203.0.113.10" && h.Source == "alienvault_otx" {
			merged = h
		}
	}
	if merged == nil {
		t.Fatalf("未查到合并后的记录: %+v", rows)
	}
	if merged.Host != "www.example.com" {
		t.Fatalf("主机未归一: %q", merged.Host)
	}
	if merged.FirstSeen == nil || !merged.FirstSeen.Equal(first) {
		t.Fatalf("首见应取最早 %v: %v", first, merged.FirstSeen)
	}
	if merged.LastSeen == nil || !merged.LastSeen.Equal(last) {
		t.Fatalf("末见应保留 %v: %v", last, merged.LastSeen)
	}

	// 跨源 / 跨 IP 各自成行；非法 IP 与空主机跳过
	if _, err = assets.UpsertDNSHistory(ctx, project.ID, []repo.DNSHistoryInput{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "securitytrails", FirstSeen: &first, LastSeen: &last},
		{Host: "www.example.com", IP: "198.51.100.7", Source: "alienvault_otx", LastSeen: &last},
		{Host: "www.example.com", IP: "not-an-ip", Source: "alienvault_otx"},
		{Host: "", IP: "203.0.113.99", Source: "alienvault_otx"},
	}); err != nil {
		t.Fatalf("追加写入失败: %v", err)
	}
	rows, err = assets.ListDNSHistory(ctx, project.ID, "www.example.com", 50)
	if err != nil || len(rows) != 3 {
		t.Fatalf("同主机应有 3 行（2 IP × 含跨源）: n=%d err=%v rows=%+v", len(rows), err, rows)
	}
	byIP, err := assets.ListDNSHistoryByIP(ctx, project.ID, "198.51.100.7", 50)
	if err != nil || len(byIP) != 1 || byIP[0].Host != "www.example.com" {
		t.Fatalf("按 IP 反查不符: %+v err=%v", byIP, err)
	}

	// project_id 必填：0 直接拒绝，不写孤儿行
	if _, err = assets.UpsertDNSHistory(ctx, 0, []repo.DNSHistoryInput{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "alienvault_otx"},
	}); err == nil {
		t.Fatal("project_id=0 应返回错误")
	}

	// worker 上传回放：结果行 Data 是 JSON 往返后的形态（[]any + map[string]any）
	task := &models.Task{ProjectID: project.ID}
	replay := []*models.ScanResult{{
		Type: models.ResultTypeSubdomain,
		Data: map[string]interface{}{
			"dns_history": []interface{}{
				map[string]interface{}{
					"host": "api.example.com", "ip": "203.0.113.20", "source": "alienvault_otx",
					"first_seen": "2018-03-04T05:06:07Z", "last_seen": "2020-03-04T05:06:07Z",
				},
				map[string]interface{}{"host": "api.example.com", "ip": "bad", "source": "alienvault_otx"},
			},
		},
	}}
	// 重放两次：幂等，不产生重复行
	for i := 0; i < 2; i++ {
		if got, err := service.IngestDNSHistoryFromResults(task, replay); err != nil || got != 1 {
			t.Fatalf("回放第 %d 次: n=%d err=%v", i+1, got, err)
		}
	}
	apiRows, err := assets.ListDNSHistory(ctx, project.ID, "api.example.com", 50)
	if err != nil || len(apiRows) != 1 {
		t.Fatalf("回放后应有 1 行: n=%d err=%v", len(apiRows), err)
	}
	if apiRows[0].FirstSeen == nil || apiRows[0].FirstSeen.Year() != 2018 ||
		apiRows[0].LastSeen == nil || apiRows[0].LastSeen.Year() != 2020 {
		t.Fatalf("回放的时间窗口不符: %+v", apiRows[0])
	}
}
