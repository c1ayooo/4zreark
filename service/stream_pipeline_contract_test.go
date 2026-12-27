package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// P1-1 契约测试：executeStreamingPipeline 拆分（巨型函数 → streamRun 结构体
// 与阶段方法）前后的「同输入同产出」基线。
//
// 端到端跑一次最小流水线：httptest 本地目标（零外网发包），只开 HTTP 探活 +
// 指纹两个模块，产出 AssetHttp 结果 → 结果页（scan_results）+ 资产域
// （raw_records/sites）。断言的契约快照 = 四类落库计数 + 任务终态，
// 拆分前后必须完全一致；不一致即拆分改变了行为，禁止合入。
//
// 打真实数据库（ZRE_PG_PASSWORD 门控）：计数断言必须走真实落库路径。
func TestStreamPipelineContract(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	// 扫描客户端统一挂了 safehttp 安全 Dialer（禁回环）：httptest 只能监听
	// 127.0.0.1，置位测试接缝放行环回，其余 SSRF 校验照常。
	safehttp.AllowLoopbackForTests = true
	t.Cleanup(func() { safehttp.AllowLoopbackForTests = false })

	cfg := config.LoadConfig("../config/config.yaml")
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连库失败: %v", err)
	}
	t.Cleanup(r.Close)

	// 本地目标：固定 title / Server 头 / 200，产物可预测。
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Server", "contract-probe-server")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>contract-probe-title</title></head><body>ok</body></html>"))
	}))
	defer ts.Close()

	pool := r.Pool()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	taskID := oid.NewObjectID().Hex()
	var projectID int64
	tag := time.Now().Format("0102150405")
	taskName := "contract-" + tag
	// raw_records.project_id 有外键：先建一个真实 project。
	if err := pool.QueryRow(ctx, `
		insert into projects (code, name) values ($1, $2) returning id`,
		"contract-"+tag, "契约测试资产组").Scan(&projectID); err != nil {
		t.Fatalf("建资产组失败: %v", err)
	}
	_, err = pool.Exec(ctx, `
		insert into tasks (id, project_id, name, type, status, targets, target_type)
		values ($1, $2, $3, 'fingerprint', 'pending', $4, 'url')`,
		taskID, projectID, taskName, []string{ts.URL})
	if err != nil {
		t.Fatalf("建任务行失败: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		// 调试期暂不删 scan_results，便于库内核对写入形态
		pool.Exec(cctx, `delete from raw_records where task_id::text = $1`, taskID)
		pool.Exec(cctx, `delete from task_logs where task_id::text = $1`, taskID)
		pool.Exec(cctx, `delete from tasks where id = $1`, taskID)
		pool.Exec(cctx, `delete from projects where id = $1`, projectID)
	})

	// 从库里读回真实 task 形态（与生产执行路径一致），不手工拼 model。
	exec := NewTaskExecutor(0)
	task, err := exec.taskService.GetTaskByID(taskID)
	if err != nil {
		t.Fatalf("读回任务失败: %v", err)
	}

	// 最小流水线：只开 HTTP 探活 + 指纹（httptest 本地，零外网发包），
	// 零值字段由各模块补默认；速率拉高让用例秒级完成。
	pcfg := pipeline.DefaultPipelineConfig()
	pcfg.SubdomainScan = false
	pcfg.SubdomainHTTPProbe = false
	pcfg.PortScan = false
	pcfg.WebCrawler = false
	pcfg.DirScan = false
	pcfg.SensitiveScan = false
	pcfg.VulnScan = false
	pcfg.Vhost = false
	pcfg.SkipCDN = true
	pcfg.HTTPProbeScan = true
	pcfg.Fingerprint = false // fingerprint 模块只吃 PortAlive；入口探活模块自己产出 AssetHttp
	pcfg.RatePerSec = 1000
	pcfg.TargetDelayMs = 0

	exec.executeStreamingPipeline(ctx, task, 0, pcfg)

	// ---- 契约快照：四类落库计数 + 任务终态 ----
	var status string
	var discoveredAssets, discoveredPorts, discoveredVulns, scannedTargets int
	if err := pool.QueryRow(ctx, `
		select status, discovered_assets, discovered_ports, discovered_vulns, scanned_targets
		  from tasks where id = $1`, taskID).Scan(
		&status, &discoveredAssets, &discoveredPorts, &discoveredVulns, &scannedTargets); err != nil {
		t.Fatalf("读任务终态失败: %v", err)
	}

	var total, services, assets int
	if err := pool.QueryRow(ctx, `
		select count(*),
		       count(*) filter (where type = 'service'),
		       count(*) filter (where type = 'vuln')
		  from scan_results where task_id = $1`, taskID).Scan(&total, &services, &assets); err != nil {
		t.Fatalf("读结果计数失败: %v", err)
	}
	var rawRecords int
	if err := pool.QueryRow(ctx, `
		select count(*) from raw_records
		   where source = 'scan' and task_id::text = $1`, taskID).Scan(&rawRecords); err != nil {
		t.Fatalf("读资产计数失败: %v", err)
	}

	// 产物健全性：目标只有一个，探活+指纹各请求一次，恰好一条 service 结果。
	if status != "completed" {
		t.Fatalf("任务应 completed，实际 %s", status)
	}
	if total != 1 || services != 1 || assets != 0 {
		t.Fatalf("结果计数契约不符: total=%d services=%d vulns=%d", total, services, assets)
	}
	if discoveredAssets != 0 || discoveredPorts != 0 || discoveredVulns != 0 || scannedTargets != 1 {
		t.Fatalf("discovered_* 汇总契约不符: assets=%d ports=%d vulns=%d scanned=%d",
			discoveredAssets, discoveredPorts, discoveredVulns, scannedTargets)
	}
	if rawRecords < 1 {
		t.Fatalf("资产域应至少并入 1 条 httptest 目标记录，实际 %d", rawRecords)
	}

	// 稳定性信息：把契约快照打出来，拆分前后 diff 应为空。
	snapshot, _ := json.Marshal(map[string]any{
		"status": status, "total": total, "services": services,
		"discovered_assets": discoveredAssets, "scanned_targets": scannedTargets,
		"raw_records": rawRecords,
	})
	t.Logf("contract snapshot: %s", string(snapshot))

	// 目标 title/server 被指纹采到（产物内容契约，不只是计数）。
	var dataRaw []byte
	if err := pool.QueryRow(ctx, `
		select data from scan_results where task_id = $1 and type = 'service' limit 1`,
		taskID).Scan(&dataRaw); err != nil {
		t.Fatalf("读结果详情失败: %v", err)
	}
	var sr struct {
		Host         string   `json:"host"`
		Title        string   `json:"title"`
		Server       string   `json:"server"`
		Technologies []string `json:"technologies"`
	}
	_ = json.Unmarshal(dataRaw, &sr)
	if !strings.Contains(sr.Title, "contract-probe-title") {
		t.Fatalf("结果应带 httptest 目标的 title，实际 %+v", sr)
	}
	if sr.Server != "contract-probe-server" {
		t.Fatalf("结果应带 httptest 目标的 Server 头，实际 %+v", sr)
	}
	_ = fmt.Sprintf
	_ = models.TaskStatusCompleted
	_ = oid.NilObjectID
}
