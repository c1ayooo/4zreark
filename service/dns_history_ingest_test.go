package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	reconsub "github.com/c1ayooo/4zreark/internal/recon/subdomain"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// 历史解析记录两条到库通路的数据口径必须一致：执行器随子域结果行写的
// data.dns_history（进程内 []map[string]any）与 worker 上传/读库后的 JSON
// 形态（[]any），解析出的写入输入相同。
func TestDNSHistoryDataRoundTrip(t *testing.T) {
	first := time.Date(2019, 5, 16, 2, 47, 25, 0, time.UTC)
	last := time.Date(2021, 5, 19, 21, 34, 26, 0, time.UTC)
	recs := []reconsub.HistoryRecord{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "alienvault_otx", FirstSeen: first, LastSeen: last},
		{Host: "api.example.com", IP: "198.51.100.7", Source: "alienvault_otx"}, // 源未提供时间
	}
	data := map[string]any{dnsHistoryKey: dnsHistoryData(recs)}

	inProcess := dnsHistoryInputsFromData(data)
	if len(inProcess) != 2 {
		t.Fatalf("进程内形态应解析 2 条: %+v", inProcess)
	}
	if inProcess[0].Host != "www.example.com" || inProcess[0].IP != "203.0.113.10" ||
		inProcess[0].Source != "alienvault_otx" {
		t.Fatalf("进程内首条不符: %+v", inProcess[0])
	}
	if inProcess[0].FirstSeen == nil || !inProcess[0].FirstSeen.Equal(first) ||
		inProcess[0].LastSeen == nil || !inProcess[0].LastSeen.Equal(last) {
		t.Fatalf("进程内时间窗口不符: %+v", inProcess[0])
	}
	// 零值时间不得落成 0001 年：源未提供即 nil
	if inProcess[1].FirstSeen != nil || inProcess[1].LastSeen != nil {
		t.Fatalf("源未提供时间应为 nil: %+v", inProcess[1])
	}

	// JSON 往返（worker 上传 / 读库后的形态）
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	afterJSON := dnsHistoryInputsFromData(decoded)
	if len(afterJSON) != 2 {
		t.Fatalf("JSON 形态应解析 2 条: %+v", afterJSON)
	}
	for i := range afterJSON {
		if afterJSON[i].Host != inProcess[i].Host || afterJSON[i].IP != inProcess[i].IP ||
			afterJSON[i].Source != inProcess[i].Source {
			t.Fatalf("两种形态第 %d 条主机/IP/源不一致: %+v vs %+v", i, afterJSON[i], inProcess[i])
		}
	}
	if afterJSON[0].FirstSeen == nil || !afterJSON[0].FirstSeen.Equal(first) {
		t.Fatalf("JSON 形态时间应还原为 UTC: %+v", afterJSON[0].FirstSeen)
	}
	if afterJSON[1].FirstSeen != nil || afterJSON[1].LastSeen != nil {
		t.Fatalf("JSON 形态零值时间应为 nil: %+v", afterJSON[1])
	}
}

func TestDNSHistoryDataEdgeCases(t *testing.T) {
	if dnsHistoryData(nil) != nil {
		t.Fatal("空输入应返回 nil")
	}
	// 子域结果行没带历史 → 不写键，解析得空
	if recs := dnsHistoryInputsFromData(map[string]any{"subdomain": "a.example.com"}); len(recs) != 0 {
		t.Fatalf("无历史键应解析为空: %+v", recs)
	}
	// 键存在但形态不对 / 条目不是对象 / 主机或 IP 非法 → 全部跳过，不 panic
	odd := map[string]any{dnsHistoryKey: "not-an-array"}
	if recs := dnsHistoryInputsFromData(odd); len(recs) != 0 {
		t.Fatalf("非数组应解析为空: %+v", recs)
	}
	items := []any{"junk", map[string]any{"host": "a.example.com", "ip": "nope"},
		map[string]any{"host": "", "ip": "203.0.113.1"},
		map[string]any{"host": "b.example.com", "ip": "203.0.113.2", "first_seen": "garbage", "last_seen": 42}}
	recs := dnsHistoryInputsFromData(map[string]any{dnsHistoryKey: items})
	if len(recs) != 1 || recs[0].Host != "b.example.com" {
		t.Fatalf("应只保留合法一条: %+v", recs)
	}
	if recs[0].FirstSeen != nil || recs[0].LastSeen != nil {
		t.Fatalf("不识别的时间形态应为 nil（不猜）: %+v", recs[0])
	}
	// nil map / nil data 安全
	if recs := dnsHistoryInputsFromData(nil); len(recs) != 0 {
		t.Fatalf("nil data 应解析为空: %+v", recs)
	}
}

// 无库环境（纯 worker）：入库入口静默返回，不 panic、不报错。
func TestIngestDNSHistoryWithoutDBIsNoop(t *testing.T) {
	if repo.Default() != nil {
		t.Skip("仅在无库环境有意义")
	}
	recs := []repo.DNSHistoryInput{{Host: "a.example.com", IP: "203.0.113.1", Source: "alienvault_otx"}}
	n, err := IngestDNSHistory(context.Background(), 1, recs)
	if err != nil || n != 0 {
		t.Fatalf("无库应返回 (0, nil)，得到 (%d, %v)", n, err)
	}
	task := &models.Task{ProjectID: 1}
	if n, err := IngestDNSHistoryFromResults(task, []*models.ScanResult{{Data: map[string]any{
		dnsHistoryKey: []any{map[string]any{"host": "a.example.com", "ip": "203.0.113.1"}},
	}}}); err != nil || n != 0 {
		t.Fatalf("无库回放应返回 (0, nil)，得到 (%d, %v)", n, err)
	}
}

// 子域结果行：带历史时写 dns_history 键，不带时不写（结果行体积不膨胀）。
func TestSubdomainScanResultCarriesDNSHistory(t *testing.T) {
	task := &models.Task{ProjectID: 7}
	plain := subdomainScanResult(task, subdomainResultForTest(nil))
	if _, ok := plain.Data[dnsHistoryKey]; ok {
		t.Fatal("无历史记录不应写 dns_history 键")
	}
	withHistory := subdomainScanResult(task, subdomainResultForTest([]reconsub.HistoryRecord{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "alienvault_otx"},
	}))
	got, ok := withHistory.Data[dnsHistoryKey].([]map[string]any)
	if !ok || len(got) != 1 || got[0]["ip"] != "203.0.113.10" {
		t.Fatalf("结果行应带历史记录: %+v", withHistory.Data[dnsHistoryKey])
	}
	if _, hasZero := got[0]["first_seen"]; hasZero {
		t.Fatal("源未提供时间时不应写零值时间")
	}
}

// subdomainResultForTest 构造一条带可选历史记录的子域结果。
func subdomainResultForTest(history []reconsub.HistoryRecord) pipeline.SubdomainResult {
	return pipeline.SubdomainResult{
		Host: "www.example.com", Domain: "example.com", RootDomain: "example.com",
		Source: "passive:alienvault_otx", IPs: []string{"203.0.113.10"}, History: history,
	}
}
