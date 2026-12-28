package subdomain

import (
	"encoding/json"
	"testing"
	"time"
)

// otxSample 模拟 OTX passive_dns 响应：两条 A、一条 AAAA、一条 CNAME
// （address 是主机名，不是 IP）、一条不属于主域的记录。
const otxSample = `{"passive_dns":[
 {"address":"203.0.113.10","first":"2019-05-16T02:47:25","last":"2021-05-19T21:34:26","hostname":"www.example.com","record_type":"A","asn":"AS00000 Test"},
 {"address":"198.51.100.7","first":"2020-01-01T00:00:00","last":"2022-08-08T10:00:00","hostname":"example.com","record_type":"A"},
 {"address":"edge.example.com.cdnprovider.net","first":"2021-01-01T00:00:00","last":"2022-01-01T00:00:00","hostname":"static.example.com","record_type":"CNAME"},
 {"address":"2001:db8::1","first":"2021-03-04T05:06:07","last":"2022-01-01T00:00:00","hostname":"v6.example.com","record_type":"AAAA"},
 {"address":"1.2.3.4","first":"2021-01-01T00:00:00","last":"2022-01-01T00:00:00","hostname":"other.example.net","record_type":"A"}
]}`

// 历史解析数据此前被丢弃：OTX 已返回 IP 与首见/末见，解析只取了 hostname。
// 本用例锁定「子域命中 + 地址类历史记录」两份产出。
func TestParseOtxResponseExtractsHistory(t *testing.T) {
	hits, history, err := parseOtxResponse([]byte(otxSample), "example.com", 0)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(hits) != 4 {
		t.Fatalf("子域命中 = %d, want 4（主域外记录应丢弃）: %+v", len(hits), hits)
	}
	// CNAME 记录的 address 是主机名，不是历史 IP；主域外记录同样不进历史。
	if len(history) != 3 {
		t.Fatalf("历史记录 = %d, want 3: %+v", len(history), history)
	}

	var root HistoryRecord
	for _, h := range history {
		if h.Host == "example.com" {
			root = h
		}
	}
	if root.IP != "198.51.100.7" || root.Source != otxSource {
		t.Fatalf("主域历史记录不对: %+v", root)
	}
	// OTX 时间是无时区的 UTC 秒级时间戳
	wantFirst := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if !root.FirstSeen.Equal(wantFirst) {
		t.Fatalf("FirstSeen = %v, want %v", root.FirstSeen, wantFirst)
	}
	if root.LastSeen.Year() != 2022 {
		t.Fatalf("LastSeen = %v", root.LastSeen)
	}
	hasV6 := false
	for _, h := range history {
		if h.IP == "2001:db8::1" {
			hasV6 = true
		}
	}
	if !hasV6 {
		t.Fatalf("AAAA 记录应进历史: %+v", history)
	}
}

func TestParseOtxResponseRespectsLimit(t *testing.T) {
	hits, history, err := parseOtxResponse([]byte(otxSample), "example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 || len(history) != 2 {
		t.Fatalf("limit=1 应截断为 2 命中 / 2 历史, got %d / %d", len(hits), len(history))
	}
}

func TestParseOtxResponseBadJSON(t *testing.T) {
	if _, _, err := parseOtxResponse([]byte("<html>"), "example.com", 0); err == nil {
		t.Fatal("非法 JSON 应返回错误")
	}
}

func TestParseOTXTimeVariants(t *testing.T) {
	if got := parseOTXTime("2019-05-16T02:47:25"); got.Year() != 2019 || got.Location() != time.UTC {
		t.Fatalf("无时区时间戳解析错误: %v", got)
	}
	if got := parseOTXTime("2019-05-16T02:47:25+08:00"); got.Hour() != 18 || got.Day() != 15 {
		t.Fatalf("带时区时间戳应归一 UTC: %v", got)
	}
	if got := parseOTXTime("2019-05-16"); got.Year() != 2019 {
		t.Fatalf("仅日期形态解析错误: %v", got)
	}
	if !parseOTXTime("").IsZero() || !parseOTXTime("not-a-time").IsZero() {
		t.Fatal("空串/不识别形态应返回零值（不猜）")
	}
}

func TestMergeHistoryRecords(t *testing.T) {
	d1 := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	d2 := time.Date(2020, 6, 1, 0, 0, 0, 0, time.UTC)
	d3 := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)

	acc := mergeHistoryRecords(nil, []HistoryRecord{
		{Host: "WWW.Example.com.", IP: "203.0.113.10", FirstSeen: d1, LastSeen: d2, Source: otxSource},
		{Host: "a.example.com", IP: "not-an-ip", Source: otxSource},
		{Host: "outside.example.net", IP: "198.51.100.1", Source: otxSource},
	}, "example.com")
	if len(acc) != 1 {
		t.Fatalf("非法 IP 与主域外记录应丢弃, got %+v", acc)
	}
	if acc[0].Host != "www.example.com" {
		t.Fatalf("host 应归一（去尾点、小写）: %q", acc[0].Host)
	}

	// 同 (host, ip, source) 合并：首见取最早、末见取最晚
	acc = mergeHistoryRecords(acc, []HistoryRecord{
		{Host: "www.example.com", IP: "203.0.113.10", FirstSeen: d2, LastSeen: d3, Source: otxSource},
	}, "example.com")
	if len(acc) != 1 {
		t.Fatalf("同键应合并为 1 条, got %d", len(acc))
	}
	if !acc[0].FirstSeen.Equal(d1) || !acc[0].LastSeen.Equal(d3) {
		t.Fatalf("合并后首见/末见不对: %v ~ %v", acc[0].FirstSeen, acc[0].LastSeen)
	}

	// 不同源不合并（各源观测窗口独立）
	acc = mergeHistoryRecords(acc, []HistoryRecord{
		{Host: "www.example.com", IP: "203.0.113.10", Source: "securitytrails"},
	}, "example.com")
	if len(acc) != 2 {
		t.Fatalf("不同源应各自成行, got %d", len(acc))
	}

	// 源未提供时间 → 零值保留，不被后到的零值覆盖
	acc = mergeHistoryRecords(acc, []HistoryRecord{
		{Host: "www.example.com", IP: "203.0.113.10", Source: otxSource},
	}, "example.com")
	if !acc[0].FirstSeen.Equal(d1) || !acc[0].LastSeen.Equal(d3) {
		t.Fatalf("零值时间不应覆盖已有时间: %v ~ %v", acc[0].FirstSeen, acc[0].LastSeen)
	}

	// 封顶
	capped := make([]HistoryRecord, 0, historyRecordCap+5)
	for i := 0; i < historyRecordCap+5; i++ {
		capped = append(capped, HistoryRecord{Host: "www.example.com", IP: "203.0.113.10", Source: otxSource})
	}
	b, _ := json.Marshal(capped)
	var add []HistoryRecord
	_ = json.Unmarshal(b, &add)
	if got := mergeHistoryRecords(nil, add, "example.com"); len(got) != 1 {
		t.Fatalf("同键批量应合并为 1 条, got %d", len(got))
	}
}

// Result 序列化含历史记录（下游经 scan_results / 入库链路消费）。
func TestResultJSONCarriesHistory(t *testing.T) {
	res := &Result{Hits: []Hit{{Name: "www.example.com", Source: otxSource}}, PerSrc: map[string]int{},
		History: []HistoryRecord{{Host: "www.example.com", IP: "203.0.113.10", Source: otxSource}}}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var back Result
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.History) != 1 || back.History[0].IP != "203.0.113.10" {
		t.Fatalf("历史记录未随 JSON 往返: %s", b)
	}
}
