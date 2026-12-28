package pipeline

import (
	"testing"
)

// 端口扫描段是整条流水线的节拍器：hostSem=4 台并发 × 单主机耗时。单主机 p50≈12s 里约 10s 是
// gogo 的 -d（socket/HTTP 超时；InitScan 对开放端口 conn.Read(opt.Delay) 等 banner，HTTP 服务
// 不会主动发数据，这一读必等满）。按档位降档：常用端口档位 5s，全端口 / 自定义沿用 10s。
func TestGogoTimeoutByScanMode(t *testing.T) {
	cases := map[string]int{
		"quick":   5,
		"":        5, // NewPortScanModule 的空档位回落 quick
		"top1000": 5,
		"top2000": 5,
		"top5000": 5,
		"full":    10,
		"custom":  10,
	}
	for mode, want := range cases {
		if got := gogoTimeoutSec(mode); got != want {
			t.Errorf("gogoTimeoutSec(%q) = %d, want %d", mode, got, want)
		}
	}
}

// 每个档位都要落到 gogo 的端口表达式上（与 portscan 的 QuickScan / Top1000Scan / FullScan 同一套），
// 超时按档位带出；custom 取任务的端口范围。
func TestPortScanModuleGogoScanSpec(t *testing.T) {
	m := &PortScanModule{scanMode: "custom", portRange: "80,443,8080"}
	if ports, timeout := m.gogoScanSpec(); ports != "80,443,8080" || timeout != 10 {
		t.Fatalf("custom: ports=%q timeout=%d", ports, timeout)
	}
	m.scanMode = "quick"
	if ports, timeout := m.gogoScanSpec(); ports != "top1" || timeout != 5 {
		t.Fatalf("quick: ports=%q timeout=%d", ports, timeout)
	}
	m.scanMode = "top1000"
	if ports, timeout := m.gogoScanSpec(); ports != "top2" || timeout != 5 {
		t.Fatalf("top1000: ports=%q timeout=%d", ports, timeout)
	}
	m.scanMode = "full"
	if ports, timeout := m.gogoScanSpec(); ports != "1-65535" || timeout != 10 {
		t.Fatalf("full: ports=%q timeout=%d", ports, timeout)
	}
	m.scanMode = "top2000"
	if ports, timeout := m.gogoScanSpec(); ports == "" || timeout != 5 {
		t.Fatalf("top2000: ports=%q timeout=%d（端口表缺失时也应回落 top2）", ports, timeout)
	}
}
