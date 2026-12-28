package portscan

import (
	"slices"
	"testing"
)

// gogo 命令行参数：-d 是 socket/HTTP 超时（gogo v2.15.0 v2/core/options.go：
// Delay `short:"d" long:"timeout" default:"2"`），InitScan 先 connect 再对开放端口
// conn.Read(opt.Delay) 等 banner——HTTP 服务不会主动发数据，这一读必等满，-d 10 意味着
// 每台主机至少 10 秒。按档位降档要能真的传到进程参数上。
func TestGogoArgsCarryTimeout(t *testing.T) {
	g := &GoGoScanner{Threads: 10, Timeout: 10}
	got := g.gogoArgs("1.2.3.4", "top1", 10, 5)
	i := slices.Index(got, "-d")
	if i < 0 || i+1 >= len(got) || got[i+1] != "5" {
		t.Fatalf("显式超时 5s 应传给 -d，实际 %v", got)
	}
	if j := slices.Index(got, "-t"); j < 0 || got[j+1] != "10" {
		t.Fatalf("-t 应为线程数 10，实际 %v", got)
	}
	if j := slices.Index(got, "-p"); j < 0 || got[j+1] != "top1" {
		t.Fatalf("-p 应为端口表达式 top1，实际 %v", got)
	}
	if j := slices.Index(got, "-i"); j < 0 || got[j+1] != "1.2.3.4" {
		t.Fatalf("-i 应为目标，实际 %v", got)
	}
	// timeout <= 0：回落扫描器默认值（10s）
	got = g.gogoArgs("1.2.3.4", "top1", 10, 0)
	if i := slices.Index(got, "-d"); i < 0 || got[i+1] != "10" {
		t.Fatalf("未指定超时应回落扫描器默认 10s，实际 %v", got)
	}
}
