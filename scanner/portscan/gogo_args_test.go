package portscan

import (
	"reflect"
	"strings"
	"testing"
)

// gogo 命令行的表驱动验证：任务出口（c 代理型节点）以 --proxy= 传给子进程，只在
// 出口是 socks5 时才带；没有出口时与引入出口前逐字一致。
func TestGogoArgs(t *testing.T) {
	cases := []struct {
		name    string
		proxy   string
		wantArg string // 期望出现的出口参数；空 = 不应出现 --proxy
	}{
		{"没有出口：参数与原来一致", "", ""},
		{"空白出口：不带 --proxy", "   ", ""},
		{"非 socks5 出口：gogo 只收 socks5，不带", "http://127.0.0.1:8080", ""},
		{"socks5 出口：--proxy= 形态", "socks5://eu:secretpass@127.0.0.1:10800", "--proxy=socks5://eu:secretpass@127.0.0.1:10800"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := gogoArgs("1.2.3.4", "top1000", 100, 5, tc.proxy)
			base := []string{"-i", "1.2.3.4", "-p", "top1000", "-o", "jl", "-t", "100", "-d", "5"}
			if tc.wantArg == "" {
				if !reflect.DeepEqual(args, base) {
					t.Fatalf("参数应为 %q，得到 %q", base, args)
				}
				return
			}
			if !reflect.DeepEqual(args, append(base, tc.wantArg)) {
				t.Fatalf("参数应为 %q，得到 %q", append(base, tc.wantArg), args)
			}
			// flag 门禁：RequiredFlags 里的 --proxy 必须能在 gogo 帮助文本形态下被认出
			if !strings.Contains(strings.Join(args, " "), "--proxy=") {
				t.Fatal("出口参数应写成 --proxy= 的形态")
			}
		})
	}
}
