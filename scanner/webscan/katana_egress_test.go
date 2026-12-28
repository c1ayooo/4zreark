package webscan

import (
	"reflect"
	"strings"
	"testing"
)

// katana 命令行的表驱动验证：任务出口（c 代理型节点）以 -proxy 追加在 -o 之前，
// 只在出口是 socks5 时才带；没有出口时与引入出口前逐字一致。
func TestKatanaArgsCarryTaskEgress(t *testing.T) {
	const proxy = "socks5://eu:secretpass@127.0.0.1:10800"
	cases := []struct {
		name   string
		proxy  string
		wantPX []string // 期望出现的出口参数；nil = 不带
	}{
		{"没有出口", "", nil},
		{"非 socks5 出口不带", "http://127.0.0.1:8080", nil},
		{"socks5 出口", proxy, []string{"-proxy", proxy}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := &KatanaScanner{Depth: 3, Concurrency: 10, Timeout: 30, RateLimit: 150, MaxDomainPages: 500}
			args := k.commonArgs("https://example.com", "/tmp/katana.json", tc.proxy)
			// 以 -o 收尾是既有形态（-proxy 插在它前面），两条路径都靠它定位输出文件
			if args[len(args)-2] != "-o" || args[len(args)-1] != "/tmp/katana.json" {
				t.Fatalf("-o 应仍是最后一组参数: %q", args)
			}
			has := false
			for i, a := range args {
				if a == "-proxy" && i+1 < len(args) {
					has = args[i+1] == tc.proxy
				}
			}
			if tc.wantPX == nil {
				if has || strings.Contains(strings.Join(args, " "), "-proxy ") {
					t.Fatalf("不应带出口参数: %q", args)
				}
				return
			}
			if !has {
				t.Fatalf("应带出口参数 %q: %q", tc.wantPX, args)
			}
			// 出口参数紧挨在 -o 之前
			if !reflect.DeepEqual(args[len(args)-4:len(args)-2], tc.wantPX) {
				t.Fatalf("出口参数应紧挨在 -o 之前: %q", args)
			}
		})
	}
}
