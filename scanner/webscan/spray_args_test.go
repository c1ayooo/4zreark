package webscan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/scanegress"
)

// spray 命令行的表驱动验证（单目标与批量两条路径）：任务出口（c 代理型节点）以
// --proxy 追加在参数末尾，只在出口是 socks5 时才带。
func TestSprayArgsCarryTaskEgress(t *testing.T) {
	const proxy = "socks5://eu:secretpass@127.0.0.1:10800"
	cases := []struct {
		name  string
		proxy string
		want  bool // 是否应带 --proxy
		batch bool
	}{
		{"单目标·没有出口", "", false, false},
		{"单目标·非 socks5 出口不带", "http://127.0.0.1:8080", false, false},
		{"单目标·socks5 出口", proxy, true, false},
		{"批量·没有出口", "", false, true},
		{"批量·socks5 出口", proxy, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &SprayScanner{Concurrency: 50, RateLimit: 100, EnableFingerprint: true, EnableBackup: true, EnableCommon: true}
			var args []string
			if tc.batch {
				args = s.buildBatchArgs("/tmp/targets.txt", "/tmp/out.json", []string{"/tmp/wl.txt"}, tc.proxy)
			} else {
				args = s.buildArgs("https://example.com", "/tmp/out.json", []string{"/tmp/wl.txt"}, tc.proxy)
			}
			joined := strings.Join(args, " ")
			has := strings.Contains(joined, "--proxy ")
			if has != tc.want {
				t.Fatalf("带出口=%v 与期望 %v 不符: %q", has, tc.want, joined)
			}
			if tc.want {
				if !strings.Contains(joined, "--proxy "+proxy) {
					t.Fatalf("出口参数应是 --proxy 加原 URL: %q", joined)
				}
				// 出口参数在末尾：前面是原有的全部参数
				if !reflect.DeepEqual(args[len(args)-2:], []string{"--proxy", proxy}) {
					t.Fatalf("出口参数应追加在末尾: %q", args)
				}
			} else if len(args) > 0 && args[len(args)-1] == "--proxy" {
				t.Fatal("不应带空的出口参数")
			}
		})
	}
}

// 工具层打印命令行时凭据必须抹掉：spray / katana 都把整条参数拼进日志。
func TestScannerCommandLogRedactsEgress(t *testing.T) {
	const proxy = "socks5://eu:secretpass@127.0.0.1:10800"
	s := &SprayScanner{}
	args := s.buildArgs("https://example.com", "/tmp/out.json", nil, proxy)
	logged := scanegress.Redact(strings.Join(args, " "))
	if strings.Contains(logged, "secretpass") {
		t.Fatalf("spray 的命令行日志泄露了出口口令: %s", logged)
	}
	if !strings.Contains(logged, "--proxy socks5://***:***@127.0.0.1:10800") {
		t.Fatalf("出口的主机端口应保留: %s", logged)
	}
}
