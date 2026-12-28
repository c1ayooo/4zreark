package fingerprint

import (
	"net"
	"testing"
)

// 证书 SAN 清洗（§3.3 提取侧）：只做形态清洗，授权过滤由调用方 scope 承担。

func TestNormalizeCertSANs(t *testing.T) {
	got := NormalizeCertSANs([]string{
		"Example.COM",            // 大小写归一
		"*.dev.example.com",      // 通配符剥星号回灌父域
		"api.example.com.",       // 尾点
		"  portal.example.com  ", // 空白
		"1.2.3.4",                // 裸 IP 排除
		"localhost",              // 本机排除
		"nas.home",               // 内网后缀排除
		"bad_host.example.com",   // 下划线排除
		"nope",                   // 无点单标签排除
		"api.example.com",        // 重复去重
		"x..y.example.com",       // 空段排除
	})
	want := []string{"api.example.com", "dev.example.com", "example.com", "portal.example.com"}
	if len(got) != len(want) {
		t.Fatalf("应为 %v，got %v", want, got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("[%d] 应为 %s，got %v", i, w, got)
		}
	}
}

func TestNormalizeCertSANsEmpty(t *testing.T) {
	if got := NormalizeCertSANs(nil); got == nil || len(got) != 0 {
		t.Fatalf("空输入应返回空切片，got %#v", got)
	}
	if got := NormalizeCertSANs([]string{"", "*", "*."}); len(got) != 0 {
		t.Fatalf("畸形输入应全丢弃，got %v", got)
	}
}

func TestValidSANHostLabelLength(t *testing.T) {
	long := strings_Repeat("a", 64) + ".example.com"
	if validSANHost(long) {
		t.Fatalf("超长 label 应拒绝")
	}
	if !validSANHost(strings_Repeat("a", 63) + ".example.com") {
		t.Fatalf("63 字符 label 应接受")
	}
}

func strings_Repeat(s string, n int) string {
	b := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		b = append(b, s...)
	}
	return string(b)
}

// 防回归：net.ParseIP 在 validSANHost 里的行为对 IPv6 形态也生效。
func TestValidSANHostIPv6(t *testing.T) {
	if validSANHost(net.ParseIP("::1").String()) {
		t.Fatalf("IPv6 应拒绝")
	}
}
