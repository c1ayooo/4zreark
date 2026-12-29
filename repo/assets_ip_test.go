package repo

import "testing"

// 单主机 CIDR 归一：扫描侧给 x/32、库里存 x，比较前必须剥掉，否则 /events 全是假变化。
func TestStripSingleHostCIDR(t *testing.T) {
	cases := []struct{ in, want string }{
		{"115.223.44.187/32", "115.223.44.187"},
		{"115.223.44.187", "115.223.44.187"},
		{"2001:db8::1/128", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"10.0.0.0/24", "10.0.0.0/24"}, // 真网段不剥
		{"", ""},
		{" 115.223.44.187/32 ", "115.223.44.187"},
		{"not-an-ip/32", "not-an-ip/32"}, // 非法前缀保持原样，不误剥
	}
	for _, c := range cases {
		if got := stripSingleHostCIDR(c.in); got != c.want {
			t.Errorf("stripSingleHostCIDR(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}
