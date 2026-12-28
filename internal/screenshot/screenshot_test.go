package screenshot

// 截图目标的 SSRF 专门用例（章程 §6.4：SSRF 拦截必须有专门用例）。
// 判定本体在 safehttp.CheckHost（该包另有完整测试），这里锁住截图入口的
// 两道门：scheme 白名单 + 主机守卫——file://、data: 等让浏览器读本地文件
// 的方案，以及环回/云元数据目标，都必须在进入无头浏览器之前被拒。

import (
	"strings"
	"testing"
)

func TestNormalizeTargetRejectsNonHTTP(t *testing.T) {
	for _, u := range []string{
		"file:///etc/passwd",
		"javascript:alert(1)",
		"data:text/html,<h1>x</h1>",
		"ftp://example.com/pub",
		"chrome://settings",
	} {
		if _, err := normalizeTarget(u); err == nil {
			t.Fatalf("目标 %s 应被拒绝（仅 http/https）", u)
		}
	}
}

func TestNormalizeTargetRejectsRestrictedHosts(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:8080/",                   // 环回
		"http://[::1]/",                            // IPv6 环回
		"http://169.254.169.254/latest/meta-data/", // 云元数据
		"http://100.100.100.200/",                  // CGNAT 段元数据（阿里云）
		"http://0.0.0.0/",                          // 未指定地址
	} {
		if _, err := normalizeTarget(u); err == nil {
			t.Fatalf("目标 %s 应被 SSRF 守卫拒绝", u)
		}
	}
}

func TestNormalizeTargetAcceptsPublicSite(t *testing.T) {
	got, err := normalizeTarget("https://example.com/path?q=1")
	if err != nil {
		t.Fatalf("公网站点应放行: %v", err)
	}
	if !strings.HasPrefix(got, "https://example.com") {
		t.Fatalf("规范化结果异常: %s", got)
	}
}

func TestNormalizeTargetRejectsGarbage(t *testing.T) {
	for _, u := range []string{"", "   ", "not-a-url", "http://"} {
		if _, err := normalizeTarget(u); err == nil {
			t.Fatalf("目标 %q 应被拒绝", u)
		}
	}
}

func TestIsSHA256(t *testing.T) {
	valid := strings.Repeat("a", 64)
	if !isSHA256(valid) {
		t.Fatalf("64 位小写十六进制应合法")
	}
	for _, s := range []string{
		strings.Repeat("a", 63), // 短一位
		strings.Repeat("a", 65), // 长一位
		strings.ToUpper(valid),  // 大写不认
		strings.Repeat("g", 64), // 非 hex
		"../../etc/passwd",      // 路径形态
	} {
		if isSHA256(s) {
			t.Fatalf("%q 应判定为非法 sha256", s)
		}
	}
}
