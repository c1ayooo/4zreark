package githubleak

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 代码阅读器内容脱敏：命中值与其余可识别凭据形态都不得以明文出现在响应里。
// 夹具取自 detector_test.go 已验证的检出形态（oauth_client_secret / cloud_secret_access_key）。

func TestTruncateContentWindow(t *testing.T) {
	got, truncated := truncateContentWindow([]byte("package main"))
	if truncated || got != "package main" {
		t.Fatalf("窗口内内容不应截断: truncated=%v got=%q", truncated, got)
	}
	// 多字节内容超窗：截断必须落在 rune 边界，保证 detectAll 的 utf8 校验可过。
	long := []byte(strings.Repeat("汉", maxContentWindow/3+10))
	got, truncated = truncateContentWindow(long)
	if !truncated {
		t.Fatal("超窗内容应标记 truncated")
	}
	if !utf8.ValidString(got) {
		t.Fatal("截断结果不是合法 UTF-8（会拖垮复检）")
	}
	if len(got) > maxContentWindow {
		t.Fatalf("窗口长度 %d 超过上限 %d", len(got), maxContentWindow)
	}
}

func TestMaskContentWindow(t *testing.T) {
	detector := testDetector(t, "content-mask-key", syntheticGitHubToken("mask"))
	const raw = "Ab9/7Kp2_Qx4-Zm8+Rt6"                       // oauth_client_secret
	const other = "p9/Qx4m7Nc2Rt8Vk5Za3Qw6Yh1Ui4Op2As7DfGhJ" // cloud_secret_access_key
	content := "client_secret = \"" + raw + "\"\nAWS_SECRET_ACCESS_KEY=\"" + other + "\"\n"
	fingerprint := detector.fingerprint("oauth_client_secret", raw)

	masked, matched := maskContentWindow(detector, Finding{Fingerprint: fingerprint}, content)
	if !matched {
		t.Fatal("目标指纹应在窗口内复检命中")
	}
	if strings.Contains(masked, raw) || strings.Contains(masked, other) {
		t.Fatalf("脱敏后仍含明文: %q", masked)
	}
	if !strings.Contains(masked, "<redacted:oauth_client_secret>") {
		t.Fatalf("命中值未被替换为脱敏标记: %q", masked)
	}

	// 非目标指纹：matched=false，但其余凭据形态仍整体脱敏（不因指纹不匹配放过明文）。
	masked2, matched2 := maskContentWindow(detector, Finding{Fingerprint: "not-the-match"}, content)
	if matched2 {
		t.Fatal("非目标指纹不应报 matched")
	}
	if strings.Contains(masked2, raw) || strings.Contains(masked2, other) {
		t.Fatalf("指纹不匹配时仍须整体脱敏: %q", masked2)
	}
}
