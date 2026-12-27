package pipeline

import (
	"testing"

	"github.com/c1ayooo/4zreark/scanner/webscan"
)

// TestIsGatewayReject 网关拒收判定：418/421 且空体丢弃；带正文的 418/421
// 与其余状态放行。
func TestIsGatewayReject(t *testing.T) {
	for _, code := range []int{418, 421} {
		if !isGatewayReject(&webscan.HTTPXResult{StatusCode: code}) {
			t.Errorf("isGatewayReject(%d, 空体) = false, 应为 true", code)
		}
		if isGatewayReject(&webscan.HTTPXResult{StatusCode: code, ContentLength: 512, Title: "challenge"}) {
			t.Errorf("isGatewayReject(%d, 带正文) = true, 应为 false", code)
		}
	}
	for _, code := range []int{200, 400, 403, 502} {
		if isGatewayReject(&webscan.HTTPXResult{StatusCode: code}) {
			t.Errorf("isGatewayReject(%d) = true, 应为 false", code)
		}
	}
}

// TestPickGatewayFallback 回退挑选：首个 <400 或 401/403 认证墙命中；
// 失败与高错误码条目跳过；全部未命中返回 nil。
func TestPickGatewayFallback(t *testing.T) {
	results := []webscan.HTTPXResult{
		{StatusCode: 502, Failed: true},
		{StatusCode: 404},
		{StatusCode: 401, Title: "Login"},
		{StatusCode: 200, Title: "Too Late"},
	}
	fb := pickGatewayFallback(results)
	if fb == nil || fb.Title != "Login" {
		t.Fatalf("应挑中首个认证墙响应，实际 %+v", fb)
	}

	if got := pickGatewayFallback([]webscan.HTTPXResult{{StatusCode: 404}, {StatusCode: 500}}); got != nil {
		t.Fatalf("全部未命中应返回 nil，实际 %+v", got)
	}
}
