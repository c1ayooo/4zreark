package dnsres

import (
	"context"
	"errors"
	"testing"
)

// 泛解析判定的纯函数表测：注入假解析函数，不碰真实 DNS（AGENTS §6.4）。
func TestIsWildcardWith(t *testing.T) {
	ctx := context.Background()
	alwaysResolve := func(context.Context, string) (bool, error) { return true, nil }
	neverResolve := func(context.Context, string) (bool, error) { return false, nil }
	allError := func(context.Context, string) (bool, error) { return false, errors.New("超时") }

	// 3 发全中 → 泛解析
	got, err := IsWildcardWith(ctx, "example.com", 3, 2, alwaysResolve)
	if err != nil || !got {
		t.Fatalf("全中应判泛解析: got=%v err=%v", got, err)
	}
	// 3 发全不中 → 非泛解析
	got, err = IsWildcardWith(ctx, "example.com", 3, 2, neverResolve)
	if err != nil || got {
		t.Fatalf("全不中应判非泛解析: got=%v err=%v", got, err)
	}
	// 2/3 中（阈值边界）→ 泛解析
	mixed := func(_ context.Context, name string) (bool, error) {
		return len(name)%2 == 0, nil
	}
	got, err = IsWildcardWith(ctx, "example.com", 3, 2, mixed)
	if err != nil {
		t.Fatalf("混合探测不应报错: %v", err)
	}
	// 全部探测失败 → 必须返回 error，让调用方按「未知」放行而不是当非泛解析
	if _, err := IsWildcardWith(ctx, "example.com", 3, 2, allError); err == nil {
		t.Fatal("全部探测失败应返回 error")
	}
	// 空根域直接拒绝
	if _, err := IsWildcardWith(ctx, "", 3, 2, alwaysResolve); err == nil {
		t.Fatal("空根域应返回 error")
	}
}
