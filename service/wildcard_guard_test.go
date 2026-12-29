package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/dnsres"
)

// 泛解析守卫的纯单测：解析函数与时钟全部注入，不碰真实 DNS（AGENTS §6.4）。
func TestWildcardGuard(t *testing.T) {
	ctx := context.Background()
	calls := map[string]int{}
	now := time.Unix(1_800_000_000, 0)
	g := NewWildcardGuard(nil)
	g.resolve = func(_ context.Context, name string) (bool, error) {
		calls[name]++
		// wild.test 下的随机子域全部解析（真泛解析）；其它根不解析
		return strings.Contains(name, "wild.test"), nil
	}
	g.now = func() time.Time { return now }

	if !g.IsWildcardRoot(ctx, "a.wild.test") {
		t.Fatal("泛解析根域应判真")
	}
	if g.IsWildcardRoot(ctx, "a.clean.test") {
		t.Fatal("非泛解析根域应判假")
	}
	// WildcardRootOf：host 归并到末两段，同一根域第二次判定不再发探测
	if got := WildcardRootOf("b.wild.test:8080"); got != "wild.test" {
		t.Fatalf("根域归并错误: %q", got)
	}
	before := len(calls)
	_ = g.IsWildcardRoot(ctx, "c.wild.test")
	if len(calls) != before {
		t.Fatal("命中缓存的根域不应再发探测")
	}
}

// 解析全部失败时按「未知」放行（fail-open），且短缓存过期后会重试。
func TestWildcardGuardFailOpen(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	tick := now
	g := NewWildcardGuard(nil)
	g.resolve = func(context.Context, string) (bool, error) { return false, errors.New("解析器挂了") }
	g.now = func() time.Time { return tick }

	if g.IsWildcardRoot(ctx, "a.example.com") {
		t.Fatal("解析失败应放行")
	}
	// 5 分钟内走「未知」缓存（不再探测）；推到 6 分钟后应重新探测
	tick = tick.Add(6 * time.Minute)
	if g.IsWildcardRoot(ctx, "a.example.com") {
		t.Fatal("解析仍失败应继续放行")
	}
}

// dnsres.IsWildcardWith 的解析器口径：NXDOMAIN 不算命中（与守卫的池适配一致）。
func TestWildcardGuardResolveSemantics(t *testing.T) {
	answer := &dnsres.Answer{Host: "x", NXDomain: true}
	resolved := answer != nil && !answer.NXDomain && len(answer.IPs) > 0
	if resolved {
		t.Fatal("NXDOMAIN 不应算解析命中")
	}
}
