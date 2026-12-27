package dnsres

import (
	"context"
	"testing"
	"time"
)

// 上游熔断冷却（§3.3）：连续失败 ≥2 次进入 60s×2ⁿ 冷却、指数上限 10 分钟、
// 全冷却时取最早到期节点兜底。全部用注入的假时钟断言，不写任何真实 sleep。

// fakeClock 可推进的假时钟。Pool.now 关联它；advance 推进后所有读取都拿到新值。
type fakeClock struct{ cur time.Time }

func (c *fakeClock) now() time.Time          { return c.cur }
func (c *fakeClock) advance(d time.Duration) { c.cur = c.cur.Add(d) }

func newSeamPool(servers []string) (*Pool, *fakeClock) {
	p := NewPool(servers, 4, time.Second, 2)
	clk := &fakeClock{cur: time.Unix(1700000000, 0)}
	p.now = clk.now
	return p, clk
}

// 用例 1：第 2 次连续失败进入 60s 冷却；成功清零。
func TestPoolCircuitCooldownOnSecondFailure(t *testing.T) {
	p, clk := newSeamPool([]string{"10.255.255.1:53", "10.255.255.2:53"})

	p.record("10.255.255.1:53", false)
	if got := p.nextServer(); got != "10.255.255.1:53" {
		t.Fatalf("第 1 次失败不应冷却，got %s", got)
	}
	p.record("10.255.255.1:53", false)
	if got := p.nextServer(); got != "10.255.255.2:53" {
		t.Fatalf("连续失败 2 次应进入冷却并轮到下一台，got %s", got)
	}
	// 冷却 60s：60s 内不可用，60s 后恢复。
	clk.advance(59 * time.Second)
	if got := p.nextServer(); got != "10.255.255.2:53" {
		t.Fatalf("59s 时仍在冷却，got %s", got)
	}
	clk.advance(2 * time.Second)
	if got := p.nextServer(); got != "10.255.255.1:53" {
		t.Fatalf("60s 冷却到期应恢复轮转，got %s", got)
	}
	// 成功后清零：再次两次失败重新从 60s 起。
	p.record("10.255.255.1:53", true)
	h := p.health["10.255.255.1:53"]
	if h.fails != 0 || !h.coolUntil.IsZero() {
		t.Fatalf("成功应清零健康态，got %+v", h)
	}
}

// 用例 2：指数 60s×2ⁿ，上限 10 分钟。
func TestPoolCooldownExponentialCap(t *testing.T) {
	p, clk := newSeamPool([]string{"10.255.255.1:53"})
	// 下标 = 已连续失败次数；0 = 第 1 次失败（不冷却）。
	want := map[int]time.Duration{
		0: 0,
		1: 0, // 第 1 次失败不冷却
		2: 60 * time.Second,
		3: 120 * time.Second,
		4: 240 * time.Second,
		5: 480 * time.Second,
		6: dnsCoolMax, // 60s<<4 = 16m > 10m，封顶
		7: dnsCoolMax, // 之后一直封顶
		9: dnsCoolMax, // 再多的连续失败也不超过 10m
	}
	for fails := 0; fails <= 9; fails++ {
		if fails > 0 {
			p.record("10.255.255.1:53", false)
		}
		w, checked := want[fails]
		if !checked {
			continue
		}
		h := p.health["10.255.255.1:53"]
		if w == 0 {
			if h != nil && !h.coolUntil.IsZero() {
				t.Fatalf("连续失败 %d 次不应冷却", fails)
			}
			continue
		}
		if h == nil {
			t.Fatalf("连续失败 %d 次应有健康态记录", fails)
		}
		got := h.coolUntil.Sub(clk.now())
		if got != w {
			t.Fatalf("连续失败 %d 次冷却应为 %v，got %v", fails, w, got)
		}
		// 把时钟推过冷却期，下一轮继续累计失败
		clk.advance(got + time.Second)
	}
}

// 用例 3：权威 NXDOMAIN 不计失败。
func TestPoolNXDomainNotAFailure(t *testing.T) {
	p, _ := newSeamPool([]string{"10.255.255.1:53"})
	p.record("10.255.255.1:53", false)
	// NXDOMAIN 分支走 record(server, true)：权威应答清零失败计数
	p.record("10.255.255.1:53", true)
	if got := p.nextServer(); got != "10.255.255.1:53" {
		t.Fatalf("权威应答应清零失败计数，got %s", got)
	}
}

// 用例 4：全部冷却时取最早到期的节点兜底，而不是没有服务器可选。
func TestPoolAllCoolingFallbackEarliest(t *testing.T) {
	p, clk := newSeamPool([]string{"10.255.255.1:53", "10.255.255.2:53", "10.255.255.3:53"})
	// s1 失败 2 次（冷却 60s），s2 失败 3 次（冷却 120s），s3 健康。
	p.record("10.255.255.1:53", false)
	p.record("10.255.255.1:53", false)
	p.record("10.255.255.2:53", false)
	p.record("10.255.255.2:53", false)
	p.record("10.255.255.2:53", false)

	if got := p.nextServer(); got != "10.255.255.3:53" {
		t.Fatalf("健康服务器应优先，got %s", got)
	}
	// s3 也冷却后：取最早到期的 s1（60s < 120s < 240s）。
	p.record("10.255.255.3:53", false)
	p.record("10.255.255.3:53", false)
	p.record("10.255.255.3:53", false)
	p.record("10.255.255.3:53", false)
	if got := p.nextServer(); got != "10.255.255.1:53" {
		t.Fatalf("全冷却时应取最早到期节点兜底，got %s", got)
	}
	// 兜底节点到期后恢复正常轮转。
	clk.advance(61 * time.Second)
	if got := p.nextServer(); got != "10.255.255.1:53" {
		t.Fatalf("最早到期节点应恢复可用，got %s", got)
	}
}

// 用例 5：退避等待走可注入 after 接缝（可统计、不真睡）。
func TestPoolBackoffSeamInjectable(t *testing.T) {
	p, _ := newSeamPool([]string{"127.0.0.1:1"}) // 拒绝连接的端口，两次尝试都失败
	var waits []time.Duration
	p.after = func(ctx context.Context, d time.Duration) bool {
		waits = append(waits, d)
		return ctx.Err() == nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := p.Resolve(ctx, "a.example.com"); err == nil {
		t.Fatalf("全失败应返回 error")
	}
	if len(waits) == 0 {
		t.Fatalf("重试前应走 after 接缝退避，got %v", waits)
	}
	if waits[0] != 200*time.Millisecond {
		t.Fatalf("首次退避应为 200ms，got %v", waits[0])
	}
}
