package vulnscan

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ── credLoop：凭据迭代 ──

func TestCredLoopStopOnHit(t *testing.T) {
	// 第 2 组（root/123456）命中：迭代必须立即停止，后续组不再尝试。
	users := []string{"admin", "root", "test"}
	passes := []string{"admin", "123456", "password"}
	calls := make([]string, 0, 9)
	hit, attempts, reachable := credLoop(users, passes, 0, nil,
		func(user, pass string) credAttempt {
			calls = append(calls, user+"/"+pass)
			if user == "root" && pass == "123456" {
				return credAttempt{Kind: attemptAuthed, Detail: "ok"}
			}
			return credAttempt{Kind: attemptAuthFail}
		})
	if hit == nil || hit.Username != "root" || hit.Password != "123456" {
		t.Fatalf("应命中 root/123456，got %+v", hit)
	}
	// admin×3 + root/admin + root/123456 = 5 次即停。
	if attempts != 5 {
		t.Fatalf("命中即停：应尝试 5 次，got %d（%v）", attempts, calls)
	}
	if len(calls) != 5 || calls[len(calls)-1] != "root/123456" {
		t.Fatalf("最后一次尝试应为命中组，got %v", calls)
	}
	if !reachable {
		t.Fatal("命中前有认证应答，reachable 应为 true")
	}
}

func TestCredLoopCapAttempts(t *testing.T) {
	// 上限 4：即使字典 9 组也只试 4 次。
	tried := 0
	_, attempts, _ := credLoop([]string{"a", "b", "c"}, []string{"1", "2", "3"}, 4, nil,
		func(user, pass string) credAttempt {
			tried++
			return credAttempt{Kind: attemptAuthFail}
		})
	if attempts != 4 || tried != 4 {
		t.Fatalf("应封顶 4 次，got attempts=%d tried=%d", attempts, tried)
	}
}

func TestCredLoopDefaultCap(t *testing.T) {
	// maxAttempts<=0 用默认上限：构造 250 组（超过 200），应只试 200 组。
	users := make([]string, 0, 250)
	for i := 0; i < 250; i++ {
		users = append(users, "u"+strings.Repeat("x", i%3)+strconv.Itoa(i))
	}
	_, attempts, _ := credLoop(users, []string{"p"}, 0, nil, func(string, string) credAttempt {
		return credAttempt{Kind: attemptAuthFail}
	})
	if attempts != weakCredDefaultMaxAttempts {
		t.Fatalf("默认上限应为 %d，got %d", weakCredDefaultMaxAttempts, attempts)
	}
}

// TestCredLoopNetFailureNoEvidence：全部网络失败 → 无命中、reachable=false。
// 这是「网络失败 ≠ 弱口令证据」的核心判定。
func TestCredLoopNetFailureNoEvidence(t *testing.T) {
	users := []string{"admin", "root"}
	passes := []string{"1", "2"}
	hit, attempts, reachable := credLoop(users, passes, 0, nil,
		func(user, pass string) credAttempt {
			return credAttempt{Kind: attemptNet, Detail: "TCP 连接失败"}
		})
	if hit != nil {
		t.Fatalf("网络失败不允许产出命中，got %+v", hit)
	}
	if reachable {
		t.Fatal("纯网络失败 reachable 必须为 false")
	}
	if attempts != 4 {
		t.Fatalf("应尝试 4 次，got %d", attempts)
	}
}

// TestCredLoopAuthFailReachable：认证被拒（目标可达但口令不对）→ reachable=true
// 且同样无命中——认证失败也不是弱口令证据，但扫描通道确实工作。
func TestCredLoopAuthFailReachable(t *testing.T) {
	hit, _, reachable := credLoop([]string{"admin"}, []string{"1", "2"}, 0, nil,
		func(user, pass string) credAttempt {
			return credAttempt{Kind: attemptAuthFail, Detail: "Access denied"}
		})
	if hit != nil {
		t.Fatalf("认证失败不允许产出命中，got %+v", hit)
	}
	if !reachable {
		t.Fatal("有协议层应答时 reachable 应为 true")
	}
}

func TestCredLoopStopFunc(t *testing.T) {
	tried := 0
	credLoop([]string{"a"}, []string{"1", "2"}, 0, func() bool { return true },
		func(string, string) credAttempt {
			tried++
			return credAttempt{Kind: attemptAuthFail}
		})
	if tried != 0 {
		t.Fatalf("stop 探针返回 true 时不应尝试，got %d", tried)
	}
}

func TestCredLoopEmptyUsersFallback(t *testing.T) {
	// users 为空回落单空用户（Redis 单口令模式）。
	got := make([]string, 0, 2)
	credLoop(nil, []string{"p1", "p2"}, 0, nil,
		func(user, pass string) credAttempt {
			got = append(got, user+"/"+pass)
			return credAttempt{Kind: attemptAuthFail}
		})
	if len(got) != 2 || got[0] != "/p1" || got[1] != "/p2" {
		t.Fatalf("users 为空应按空用户逐口令尝试，got %v", got)
	}
}

func TestNonEmpty(t *testing.T) {
	got := nonEmpty([]string{"", "a", "", "b"})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("应滤除空串，got %v", got)
	}
}

// ── 端到端：网络失败 ≠ 弱口令证据 ──

// refusedPort 起一个监听再立刻关掉，返回一个「连接被拒」的确定端口。
func refusedPort(t *testing.T) (host string, port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起测试监听失败: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	h, p, _ := net.SplitHostPort(addr)
	ip, _ := net.LookupPort("tcp", p)
	return h, ip
}

func TestBruteForceSSHNetworkFailureNotEvidence(t *testing.T) {
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{
		Timeout:     2 * time.Second,
		Usernames:   []string{"root"},
		Passwords:   []string{"admin"},
		MaxAttempts: 10,
	}
	res := s.BruteForceSSH(context.Background(), host, port)
	if res.Success {
		t.Fatal("端口不通时绝不允许报成功")
	}
	if res.Reachable {
		t.Fatal("端口不通时 reachable 必须为 false（网络失败不是弱口令证据）")
	}
	if res.Attempts == 0 {
		t.Fatal("应记录尝试次数")
	}
	if !strings.Contains(res.Detail, "网络层失败") {
		t.Fatalf("detail 应说明网络失败，got %q", res.Detail)
	}
}

func TestBruteForceRedisNetworkFailureNotEvidence(t *testing.T) {
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{
		Timeout:     2 * time.Second,
		Passwords:   []string{"admin"},
		MaxAttempts: 10,
	}
	res := s.BruteForceRedis(context.Background(), host, port)
	if res.Success || res.Reachable {
		t.Fatalf("端口不通时 Success/Reachable 必须为 false，got %+v", res)
	}
	if !strings.Contains(res.Detail, "网络层失败") {
		t.Fatalf("detail 应说明网络失败，got %q", res.Detail)
	}
}

func TestBruteForceMySQLNetworkFailureNotEvidence(t *testing.T) {
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{
		Timeout:     2 * time.Second,
		Usernames:   []string{"root"},
		Passwords:   []string{"admin"},
		MaxAttempts: 10,
	}
	res := s.BruteForceMySQL(context.Background(), host, port)
	if res.Success || res.Reachable {
		t.Fatalf("端口不通时 Success/Reachable 必须为 false，got %+v", res)
	}
	if !strings.Contains(res.Detail, "网络层失败") {
		t.Fatalf("detail 应说明网络失败，got %q", res.Detail)
	}
}
