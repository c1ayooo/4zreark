package vulnscan

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// garbageListener 起一个「 accepts TCP 但说别的协议/立刻断开」的服务，
// 用于验证：TCP 建立后的握手失败 ≠ 网络失败，也绝不能判定为认证成功。
func garbageListener(t *testing.T, payload string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起测试监听失败: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			if payload != "" {
				_, _ = io.WriteString(conn, payload)
			}
			_ = conn.Close()
		}
	}()
	return l.Addr().String()
}

func TestTrySSHAgainstNonSSHService(t *testing.T) {
	// 对端说 HTTP 而不是 SSH：握手必然失败。分类必须是 attemptAuthFail
	//（TCP 建立了、协议层没通过）——无论哪种都不构成弱口令证据。
	addr := garbageListener(t, "HTTP/1.1 400 Bad Request\r\n\r\n")
	h, p := splitAddr(t, addr)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second}
	res := s.trySSHCred(context.Background(), h, p, "root", "admin")
	if res.Kind == attemptAuthed {
		t.Fatalf("非 SSH 服务绝不允许判定认证通过: %+v", res)
	}
	if res.Kind != attemptAuthFail {
		t.Fatalf("TCP 已建立时应归类为认证失败（而非网络失败），got %+v", res)
	}
}

func TestTrySSHAgainstSilentClose(t *testing.T) {
	// 对端 accept 后立即断开：握手 EOF，同样不是网络层失败，也不是证据。
	addr := garbageListener(t, "")
	h, p := splitAddr(t, addr)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second}
	res := s.trySSHCred(context.Background(), h, p, "root", "admin")
	if res.Kind == attemptAuthed {
		t.Fatal("静默断开的服务不允许判定认证通过")
	}
	if res.Kind == attemptNet {
		t.Fatalf("TCP 已建立后断开不应归类为网络失败，got %+v", res)
	}
}

func TestTrySSHConnectionRefused(t *testing.T) {
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second}
	res := s.trySSHCred(context.Background(), host, port, "root", "admin")
	if res.Kind != attemptNet {
		t.Fatalf("端口不通应归类为网络失败，got %+v", res)
	}
}

func TestBruteForceSSHHitThenStop(t *testing.T) {
	// 真实 SSH 服务无法在本测起（不起真服务口径），这里验证迭代语义与
	// 结果组装：把 trySSHCred 换成脚本化的 credLoop 行为校验已在
	// TestCredLoopStopOnHit 覆盖；本用例只锁 BruteForceSSH 的结果字段。
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second, Usernames: []string{"root"}, Passwords: []string{"a", "b"}}
	res := s.BruteForceSSH(context.Background(), host, port)
	if res.Service != "ssh" || res.Target != host || res.Port != port {
		t.Fatalf("结果字段组装错误: %+v", res)
	}
	if res.Success || res.Reachable {
		t.Fatalf("网络失败不允许 Success/Reachable: %+v", res)
	}
}

func TestSSHFirstLineTruncation(t *testing.T) {
	// banner/错误摘要有界：不把超长对端输出写进证据字段。
	long := strings.Repeat("A", 500) + "\nrest"
	if got := firstLine(long); got != strings.Repeat("A", 200) {
		t.Fatalf("firstLine 应截断到 200，got len=%d", len(got))
	}
	if got := firstLine("SSH-2.0-OpenSSH_9.6\r\nmore"); got != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("firstLine 应取首行，got %q", got)
	}
}

// 防御性：bufio 读侧残留在 close 后不应泄漏（简单烟测读超时语义）。
func TestSSHDeadlineSemantics(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, _ := l.Accept()
		if conn == nil {
			return
		}
		// 收到连接后不响应也不关闭，靠客户端硬期限兜底。
		br := bufio.NewReader(conn)
		_, _ = br.ReadString('\n')
	}()
	h, p := splitAddr(t, l.Addr().String())
	s := &WeakPasswordScanner{Timeout: 500 * time.Millisecond}
	start := time.Now()
	res := s.trySSHCred(context.Background(), h, p, "root", "admin")
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("每次尝试必须带超时（500ms 档），实际耗时 %v", elapsed)
	}
	if res.Kind == attemptAuthed {
		t.Fatal("无应答服务不允许判定认证通过")
	}
}
