package vulnscan

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ── RESP 编解码（纯函数） ──

func TestRESPEncode(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"PING", []string{"PING"}, "*1\r\n$4\r\nPING\r\n"},
		{"AUTH 单口令", []string{"AUTH", "123456"}, "*2\r\n$4\r\nAUTH\r\n$6\r\n123456\r\n"},
		{"AUTH 用户+口令", []string{"AUTH", "default", "123456"}, "*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$6\r\n123456\r\n"},
		{"INFO server", []string{"INFO", "server"}, "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"},
		// 二进制安全：口令含 CRLF/空格/引号时按字节长度前缀成帧，不破帧。
		{"口令含 CRLF", []string{"AUTH", "pa\r\nss word"}, "*2\r\n$4\r\nAUTH\r\n$11\r\npa\r\nss word\r\n"},
		{"口令含引号与中文", []string{"AUTH", "p'\"@密"}, "*2\r\n$4\r\nAUTH\r\n$7\r\np'\"@密\r\n"}, // 密=3 字节，共 7
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := string(respEncode(c.args...))
			if got != c.want {
				t.Fatalf("编码不符\n want=%q\n got =%q", c.want, got)
			}
		})
	}
}

func TestRESPReadReply(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"简单串", "+OK\r\n", "+OK"},
		{"错误回复原样返回", "-WRONGPASS invalid\r\n", "-WRONGPASS invalid"},
		{"整数", ":123\r\n", ":123"},
		{"批量串", "$6\r\nfoobar\r\n", "$foobar"},
		{"nil 批量串", "$-1\r\n", "$-1"},
		{"数组", "*2\r\n+OK\r\n-ERR x\r\n", "*+OK|-ERR x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := respReadReply(bufio.NewReader(strings.NewReader(c.in)))
			if err != nil {
				t.Fatalf("解析 %q 失败: %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("解析 %q 应得 %q，got %q", c.in, c.want, got)
			}
		})
	}
}

func TestRESPReadReplyTransportError(t *testing.T) {
	// 截断的响应必须返回传输层错误（而不是半条协议回复）。
	if _, err := respReadReply(bufio.NewReader(strings.NewReader("$6\r\nfoo"))); err == nil {
		t.Fatal("截断的批量串应报错")
	}
	if _, err := respReadReply(bufio.NewReader(strings.NewReader(""))); err == nil {
		t.Fatal("空流应报错")
	}
}

// ── 假 TCP 服务（复用同一 RESP 语义） ──

// fakeRedis 假 Redis 服务端：按 requirepass 决定认证语义。
//
//	requirepass==""（无口令）：AUTH 回 -ERR ... no password is set，PING 回 +PONG。
//	requirepass 有值：未认证时 PING 回 -NOAUTH；AUTH 口令对回 +OK，错回 -WRONGPASS。
func fakeRedis(t *testing.T, requirepass string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起假 Redis 失败: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveFakeRedis(conn, requirepass)
		}
	}()
	return l.Addr().String()
}

func serveFakeRedis(conn net.Conn, requirepass string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	authed := requirepass == ""
	for {
		args, err := readRESPRequest(br)
		if err != nil {
			return
		}
		if len(args) == 0 {
			return
		}
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			if requirepass == "" {
				io.WriteString(conn, "-ERR Client sent AUTH, but no password is set. Did you mean AUTH <username> <password>?\r\n")
				continue
			}
			given := args[len(args)-1]
			if given == requirepass {
				authed = true
				io.WriteString(conn, "+OK\r\n")
			} else {
				io.WriteString(conn, "-WRONGPASS invalid username-password pair or user is disabled.\r\n")
			}
		case "PING":
			if !authed {
				io.WriteString(conn, "-NOAUTH Authentication required.\r\n")
				continue
			}
			io.WriteString(conn, "+PONG\r\n")
		case "INFO":
			if !authed {
				io.WriteString(conn, "-NOAUTH Authentication required.\r\n")
				continue
			}
			body := "redis_version:7.2.4\r\n"
			io.WriteString(conn, "$"+strconv.Itoa(len(body))+"\r\n"+body+"\r\n")
		default:
			io.WriteString(conn, "-ERR unknown command\r\n")
		}
	}
}

// readRESPRequest 服务端按 RESP 解析一条请求（与 respEncode 对偶）。
func readRESPRequest(br *bufio.Reader) ([]string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, io.ErrUnexpectedEOF
	}
	n, perr := strconv.Atoi(strings.TrimPrefix(line, "*"))
	if perr != nil {
		return nil, io.ErrUnexpectedEOF
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hl, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hl = strings.TrimRight(hl, "\r\n")
		if !strings.HasPrefix(hl, "$") {
			return nil, io.ErrUnexpectedEOF
		}
		l, perr := strconv.Atoi(strings.TrimPrefix(hl, "$"))
		if perr != nil {
			return nil, io.ErrUnexpectedEOF
		}
		buf := make([]byte, l+2) // 内容 + CRLF
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

func newRedisScanner() *WeakPasswordScanner {
	return &WeakPasswordScanner{Timeout: 2 * time.Second, MaxAttempts: 10}
}

// ── tryRedisCred：四条路径 ──

func TestTryRedisUnauthorizedEmptyPassword(t *testing.T) {
	addr := fakeRedis(t, "")
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), h, p, "", "")
	if res.Kind != attemptAuthed {
		t.Fatalf("无口令实例空口令 PING 应命中（未授权访问），got %+v", res)
	}
	if !strings.Contains(res.Detail, "未授权") {
		t.Fatalf("detail 应标注未授权访问，got %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "redis_version=7.2.4") {
		t.Fatalf("detail 应带版本证据，got %q", res.Detail)
	}
}

func TestTryRedisAuthOK(t *testing.T) {
	addr := fakeRedis(t, "123456")
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), h, p, "", "123456")
	if res.Kind != attemptAuthed {
		t.Fatalf("正确口令应命中，got %+v", res)
	}
}

func TestTryRedisAuthFailWrongPassword(t *testing.T) {
	addr := fakeRedis(t, "123456")
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), h, p, "", "wrongpass")
	if res.Kind != attemptAuthFail {
		t.Fatalf("错误口令应归类为认证失败（非证据），got %+v", res)
	}
	if strings.Contains(res.Detail, "WRONGPASS") == false {
		t.Fatalf("detail 应含服务端拒绝原因，got %q", res.Detail)
	}
}

func TestTryRedisNoAuthRequiredEmptyPassword(t *testing.T) {
	// 实例设了口令、空口令直接 PING：-NOAUTH → 认证失败（不是证据）。
	addr := fakeRedis(t, "123456")
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), h, p, "", "")
	if res.Kind != attemptAuthFail {
		t.Fatalf("设防实例空口令应认证失败，got %+v", res)
	}
}

func TestTryRedisBinarySafePassword(t *testing.T) {
	// 口令含 \r\n：RESP 长度前缀必须保住帧；旧实现（fmt %s 拼包）在此会破。
	tricky := "pa\r\nss word"
	addr := fakeRedis(t, tricky)
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), h, p, "", tricky)
	if res.Kind != attemptAuthed {
		t.Fatalf("二进制安全口令应命中，got %+v", res)
	}
}

func TestTryRedisConnectionRefused(t *testing.T) {
	host, port := refusedPort(t)
	s := newRedisScanner()
	res := s.tryRedisCred(context.Background(), host, port, "", "x")
	if res.Kind != attemptNet {
		t.Fatalf("端口不通应归类为网络失败，got %+v", res)
	}
}

func TestBruteForceRedisStopsOnHit(t *testing.T) {
	addr := fakeRedis(t, "123456")
	h, p := splitAddr(t, addr)
	s := newRedisScanner()
	s.Passwords = []string{"admin", "123456", "root", "password"}
	res := s.BruteForceRedis(context.Background(), h, p)
	if !res.Success {
		t.Fatalf("应命中弱口令 123456，got %+v", res)
	}
	if res.Password != "123456" {
		t.Fatalf("命中的口令应为 123456，got %q", res.Password)
	}
	// 空口令 + admin + 123456 = 3 次即停；不允许把字典跑完。
	if res.Attempts != 3 {
		t.Fatalf("命中即停：应尝试 3 次，got %d", res.Attempts)
	}
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("拆地址失败: %v", err)
	}
	port, _ := strconv.Atoi(p)
	return h, port
}
