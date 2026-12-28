package vulnscan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// ── classifyMySQLError：错误分类（网络失败 ≠ 弱口令证据） ──

func TestClassifyMySQLErrorAccessDenied(t *testing.T) {
	// ER 1045：口令错/无权限——认证层拒绝，不是弱口令证据但目标可达。
	err := &mysql.MySQLError{Number: 1045, Message: "Access denied for user 'root'@'1.2.3.4' (using password: YES)"}
	kind, detail := classifyMySQLError(err)
	if kind != attemptAuthFail {
		t.Fatalf("1045 应归类为认证失败，got %v (%s)", kind, detail)
	}
	// ER 1698：auth_socket 类插件拒绝，同为认证层拒绝。
	kind, _ = classifyMySQLError(&mysql.MySQLError{Number: 1698, Message: "Access denied for user 'root'@'localhost'"})
	if kind != attemptAuthFail {
		t.Fatalf("1698 应归类为认证失败，got %v", kind)
	}
}

func TestClassifyMySQLErrorOtherServerErrors(t *testing.T) {
	// 非认证类服务端错误（如 1064 语法错）一律不构成证据。
	kind, _ := classifyMySQLError(&mysql.MySQLError{Number: 1064, Message: "syntax error"})
	if kind != attemptNet {
		t.Fatalf("未知服务端错误应保守归类为网络失败，got %v", kind)
	}
}

func TestClassifyMySQLErrorNetworkFailures(t *testing.T) {
	cases := map[string]error{
		"连接拒绝": &net.OpError{Op: "dial", Err: errors.New("connect: connection refused")},
		"超时":   context.DeadlineExceeded,
		"连接失效": mysql.ErrInvalidConn,
		"未知错误": errors.New("malformed handshake"),
	}
	for name, err := range cases {
		kind, _ := classifyMySQLError(err)
		if kind != attemptNet {
			t.Fatalf("%s（%v）应归类为网络失败，got %v", name, err, kind)
		}
	}
}

func TestClassifyMySQLErrorTextFallback(t *testing.T) {
	// 个别路径拒绝以纯文本出现：文本含 Access denied 也要归认证失败。
	kind, _ := classifyMySQLError(errors.New("Error 1045 (28000): Access denied for user 'x'@'y' (using password: YES)"))
	if kind != attemptAuthFail {
		t.Fatalf("文本 Access denied 应归类为认证失败，got %v", kind)
	}
}

func TestClassifyMySQLErrorNil(t *testing.T) {
	kind, _ := classifyMySQLError(nil)
	if kind != attemptNet {
		t.Fatalf("nil 错误应保守归类，got %v", kind)
	}
}

// ── 对非 MySQL 服务的实连验证：绝不允许判定认证通过 ──

func TestTryMySQLAgainstGarbageService(t *testing.T) {
	addr := garbageListener(t, "HTTP/1.1 200 OK\r\n\r\n")
	h, p := splitAddr(t, addr)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second}
	res := s.tryMySQLCred(context.Background(), h, p, "root", "admin")
	if res.Kind == attemptAuthed {
		t.Fatalf("非 MySQL 服务绝不允许判定认证通过: %+v", res)
	}
}

func TestTryMySQLConnectionRefused(t *testing.T) {
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second}
	res := s.tryMySQLCred(context.Background(), host, port, "root", "admin")
	if res.Kind != attemptNet {
		t.Fatalf("端口不通应归类为网络失败，got %+v", res)
	}
}

func TestBruteForceMySQLResultAssembly(t *testing.T) {
	// 结果组装与「网络失败不算证据」端到端（不起新真 MySQL 服务）。
	host, port := refusedPort(t)
	s := &WeakPasswordScanner{Timeout: 2 * time.Second, Usernames: []string{"root"}, Passwords: []string{"a"}}
	res := s.BruteForceMySQL(context.Background(), host, port)
	if res.Service != "mysql" || res.Success || res.Reachable {
		t.Fatalf("结果字段错误: %+v", res)
	}
}

func TestMySQLUsernamesFallback(t *testing.T) {
	s := &WeakPasswordScanner{}
	users := s.mysqlUsernames()
	if len(users) == 0 {
		t.Fatal("无服务级配置时应回落最小用户集")
	}
}
