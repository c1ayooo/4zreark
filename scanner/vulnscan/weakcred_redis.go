// weakcred_redis.go Redis 弱口令实连验证：裸 RESP 协议（AUTH / PING），零依赖。
//
// 协议实现只有 AUTH/PING/INFO 需要的最小子集：请求侧二进制安全的内联数组
// 编码（口令含 \r\n、空格、引号也不破帧——长度前缀按字节计），响应侧解析
// +简单串 / -错误 / :整数 / $批量 / *数组。internal/creds/dbprobe.go 的
// verifyRedis 是「单组已存凭据的验证」，与本文件的字典迭代分工不同；协议
// 语义（无密码实例的 PING/NOAUTH 判定）与其保持一致。
//
// 分类口径：拨号失败 = attemptNet；AUTH 被拒 / PING 得 -NOAUTH = attemptAuthFail
// （目标活着、口令不对或确实设了防——都不是证据）；AUTH 后 PING 通，或空口令
// 直接 PING 通（未授权访问）= attemptAuthed（证据）。每次尝试带硬期限。
package vulnscan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// respEncode RESP 请求编码：*N\r\n 后逐个 $len\r\n<bytes>\r\n。
// 按字节长度前缀编码，参数含任何字节序列都安全。
func respEncode(args ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return []byte(b.String())
}

// respMaxReply 单次响应读取上限（INFO server 可达数 KB，其余都是短回复）。
const respMaxReply = 1 << 20

// respReadReply 读一条 RESP 响应。传输层错误返回 error；协议层错误回复（-）
// 以 "-" 前缀字符串返回，由调用方分类（认证失败 ≠ 网络失败）。
func respReadReply(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("空 RESP 响应")
	}
	switch line[0] {
	case '+', ':':
		return line, nil
	case '-':
		return line, nil
	case '$':
		n, perr := strconv.Atoi(strings.TrimPrefix(line, "$"))
		if perr != nil {
			return "", fmt.Errorf("RESP 批量串长度非法: %s", line)
		}
		if n < 0 {
			return "$-1", nil // nil 批量串
		}
		if n > respMaxReply {
			return "", errors.New("RESP 响应超限")
		}
		buf := make([]byte, n+2) // 内容 + CRLF
		if _, err := readFull(br, buf); err != nil {
			return "", err
		}
		return "$" + string(buf[:n]), nil
	case '*':
		n, perr := strconv.Atoi(strings.TrimPrefix(line, "*"))
		if perr != nil || n < 0 {
			return "", fmt.Errorf("RESP 数组长度非法: %s", line)
		}
		parts := make([]string, 0, n)
		for i := 0; i < n; i++ {
			sub, err := respReadReply(br)
			if err != nil {
				return "", err
			}
			parts = append(parts, sub)
		}
		return "*" + strings.Join(parts, "|"), nil
	default:
		return "", fmt.Errorf("未知 RESP 类型: %q", line[0])
	}
}

// readFull 读满 len(buf) 字节（io.ReadFull 语义，独立出来便于测试桩复用）。
func readFull(br *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := br.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// tryRedisCred 用一个口令做一次 AUTH+PING 实连验证。pass == "" 时不发 AUTH，
// 直接 PING——PING 通即「未授权访问」。每次尝试限时 s.Timeout（0 取 5s），
// 并尊重 ctx 取消。
func (s *WeakPasswordScanner) tryRedisCred(ctx context.Context, host string, port int, user, pass string) credAttempt {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return credAttempt{Kind: attemptNet, Detail: "已取消"}
		}
		return credAttempt{Kind: attemptNet, Detail: "TCP 连接失败: " + truncErr(err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReaderSize(conn, 4096)

	write := func(cmd ...string) error {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err := conn.Write(respEncode(cmd...))
		return err
	}
	ask := func(cmd ...string) (string, error) {
		if err := write(cmd...); err != nil {
			return "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		return respReadReply(br)
	}

	// 有口令先 AUTH（用户名空 = Redis <6 单口令模式）。AUTH 报「no password
	// is set」说明实例没设口令——未授权访问，按命中处理。
	if pass != "" {
		var authArgs []string
		if user != "" {
			authArgs = []string{"AUTH", user, pass}
		} else {
			authArgs = []string{"AUTH", pass}
		}
		resp, err := ask(authArgs...)
		if err != nil {
			return credAttempt{Kind: attemptNet, Detail: "协议交互失败: " + truncErr(err)}
		}
		if strings.HasPrefix(resp, "-") {
			if strings.Contains(resp, "no password is set") {
				return credAttempt{Kind: attemptAuthed, Detail: "未授权访问（实例未设置口令）@" + addr}
			}
			return credAttempt{Kind: attemptAuthFail, Detail: "AUTH 被拒: " + resp}
		}
		if !strings.HasPrefix(resp, "+OK") {
			return credAttempt{Kind: attemptAuthFail, Detail: "AUTH 异常应答: " + resp}
		}
	}

	// PING 是唯一证据面：空口令能 PING 通 = 未授权；带口令 AUTH 后能 PING
	// 通 = 弱口令实锤。
	resp, err := ask("PING")
	if err != nil {
		return credAttempt{Kind: attemptNet, Detail: "协议交互失败: " + truncErr(err)}
	}
	if strings.HasPrefix(resp, "-") {
		if pass == "" && strings.Contains(strings.ToUpper(resp), "NOAUTH") {
			// 实例设了口令，空口令当然不行——不是证据。
			return credAttempt{Kind: attemptAuthFail, Detail: "实例要求认证: " + resp}
		}
		return credAttempt{Kind: attemptAuthFail, Detail: "PING 被拒: " + resp}
	}
	if resp != "+PONG" {
		return credAttempt{Kind: attemptAuthFail, Detail: "PING 异常应答: " + resp}
	}

	detail := fmt.Sprintf("PING 通 @%s", addr)
	if pass == "" {
		detail = "未授权访问（空口令可执行命令）@" + addr
	}
	// 版本号顺手采集（INFO server 只读），失败不影响结论。
	if info, err := ask("INFO", "server"); err == nil && strings.HasPrefix(info, "$") {
		for _, ln := range strings.Split(strings.TrimPrefix(info, "$"), "\n") {
			if v := strings.TrimPrefix(strings.TrimSpace(ln), "redis_version:"); v != strings.TrimSpace(ln) {
				detail += " redis_version=" + v
			}
		}
	}
	return credAttempt{Kind: attemptAuthed, Detail: detail}
}
