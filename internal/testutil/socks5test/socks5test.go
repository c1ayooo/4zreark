// Package socks5test 是测试用的最小 SOCKS5 服务端（RFC 1928 ＋ RFC 1929 用户名 /
// 口令认证），只在测试里充当「rem 出口型客户端」的替身：pier 引擎的数据面探测与
// service 的隧道探活都是「带凭据握手 ＋ 经 SOCKS5 连一次目标」，这里原样实现，
// 把 CONNECT 请求转给真实目标。
//
// 不是通用代理：不处理 BIND / UDP，不限速，只为测试存在。
package socks5test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Server 是一个运行中的测试 SOCKS5 服务端。
type Server struct {
	ln   net.Listener
	user string
	pass string

	mu       sync.Mutex
	requests []string // 收到的 CONNECT 目标（host:port）
	authFail int      // 凭据错误的握手次数
}

// Start 在 127.0.0.1 的随机端口起一个服务端；t 结束时停掉。user / pass 为空表示
// 不要求认证。
func Start(t testing.TB, user, pass string) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听回环端口失败: %v", err)
	}
	s := &Server{ln: ln, user: user, pass: pass}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	return s
}

// Addr 返回 host:port。
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Port 返回监听端口。
func (s *Server) Port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

// Requests 返回收到的 CONNECT 目标列表（按到达顺序）。
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// AuthFailures 返回凭据错误的握手次数。
func (s *Server) AuthFailures() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authFail
}

// Listen 在指定地址起服务端（协程内运行，ctx 结束即停）。go
func Listen(ctx context.Context, addr, user, pass string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, user: user, pass: pass}
	go func() { _ = s.serve(ctx) }()
	return s, nil
}

func (s *Server) serve(ctx context.Context) error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
			_ = s.handle(conn)
		}()
		select {
		case <-ctx.Done():
			_ = s.ln.Close()
			return ctx.Err()
		default:
		}
	}
}

func (s *Server) handle(conn net.Conn) error {
	// 1) 版本与方法协商：只提供用户名/口令认证（0x02）
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 0x05 {
		return errors.New("不是 SOCKS5")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	offer := byte(0x00)
	if s.user != "" || s.pass != "" {
		offer = 0x02
	}
	supported := false
	for _, m := range methods {
		if m == offer {
			supported = true
		}
	}
	if !supported {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return errors.New("客户端不提供支持的认证方式")
	}
	if _, err := conn.Write([]byte{0x05, offer}); err != nil {
		return err
	}
	// 2) 用户名 / 口令子协商（RFC 1929）
	if offer == 0x02 {
		var v [2]byte
		if _, err := io.ReadFull(conn, v[:]); err != nil || v[0] != 0x01 {
			return errors.New("认证子协商格式错误")
		}
		user := make([]byte, v[1])
		if _, err := io.ReadFull(conn, user); err != nil {
			return err
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return err
		}
		pass := make([]byte, pl[0])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return err
		}
		if string(user) != s.user || string(pass) != s.pass {
			s.mu.Lock()
			s.authFail++
			s.mu.Unlock()
			_, _ = conn.Write([]byte{0x01, 0x01})
			return errors.New("凭据错误")
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return err
		}
	}
	// 3) 请求：只接 CONNECT
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return errors.New("只支持 CONNECT")
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		var a [4]byte
		if _, err := io.ReadFull(conn, a[:]); err != nil {
			return err
		}
		host = net.IP(a[:]).String()
	case 0x03: // 域名
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return err
		}
		host = string(name)
	case 0x04: // IPv6
		var a [16]byte
		if _, err := io.ReadFull(conn, a[:]); err != nil {
			return err
		}
		host = net.IP(a[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return errors.New("不支持的地址类型")
	}
	var p [2]byte
	if _, err := io.ReadFull(conn, p[:]); err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(p[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	s.mu.Lock()
	s.requests = append(s.requests, target)
	s.mu.Unlock()

	upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		// 0x05 连接被拒
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("连不上 %s: %w", target, err)
	}
	defer upstream.Close()
	// 成功：BND.ADDR 全零即可（测试不关心）
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	// 双向搬运；任一方向结束即收工（测试客户端通常发完就关）
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
	return nil
}
