// weakcred_ssh.go SSH 弱口令实连验证：golang.org/x/crypto/ssh 真实握手认证。
//
// 依赖说明（AGENTS.md 规则 13）：x/crypto v0.58.0 是本仓 go.mod 的直接依赖
// （api/node_tunnel.go、internal/creds/* 已在用 x/crypto/ssh），无新增依赖。
//
// 与 internal/creds.VerifySSH 的分工：那边是「已存托管凭据的实连验证」，
// 走 TOFU known-hosts（SSHHostKeyCallback，凭据可信、主机必须验明正身）；
// 这里是「对授权扫描目标跑凭据字典」，主机不在托管台账里，落 TOFU 会把
// 任意扫描目标指纹写进凭据验证链、污染审计语义。因此本文件用一次性回调
// 只采集主机指纹作证据、不验不存；口令全部来自字典/任务词表（临时输入，
// 非托管凭据，不留存），被中间人看到不构成平台凭据泄露面。
//
// 分类口径：TCP 未建立（拨号/超时/DNS 失败）= attemptNet（网络失败，不算
// 证据）；TCP 建立后的握手失败或认证拒绝 = attemptAuthFail（不算证据）；
// 认证通过 = attemptAuthed（唯一证据）。认证成功后立即断开，不执行任何命令
// ——命令级权限面探测是 VerifySSH（托管凭据）的职责。
package vulnscan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// trySSHCred 用一组凭据对目标 SSH 做一次真实握手认证。每次尝试限时 s.Timeout
// （0 时取 8s），并尊重 ctx 取消。
func (s *WeakPasswordScanner) trySSHCred(ctx context.Context, host string, port int, user, pass string) credAttempt {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// 拨号：ctx 取消/超时/DNS/拒绝都归网络层失败。
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return credAttempt{Kind: attemptNet, Detail: "已取消"}
		}
		return credAttempt{Kind: attemptNet, Detail: "TCP 连接失败: " + truncErr(err)}
	}
	defer conn.Close()
	// 握手没有 ctx 参数，用连接硬期限兜底，防恶意对端拖住每次尝试。
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var (
		fingerprint string
		banner      string
	)
	hostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		// 只采集指纹作证据：扫描目标不在托管台账，不验不存（见文件头说明）。
		fingerprint = ssh.FingerprintSHA256(key)
		return nil
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: hostKeyCB,
		Timeout:         timeout,
		BannerCallback: func(b string) error {
			banner = firstLine(b)
			return nil
		},
	}

	sconn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return credAttempt{Kind: attemptAuthFail, Detail: "SSH 握手/认证未通过: " + truncErr(err)}
	}
	defer sconn.Close()
	_ = chans
	_ = reqs

	if banner == "" {
		banner = firstLine(string(sconn.ServerVersion()))
	}
	detail := fmt.Sprintf("认证通过: %s@%s", user, addr)
	if banner != "" {
		detail += " banner=" + banner
	}
	if fingerprint != "" {
		detail += " hostkey=" + fingerprint
	}
	return credAttempt{Kind: attemptAuthed, Detail: detail}
}

// truncErr 错误摘要单行化并截断，防 banner/错误串把日志与漏洞明细撑爆。
func truncErr(err error) string {
	return firstLine(err.Error())
}

// firstLine 取首行并截断。
func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			s = s[:i]
			break
		}
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
