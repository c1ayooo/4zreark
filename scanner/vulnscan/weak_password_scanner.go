// weak_password_scanner.go 弱口令爆破（硬规则 4：危险能力默认关闭）。
//
// 默认关的落点：本扫描器只被三条显式路径调用——
//  1. POST /api/scan/weakpwd（管理员/操作员手动触发，目标过全局禁扫黑名单）；
//  2. MCP scan_weak_password（API Key 显式调用）；
//  3. 流水线 WeakCred 模块，仅 scan_types 显式勾选 weak_pwd/bruteforce 的
//     任务才装配（pipeline.ModuleSetFromScanTypes）；「信息收集」预设
//     （CollectionModuleSet）与 DefaultPipelineConfig 均不含它。
//
// 协议实现拆分在 weakcred_ssh.go（x/crypto/ssh 真实握手）、weakcred_redis.go
// （裸 RESP）、weakcred_mysql.go（go-sql-driver 驱动）与 weakcred_common.go
// （凭据迭代/结论分类）。统一约束：每次尝试带超时；每目标尝试次数封顶；
// 命中即停；网络层失败与认证失败区分——网络失败不构成弱口令证据。
package vulnscan

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/scanner/core"
)

// BruteForceResult represents brute force attack result
type BruteForceResult struct {
	Target      string       `json:"target"`
	Port        int          `json:"port"`
	Service     string       `json:"service"`
	Success     bool         `json:"success"`
	Username    string       `json:"username,omitempty"`
	Password    string       `json:"password,omitempty"`
	Attempts    int          `json:"attempts"`
	Duration    string       `json:"duration"`
	Credentials []Credential `json:"credentials,omitempty"`
	// Reachable 表示目标至少一次给出协议层应答。false = 纯网络失败
	//（端口不通/超时/对端不语），此时 Success 恒为 false——网络失败不是
	// 弱口令证据。调用方（流水线 WeakCred 模块）据此决定是否产出漏洞条目。
	Reachable bool   `json:"reachable"`
	Detail    string `json:"detail,omitempty"`
}

// Credential represents a valid credential pair
type Credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// WeakPasswordScanner handles weak password brute force
type WeakPasswordScanner struct {
	Timeout     time.Duration
	Concurrency int
	Usernames   []string
	Passwords   []string
	// MaxAttempts 单目标尝试上限，<=0 用 weakCredDefaultMaxAttempts。
	MaxAttempts int
}

// NewWeakPasswordScanner creates a new weak password scanner
func NewWeakPasswordScanner(concurrency int) *WeakPasswordScanner {
	if concurrency <= 0 {
		concurrency = 5
	}

	return &WeakPasswordScanner{
		Timeout:     core.ShortHTTPTimeout,
		Concurrency: concurrency,
		Usernames:   getUsernamesFromConfig(),
		Passwords:   getPasswordsFromConfig(),
	}
}

// getUsernamesFromConfig returns usernames from configuration
func getUsernamesFromConfig() []string {
	creds := config.GetDefaultCredentials()
	if len(creds) > 0 {
		// Extract unique usernames
		seen := make(map[string]bool)
		var usernames []string
		for _, c := range creds {
			if c.Username != "" && !seen[c.Username] {
				seen[c.Username] = true
				usernames = append(usernames, c.Username)
			}
		}
		if len(usernames) > 0 {
			return usernames
		}
	}
	// Minimal fallback
	return []string{"admin", "root", "test", "user"}
}

// getPasswordsFromConfig returns passwords from configuration
func getPasswordsFromConfig() []string {
	passwords := GetWeakPasswords()
	if len(passwords) > 0 {
		return passwords
	}
	// Minimal fallback
	return []string{"admin", "123456", "password", "root", "test"}
}

// maxAttempts 生效的单目标尝试上限。
func (s *WeakPasswordScanner) maxAttempts() int {
	if s.MaxAttempts > 0 {
		return s.MaxAttempts
	}
	return weakCredDefaultMaxAttempts
}

// stopWhenCancelled 把 ctx 取消接进 credLoop 的 stop 探针。
func stopWhenCancelled(ctx context.Context) func() bool {
	return func() bool {
		select {
		case <-ctx.Done():
			return true
		default:
			return false
		}
	}
}

// BruteForceSSH attempts SSH brute force（x/crypto/ssh 真实握手，见
// weakcred_ssh.go）。命中即停；网络失败不算弱口令证据。
func (s *WeakPasswordScanner) BruteForceSSH(ctx context.Context, host string, port int) *BruteForceResult {
	result := &BruteForceResult{
		Target:  host,
		Port:    port,
		Service: "ssh",
		Success: false,
	}

	start := time.Now()
	try := func(user, pass string) credAttempt {
		return s.trySSHCred(ctx, host, port, user, pass)
	}
	hit, attempts, reachable := credLoop(s.Usernames, nonEmpty(s.Passwords), s.maxAttempts(), stopWhenCancelled(ctx), try)
	result.Attempts = attempts
	result.Reachable = reachable
	if hit != nil {
		result.Success = true
		result.Username = hit.Username
		result.Password = hit.Password
		result.Credentials = append(result.Credentials, *hit)
		result.Detail = "SSH 弱口令命中"
	} else if !reachable && attempts > 0 {
		result.Detail = "网络层失败，未取得认证应答（不构成弱口令证据）"
	}
	result.Duration = time.Since(start).String()
	return result
}

// BruteForceMySQL attempts MySQL brute force（go-sql-driver 驱动认证，见
// weakcred_mysql.go）。命中即停；网络失败不算弱口令证据。
func (s *WeakPasswordScanner) BruteForceMySQL(ctx context.Context, host string, port int) *BruteForceResult {
	result := &BruteForceResult{
		Target:  host,
		Port:    port,
		Service: "mysql",
		Success: false,
	}

	// MySQL 用户名走服务级凭据配置（config weak_passwords.services.mysql），
	// 未配置时回落最小集合；口令沿用全局口令字典。
	mysqlUsers := s.mysqlUsernames()
	start := time.Now()
	try := func(user, pass string) credAttempt {
		return s.tryMySQLCred(ctx, host, port, user, pass)
	}
	hit, attempts, reachable := credLoop(mysqlUsers, nonEmpty(s.Passwords), s.maxAttempts(), stopWhenCancelled(ctx), try)
	result.Attempts = attempts
	result.Reachable = reachable
	if hit != nil {
		result.Success = true
		result.Username = hit.Username
		result.Password = hit.Password
		result.Credentials = append(result.Credentials, *hit)
		result.Detail = "MySQL 弱口令命中"
	} else if !reachable && attempts > 0 {
		result.Detail = "网络层失败，未取得认证应答（不构成弱口令证据）"
	}
	result.Duration = time.Since(start).String()
	return result
}

// mysqlUsernames 服务级用户字典（GetServiceCredentials），空则最小回落。
func (s *WeakPasswordScanner) mysqlUsernames() []string {
	mysqlCreds := config.GetServiceCredentials("mysql")
	seen := make(map[string]bool)
	var users []string
	for _, c := range mysqlCreds {
		if c.Username != "" && !seen[c.Username] {
			seen[c.Username] = true
			users = append(users, c.Username)
		}
	}
	if len(users) == 0 {
		users = []string{"root", "mysql", "admin"}
	}
	return users
}

// BruteForceFTP attempts FTP brute force。FTP 走纯文本协议（tryFTP 已实现
// 完整 USER/PASS 交互），同样命中即停、次数封顶；不进流水线模块（弱口令
// 模块只覆盖 SSH/MySQL/Redis），保留在手动 weakpwd 通道。
func (s *WeakPasswordScanner) BruteForceFTP(ctx context.Context, host string, port int) *BruteForceResult {
	result := &BruteForceResult{
		Target:  host,
		Port:    port,
		Service: "ftp",
		Success: false,
	}

	start := time.Now()
	try := func(user, pass string) credAttempt {
		if s.tryFTP(host, port, user, pass) {
			return credAttempt{Kind: attemptAuthed, Detail: fmt.Sprintf("FTP 登录成功: %s@%s", user, net.JoinHostPort(host, strconv.Itoa(port)))}
		}
		return credAttempt{Kind: attemptAuthFail, Detail: "FTP 登录被拒"}
	}
	hit, attempts, reachable := credLoop(s.Usernames, nonEmpty(s.Passwords), s.maxAttempts(), stopWhenCancelled(ctx), try)
	result.Attempts = attempts
	result.Reachable = reachable
	if hit != nil {
		result.Success = true
		result.Username = hit.Username
		result.Password = hit.Password
		result.Credentials = append(result.Credentials, *hit)
		result.Detail = "FTP 弱口令命中"
	}
	result.Duration = time.Since(start).String()
	return result
}

// tryFTP attempts FTP authentication
func (s *WeakPasswordScanner) tryFTP(host string, port int, username, password string) bool {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, s.Timeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)

	// Read welcome banner
	conn.SetReadDeadline(time.Now().Add(s.Timeout))
	banner, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "220") {
		return false
	}

	// Send USER command
	fmt.Fprintf(conn, "USER %s\r\n", username)
	conn.SetReadDeadline(time.Now().Add(s.Timeout))
	response, err := reader.ReadString('\n')
	if err != nil {
		return false
	}

	// Check if password needed
	if !strings.HasPrefix(response, "331") {
		return false
	}

	// Send PASS command
	fmt.Fprintf(conn, "PASS %s\r\n", password)
	conn.SetReadDeadline(time.Now().Add(s.Timeout))
	response, err = reader.ReadString('\n')
	if err != nil {
		return false
	}

	// Check if login successful
	if strings.HasPrefix(response, "230") {
		fmt.Fprintf(conn, "QUIT\r\n")
		return true
	}

	return false
}

// BruteForceRedis attempts Redis brute force（裸 RESP，见 weakcred_redis.go）。
// 空口令优先（未授权访问检测），命中即停；网络失败不算弱口令证据。
func (s *WeakPasswordScanner) BruteForceRedis(ctx context.Context, host string, port int) *BruteForceResult {
	result := &BruteForceResult{
		Target:  host,
		Port:    port,
		Service: "redis",
		Success: false,
	}

	start := time.Now()
	// 口令序列：空口令（未授权检查）打头，字典口令随后；重复的空口令去重。
	passes := make([]string, 0, len(s.Passwords)+1)
	seen := make(map[string]bool)
	for _, p := range append([]string{""}, s.Passwords...) {
		if !seen[p] {
			seen[p] = true
			passes = append(passes, p)
		}
	}
	try := func(_, pass string) credAttempt {
		return s.tryRedisCred(ctx, host, port, "", pass)
	}
	hit, attempts, reachable := credLoop(nil, passes, s.maxAttempts(), stopWhenCancelled(ctx), try)
	result.Attempts = attempts
	result.Reachable = reachable
	if hit != nil {
		result.Success = true
		result.Username = ""
		result.Password = hit.Password
		result.Credentials = append(result.Credentials, Credential{
			Username: "",
			Password: hit.Password,
		})
		if hit.Password == "" {
			result.Password = "(no password)"
			result.Credentials[0].Password = "(no password)"
		}
		result.Detail = "Redis 弱口令/未授权访问命中"
	} else if !reachable && attempts > 0 {
		result.Detail = "网络层失败，未取得认证应答（不构成弱口令证据）"
	}
	result.Duration = time.Since(start).String()
	return result
}
