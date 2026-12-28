// weakcred_mysql.go MySQL 弱口令实连验证：经 go-sql-driver/mysql 驱动认证。
//
// 为什么用现成库（AGENTS.md 规则 13 的核查记录）：GitHub 上的弱口令实现
// （hydra 系）要么是外部二进制（本仓已定不依赖外部工具做弱口令）、要么自己
// 手写 MySQL 握手。MySQL 8 默认 caching_sha2_password 的握手含 SHA-256
// challenge + RSA 公钥交换/全量 TLS 回退，手写极易做出只支持
// mysql_native_password 的半成品（老版本能连、新版本全报「不支持」）。驱动
// 面没有更小的选择：database/sql + go-sql-driver/mysql 是事实标准，连接、
// 协商、加密回退、错误分类全在驱动内完成，本文件只做凭据迭代与结论分类。
//
// 依赖与许可核查：github.com/go-sql-driver/mysql v1.6.0——此前仅作为
// facebookincubator/nvdtools 的模块图间接引用存在于 go.sum（仅 go.mod 校验
// 和），主模块从未引入；本次新增为直接依赖。许可证 MPL-2.0（仓库 LICENSE
// 实文件核验；注意不是坊间常说的 Apache-2.0）：文件级弱 copyleft，仅修改
// 该库源码自身才有开源义务，作为 AGPL-3.0 工程的依赖使用无传染问题
// （MPL-2.0 与 GPLv3/AGPLv3 兼容是 Mozilla 官方口径）。v1.6.0（2021）已支持
// caching_sha2_password（v1.4.0 起含 RSA 公钥交换），选它与模块图既有版本
// 对齐，不引入新版本漂移。
//
// 分类口径：拨号失败/超时 = attemptNet（网络失败，不算证据）；服务端返回
// Access denied（ER 1045 / 1698，auth_socket 拒绝）= attemptAuthFail（不算
// 证据）；建连认证通过 = attemptAuthed（唯一证据）。认证通过后只查
// @@version 作证据（只读），不做任何写操作。
package vulnscan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// mysqlAccessDenied 错误码：1045 ER_ACCESS_DENIED_ERROR（口令错/无权限），
// 1698 auth_socket 类插件拒绝。两者都表示「服务端在认证层面拒绝」。
const (
	mysqlErrAccessDenied   = 1045
	mysqlErrAuthSocketDeny = 1698
)

// classifyMySQLError 把驱动返回的错误分类到 attemptKind。
// 保守原则：认不出的错误一律 attemptNet——未知 ≠ 弱口令证据。
func classifyMySQLError(err error) (attemptKind, string) {
	if err == nil {
		return attemptNet, ""
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		switch me.Number {
		case mysqlErrAccessDenied, mysqlErrAuthSocketDeny:
			return attemptAuthFail, "Access denied: " + me.Message
		}
		return attemptNet, fmt.Sprintf("MySQL 错误 %d: %s", me.Number, me.Message)
	}
	// 兜底：个别版本/代理路径下拒绝会以纯文本出现。
	if strings.Contains(err.Error(), "Access denied") {
		return attemptAuthFail, "Access denied: " + truncErr(err)
	}
	return attemptNet, truncErr(err)
}

// tryMySQLCred 用一组凭据对目标 MySQL 做一次建连认证。每次尝试限时
// s.Timeout（0 取 8s），并尊重 ctx 取消。经 mysql.NewConnector + sql.OpenDB
// 构造连接（不走 DSN 字符串拼接：用户名/口令含 @ : / ( ) 等字符时 DSN
// 解析会破，Config 结构体赋值天然二进制安全）。
func (s *WeakPasswordScanner) tryMySQLCred(ctx context.Context, host string, port int, user, pass string) credAttempt {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(host, strconv.Itoa(port))
	cfg.Timeout = timeout
	cfg.ReadTimeout = timeout
	cfg.WriteTimeout = timeout
	// AllowNativePasswords 保持驱动默认（true）；caching_sha2 由驱动自动协商。

	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return credAttempt{Kind: attemptNet, Detail: "驱动配置非法: " + truncErr(err)}
	}
	db := sql.OpenDB(connector)
	defer db.Close()

	if err := db.PingContext(cctx); err != nil {
		if ctx.Err() != nil {
			return credAttempt{Kind: attemptNet, Detail: "已取消"}
		}
		kind, detail := classifyMySQLError(err)
		return credAttempt{Kind: kind, Detail: detail}
	}

	version := ""
	_ = db.QueryRowContext(cctx, "SELECT @@version").Scan(&version)
	detail := fmt.Sprintf("认证通过: %s@%s", user, net.JoinHostPort(host, strconv.Itoa(port)))
	if version != "" {
		detail += " mysql_version=" + version
	}
	return credAttempt{Kind: attemptAuthed, Detail: detail}
}
