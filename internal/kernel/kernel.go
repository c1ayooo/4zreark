// Package kernel 是 4zrecon 内核（github.com/c1ayooo/4zrecon）的唯一接入点：
// 数据库接线（intel.Store）、情报表 DDL、同步调度、模板仓同步管理器的薄封装。
// 按契约 intel-module.md §C.0，本包是唯一允许 import 4zrecon 的包，只做适配、
// 不做业务编排——归并、AI 研判、审计等编排在 service/。
//
// 依赖来源：4zrecon 以 go.mod 依赖引入（AGPL-3.0，见 NOTICE），不复制其源码；
// 唯一的例外是 intel_schema.sql——内核没有 go:embed 这份 DDL，宿主无法在运行期
// 读取模块目录里的文件，只能随本仓携带一份并在测试里与依赖版本逐字节比对
// （kernel_test.go 的 TestKernelSchemaMatchesModule），升级依赖后不一致会失败提醒。
package kernel

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/c1ayooo/4zrecon/intel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PgxPool 是适配器需要的连接池最小面（*pgxpool.Pool 满足；测试注入假实现）。
type PgxPool interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
}

// 编译期断言：生产用的 *pgxpool.Pool 满足最小面。
var _ PgxPool = (*pgxpool.Pool)(nil)

// 为什么 *pgxpool.Pool 不能直接满足 intel.DB（契约 §C.0 注释里说可以，实测不行，
// 因此按交接指示写这层适配）：
//   - pgconn.CommandTag.RowsAffected() 是单返回值，且没有 LastInsertId——
//     不满足 database/sql 的 sql.Result（RowsAffected() (int64, error)）；
//   - pgx.Rows.Close() 没有 error 返回值——不满足 intel.Rows（Close() error）。
//
// pgx.Row 只有 Scan(dest ...any) error，与 intel.Row 同形，可直接透传。
var (
	_ intel.DB   = (*pgxDB)(nil)
	_ intel.Rows = (*rowsAdapter)(nil)
)

// pgxDB 把 pgxpool 的返回形状包成 intel.DB 需要的 database/sql 形状。
// 不缓存任何状态，纯形状转换。
type pgxDB struct {
	pool PgxPool
}

// sqlResult 把 pgconn.CommandTag 适配成 sql.Result。
type sqlResult pgconn.CommandTag

func (r sqlResult) LastInsertId() (int64, error) {
	// PostgreSQL 没有 last_insert_id 语义；主键用 RETURNING 显式取。
	return 0, errors.New("pgconn.CommandTag 不提供 LastInsertId（PostgreSQL 无此语义）")
}

func (r sqlResult) RowsAffected() (int64, error) {
	return pgconn.CommandTag(r).RowsAffected(), nil
}

func (d *pgxDB) ExecContext(ctx context.Context, sql string, args ...any) (sql.Result, error) {
	tag, err := d.pool.Exec(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return sqlResult(tag), nil
}

// rowsAdapter 给 pgx.Rows 补一个 Close() error。Close 本身无返回值，
// error 语义取关闭后的 Err()（迭代错误不会被吞掉；intel 侧再查一次 Err 也幂等）。
type rowsAdapter struct {
	pgx.Rows
}

func (r *rowsAdapter) Close() error {
	r.Rows.Close()
	return r.Rows.Err()
}

func (d *pgxDB) QueryContext(ctx context.Context, sql string, args ...any) (intel.Rows, error) {
	rows, err := d.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return &rowsAdapter{Rows: rows}, nil
}

func (d *pgxDB) QueryRowContext(ctx context.Context, sql string, args ...any) intel.Row {
	// pgx.Row 的 Scan 与 intel.Row 完全同形（含无行时返回 pgx.ErrNoRows，
	// 其文案 "no rows in result set" 正是 intel.isNoRows 的判定依据）。
	return d.pool.QueryRow(ctx, sql, args...)
}

// IntelStore 用连接池组装 4zrecon 的 intel.Store（契约 §C.0 入口）。
// 形参取最小面 PgxPool 而非 *pgxpool.Pool：调用方照传 *pgxpool.Pool 不变，
// 测试则可注入假池离线验证适配语义。
func IntelStore(pool PgxPool) *intel.Store {
	return intel.New(&pgxDB{pool: pool})
}

//go:embed intel_schema.sql
var intelSchemaSQL string

// EnsureSchema 幂等执行 4zrecon 的 intel/schema.sql（vuln_cves / vuln_cpe_products /
// vuln_pocs / vuln_sync_state）。应在 main.go 的运行期幂等 DDL 阶段调用
// （装配归集成修复工，生产传 *pgxpool.Pool）。无参数的 Exec 走 pgx 简单协议，
// 可一次执行整份多语句 DDL；DDL 自身全是 IF NOT EXISTS / ADD COLUMN IF NOT
// EXISTS，重复执行安全。
func EnsureSchema(ctx context.Context, pool PgxPool) error {
	if _, err := pool.Exec(ctx, intelSchemaSQL); err != nil {
		return fmt.Errorf("执行内核情报表 DDL 失败: %w", err)
	}
	return nil
}

// GithubToken 解析内核出网（模板仓同步、PoC 检索）用的 GitHub token：
// ZRE_GITHUB_TOKEN → GithubEnvFileToken()（$HOME/.config/4zrecon/github.env 的
// GH_TOKEN）。平台统一的取号入口是 service/github_token.go 的三档解析器
// （repo_access 档：ZRE_GITHUB_TOKEN → github.env → app_settings
// github.repo_token），本函数只保留前两腿，供发布令牌链（publish_config.go /
// template_publisher.go，有意独立于统一解析器）与 main.go 装配期兜底复用；
// 签名与既有调用方不变。找不到返回空串。硬规则 6：token 不落日志、不回显，
// 调用方打日志只允许"已配置 / 未配置"。
func GithubToken() string {
	if t := strings.TrimSpace(os.Getenv("ZRE_GITHUB_TOKEN")); t != "" {
		return t
	}
	return GithubEnvFileToken()
}

// GithubEnvFileToken 读 $HOME/.config/4zrecon/github.env 的 GH_TOKEN
// （统一解析器 repo_access 链的第二腿；解析逻辑原样取自旧 GithubToken）。
// 文件不存在或没有有效条目返回空串。
func GithubEnvFileToken() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(home, ".config", "4zrecon", "github.env"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "GH_TOKEN" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if v != "" {
			return v
		}
	}
	return ""
}

// goSafe 是 service.GoSafe 的本地等价：internal 包不得 import service
// （§4.3 分层，依赖方向不可逆），后台协程在这里自带 panic 兜底。
func goSafe(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[kernel] 协程 %s panic: %v", name, r)
			}
		}()
		fn()
	}()
}
