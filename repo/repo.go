// Package repo 是数据访问层：唯一允许出现 SQL 字符串、唯一允许 import pgx 的包。
// 上层（service/）只依赖这里的接口，不直接依赖 PostgreSQL 驱动。
package repo

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/c1ayooo/4zreark/config"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound 表示记录不存在，service 层据此转成对应的业务错误。
var ErrNotFound = errors.New("record not found")

// ErrDuplicate 表示唯一约束冲突（同一模板+目标的漏洞、同一模板 ID 的 POC 等）。
var ErrDuplicate = errors.New("duplicate record")

// cst 固定用东八区算分区边界：DDL 里的分区是按 +08:00 切的。
var cst = time.FixedZone("CST", 8*3600)

// requiredTables 是启动自检要求必须存在的表。
//
// 这份清单的取舍：宁可启动时报错，也不要带着半残的库跑起来。此前只校验 8 张
// 基础表，而 schema_governance.sql 一旦回滚（它依赖 migration_assets_p0.sql 先
// 建 projects），seeds / runs / monitoring_plans 等 20 多张表全部缺失，服务却能
// 正常启动、端口正常监听，直到用户点「建项目」才报 relation "seeds" does not
// exist —— 这种"启动成功但功能静默失效"是最难排查的故障形态，所以在自检里拦掉。
var requiredTables = []string{
	// 基础域（schema_init.sql）
	"users", "tasks", "task_jobs", "scan_results",
	"vulnerabilities", "result_dedup", "token_blacklist", "schema_migrations",
	// 巡航与字典（schema_init.sql）
	"cruise_tasks", "cruise_logs", "dictionaries",
	// 资产域（migration_assets_p0.sql + schema_governance.sql）
	"projects", "sites", "raw_records", "asset_events",
	"seeds", "monitoring_plans", "runs", "run_targets", "site_endpoints",
	// 集团层与站点协作（migration_project_groups.sql / migration_site_notes.sql；
	// 与 docs/sql/apply_all.sh REQUIRED_TABLES 两处同笔）
	"project_groups", "site_notes",
	// ICP 与指纹域（migration_icp_queries.sql / schema_fingerprint.sql /
	// migration_fingerprint_candidates.sql）
	"icp_queries", "icp_filings", "fingerprint_rules", "fingerprint_candidates",
	"fingerprint_publish_log",
	// 提交哨兵域（schema_sentinel.sql；chat_tool_calls 由 migration_chat_module.sql
	// 建，与 docs/sql/apply_all.sh REQUIRED_TABLES 两处同笔——缺表拒绝启动，
	// EnsureChatSchema 不为它建表，见 repo/chat_repo.go）
	"repo", "commit", "judgment", "finding", "artifact",
	"conversation", "message", "run", "run_event", "attachment", "audit",
	"chat_tool_calls",
	// 信息收集计划与 AI 数据面（migration_collection_*.sql）
	"collection_plans", "collection_stages",
	"raw_snapshots", "ai_gate_verdicts", "ai_items", "diff_jobs",
	// 漏洞情报统一实体域（schema_init.sql vuln_intel + migration_intel_*.sql）
	"vuln_intel",
	"vuln_intel_aliases", "vuln_intel_pocs", "vuln_intel_poc_snapshots",
	"vuln_intel_http_pairs", "vuln_intel_poc_audits", "vuln_intel_exposure_queries",
	"vuln_intel_template_converts",
	// 关注 / 订阅 / 投递域（migration_watch_*.sql / migration_user_watch.sql /
	// migration_sub_rules.sql / migration_notify_deliveries.sql）
	"watch_product_groups", "watch_product_words", "user_watch_settings",
	"user_watch_groups", "watch_hits", "sub_rules", "notify_deliveries",
	// 通知域（schema_notify.sql；notify_cooldowns 由 migration_notify_cooldowns.sql
	// 与运行期 Ensure 双通道建）
	"notify_configs", "notifications", "notify_cooldowns",
	// 网络出口域（migration_proxy_nodes.sql；与 docs/sql/apply_all.sh
	// REQUIRED_TABLES 两处同笔）
	"proxy_nodes",
	// 代理型出口节点的隧道记录（migration_node_tunnels.sql；与 docs/sql/apply_all.sh
	// REQUIRED_TABLES 两处同笔）
	"node_tunnels",
	// 域名历史解析（migration_dns_history.sql；由迁移与运行期 Ensure 双通道建；
	// 与 docs/sql/apply_all.sh REQUIRED_TABLES 两处同笔）
	"dns_history",
	// 路径发布候选域（migration_dict_path_candidates.sql）
	"dict_path_candidates", "dict_publish_log",
	// 敏感规则运营、页面快照历史与异步导出中心（migration_sensitive_rules /
	// migration_site_snapshots / migration_export_jobs；与 docs/sql/apply_all.sh
	// REQUIRED_TABLES 两处同笔）
	"sensitive_rules", "site_snapshots", "export_jobs",
}

var defaultRepo *Repo

// Repo 持有连接池，是所有仓储的入口。
type Repo struct {
	pool   *pgxpool.Pool
	schema string
}

// Open 建立连接池并置为默认仓储。search_path 由 DSN 带入，保证 SQL 里不写 schema 前缀。
func Open(ctx context.Context, cfg *config.PostgresConfig) (*Repo, error) {
	if cfg == nil || cfg.Host == "" {
		return nil, errors.New("postgres 配置缺失（host 为空）")
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("解析 PostgreSQL 连接串失败: %w", err)
	}
	if cfg.MaxConns > 0 {
		poolCfg.MaxConns = int32(cfg.MaxConns)
	}
	if cfg.MinConns > 0 {
		poolCfg.MinConns = int32(cfg.MinConns)
	}
	// 默认 30s statement_timeout / 10s lock_timeout：结果写入或锁等待
	// 不能无限挂住任务消费 goroutine。
	stmtMS, lockMS := cfg.StatementTimeoutMS, cfg.LockTimeoutMS
	if stmtMS <= 0 {
		stmtMS = 30000
	}
	if lockMS <= 0 {
		lockMS = 10000
	}
	if poolCfg.ConnConfig.RuntimeParams == nil {
		poolCfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.Itoa(stmtMS)
	poolCfg.ConnConfig.RuntimeParams["lock_timeout"] = strconv.Itoa(lockMS)

	poolCfg.MaxConnLifetime = time.Hour
	poolCfg.MaxConnIdleTime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("创建连接池失败: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("连接 PostgreSQL 失败: %w", err)
	}

	r := &Repo{pool: pool, schema: cfg.Schema}
	defaultRepo = r
	return r, nil
}

// SetDefaultForTest 仅供测试置换默认仓储（如验证「数据层未就绪」分支），
// 测试结束必须还原。生产代码禁止调用——依赖注入仍是首选。
func SetDefaultForTest(r *Repo) { defaultRepo = r }

// Default 返回进程内默认仓储，供未做依赖注入的调用方使用。
func Default() *Repo { return defaultRepo }

// Pool 暴露连接池给同包内的仓储实现使用。
func (r *Repo) Pool() *pgxpool.Pool { return r.pool }

func (r *Repo) Close() {
	if r != nil && r.pool != nil {
		r.pool.Close()
	}
}

func (r *Repo) Ping(ctx context.Context) error { return r.pool.Ping(ctx) }

// SelfCheck 是交接规格 §5 的启动自检，任一项不过就返回错误（调用方以退出码 2 退出）。
func (r *Repo) SelfCheck(ctx context.Context) error {
	var one int
	if err := r.pool.QueryRow(ctx, "select 1").Scan(&one); err != nil {
		return fmt.Errorf("select 1 失败: %w", err)
	}

	var migrated bool
	if err := r.pool.QueryRow(ctx,
		`select exists (select 1 from schema_migrations where name = 'schema_init')`,
	).Scan(&migrated); err != nil {
		return fmt.Errorf("读取迁移账本失败: %w", err)
	}
	if !migrated {
		return errors.New("schema_migrations 缺少 schema_init 记录，请先执行 docs/sql/schema_init.sql")
	}

	rows, err := r.pool.Query(ctx,
		`select table_name from information_schema.tables
		  where table_schema = current_schema() and table_name = any($1::text[])`,
		requiredTables)
	if err != nil {
		return fmt.Errorf("查询表清单失败: %w", err)
	}
	found := make(map[string]bool, len(requiredTables))
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("扫描表名失败: %w", err)
		}
		found[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("遍历表清单失败: %w", err)
	}
	for _, t := range requiredTables {
		if !found[t] {
			return fmt.Errorf("缺少必需的表: %s（按 docs/sql/apply_all.sh 依次执行建库脚本；不要直接 for f in *.sql，migration_* 与 schema_* 有依赖顺序）", t)
		}
	}

	now := time.Now()
	for _, t := range []time.Time{now, now.AddDate(0, 1, 0)} {
		if err := r.EnsureMonthPartition(ctx, t); err != nil {
			return err
		}
	}
	return nil
}

// EnsureMonthPartition 保证 t 所在月份的分区存在，不存在则建（对应交接规格 §5 第 4 项）。
func (r *Repo) EnsureMonthPartition(ctx context.Context, t time.Time) error {
	y, m, _ := t.In(cst).Date()
	start := time.Date(y, m, 1, 0, 0, 0, 0, cst)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("scan_results_%04d_%02d", y, int(m))

	// 表名由上面拼出（纯数字月），仍走 Sanitize 兜一层
	ident := pgx.Identifier{name}.Sanitize()
	stmt := fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS %s PARTITION OF scan_results FOR VALUES FROM ('%s') TO ('%s')`,
		ident,
		start.Format("2006-01-02 15:04:05-07:00"),
		end.Format("2006-01-02 15:04:05-07:00"),
	)
	if _, err := r.pool.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("创建分区 %s 失败: %w", name, err)
	}
	return nil
}

// --- 仓储入口（未实现的返回 nil，逐步补齐） ---

func (r *Repo) Users() UserRepo { return &userRepo{r: r} }

func (r *Repo) Tasks() TaskRepo { return &taskRepo{r: r} }

func (r *Repo) Jobs() JobRepo { return &jobRepo{r: r} }

func (r *Repo) Results() ResultRepo { return &resultRepo{r: r} }

func (r *Repo) Vulns() VulnRepo { return &vulnRepo{r: r} }

func (r *Repo) Pocs() PocRepo { return &pocRepo{r: r} }

func (r *Repo) Plugins() PluginRepo { return &pluginRepo{r: r} }

func (r *Repo) Dictionaries() DictRepo { return &dictRepo{r: r} }

func (r *Repo) Nodes() NodeRepo { return &nodeRepo{r: r} }

func (r *Repo) Cruises() CruiseRepo { return &cruiseRepo{r: r} }

func (r *Repo) Audits() AuditRepo { return &auditRepo{r: r} }

// isUniqueViolation 判断是否唯一约束冲突。
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
