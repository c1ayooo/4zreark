package repo

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// GitHub 监控（迁移自 4zreco/internal/githubleak）：
// findings/candidates/runs/suppressions 四张表由 githubleak.Store（database/sql）自建自管；
// 这里只管 4zreark 侧的项目绑定——规则（项目 ID + 关键词）与开关设置。
// 规则名落库时带项目名前缀（「{项目名}: {规则名}」），findings.rule_name 可溯源到项目。

type GitHubMonitorRule struct {
	ID        int64     `json:"id"`
	ProjectID int64     `json:"project_id"`
	Name      string    `json:"name"`
	Keywords  []string  `json:"keywords"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// GitHubMonitorSettings 项目监控设置——现在只承载资产组的参与开关。全局运行
// 参数（轮询间隔、误报治理、动态规则）在 app_settings 键 github.monitor.runtime
// （service.loadGitHubMonitorGlobals），token 与高级列留在表里但不读不写
// （既有表不做破坏性 DDL）。
type GitHubMonitorSettings struct {
	ProjectID int64     `json:"project_id"`
	Enabled   bool      `json:"enabled"`
	Updated   time.Time `json:"updated,omitempty"`
}

type GitHubMonitorRepo interface {
	ListRules(ctx context.Context, projectID int64) ([]GitHubMonitorRule, error)
	CreateRule(ctx context.Context, r *GitHubMonitorRule) (*GitHubMonitorRule, error)
	UpdateRule(ctx context.Context, r *GitHubMonitorRule) (*GitHubMonitorRule, error)
	DeleteRule(ctx context.Context, projectID, ruleID int64) error
	// ListAllEnabledRules 全部启用规则（监控循环同步用，跨项目）。
	// 项目开关的参与口径是 coalesce(s.enabled, true)：没保存过设置的资产组
	// 默认参与监控，只有显式关掉开关的才排除。
	ListAllEnabledRules(ctx context.Context) ([]GitHubMonitorRule, error)
	GetSettings(ctx context.Context, projectID int64) (*GitHubMonitorSettings, error)
	// HasSettings 该项目是否保存过监控设置行。GetSettings 对缺行返回零值结构
	// （Enabled=false），与 ListAllEnabledRules 的 coalesce(s.enabled, true) 口径
	// 矛盾——未动过开关的资产组实际在参与监控，面板却会显示「已暂停」；
	// 面板的「监控中/已暂停」要按行存在性算有效值（effective_enabled）。
	HasSettings(ctx context.Context, projectID int64) (bool, error)
	UpsertSettings(ctx context.Context, s *GitHubMonitorSettings) error
	ProjectName(ctx context.Context, projectID int64) (string, error)
	// EnsureSchema 建表与补列（幂等 DDL）。各读写方法首次调用时也会自动执行；
	// 导出给启动流程用：M13 凭据迁移在 GitHub 监控首次使用之前就读监控设置表，
	// 全新库上要先把表建好。
	EnsureSchema(ctx context.Context) error
}

type githubMonitorRepo struct{ r *Repo }

func (r *Repo) GitHubMonitor() GitHubMonitorRepo { return &githubMonitorRepo{r: r} }

var (
	githubMonitorEnsureMu sync.Mutex
	githubMonitorEnsureOk bool
)

// ensureSchema 建表与补列（幂等 DDL）。成功后进程内不再重复执行：
// 此前每次 ListRules/写路径都执行 9 条 DDL，热路径上反复拿锁执行。
// 失败不置成功标记，下次调用重试。
func (g *githubMonitorRepo) ensureSchema(ctx context.Context) error {
	githubMonitorEnsureMu.Lock()
	defer githubMonitorEnsureMu.Unlock()
	if githubMonitorEnsureOk {
		return nil
	}
	if err := g.ensureSchemaDo(ctx); err != nil {
		return err
	}
	githubMonitorEnsureOk = true
	return nil
}

// EnsureSchema 是 ensureSchema 的导出包装，供启动流程在首次使用之前建表。
func (g *githubMonitorRepo) EnsureSchema(ctx context.Context) error { return g.ensureSchema(ctx) }

func (g *githubMonitorRepo) ensureSchemaDo(ctx context.Context) error {
	_, err := g.r.pool.Exec(ctx, `
create table if not exists github_monitor_rules (
	id bigserial primary key,
	project_id bigint not null references projects(id) on delete cascade,
	name text not null,
	keywords jsonb not null default '[]',
	enabled boolean not null default true,
	created_at timestamptz not null default now()
);
create table if not exists github_monitor_settings (
	project_id bigint primary key references projects(id) on delete cascade,
	enabled boolean not null default false,
	token text not null default '',
	interval_seconds int not null default 0,
	updated timestamptz not null default now()
);
-- 高级误报治理与动态规则列（迁移自 4zreco 的设置面；幂等补列，老库无痛升级）
alter table github_monitor_settings add column if not exists repo_max_age_days int not null default 0;
alter table github_monitor_settings add column if not exists lookback_days int not null default 0;
alter table github_monitor_settings add column if not exists boilerplate_repos int not null default 0;
alter table github_monitor_settings add column if not exists blob_rescan boolean not null default true;
alter table github_monitor_settings add column if not exists max_blob_rescans_per_rule int not null default 0;
alter table github_monitor_settings add column if not exists extra_rules_path text not null default '';
alter table github_monitor_settings add column if not exists notify_enabled boolean not null default true;
-- interval_seconds 等高级列已退役（全局参数在 app_settings github.monitor.runtime），
-- 列保留防破坏性 DDL；启动迁移 MigrateGitHubMonitorGlobals 把存量非默认值搬进该键。`)
	return err
}

func (g *githubMonitorRepo) ListRules(ctx context.Context, projectID int64) ([]GitHubMonitorRule, error) {
	if err := g.ensureSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := g.r.pool.Query(ctx, `
select id, project_id, name, coalesce(keywords, '[]'::jsonb), enabled, created_at
from github_monitor_rules where project_id = $1 order by id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubMonitorRule{}
	for rows.Next() {
		var r GitHubMonitorRule
		var kw []byte
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.Name, &kw, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(kw, &r.Keywords)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (g *githubMonitorRepo) CreateRule(ctx context.Context, r *GitHubMonitorRule) (*GitHubMonitorRule, error) {
	if err := g.ensureSchema(ctx); err != nil {
		return nil, err
	}
	kw, _ := json.Marshal(r.Keywords)
	err := g.r.pool.QueryRow(ctx, `
insert into github_monitor_rules (project_id, name, keywords, enabled)
values ($1,$2,$3,$4) returning id, created_at`, r.ProjectID, r.Name, kw, r.Enabled).
		Scan(&r.ID, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (g *githubMonitorRepo) UpdateRule(ctx context.Context, r *GitHubMonitorRule) (*GitHubMonitorRule, error) {
	kw, _ := json.Marshal(r.Keywords)
	tag, err := g.r.pool.Exec(ctx, `
update github_monitor_rules set name=$2, keywords=$3, enabled=$4
where id=$1 and project_id=$5`, r.ID, r.Name, kw, r.Enabled, r.ProjectID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return r, nil
}

func (g *githubMonitorRepo) DeleteRule(ctx context.Context, projectID, ruleID int64) error {
	_, err := g.r.pool.Exec(ctx, `delete from github_monitor_rules where id=$1 and project_id=$2`, ruleID, projectID)
	return err
}

func (g *githubMonitorRepo) ListAllEnabledRules(ctx context.Context) ([]GitHubMonitorRule, error) {
	if err := g.ensureSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := g.r.pool.Query(ctx, `
select r.id, r.project_id, p.name || ': ' || r.name, coalesce(r.keywords,'[]'::jsonb), r.enabled, r.created_at
from github_monitor_rules r join projects p on p.id = r.project_id
left join github_monitor_settings s on s.project_id = r.project_id
where r.enabled and p.collection_paused = false and coalesce(s.enabled, true)
order by r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubMonitorRule{}
	for rows.Next() {
		var r GitHubMonitorRule
		var kw []byte
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.Name, &kw, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(kw, &r.Keywords)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (g *githubMonitorRepo) GetSettings(ctx context.Context, projectID int64) (*GitHubMonitorSettings, error) {
	if err := g.ensureSchema(ctx); err != nil {
		return nil, err
	}
	s := &GitHubMonitorSettings{ProjectID: projectID}
	err := g.r.pool.QueryRow(ctx, `
select enabled, updated from github_monitor_settings where project_id = $1`, projectID).
		Scan(&s.Enabled, &s.Updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// HasSettings 该项目是否保存过监控设置行（见接口注释：effective_enabled 的口径依据）。
func (g *githubMonitorRepo) HasSettings(ctx context.Context, projectID int64) (bool, error) {
	if err := g.ensureSchema(ctx); err != nil {
		return false, err
	}
	var exists bool
	err := g.r.pool.QueryRow(ctx,
		`select exists(select 1 from github_monitor_settings where project_id = $1)`, projectID).
		Scan(&exists)
	return exists, err
}

func (g *githubMonitorRepo) UpsertSettings(ctx context.Context, s *GitHubMonitorSettings) error {
	if err := g.ensureSchema(ctx); err != nil {
		return err
	}
	// 只写开关：token 列已被启动迁移清空（出网取号统一走
	// service.ResolveGitHubToken），全局运行参数在 app_settings 键
	// github.monitor.runtime，二者都不再经本入口读写。
	_, err := g.r.pool.Exec(ctx, `
insert into github_monitor_settings (project_id, enabled, updated)
values ($1,$2,now())
on conflict (project_id) do update set
	enabled = excluded.enabled,
	updated = now()`,
		s.ProjectID, s.Enabled)
	return err
}

func (g *githubMonitorRepo) ProjectName(ctx context.Context, projectID int64) (string, error) {
	var name string
	err := g.r.pool.QueryRow(ctx, `select name from projects where id = $1`, projectID).Scan(&name)
	return name, err
}

var _ = time.Now
