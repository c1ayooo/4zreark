package service

// 存量 GitHub 凭据迁入统一检索池（github_token_pool），启动执行一次、幂等。
// 两路并入：
//
// ① sources 表 kind='github' 的全部行——有 credential_ref 的行先解密入池再删行
//   （凭据与源行同一事务删除，等价 repo/source_repo.go Delete 的级联语义；
//   不经 repo 层以保持核心可测）；无凭据的行也直接删——github 数据源类型整体
//   下线，残留行只会被 validateSourceInput 拒编辑、沦为只读僵尸。
// ② github_monitor_settings.token <> '' 的行——解密入池后 token 列清值。
//   列只清值不 drop column：既有表不做破坏性 DDL（§4.5 纪律），列留在表里退役。
// ③ 收尾 store.PrunePlaceholders 清池内历史占位行（幂等）——/github-tokens/prune
//   端点删除后，这是池内占位行的唯一清理入口，保证「YOUR_GITHUB_TOKEN 事件」类
//   遗留行不再被轮到。
//
// 运行时机：由 m13_migrate.go 在 MigrateLegacyGitHubTokens 之后调用。建表保证不在
// m13 调用链里——m13 与本迁移都不建表，它由 main.go 装配段在 MigratePlaintextSecrets
// 之前同步执行 repo.Default().GitHubMonitor().EnsureSchema（main.go:180，
// repo/github_monitor_repo.go 的导出注释即此约定）：下面第②步与
// MigrateGitHubMonitorGlobals 都直查 github_monitor_settings，全新库上表还不存在，
// 查询失败会中断迁移。secretbox.HasKey 闸同时罩住本迁移（未配密钥整体跳过）。
//
// 幂等与去重（三层）：入库只经 store.Add，其内建校验对「池内已存在完全同号」与
// 占位值拒绝——重复/占位只跳过并记日志，不算失败；只有「Add 成功或已在池中」才删
// 源行/清 token 列，解密失败保留原行下次启动重试；同一 token 同时存在于两路时
// 先到先得、第二处按「已在池中」跳过。已清完的库再跑一遍：两路查询都空，零写入。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/c1ayooo/4zreark/internal/githubtokens"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/jackc/pgx/v5/stdlib"
)

// MigrateGitHubCredentials 生产入口：store 或数据层未就绪直接返回（worker 无库、
// 池初始化失败等场景不阻塞启动），可迁移内容见文件头。
func MigrateGitHubCredentials(ctx context.Context) {
	r := repo.Default()
	store := GitHubTokenStore()
	if r == nil || store == nil {
		return
	}
	sqldb := stdlib.OpenDBFromPool(r.Pool())
	if err := migrateGitHubCredentials(ctx, sqldb, store); err != nil {
		log.Printf("[GitHubTokens] 存量 GitHub 凭据迁移失败（下次启动重试）: %v", err)
	}
}

// migrateGitHubCredentials 可测核心：sqldb 与 store 均由调用方注入，不碰全局单例。
// 单行失败只记日志保留原行，不中断其它行；系统性失败（查询失败等）返回错误。
func migrateGitHubCredentials(ctx context.Context, sqldb *sql.DB, store *githubtokens.Store) error {
	// ① sources 表 kind='github' 全部行（按 id 稳定序，同号先到先得可复现）。
	rows, err := sqldb.QueryContext(ctx,
		`select id, name, coalesce(credential_ref,'') from sources where kind = 'github' order by id`)
	if err != nil {
		return fmt.Errorf("读取 github 数据源失败: %w", err)
	}
	type ghSourceRow struct {
		id   int64
		name string
		ref  string
	}
	var srcRows []ghSourceRow
	for rows.Next() {
		var s ghSourceRow
		if err := rows.Scan(&s.id, &s.name, &s.ref); err != nil {
			rows.Close()
			return fmt.Errorf("扫描 github 数据源失败: %w", err)
		}
		srcRows = append(srcRows, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("遍历 github 数据源失败: %w", err)
	}

	movedSources := 0
	dedupSources := 0
	removedCredentialless := 0
	for _, s := range srcRows {
		if s.ref == "" {
			// 无凭据：类型整体下线，直接删（删不掉则保留，下次启动重试）。
			if _, err := sqldb.ExecContext(ctx, `delete from sources where id = $1`, s.id); err != nil {
				log.Printf("[GitHubTokens] 下线无凭据 github 数据源 #%d 失败（保留，下次启动重试）: %v", s.id, err)
				continue
			}
			removedCredentialless++
			continue
		}
		var ct, nonce []byte
		if err := sqldb.QueryRowContext(ctx,
			`select ciphertext, nonce from source_credentials where ref = $1`, s.ref).Scan(&ct, &nonce); err != nil {
			log.Printf("[GitHubTokens] 读取 github 数据源「%s」(#%d) 的凭据失败（保留原行，下次启动重试）: %v", s.name, s.id, err)
			continue
		}
		plain, err := DecryptSecret(ct, nonce)
		if err != nil || strings.TrimSpace(plain) == "" {
			log.Printf("[GitHubTokens] github 数据源「%s」(#%d) 凭据解密失败（保留原行，下次启动重试）", s.name, s.id)
			continue
		}
		added, err := addTokenToPool(ctx, store, s.name, plain)
		if err != nil {
			// 占位值等校验拒绝：跳过并记日志，不算失败；原行保留（只有
			// 「Add 成功或已在池中」才删源行）。
			log.Printf("[GitHubTokens] github 数据源「%s」的凭据未入池（保留原行，下次启动重试）: %v", s.name, err)
			continue
		}
		// 入池成功或确认已在池，都进入删除分支（幂等收敛：上次删除失败残留的
		// 行，本次 Add 报已在池中后走到这里）。凭据与源行同一事务删除，
		// 等价 sourceRepo.Delete 的级联语义。
		tx, err := sqldb.BeginTx(ctx, nil)
		if err != nil {
			log.Printf("[GitHubTokens] 开启删除事务失败（github 数据源「%s」保留，下次启动重试）: %v", s.name, err)
			continue
		}
		if _, err := tx.ExecContext(ctx, `delete from source_credentials where ref = $1`, s.ref); err != nil {
			_ = tx.Rollback()
			log.Printf("[GitHubTokens] 删除 github 数据源「%s」凭据失败（保留，下次启动重试）: %v", s.name, err)
			continue
		}
		if _, err := tx.ExecContext(ctx, `delete from sources where id = $1`, s.id); err != nil {
			_ = tx.Rollback()
			log.Printf("[GitHubTokens] 删除 github 数据源「%s」失败（保留，下次启动重试）: %v", s.name, err)
			continue
		}
		if err := tx.Commit(); err != nil {
			log.Printf("[GitHubTokens] 提交删除事务失败（github 数据源「%s」保留，下次启动重试）: %v", s.name, err)
			continue
		}
		if added {
			movedSources++
			log.Printf("[GitHubTokens] github 数据源「%s」的凭据已迁入检索池，源行已下线", s.name)
		} else {
			dedupSources++
			log.Printf("[GitHubTokens] github 数据源「%s」的凭据已在池中（跳过入池），源行已下线", s.name)
		}
	}

	// ② github_monitor_settings.token <> '' 的项目行（按 project_id 稳定序）。
	rows, err = sqldb.QueryContext(ctx,
		`select project_id, token from github_monitor_settings where token <> '' order by project_id`)
	if err != nil {
		return fmt.Errorf("读取项目监控 token 失败: %w", err)
	}
	type ghMonitorTokenRow struct {
		projectID int64
		token     string
	}
	var monRows []ghMonitorTokenRow
	for rows.Next() {
		var m ghMonitorTokenRow
		if err := rows.Scan(&m.projectID, &m.token); err != nil {
			rows.Close()
			return fmt.Errorf("扫描项目监控 token 失败: %w", err)
		}
		monRows = append(monRows, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("遍历项目监控 token 失败: %w", err)
	}

	movedMonitor := 0
	dedupMonitor := 0
	for _, m := range monRows {
		// 双读：enc:v1: 解密，存量明文原样返回（与读路径 GetSettings 同一语义）。
		plain, err := secretbox.DecryptText(m.token)
		if err != nil || strings.TrimSpace(plain) == "" {
			log.Printf("[GitHubTokens] 项目 #%d 监控 token 解密失败（保留原值，下次启动重试）", m.projectID)
			continue
		}
		added, err := addTokenToPool(ctx, store, ghMonitorTokenLabel(ctx, sqldb, m.projectID), plain)
		if err != nil {
			// 占位值等校验拒绝：跳过并记日志，不算失败；原值保留。
			log.Printf("[GitHubTokens] 项目 #%d 监控 token 未入池（保留原值，下次启动重试）: %v", m.projectID, err)
			continue
		}
		// 入池成功或确认已在池，都清 token 列（幂等收敛）。
		if _, err := sqldb.ExecContext(ctx,
			`update github_monitor_settings set token = '', updated = now() where project_id = $1`, m.projectID); err != nil {
			log.Printf("[GitHubTokens] 清空项目 #%d 监控 token 失败（保留原值，下次启动重试；重复入池会被去重）: %v", m.projectID, err)
			continue
		}
		if added {
			movedMonitor++
			log.Printf("[GitHubTokens] 项目 #%d 的监控 token 已迁入检索池，原值已清空", m.projectID)
		} else {
			dedupMonitor++
			log.Printf("[GitHubTokens] 项目 #%d 的监控 token 已在池中（跳过入池），原值已清空", m.projectID)
		}
	}

	// ③ 清池内历史占位行（幂等，无占位行零写入）；被删标签记日志。
	removed, err := store.PrunePlaceholders(ctx)
	if err != nil {
		log.Printf("[GitHubTokens] 清理池内占位 token 失败（下次启动重试）: %v", err)
	} else if len(removed) > 0 {
		log.Printf("[GitHubTokens] 已清理池内历史占位 token：%s", strings.Join(removed, "、"))
	}

	if movedSources > 0 || dedupSources > 0 || removedCredentialless > 0 || movedMonitor > 0 || dedupMonitor > 0 {
		log.Printf("[GitHubTokens] 存量凭据迁移完成：数据源凭据入池 %d（已在池跳过 %d）、下线无凭据 github 源 %d、项目监控 token 入池 %d（已在池跳过 %d）",
			movedSources, dedupSources, removedCredentialless, movedMonitor, dedupMonitor)
	}
	return nil
}

// addTokenToPool 把明文入池，返回 (是否新入池, 错误)。「已在池中」返回 (false, nil)：
// store.Add 的 validateNewToken 对完全同号拒绝，先查池复核（历史入池与本批
// 先到先得的第二处都落到这里）；占位值等其它拒绝按错误返回，调用方保留原行。
// 入口先 trim：存量凭据（sources / 监控 token 列）可能带首尾空白，Add 判重两侧
// 都是 trim 后的值——不在这里对齐的话，同号凭据会永远识别不出「已在池中」，
// 源行/监控 token 每次启动重复「未入池（下次启动重试）」，迁移永不收敛。
func addTokenToPool(ctx context.Context, store *githubtokens.Store, label, plain string) (bool, error) {
	plain = strings.TrimSpace(plain)
	_, err := store.Add(ctx, label, plain)
	if err == nil {
		return true, nil
	}
	if poolHasToken(ctx, store, plain) {
		return false, nil
	}
	return false, err
}

// poolHasToken 池内是否已有完全同号。两侧都按 trim 后比对，与 validateNewToken
// 的去重判据一致（plain 由 addTokenToPool 入口 trim；池内存侧 Add 入池即 trim，
// 再 trim 一次只为防御历史直写行）。
func poolHasToken(ctx context.Context, store *githubtokens.Store, plain string) bool {
	tokens, err := store.List(ctx)
	if err != nil {
		return false
	}
	for _, t := range tokens {
		if strings.TrimSpace(t.Token) == plain {
			return true
		}
	}
	return false
}

// ghMonitorTokenLabel 项目监控 token 入池的标签：「监控·<项目名>」；
// 项目查不到（已删/异常）回退「项目#<id>」。
func ghMonitorTokenLabel(ctx context.Context, sqldb *sql.DB, projectID int64) string {
	var name string
	if err := sqldb.QueryRowContext(ctx,
		`select name from projects where id = $1`, projectID).Scan(&name); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("[GitHubTokens] 读取项目 #%d 名称失败，标签回退为项目编号: %v", projectID, err)
		}
		return fmt.Sprintf("项目#%d", projectID)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Sprintf("项目#%d", projectID)
	}
	return "监控·" + name
}

// ghMonitorRuntimeSettingKey 全局监控运行参数的设置键（syncOnce 的全局参数读取
// 与启动迁移共用这一个键）。
const ghMonitorRuntimeSettingKey = "github.monitor.runtime"

// ghMonitorRuntimeSettings 与 github_monitor_settings 列一一对应的全局运行参数；
// JSON 键名即契约里的缺省形状（零值 = 未设置）。
type ghMonitorRuntimeSettings struct {
	IntervalSeconds       int    `json:"interval_seconds"`
	RepoMaxAgeDays        int    `json:"repo_max_age_days"`
	LookbackDays          int    `json:"lookback_days"`
	BoilerplateRepos      int    `json:"boilerplate_repos"`
	BlobRescan            bool   `json:"blob_rescan"`
	MaxBlobRescansPerRule int    `json:"max_blob_rescans_per_rule"`
	ExtraRulesPath        string `json:"extra_rules_path"`
	NotifyEnabled         bool   `json:"notify_enabled"`
}

// MigrateGitHubMonitorGlobals 全局监控运行参数迁移：app_settings 无
// github.monitor.runtime 键时，若存在带非默认高级参数的监控设置行，取
// project_id 最小一行写入键（blob_rescan / notify_enabled 按列值，列默认 true）。
// 这些字段前端从未暴露、绝大多数部署为默认值，迁移只为防止曾经经 API 写过值的
// 部署在项目行收窄为只存开关后被静默重置。键已存在即跳过（幂等）。
func MigrateGitHubMonitorGlobals(ctx context.Context) {
	r := repo.Default()
	if r == nil {
		return
	}
	var existing ghMonitorRuntimeSettings
	found, err := r.Settings().Get(ctx, ghMonitorRuntimeSettingKey, &existing)
	if err != nil {
		log.Printf("[GitHubTokens] 读取 %s 失败（跳过全局参数迁移，下次启动重试）: %v", ghMonitorRuntimeSettingKey, err)
		return
	}
	if found {
		return
	}
	rows, err := r.Pool().Query(ctx, `
select project_id, interval_seconds, repo_max_age_days, lookback_days, boilerplate_repos,
       blob_rescan, max_blob_rescans_per_rule, extra_rules_path, notify_enabled
from github_monitor_settings
where interval_seconds > 0 or repo_max_age_days > 0 or lookback_days > 0
   or boilerplate_repos > 0 or max_blob_rescans_per_rule > 0 or extra_rules_path <> ''
order by project_id limit 1`)
	if err != nil {
		log.Printf("[GitHubTokens] 读取监控高级参数失败（跳过全局参数迁移，下次启动重试）: %v", err)
		return
	}
	var vals ghMonitorRuntimeSettings
	var projectID int64
	haveRow := false
	if rows.Next() {
		haveRow = true
		if err := rows.Scan(&projectID, &vals.IntervalSeconds, &vals.RepoMaxAgeDays, &vals.LookbackDays,
			&vals.BoilerplateRepos, &vals.BlobRescan, &vals.MaxBlobRescansPerRule,
			&vals.ExtraRulesPath, &vals.NotifyEnabled); err != nil {
			rows.Close()
			log.Printf("[GitHubTokens] 扫描监控高级参数失败（跳过全局参数迁移，下次启动重试）: %v", err)
			return
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		log.Printf("[GitHubTokens] 遍历监控高级参数失败（跳过全局参数迁移，下次启动重试）: %v", err)
		return
	}
	if !haveRow {
		return // 没有带非默认高级参数的行：无可迁移，零写入
	}
	if err := r.Settings().Set(ctx, ghMonitorRuntimeSettingKey, &vals); err != nil {
		log.Printf("[GitHubTokens] 写入 %s 失败（下次启动重试）: %v", ghMonitorRuntimeSettingKey, err)
		return
	}
	log.Printf("[GitHubTokens] 全局监控运行参数已写入 %s（来源：项目 #%d 的监控高级设置）",
		ghMonitorRuntimeSettingKey, projectID)
}
