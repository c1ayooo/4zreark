package kernel

// kernel_test.go：适配器语义的离线单测（假池，不连 PG、不发网络请求）。
// PG 真库的端到端语义在 kernel_pg_test.go，未设 ZRE_PG_PASSWORD 时跳过。

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/c1ayooo/4zrecon/intel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// ---- 假实现 ----

// execCall 记录一次 Exec 的 SQL 与参数。
type execCall struct {
	sql  string
	args []any
}

// fakePool 是 PgxPool 的假实现：Exec 记账，Query/QueryRow 回预设值。
type fakePool struct {
	mu        sync.Mutex
	execCalls []execCall
	execErr   error
	execTag   pgconn.CommandTag

	queryRowVals []any
	queryRowErr  error

	queryRows *fakeRows
}

func (f *fakePool) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.execErr != nil {
		return pgconn.CommandTag{}, f.execErr
	}
	if f.execTag.String() == "" {
		f.execTag = pgconn.NewCommandTag("INSERT 0 1")
	}
	f.execCalls = append(f.execCalls, execCall{sql: sql, args: args})
	return f.execTag, nil
}

func (f *fakePool) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return &fakeRow{vals: f.queryRowVals, err: f.queryRowErr}
}

func (f *fakePool) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return f.queryRows, nil
}

// copyInto 把一个预设值写进 Scan 的目标指针（fakeRow / fakeRows 共用）。
func copyInto(dest any, val any) error {
	switch out := dest.(type) {
	case *string:
		*out = val.(string)
	case *bool:
		*out = val.(bool)
	case *int64:
		*out = val.(int64)
	case *float64:
		if v, ok := val.(float64); ok {
			*out = v
		} else {
			*out = 0
		}
	case **float64:
		// intel 的可空评分列（cvss_score / epss…）按 **float64 扫描；
		// nil 表示「无评分」，非 nil 分配新值——与驱动的 NULL 语义对齐。
		if val == nil {
			*out = nil
		} else {
			v := val.(float64)
			*out = &v
		}
	default:
		return errors.New("假行：不支持的目标类型")
	}
	return nil
}

// fakeRow 是 pgx.Row 的假实现：Scan 按类型把预设值拷进目标指针。
type fakeRow struct {
	vals []any
	err  error
}

func (r *fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.vals) {
		return errors.New("假行：目标个数与值个数不一致")
	}
	for i, d := range dest {
		if err := copyInto(d, r.vals[i]); err != nil {
			return err
		}
	}
	return nil
}

// fakeRows 是 pgx.Rows 的假实现（pgx.Rows 方法面比 intel.Rows 大，
// 多出来的方法给零值即可）。
type fakeRows struct {
	vals   [][]any
	idx    int
	closed bool
	err    error
}

func (r *fakeRows) Close()                        { r.closed = true }
func (r *fakeRows) Next() bool                    { r.idx++; return r.idx <= len(r.vals) }
func (r *fakeRows) Values() ([]any, error)        { return nil, nil }
func (r *fakeRows) RawValues() [][]byte           { return nil }
func (r *fakeRows) Conn() *pgx.Conn               { return nil }
func (r *fakeRows) TypeMap() *pgtype.Map          { return nil }
func (r *fakeRows) CommandTag() pgconn.CommandTag { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription {
	return nil
}
func (r *fakeRows) Err() error { return r.err }

func (r *fakeRows) Scan(dest ...any) error {
	row := r.vals[r.idx-1]
	if len(dest) != len(row) {
		return errors.New("假行集：目标个数与值个数不一致")
	}
	for i, d := range dest {
		if err := copyInto(d, row[i]); err != nil {
			return err
		}
	}
	return nil
}

// ---- 适配器语义 ----

// TestPgxDBExecAdaptsCommandTag：ExecContext 把 pgconn.CommandTag 包成
// sql.Result——RowsAffected 取 CommandTag 的值，LastInsertId 显式报错
// （PostgreSQL 无此语义，不能假装成功返回 0）。
func TestPgxDBExecAdaptsCommandTag(t *testing.T) {
	pool := &fakePool{execTag: pgconn.NewCommandTag("UPDATE 7")}
	db := &pgxDB{pool: pool}
	res, err := db.ExecContext(context.Background(), "UPDATE 1", "a", 2)
	if err != nil {
		t.Fatalf("ExecContext: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 7 {
		t.Fatalf("RowsAffected = %d, %v；要 7, nil", n, err)
	}
	if _, err := res.LastInsertId(); err == nil {
		t.Fatalf("LastInsertId 应当报错（PG 无此语义）")
	}
	if len(pool.execCalls) != 1 || len(pool.execCalls[0].args) != 2 {
		t.Fatalf("参数应原样透传，实际 %+v", pool.execCalls)
	}
}

// TestIntelStoreGetSyncStateThroughAdapter：从 intel.Store 一路走到假池，
// 校验 QueryRowContext 透传与 vuln_sync_state 行的解析语义。
func TestIntelStoreGetSyncStateThroughAdapter(t *testing.T) {
	pool := &fakePool{queryRowVals: []any{
		"2026-12-01T10:20:30Z",      // to_char 出来的 last_sync_at
		"2026-12-20T00:00:00Z",      // cursor
		int64(42),                   // total_synced
		"",                          // last_error
		true,                        // enabled
		"2026-11-01T00:00:00Z|2000", // page_cursor
	}}
	st := IntelStore(pool)
	state, err := st.GetSyncState(context.Background(), "nvd")
	if err != nil {
		t.Fatalf("GetSyncState: %v", err)
	}
	if state.Cursor != "2026-12-20T00:00:00Z" || state.TotalSynced != 42 || !state.Enabled {
		t.Fatalf("行内容不符: %+v", state)
	}
	if state.LastSyncAt == nil || state.LastSyncAt.UTC().Hour() != 10 {
		t.Fatalf("last_sync_at 解析不符: %+v", state.LastSyncAt)
	}
	if state.PageCursor != "2026-11-01T00:00:00Z|2000" {
		t.Fatalf("page_cursor 不符: %q", state.PageCursor)
	}
}

// TestIntelStoreUpsertCVEThroughAdapter：UpsertCVE 应产生「写主表 → 清 CPE
// 索引 → 重建索引行」三次 Exec，参数原样透传——CommandTag / 参数形状不对时
// 这条最先炸，是适配器的主语义测试。
func TestIntelStoreUpsertCVEThroughAdapter(t *testing.T) {
	pool := &fakePool{}
	st := IntelStore(pool)
	score := 9.8
	err := st.UpsertCVE(context.Background(), intel.CVE{
		ID:       "CVE-2026-9999",
		Title:    "test",
		Severity: "HIGH",
		Score:    &score,
		Criteria: []string{"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*:*"},
	})
	if err != nil {
		t.Fatalf("UpsertCVE: %v", err)
	}
	pool.mu.Lock()
	calls := append([]execCall(nil), pool.execCalls...)
	pool.mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("应有 3 次 Exec，实际 %d: %+v", len(calls), calls)
	}
	if !strings.Contains(calls[0].sql, "INSERT INTO vuln_cves") {
		t.Fatalf("第一条应为 vuln_cves upsert: %s", calls[0].sql)
	}
	if !strings.Contains(calls[1].sql, "DELETE FROM vuln_cpe_products") {
		t.Fatalf("第二条应为 CPE 索引清理: %s", calls[1].sql)
	}
	if !strings.Contains(calls[2].sql, "INSERT INTO vuln_cpe_products") {
		t.Fatalf("第三条应为 CPE 索引重建: %s", calls[2].sql)
	}
	if len(calls[0].args) != 11 || len(calls[2].args) != 7 {
		t.Fatalf("参数个数不符: 主表 %d（要 11）、索引 %d（要 7）", len(calls[0].args), len(calls[2].args))
	}
}

// TestIntelStoreSearchVulnsThroughAdapter：QueryContext → intel.Rows 的整条
// 链路（Next / Scan / Close / Err）。SearchVulns 是内核检索的入口，扫的列
// 最多、含可空评分与布尔列，适配层形状错了一跑便知。
func TestIntelStoreSearchVulnsThroughAdapter(t *testing.T) {
	pool := &fakePool{queryRows: &fakeRows{vals: [][]any{{
		"CVE-2026-1234",       // cve_id
		"HIGH",                // severity
		9.8,                   // cvss_score（非 NULL → **float64 分配）
		true,                  // kev
		"2026-12-01 00:00:00", // published_at::text
		"nginx RCE",           // title
		true,                  // kev_row
		"[]",                  // cwes json
		nil,                   // epss（NULL → **float64 置 nil）
		nil,                   // epss_percentile
		"",                    // epss_date
		"nginx/nginx",         // matched
		"nginx",               // hit_product
		"nvd",                 // source
	}}}}
	st := IntelStore(pool)
	hits, err := st.SearchVulns(context.Background(), "nginx", "nginx", "", 5)
	if err != nil {
		t.Fatalf("SearchVulns: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("要 1 条命中，实际 %d", len(hits))
	}
	h := hits[0]
	if h.CVEID != "CVE-2026-1234" || !h.KEV || h.Source != "nvd" {
		t.Fatalf("基础列不符: %+v", h)
	}
	if h.Score == nil || *h.Score != 9.8 {
		t.Fatalf("cvss_score 应为 9.8: %+v", h.Score)
	}
	if h.EPSS != nil {
		t.Fatalf("NULL 的 epss 应保持 nil: %+v", h.EPSS)
	}
	if len(h.Matched) != 1 || h.Matched[0] != "nginx/nginx" {
		t.Fatalf("matched 拆分不符: %+v", h.Matched)
	}
	if !pool.queryRows.closed {
		t.Fatalf("迭代结束后 rows 应已 Close（defer 链路）")
	}
}

// TestIntelStoreGetVulnNoRows：无行时 pgx.ErrNoRows 透传，intel 的
// isNoRows（匹配 "no rows in result set"）应把 GetVuln 归为 (nil, nil)——
// 适配层绝不能换掉错误类型，否则 KEV 先于 NVD 的正常缺席会被当故障。
func TestIntelStoreGetVulnNoRows(t *testing.T) {
	pool := &fakePool{queryRowErr: pgx.ErrNoRows}
	st := IntelStore(pool)
	d, err := st.GetVuln(context.Background(), "CVE-9999-0001")
	if err != nil {
		t.Fatalf("无行应静默：GetVuln 返回 %v", err)
	}
	if d != nil {
		t.Fatalf("无行应返回 nil 详情")
	}
}

// ---- EnsureSchema ----

func TestEnsureSchemaExecutesEmbeddedDDL(t *testing.T) {
	pool := &fakePool{}
	if err := EnsureSchema(context.Background(), pool); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.execCalls) != 1 {
		t.Fatalf("应一次 Exec 执行整份 DDL，实际 %d 次", len(pool.execCalls))
	}
	sqlText := pool.execCalls[0].sql
	for _, want := range []string{"CREATE TABLE IF NOT EXISTS vuln_cves", "vuln_cpe_products", "vuln_pocs", "vuln_sync_state", "page_cursor"} {
		if !strings.Contains(sqlText, want) {
			t.Fatalf("嵌入 DDL 缺少 %q", want)
		}
	}
}

func TestEnsureSchemaWrapsError(t *testing.T) {
	pool := &fakePool{execErr: errors.New("boom")}
	err := EnsureSchema(context.Background(), pool)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("错误应带原因包装，实际 %v", err)
	}
}

// ---- 嵌入 DDL 与依赖版本的漂移守卫 ----

// TestKernelSchemaMatchesModule：internal/kernel/intel_schema.sql 的正文必须与
// go.mod 里 4zrecon 版本的 intel/schema.sql 逐字节一致（只允许头注释差异）。
// 升级内核依赖后这里会失败，提醒同步 DDL——这是携带副本唯一的漂移风险。
func TestKernelSchemaMatchesModule(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("跳过：找不到 go 工具链（%v）", err)
	}
	cmd := exec.Command(goBin, "list", "-m", "-f", "{{.Dir}}", "github.com/c1ayooo/4zrecon")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("跳过：无法定位 4zrecon 模块目录（%v）", err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Skip("跳过：4zrecon 模块目录为空")
	}
	want, err := os.ReadFile(filepath.Join(dir, "intel", "schema.sql"))
	if err != nil {
		t.Skipf("跳过：读取模块 schema.sql 失败（%v）", err)
	}
	// 头注释在前，正文以模块原文件为后缀。
	if !strings.HasSuffix(intelSchemaSQL, string(want)) {
		t.Fatalf("intel_schema.sql 与 4zrecon@%s 的 intel/schema.sql 不一致：升级依赖后请同步本文件", filepath.Base(dir))
	}
}

// ---- GithubToken ----

func TestGithubTokenEnvWins(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "tok-from-env")
	t.Setenv("HOME", t.TempDir()) // HOME 指向空目录：文件不存在也不该影响 env 优先
	if got := GithubToken(); got != "tok-from-env" {
		t.Fatalf("ZRE_GITHUB_TOKEN 应优先，实际 %q", got)
	}
}

func TestGithubTokenFromFile(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "4zrecon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := "# comment\nOTHER=1\nGH_TOKEN=\"tok-from-file\"\n\n"
	if err := os.WriteFile(filepath.Join(dir, "github.env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GithubToken(); got != "tok-from-file" {
		t.Fatalf("应从 github.env 的 GH_TOKEN 取值（容忍引号），实际 %q", got)
	}
}

func TestGithubTokenMissing(t *testing.T) {
	t.Setenv("ZRE_GITHUB_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	if got := GithubToken(); got != "" {
		t.Fatalf("无配置应返回空串，实际 %q", got)
	}
}
