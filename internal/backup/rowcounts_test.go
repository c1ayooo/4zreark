package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeCounter 是 RowCounter 的假实现：按表名返回预置行数；errs 里的表名注入错误
// （优先于 counts）；两者都没有的表返回错误。单测用它替代真实 PG。
type fakeCounter struct {
	counts map[string]int64
	errs   map[string]error
}

func (f *fakeCounter) CountRow(ctx context.Context, table string) (int64, error) {
	if err := f.errs[table]; err != nil {
		return 0, err
	}
	if n, ok := f.counts[table]; ok {
		return n, nil
	}
	return 0, context.DeadlineExceeded // 预置之外的表视为查询失败
}

func TestCoreTablesWhitelist(t *testing.T) {
	// 白名单口径：repo.requiredTables 的核心业务子集（users/projects/sites/
	// site_endpoints/tasks/vulnerabilities 量级），固定清单、无重复、不含簿记表。
	want := []string{"users", "projects", "sites", "site_endpoints", "tasks", "vulnerabilities"}
	if len(CoreTables) != len(want) {
		t.Fatalf("CoreTables 应为 %v, 实得 %v", want, CoreTables)
	}
	seen := map[string]bool{}
	for _, table := range CoreTables {
		if seen[table] {
			t.Fatalf("CoreTables 含重复表名: %s", table)
		}
		seen[table] = true
	}
	for _, table := range want {
		if !seen[table] {
			t.Fatalf("CoreTables 缺少核心表 %s: %v", table, CoreTables)
		}
	}
}

func TestManifestRowCountsRoundtrip(t *testing.T) {
	five := int64(5)
	m := Manifest{
		Version:       FormatVersion,
		CreatedAt:     time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC),
		Tool:          toolName,
		Source:        SourceInfo{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"},
		RowCounts:     map[string]*int64{"users": &five, "tasks": nil},
		RowCountsNote: "以下核心表计数失败，记为 null: tasks",
	}
	var buf bytes.Buffer
	if err := WriteManifest(&buf, &m); err != nil {
		t.Fatal(err)
	}
	// tasks 采数失败要落成 JSON null，恢复端才能区分"没采到"与"0 行"
	if !strings.Contains(buf.String(), `"row_counts"`) || !strings.Contains(buf.String(), `"tasks": null`) {
		t.Fatalf("manifest JSON 缺少 row_counts 或 null 语义:\n%s", buf.String())
	}
	got, err := ReadManifest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.RowCounts == nil || len(got.RowCounts) != 2 {
		t.Fatalf("row_counts roundtrip 丢失: %v", got.RowCounts)
	}
	if v := got.RowCounts["users"]; v == nil || *v != 5 {
		t.Fatalf("users 行数 roundtrip 不一致: %v", got.RowCounts["users"])
	}
	if got.RowCounts["tasks"] != nil {
		t.Fatalf("tasks 应保持 null, 实得 %v", *got.RowCounts["tasks"])
	}
	if !strings.Contains(got.RowCountsNote, "tasks") {
		t.Fatalf("row_counts_note roundtrip 丢失: %q", got.RowCountsNote)
	}

	// 旧格式备份：manifest 没有 row_counts 字段 → 解码后为 nil（恢复端据此跳过比对）
	var oldBuf bytes.Buffer
	oldBuf.WriteString(`{"version": 1, "source": {"dbname": "zreark"}}`)
	old, err := ReadManifest(&oldBuf)
	if err != nil {
		t.Fatal(err)
	}
	if old.RowCounts != nil {
		t.Fatalf("旧格式 manifest 的 row_counts 应为 nil, 实得 %v", old.RowCounts)
	}
}

func TestCollectRowCountsPartialFailure(t *testing.T) {
	// tasks 注入失败：该表记 null 并写进 note，其余表正常计数，不阻塞采集
	counter := &fakeCounter{
		counts: map[string]int64{"users": 3, "projects": 4, "sites": 5, "site_endpoints": 6, "vulnerabilities": 7},
		errs:   map[string]error{"tasks": context.DeadlineExceeded},
	}
	var warn bytes.Buffer
	counts, note := collectRowCounts(context.Background(), counter, &warn)

	if v := counts["users"]; v == nil || *v != 3 {
		t.Fatalf("users 行数应为 3, 实得 %v", counts["users"])
	}
	if counts["tasks"] != nil {
		t.Fatalf("计数失败的 tasks 应记 null, 实得 %d", *counts["tasks"])
	}
	if !strings.Contains(note, "tasks") {
		t.Fatalf("note 应注明失败的表, 实得 %q", note)
	}
	if !strings.Contains(warn.String(), "tasks") {
		t.Fatalf("告警应提到失败表名, 实得: %s", warn.String())
	}
	if len(counts) != len(CoreTables) {
		t.Fatalf("快照应覆盖全部核心表, 实得 %d/%d", len(counts), len(CoreTables))
	}
}

func TestCollectRowCountsWithoutCounter(t *testing.T) {
	// psql 缺失（counter == nil）：全部记 null 并在 note 说明，绝不报错
	var warn bytes.Buffer
	counts, note := collectRowCounts(context.Background(), nil, &warn)
	if len(counts) != len(CoreTables) {
		t.Fatalf("应为核心表全量建键, 实得 %d", len(counts))
	}
	for _, table := range CoreTables {
		if counts[table] != nil {
			t.Fatalf("无计数器时 %s 应记 null", table)
		}
	}
	if note == "" {
		t.Fatal("note 应注明未采集的原因")
	}
}

func TestVerifyRowCounts(t *testing.T) {
	five, eight := int64(5), int64(8)
	want := map[string]*int64{"users": &five, "tasks": &eight, "vulnerabilities": nil}
	counter := &fakeCounter{counts: map[string]int64{"users": 5, "tasks": 3, "vulnerabilities": 99}}
	var warn bytes.Buffer

	diffs := verifyRowCounts(context.Background(), counter, want, &warn)
	if len(diffs) != 1 {
		t.Fatalf("应只有 tasks 不一致, 实得 %v", diffs)
	}
	if diffs[0].Table != "tasks" || diffs[0].Expected != 8 || diffs[0].Actual != 3 {
		t.Fatalf("diff 内容不对: %+v", diffs[0])
	}
	if !strings.Contains(warn.String(), "tasks") {
		t.Fatalf("告警应提到不一致的表, 实得: %s", warn.String())
	}

	// 快照为 null 的表（vulnerabilities）与快照里没有的表（sites）不参与比对
	if strings.Contains(warn.String(), "vulnerabilities") || strings.Contains(warn.String(), "sites") {
		t.Fatal("null/缺失快照的表不应参与比对")
	}

	// 本机统计失败的表只告警，不列为不一致（区分恢复不完整与统计不出来）：
	// 快照里只有 users，统计失败后应零 diff
	var warn2 bytes.Buffer
	errCounter := &fakeCounter{errs: map[string]error{"users": context.DeadlineExceeded}}
	if diffs := verifyRowCounts(context.Background(), errCounter,
		map[string]*int64{"users": &five}, &warn2); len(diffs) != 0 {
		t.Fatalf("统计失败不应列为不一致, 实得 %v", diffs)
	}
	if !strings.Contains(warn2.String(), "users") {
		t.Fatalf("统计失败应有告警, 实得: %s", warn2.String())
	}
}

func TestPGRowCounterStub(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 脚本桩，Windows 跳过")
	}
	// 桩只认 schema 限定且带双引号的形式（"zre"."users"），
	// 顺带锁住实现必须限定 schema、必须转义标识符。
	// 注意 sh 的 case 模式里引号会被剥掉，要写成 \" 才能匹配字面双引号。
	fakeDir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *\"zre\".\"users\"*) echo 42 ;;
  *) echo "unexpected: $*" >&2; exit 7 ;;
esac
`
	psql := filepath.Join(fakeDir, "psql")
	if err := os.WriteFile(psql, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &PGRowCounter{PsqlBin: psql, Target: Target{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"}}
	n, err := c.CountRow(context.Background(), "users")
	if err != nil {
		t.Fatal(err)
	}
	if n != 42 {
		t.Fatalf("CountRow = %d, 期望 42", n)
	}

	// psql 报错 → 返回错误且带上表名，便于 Create 侧记 null
	failing := filepath.Join(fakeDir, "psql-fail")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho boom >&2\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.PsqlBin = failing
	if _, err := c.CountRow(context.Background(), "users"); err == nil || !strings.Contains(err.Error(), "users") {
		t.Fatalf("psql 失败应返回带表名的错误, 实得 %v", err)
	}
}

// writeStub 往 dir 里写一个可执行 shell 桩。
func writeStub(t *testing.T, dir, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 脚本桩，Windows 跳过")
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// buildArchiveWithManifest 按 buildTestArchive 的套路手工打包 .zrebackup；
// mutate 允许用例定制 manifest（注入/省略 row_counts、改格式版本等）。文件卷恒为空，
// 让 Restore 走"没有文件卷，跳过"分支，聚焦行数比对。withSettings=false 不带
// settings.sql（v1 形态，配合 mutate 把版本改回 1）。
func buildArchiveWithManifest(t *testing.T, mutate func(m *Manifest), withSettings bool) string {
	t.Helper()
	tmp := t.TempDir()
	// 空文件卷成员（writeArchiveFile 要求成员齐全）
	var filesBuf bytes.Buffer
	if _, err := ArchiveDirs(nil, &filesBuf, os.Stderr); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, entryFiles), filesBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dbContent := []byte("fake-custom-format-dump")
	if err := os.WriteFile(filepath.Join(tmp, entryDB), dbContent, 0o644); err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		Version:   FormatVersion,
		CreatedAt: time.Now(),
		Tool:      toolName,
		Source:    SourceInfo{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"},
		Entries: []EntryInfo{
			{Name: entryDB, Size: int64(len(dbContent)), SHA256: hashBytes(dbContent)},
			{Name: entryFiles, Size: int64(len(filesBuf.Bytes())), SHA256: hashBytes(filesBuf.Bytes())},
		},
	}
	if withSettings {
		sql := []byte(settingsSQL(nil, "zre", nil))
		if err := os.WriteFile(filepath.Join(tmp, entrySettings), sql, 0o600); err != nil {
			t.Fatal(err)
		}
		m.Entries = append(m.Entries, EntryInfo{Name: entrySettings, Size: int64(len(sql)), SHA256: hashBytes(sql)})
	}
	if mutate != nil {
		mutate(&m)
	}
	mf, err := os.Create(filepath.Join(tmp, entryManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(mf, &m); err != nil {
		t.Fatal(err)
	}
	mf.Close()
	out := filepath.Join(t.TempDir(), "zre-rowcounts"+Ext)
	if err := writeArchiveFile(out, tmp); err != nil {
		t.Fatal(err)
	}
	return out
}

// pgDumpStubBody 生成 pg_dump 桩：把 fake dump 写到 --file= 指定的路径。
const pgDumpStubBody = `#!/bin/sh
for a in "$@"; do
  case "$a" in --file=*) printf 'fake-custom-format-dump' > "${a#--file=}" ;; esac
done
`

// countPsqlStubBody 生成按 schema 限定表名分发行数的 psql 桩：
// busy 检查回 0、扩展清单回空、表名→行数按 case 分发，fail 表注入 exit 1
// （模拟单表统计失败）；app_settings 导出回两行设置（network.proxy 的代理 URL 带
// 内嵌凭据 ＋ 一行普通设置），行数回 2；--file= 调用（回填脚本）把文件内容存到
// ZRE_TEST_APPLIED_SQL 指向的路径，供用例核对实际执行的脚本。
// sh 的 case 模式里引号会被剥掉，要写成 \" 才匹配字面引号。
func countPsqlStubBody(counts map[string]int64, fail string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\ncase \"$*\" in\n")
	b.WriteString("  *pg_stat_activity*) echo 0 ;;\n")
	b.WriteString("  *pg_extension*) ;;\n")
	b.WriteString("  *json_build_object*)\n")
	b.WriteString(`    echo '{"k": "network.proxy", "v": {"global": {"enabled": true, "url": "http://alice:s3cret@proxy.example:8080"}, "modules": {"recon": {"mode": "custom", "url": "socks5://bob:hunter2@10.0.0.9:1080"}}}, "u": "2026-12-27T10:00:00+00:00"}'` + "\n")
	b.WriteString(`    echo '{"k": "task_log.settings", "v": {"days": 30}, "u": "2026-12-27T10:00:00+00:00"}'` + "\n")
	b.WriteString("    ;;\n")
	b.WriteString("  *app_settings*) echo " + settingsStubRows + " ;;\n")
	b.WriteString("  *--file=*) for a in \"$@\"; do case \"$a\" in --file=*) cp \"${a#--file=}\" \"${ZRE_TEST_APPLIED_SQL:-/dev/null}\" ;; esac; done ;;\n")
	for _, table := range CoreTables { // 固定顺序生成，桩输出确定
		if table == fail {
			fmt.Fprintf(&b, "  *\\\"zre\\\".\\\"%s\\\"*) exit 1 ;;\n", table)
			continue
		}
		if n, ok := counts[table]; ok {
			fmt.Fprintf(&b, "  *\\\"zre\\\".\\\"%s\\\"*) echo %d ;;\n", table, n)
		}
	}
	b.WriteString("  *) echo 0 ;;\nesac\n")
	return b.String()
}

// settingsStubRows 是 psql 桩里 app_settings 导出的行数（与上面回显的行数一致）。
const settingsStubRows = "2"

func TestRowCountsCreateRestoreE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 脚本桩，Windows 跳过")
	}
	// 端到端：stub pg_dump/psql/pg_restore，走真实 Create/Restore 流程。
	// datadir.TmpDir/BinRoot 是进程级 once 缓存，用 env 钉在本测试的临时目录里。
	tree := writeTestTree(t)
	t.Chdir(tree)
	t.Setenv("ZRE_BIN_DIR", filepath.Join(tree, "data", "bin"))
	t.Setenv("ZRE_TMPDIR", filepath.Join(tree, "data", "tmp"))

	target := Target{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"}

	// --- Create：manifest 带上六张核心表的行数快照，跨 tar 持久化 ---
	createBin := t.TempDir()
	writeStub(t, createBin, "pg_dump", pgDumpStubBody)
	writeStub(t, createBin, "psql", countPsqlStubBody(map[string]int64{
		"users": 5, "projects": 6, "sites": 7, "site_endpoints": 8, "tasks": 2, "vulnerabilities": 10,
	}, ""))
	var cbuf bytes.Buffer
	res, err := Create(context.Background(), CreateOptions{
		Target:   target,
		OutDir:   filepath.Join(tree, "backups"),
		Name:     "zre-rowcounts",
		PGBinDir: createBin,
		Warn:     &cbuf,
	})
	if err != nil {
		t.Fatalf("Create 失败: %v\n%s", err, cbuf.String())
	}
	if res.Manifest.RowCounts == nil || len(res.Manifest.RowCounts) != len(CoreTables) {
		t.Fatalf("manifest 应记录全部核心表行数, 实得 %v", res.Manifest.RowCounts)
	}
	for table, want := range map[string]int64{
		"users": 5, "projects": 6, "sites": 7, "site_endpoints": 8, "tasks": 2, "vulnerabilities": 10,
	} {
		v := res.Manifest.RowCounts[table]
		if v == nil {
			t.Fatalf("%s 行数缺失（应为 %d）, 快照: %v", table, want, res.Manifest.RowCounts)
		}
		if *v != want {
			t.Fatalf("%s 行数应为 %d, 实得 %d", table, want, *v)
		}
	}
	if res.Manifest.RowCountsNote != "" {
		t.Fatalf("全部成功时 note 应为空, 实得 %q", res.Manifest.RowCountsNote)
	}
	// 从归档里读回 manifest，验证 row_counts 跨 tar 落盘
	persisted, err := ReadArchiveManifest(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	if v := persisted.RowCounts["users"]; v == nil || *v != 5 {
		t.Fatalf("归档内 manifest 的 row_counts 不完整: %v", persisted.RowCounts)
	}
	// v2：app_settings 的行脱离 db.dump，改走剥离凭据后的 settings.sql
	if res.Manifest.Version != 2 || res.Manifest.SettingsCount != 2 {
		t.Fatalf("应为 v2 且导出 2 行设置: version=%d settings_count=%d", res.Manifest.Version, res.Manifest.SettingsCount)
	}
	if len(res.Manifest.RedactedSettings) != 1 || res.Manifest.RedactedSettings[0] != "network.proxy" {
		t.Fatalf("只有 network.proxy 该被记为已剥离凭据: %v", res.Manifest.RedactedSettings)
	}
	if res.Manifest.SettingsNote != "" {
		t.Fatalf("全部行可脱敏时 note 应为空, 实得 %q", res.Manifest.SettingsNote)
	}
	sqlText := readArchiveMember(t, res.Path, entrySettings)
	for _, secret := range []string{"s3cret", "hunter2", "alice", "bob"} {
		if strings.Contains(sqlText, secret) || strings.Contains(cbuf.String(), secret) {
			t.Fatalf("凭据 %q 不得出现在归档成员或告警输出里:\n%s\n%s", secret, sqlText, cbuf.String())
		}
	}
	for _, keep := range []string{
		`insert into "zre"."app_settings" ("key", "value", "updated_at")`,
		`$zre$network.proxy$zre$, $zre${`,
		`"url":"http://proxy.example:8080"`,
		`"url":"socks5://10.0.0.9:1080"`,
		`$zre$task_log.settings$zre$, $zre${"days": 30}$zre$::jsonb`,
	} {
		if !strings.Contains(sqlText, keep) {
			t.Fatalf("回填脚本缺少 %q:\n%s", keep, sqlText)
		}
	}
	if !strings.Contains(cbuf.String(), "已剥离 1 项设置里的凭据：network.proxy") {
		t.Fatalf("备份输出应说明剥离了哪些设置: %s", cbuf.String())
	}

	// --- Create 降级：tasks 采数失败 → 记 null + note，备份本身不失败 ---
	degradedBin := t.TempDir()
	writeStub(t, degradedBin, "pg_dump", pgDumpStubBody)
	writeStub(t, degradedBin, "psql", countPsqlStubBody(map[string]int64{"users": 5}, "tasks"))
	var dbuf bytes.Buffer
	res2, err := Create(context.Background(), CreateOptions{
		Target:   target,
		OutDir:   filepath.Join(tree, "backups"),
		Name:     "zre-rowcounts-degraded",
		PGBinDir: degradedBin,
		Warn:     &dbuf,
	})
	if err != nil {
		t.Fatalf("计数失败不应阻塞备份: %v\n%s", err, dbuf.String())
	}
	if res2.Manifest.RowCounts["tasks"] != nil {
		t.Fatalf("tasks 计数失败应记 null, 实得 %d", *res2.Manifest.RowCounts["tasks"])
	}
	if v := res2.Manifest.RowCounts["users"]; v == nil || *v != 5 {
		t.Fatalf("其余表应照常计数: %v", res2.Manifest.RowCounts)
	}
	if !strings.Contains(res2.Manifest.RowCountsNote, "tasks") {
		t.Fatalf("note 应注明 tasks 失败: %q", res2.Manifest.RowCountsNote)
	}
	if !strings.Contains(dbuf.String(), "tasks") || !strings.Contains(dbuf.String(), "行数采集失败") {
		t.Fatalf("应有带表名的降级告警: %s", dbuf.String())
	}

	// --- Restore：恢复后行数与快照交叉比对，users 不一致 → discrepancies + 告警 ---
	restoreBin := t.TempDir()
	// pg_restore 桩：--list 出一行 TOC，其余调用直接成功
	writeStub(t, restoreBin, "pg_restore", `#!/bin/sh
if [ "$1" = "--list" ]; then echo "1; 0 0 TABLE DATA - zre users"; exit 0; fi
exit 0
`)
	// psql 桩（restore 侧）：users 回 9（快照是 5），其余与快照一致
	writeStub(t, restoreBin, "psql", countPsqlStubBody(map[string]int64{
		"users": 9, "projects": 6, "sites": 7, "site_endpoints": 8, "tasks": 2, "vulnerabilities": 10,
	}, ""))
	// 回填脚本执行点：桩把 --file= 指向的脚本存到这个路径，用例核对实际执行的内容
	appliedSQL := filepath.Join(tree, "applied-settings.sql")
	t.Setenv("ZRE_TEST_APPLIED_SQL", appliedSQL)
	var rbuf bytes.Buffer
	res3, err := Restore(context.Background(), RestoreOptions{
		File:     res.Path,
		Target:   target,
		PGBinDir: restoreBin,
		Root:     filepath.Join(tree, "restored"),
		Warn:     &rbuf,
	})
	if err != nil {
		t.Fatalf("Restore 失败: %v\n%s", err, rbuf.String())
	}
	// v2：settings.sql 在 pg_restore 之后被执行，内容就是归档里那份脱敏脚本
	applied, rerr := os.ReadFile(appliedSQL)
	if rerr != nil {
		t.Fatalf("恢复应执行归档内的 %s: %v\n%s", entrySettings, rerr, rbuf.String())
	}
	if string(applied) != sqlText {
		t.Fatalf("执行的回填脚本应与归档成员一致:\n%s\n---\n%s", applied, sqlText)
	}
	if res3.SettingsRows != 2 {
		t.Fatalf("回填后应统计到 2 行设置, 实得 %d", res3.SettingsRows)
	}
	if strings.Contains(rbuf.String(), "app_settings 行数") {
		t.Fatalf("行数一致时不应告警: %s", rbuf.String())
	}
	if !strings.Contains(rbuf.String(), "剥离了以下设置里代理 URL 内嵌的凭据（network.proxy）") {
		t.Fatalf("恢复输出应提示哪些设置的凭据需要重填: %s", rbuf.String())
	}
	if res3.BusyConns != 0 {
		t.Fatalf("桩回 0 个活跃连接, 实得 %d", res3.BusyConns)
	}
	if res3.RowCountsSkipped {
		t.Fatal("新格式备份不应跳过行数比对")
	}
	if len(res3.RowCountDiffs) != 1 {
		t.Fatalf("应发现 1 处不一致, 实得 %v", res3.RowCountDiffs)
	}
	if d := res3.RowCountDiffs[0]; d.Table != "users" || d.Expected != 5 || d.Actual != 9 {
		t.Fatalf("diff 应为 users 期望 5 实际 9, 实得 %+v", d)
	}
	if !strings.Contains(rbuf.String(), "行数不一致") {
		t.Fatalf("不一致应有告警: %s", rbuf.String())
	}

	// --- 回填行数与 manifest 不一致：只告警、不改变恢复成败，结果带上实际行数 ---
	mismatchBin := t.TempDir()
	writeStub(t, mismatchBin, "pg_restore", `#!/bin/sh
if [ "$1" = "--list" ]; then echo "1; 0 0 TABLE DATA - zre users"; exit 0; fi
exit 0
`)
	writeStub(t, mismatchBin, "psql", strings.ReplaceAll(
		countPsqlStubBody(map[string]int64{"users": 5, "projects": 6, "sites": 7, "site_endpoints": 8, "tasks": 2, "vulnerabilities": 10}, ""),
		"*app_settings*) echo "+settingsStubRows+" ;;", "*app_settings*) echo 1 ;;"))
	var mbuf bytes.Buffer
	resM, err := Restore(context.Background(), RestoreOptions{
		File:     res.Path,
		Target:   target,
		PGBinDir: mismatchBin,
		Root:     filepath.Join(tree, "restored"),
		Warn:     &mbuf,
	})
	if err != nil {
		t.Fatalf("行数不一致不应让恢复失败: %v\n%s", err, mbuf.String())
	}
	if resM.SettingsRows != 1 || !strings.Contains(mbuf.String(), "app_settings 行数 1 与 manifest 记录的 2 不一致") {
		t.Fatalf("应告警行数不一致并带实际行数: rows=%d\n%s", resM.SettingsRows, mbuf.String())
	}

	// --- v1 归档（无 settings.sql，设置随 db.dump 走）：继续可恢复，不做设置回填与统计 ---
	oldArchive := buildArchiveWithManifest(t, func(m *Manifest) { m.Version = MinFormatVersion }, false)
	t.Setenv("ZRE_TEST_APPLIED_SQL", appliedSQL)
	_ = os.Remove(appliedSQL)
	var rbuf2 bytes.Buffer
	res4, err := Restore(context.Background(), RestoreOptions{
		File:     oldArchive,
		Target:   target,
		PGBinDir: restoreBin,
		Root:     filepath.Join(tree, "restored"),
		Warn:     &rbuf2,
	})
	if err != nil {
		t.Fatalf("v1 归档应能继续恢复: %v\n%s", err, rbuf2.String())
	}
	if !res4.RowCountsSkipped {
		t.Fatal("v1 备份应注明跳过行数比对")
	}
	if len(res4.RowCountDiffs) != 0 {
		t.Fatalf("v1 备份不应有 diff, 实得 %v", res4.RowCountDiffs)
	}
	if !strings.Contains(rbuf2.String(), "跳过行数交叉比对") {
		t.Fatalf("跳过应有说明: %s", rbuf2.String())
	}
	if res4.SettingsRows != -1 {
		t.Fatalf("v1 归档不回填设置，SettingsRows 应为 -1, 实得 %d", res4.SettingsRows)
	}
	if _, serr := os.Stat(appliedSQL); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("v1 归档不应执行任何回填脚本: %v", serr)
	}

	// --- psql 缺失：备份与 v2 恢复都拒绝（fail-closed）——清空 PATH 排除宿主机装了
	// psql 的环境，桩都按绝对路径调用、不受影响 ---
	t.Setenv("PATH", "")
	noPsqlBin := t.TempDir()
	writeStub(t, noPsqlBin, "pg_dump", pgDumpStubBody) // 只给 pg_dump，不给 psql
	if _, err := Create(context.Background(), CreateOptions{
		Target: target, OutDir: filepath.Join(tree, "backups"), Name: "zre-no-psql", PGBinDir: noPsqlBin, Warn: &bytes.Buffer{},
	}); err == nil || !strings.Contains(err.Error(), "需要 psql 导出 app_settings") {
		t.Fatalf("缺 psql 时备份应被拒绝并说明原因，得到 %v", err)
	}
	noPsqlRestore := t.TempDir()
	writeStub(t, noPsqlRestore, "pg_restore", `#!/bin/sh
if [ "$1" = "--list" ]; then echo "1; 0 0 TABLE DATA - zre users"; exit 0; fi
exit 0
`)
	if _, err := Restore(context.Background(), RestoreOptions{
		File: res.Path, Target: target, PGBinDir: noPsqlRestore, Root: filepath.Join(tree, "restored"), Warn: &bytes.Buffer{},
	}); err == nil || !strings.Contains(err.Error(), "需要 psql 回填 app_settings") {
		t.Fatalf("缺 psql 时 v2 恢复应被拒绝（否则恢复出设置全空的库），得到 %v", err)
	}
}
