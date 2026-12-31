package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// ---------- 测试替身 ----------

var _ ExportJobStore = (*fakeExportStore)(nil)
var _ ExportJobStore = (*repo.ExportJobRepo)(nil)
var _ ExportBuilder = (*fakeExportBuilder)(nil)

type fakeExportStore struct {
	mu   sync.Mutex
	jobs map[string]*repo.ExportJob
}

func newFakeExportStore() *fakeExportStore {
	return &fakeExportStore{jobs: map[string]*repo.ExportJob{}}
}

func cloneExportJob(j *repo.ExportJob) *repo.ExportJob {
	if j == nil {
		return nil
	}
	c := *j
	c.Params = append(json.RawMessage(nil), j.Params...)
	if j.StartedAt != nil {
		v := *j.StartedAt
		c.StartedAt = &v
	}
	if j.FinishedAt != nil {
		v := *j.FinishedAt
		c.FinishedAt = &v
	}
	if j.ExpiresAt != nil {
		v := *j.ExpiresAt
		c.ExpiresAt = &v
	}
	return &c
}

func (f *fakeExportStore) seed(j *repo.ExportJob) *repo.ExportJob {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j.ID == "" {
		j.ID = testJobID(len(f.jobs) + 1)
	}
	if j.Status == "" {
		j.Status = repo.ExportStatusQueued
	}
	if len(j.Params) == 0 {
		j.Params = json.RawMessage(`{}`)
	}
	if j.CreatedAt.IsZero() {
		j.CreatedAt = time.Now().UTC()
	}
	c := cloneExportJob(j)
	f.jobs[c.ID] = c
	return cloneExportJob(c)
}

func (f *fakeExportStore) EnsureExportJobsSchema(ctx context.Context) error { return nil }

func (f *fakeExportStore) Create(ctx context.Context, job *repo.ExportJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.jobs[job.ID]; exists {
		return repo.ErrDuplicate
	}
	if job.Status == "" {
		job.Status = repo.ExportStatusQueued
	}
	f.jobs[job.ID] = cloneExportJob(job)
	return nil
}

func (f *fakeExportStore) Get(ctx context.Context, id string) (*repo.ExportJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok {
		return nil, repo.ErrNotFound
	}
	return cloneExportJob(job), nil
}

func (f *fakeExportStore) List(ctx context.Context, filter repo.ExportJobFilter) ([]*repo.ExportJob, int64, error) {
	if filter.Kinds != nil && len(filter.Kinds) == 0 {
		return []*repo.ExportJob{}, 0, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	match := make([]*repo.ExportJob, 0)
	for _, job := range f.jobs {
		if filter.ProjectID > 0 && job.ProjectID != filter.ProjectID {
			continue
		}
		if filter.CreatedBy != "" && job.CreatedBy != filter.CreatedBy {
			continue
		}
		if filter.Status != "" && job.Status != filter.Status {
			continue
		}
		if len(filter.Kinds) > 0 {
			ok := false
			for _, k := range filter.Kinds {
				if job.Kind == k {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		match = append(match, cloneExportJob(job))
	}
	sort.Slice(match, func(i, j int) bool {
		if match[i].CreatedAt.Equal(match[j].CreatedAt) {
			return match[i].ID > match[j].ID
		}
		return match[i].CreatedAt.After(match[j].CreatedAt)
	})
	total := int64(len(match))
	page, size := filter.Page, filter.PageSize
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 500 {
		size = 500
	}
	start := (page - 1) * size
	if start >= len(match) {
		return []*repo.ExportJob{}, total, nil
	}
	end := start + size
	if end > len(match) {
		end = len(match)
	}
	return match[start:end], total, nil
}

func (f *fakeExportStore) MarkRunning(ctx context.Context, id string, progress int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok || job.Status != repo.ExportStatusQueued {
		return false, nil
	}
	now := time.Now().UTC()
	job.Status = repo.ExportStatusRunning
	job.Progress = progress
	job.StartedAt = &now
	job.FinishedAt = nil
	job.ExpiresAt = nil
	job.FileName = ""
	job.FilePath = ""
	job.FileSize = 0
	job.Error = ""
	return true, nil
}

func (f *fakeExportStore) UpdateProgress(ctx context.Context, id string, progress int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok || job.Status != repo.ExportStatusRunning {
		return false, nil
	}
	job.Progress = progress
	return true, nil
}

func (f *fakeExportStore) MarkSucceeded(ctx context.Context, id, fileName, filePath string, fileSize int64, expiresAt time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok || job.Status != repo.ExportStatusRunning {
		return false, nil
	}
	now := time.Now().UTC()
	job.Status = repo.ExportStatusSucceeded
	job.Progress = 100
	job.FileName = fileName
	job.FilePath = filePath
	job.FileSize = fileSize
	job.ExpiresAt = &expiresAt
	job.FinishedAt = &now
	job.Error = ""
	return true, nil
}

func (f *fakeExportStore) MarkFailed(ctx context.Context, id, msg string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok || (job.Status != repo.ExportStatusRunning && job.Status != repo.ExportStatusQueued) {
		return false, nil
	}
	now := time.Now().UTC()
	job.Status = repo.ExportStatusFailed
	job.Error = msg
	job.FinishedAt = &now
	job.FileName = ""
	job.FilePath = ""
	job.FileSize = 0
	job.ExpiresAt = nil
	return true, nil
}

func (f *fakeExportStore) Delete(ctx context.Context, id string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok || job.Status == repo.ExportStatusRunning {
		return false, nil
	}
	delete(f.jobs, id)
	return true, nil
}

func (f *fakeExportStore) CountPendingByUser(ctx context.Context, createdBy string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, job := range f.jobs {
		if job.CreatedBy == createdBy && (job.Status == repo.ExportStatusQueued || job.Status == repo.ExportStatusRunning) {
			n++
		}
	}
	return n, nil
}

func (f *fakeExportStore) ListByStatus(ctx context.Context, status string, limit int) ([]*repo.ExportJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*repo.ExportJob, 0)
	for _, job := range f.jobs {
		if job.Status == status {
			out = append(out, cloneExportJob(job))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeExportStore) ListExpired(ctx context.Context, now time.Time, limit int) ([]*repo.ExportJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*repo.ExportJob, 0)
	failedBefore := now.UTC().Add(-repo.ExportFailedRetention)
	for _, job := range f.jobs {
		expired := job.Status == repo.ExportStatusSucceeded && job.ExpiresAt != nil && !job.ExpiresAt.After(now)
		staleFailed := job.Status == repo.ExportStatusFailed && job.FinishedAt != nil && !job.FinishedAt.After(failedBefore)
		if expired || staleFailed {
			out = append(out, cloneExportJob(job))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

type fakeExportBuilder struct {
	mu         sync.Mutex
	data       []byte
	taskErr    error
	assetErr   error
	block      chan struct{}
	entered    chan struct{}
	taskCalls  []string
	assetCalls []repo.AssetQuery
}

func (b *fakeExportBuilder) wait(ctx context.Context) error {
	if b.entered != nil {
		select {
		case b.entered <- struct{}{}:
		default:
		}
	}
	if b.block != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-b.block:
		}
	}
	return nil
}

func (b *fakeExportBuilder) BuildTaskWorkbook(ctx context.Context, taskID string) (*MultiExportResult, error) {
	b.mu.Lock()
	b.taskCalls = append(b.taskCalls, taskID)
	err := b.taskErr
	b.mu.Unlock()
	if werr := b.wait(ctx); werr != nil {
		return nil, werr
	}
	b.mu.Lock()
	err = b.taskErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &MultiExportResult{Data: append([]byte(nil), b.data...), Sheets: []string{"任务详情"}}, nil
}

func (b *fakeExportBuilder) BuildAssetsWorkbook(ctx context.Context, q repo.AssetQuery) (*MultiExportResult, error) {
	b.mu.Lock()
	b.assetCalls = append(b.assetCalls, q)
	err := b.assetErr
	b.mu.Unlock()
	if werr := b.wait(ctx); werr != nil {
		return nil, werr
	}
	b.mu.Lock()
	err = b.assetErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &MultiExportResult{Data: append([]byte(nil), b.data...), Sheets: []string{"资产"}}, nil
}

// ---------- 辅助 ----------

func testJobID(n int) string { return fmt.Sprintf("%024x", n) }

const testTaskID = "650000000000000000000001"

var testAdmin = ExportActor{UserID: "root", Role: "admin", AllScope: true}

func waitExportStatus(t *testing.T, svc *ExportCenterService, id, want string, timeout time.Duration) *repo.ExportJob {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		job, err := svc.Get(context.Background(), testAdmin, id)
		if err == nil && job.Status == want {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待作业 %s 变为 %s 超时（当前 %+v, err=%v）", id, want, job, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func mustStart(t *testing.T, svc *ExportCenterService) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	if err := svc.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start 失败: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		svc.Stop()
		svc.Wait()
	})
	return cancel
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	return string(data)
}

// ---------- 文件名 / 路径安全 ----------

func TestValidateExportFileName(t *testing.T) {
	valid := []string{
		"task-650000000000000000000001-20260101-120000-abcd1234.xlsx",
		"assets-20260101-120000-abcd1234.xlsx",
		"A.xlsx", "a_b-c.d.xlsx",
	}
	for _, name := range valid {
		if err := validateExportFileName(name); err != nil {
			t.Errorf("validateExportFileName(%q) 应通过，得到 %v", name, err)
		}
	}
	invalid := []string{
		"", ".hidden.xlsx", "..xlsx", "a..b.xlsx", "../x.xlsx", "..\\x.xlsx",
		"sub/dir.xlsx", "sub\\dir.xlsx", "a b.xlsx", "x.txt", "x.xlsx.exe",
		"x.xlsx/../../etc/passwd", "xlsx", strings.Repeat("a", 122) + ".xlsx",
		"中文.xlsx", "a:b.xlsx", "a*b.xlsx", "a\x00b.xlsx",
	}
	for _, name := range invalid {
		if err := validateExportFileName(name); err == nil {
			t.Errorf("validateExportFileName(%q) 应被拒绝", name)
		}
	}
}

func TestExportJobFileName(t *testing.T) {
	at := time.Date(2026, 12, 31, 9, 30, 45, 0, time.FixedZone("UTC+8", 8*3600))
	taskName, err := exportJobFileName(repo.ExportKindTask, "0123456789abcdef01234567", testTaskID, at)
	if err != nil {
		t.Fatalf("生成任务导出文件名失败: %v", err)
	}
	if want := "task-" + testTaskID + "-20261231-013045-cdef01234567.xlsx"; taskName != want {
		t.Errorf("任务文件名 = %q, want %q", taskName, want)
	}
	assetName, err := exportJobFileName(repo.ExportKindAssets, "fedcba9876543210fedcba98", "", at)
	if err != nil {
		t.Fatalf("生成资产导出文件名失败: %v", err)
	}
	if want := "assets-20261231-013045-3210fedcba98.xlsx"; assetName != want {
		t.Errorf("资产文件名 = %q, want %q", assetName, want)
	}
	// 同一秒内不同作业不能撞名。
	other, err := exportJobFileName(repo.ExportKindAssets, "aaaaaaaaaaaaaaaaaaaaaaaa", "", at)
	if err != nil || other == assetName {
		t.Errorf("不同作业应生成不同文件名: %q vs %q (err=%v)", other, assetName, err)
	}
	// 非法任务 ID / 非法作业 ID 片段必须被拒绝。
	if _, err := exportJobFileName(repo.ExportKindTask, "0123456789abcdef01234567", "../etc/passwd", at); err == nil {
		t.Error("非法任务 ID 应被拒绝")
	}
	if _, err := exportJobFileName(repo.ExportKindTask, "0123456789abcdef01234567", testTaskID[:23], at); err == nil {
		t.Error("过短任务 ID 应被拒绝")
	}
	if _, err := exportJobFileName(repo.ExportKindAssets, "../../evil", "", at); err == nil {
		t.Error("含路径字符的作业 ID 应被拒绝")
	}
	if _, err := exportJobFileName("other", "0123456789abcdef01234567", "", at); err == nil {
		t.Error("未知类型应被拒绝")
	}
}

func TestIsPathWithinDir(t *testing.T) {
	dir := filepath.Join(string(filepath.Separator), "data", "exports")
	cases := []struct {
		target string
		want   bool
	}{
		{filepath.Join(dir, "a.xlsx"), true},
		{filepath.Join(dir, "sub", "a.xlsx"), true},
		{dir, false},
		{filepath.Dir(dir), false},
		{filepath.Join(dir, "..", "secret.xlsx"), false},
		{filepath.Join(string(filepath.Separator), "etc", "passwd"), false},
		{dir + "2/a.xlsx", false},
	}
	for _, tc := range cases {
		if got := isPathWithinDir(dir, tc.target); got != tc.want {
			t.Errorf("isPathWithinDir(%q, %q) = %v, want %v", dir, tc.target, got, tc.want)
		}
	}
}

func TestTruncateExportError(t *testing.T) {
	if got := truncateExportError("  "); got != "导出失败，请稍后重试" {
		t.Errorf("空错误文案 = %q", got)
	}
	if got := truncateExportError("line1\r\nline2\tline3"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("错误文案应压成单行: %q", got)
	} else if got != "line1 line2\tline3" {
		t.Errorf("换行替换结果 = %q", got)
	}
	long := strings.Repeat("错", 600)
	got := truncateExportError(long)
	if n := len([]rune(got)); n != exportMaxErrorRunes+1 {
		t.Errorf("截断后长度 = %d runes, want %d", n, exportMaxErrorRunes+1)
	}
	if !strings.HasSuffix(got, "…") || !strings.HasPrefix(got, "错错错") {
		t.Errorf("截断结果不符合预期: %q", got[:20])
	}
}

// ---------- 参数校验 ----------

func TestCreateTaskExportValidation(t *testing.T) {
	ctx := context.Background()
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, newFakeExportStore(), t.TempDir())
	actor := ExportActor{UserID: "alice"}
	for _, bad := range []string{"", "abc", "zzzzzzzzzzzzzzzzzzzzzzzz", "../" + testTaskID, testTaskID + "0", " " + testTaskID[:22]} {
		if _, err := svc.CreateTaskExport(ctx, actor, bad); !errors.Is(err, ErrExportInvalidParams) {
			t.Errorf("CreateTaskExport(%q) err = %v, want ErrExportInvalidParams", bad, err)
		}
	}
	if _, err := svc.CreateTaskExport(ctx, ExportActor{}, testTaskID); !errors.Is(err, ErrExportForbidden) {
		t.Errorf("空用户创建应返回 ErrExportForbidden, got %v", err)
	}
}

func TestCreateAssetsExportValidationAndParams(t *testing.T) {
	ctx := context.Background()
	store := newFakeExportStore()
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, store, t.TempDir())
	// 本测试集中校验参数与回读，放开单用户待处理上限（上限由 TestCreateExportPendingLimit 覆盖）。
	svc.maxPending = 10
	alice := ExportActor{UserID: "alice"}
	admin := testAdmin

	badParams := []string{
		``, `null`, `[]`, `"x"`, `123`, `{`, `{"project_id":"3"}`, `{"project_id":-1}`,
		`{"group_id":-2}`, `{"scope_tier":"group"}`, `{"scope_tier":"group","group_id":0}`,
		`{"scope_tier":"weird"}`, `{"project_id":1.5}`, `{"starred":"yes"}`,
	}
	for _, raw := range badParams {
		if _, err := svc.CreateAssetsExport(ctx, admin, json.RawMessage(raw)); !errors.Is(err, ErrExportInvalidParams) {
			t.Errorf("CreateAssetsExport(%s) err = %v, want ErrExportInvalidParams", raw, err)
		}
	}

	// scope_tier=all 仅 AllScope 角色可用。
	allParams := json.RawMessage(`{"project_id":3,"scope_tier":"all"}`)
	if _, err := svc.CreateAssetsExport(ctx, alice, allParams); !errors.Is(err, ErrExportForbidden) {
		t.Errorf("非 AllScope 请求 all 档 err = %v, want ErrExportForbidden", err)
	}
	if _, err := svc.CreateAssetsExport(ctx, ExportActor{UserID: ""}, json.RawMessage(`{"project_id":3}`)); !errors.Is(err, ErrExportForbidden) {
		t.Errorf("空用户创建应返回 ErrExportForbidden, got %v", err)
	}

	// managed 属于项目内纳管档，不要求 AllScope；空 scope_tier 归一为 project。
	for _, raw := range []string{`{"project_id":3}`, `{"project_id":3,"scope_tier":"managed"}`, `{"project_id":3,"scope_tier":"project"}`} {
		job, err := svc.CreateAssetsExport(ctx, alice, json.RawMessage(raw))
		if err != nil {
			t.Fatalf("CreateAssetsExport(%s) 失败: %v", raw, err)
		}
		if job.Kind != repo.ExportKindAssets || job.Status != repo.ExportStatusQueued || job.ProjectID != 3 || job.Progress != 0 {
			t.Errorf("作业字段不符合预期: %+v", job)
		}
		if job.CreatedBy != "alice" || len(job.ID) != 24 || job.CreatedAt.IsZero() {
			t.Errorf("作业创建元信息不符合预期: %+v", job)
		}
		if !strings.HasPrefix(job.FileName, "assets-") || !strings.HasSuffix(job.FileName, ".xlsx") {
			t.Errorf("资产导出文件名不符合预期: %q", job.FileName)
		}
	}

	// 合法全参数（与 AssetQuery 同字段名）且未知字段被丢弃。
	params := json.RawMessage(`{"project_id":7,"group_id":9,"scope_tier":"group","workspace_id":"ws-1","q":"host:example.com","catalog":"site","view":"table","sort":"-host","starred":true,"tag":"prod","unknown_field":"dropped"}`)
	job, err := svc.CreateAssetsExport(ctx, alice, params)
	if err != nil {
		t.Fatalf("合法资产参数创建失败: %v", err)
	}
	if job.ProjectID != 7 {
		t.Errorf("job.ProjectID = %d, want 7", job.ProjectID)
	}
	storedStr := string(job.Params)
	if strings.Contains(storedStr, "unknown_field") {
		t.Errorf("未知字段不应持久化: %s", storedStr)
	}
	var q repo.AssetQuery
	if err := json.Unmarshal(job.Params, &q); err != nil {
		t.Fatalf("作业 params 不是合法 JSON: %v", err)
	}
	if q.ProjectID != 7 || q.GroupID != 9 || q.ScopeTier != "group" || q.GroupWorkspaceID != "ws-1" ||
		q.Q != "host:example.com" || q.Catalog != "site" || q.View != "table" || q.Sort != "-host" ||
		q.Tag != "prod" || q.Starred == nil || !*q.Starred {
		t.Errorf("params 回读不一致: %+v", q)
	}

	adminJob, err := svc.CreateAssetsExport(ctx, admin, allParams)
	if err != nil {
		t.Fatalf("AllScope 请求 all 档应成功: %v", err)
	}
	if adminJob.CreatedBy != "root" {
		t.Errorf("created_by = %q, want root", adminJob.CreatedBy)
	}
}

func TestCreateExportPendingLimit(t *testing.T) {
	ctx := context.Background()
	store := newFakeExportStore()
	for i := 1; i <= ExportMaxPendingPerUser; i++ {
		store.seed(&repo.ExportJob{
			ID: testJobID(i), Kind: repo.ExportKindTask, Params: json.RawMessage(`{"task_id":"` + testTaskID + `"}`),
			Status: repo.ExportStatusQueued, CreatedBy: "alice",
		})
	}
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, store, t.TempDir())
	if _, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "alice"}, testTaskID); !errors.Is(err, ErrExportTooMany) {
		t.Fatalf("超过待处理上限应返回 ErrExportTooMany, got %v", err)
	}
	// 其他用户不受影响。
	if _, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "bob"}, testTaskID); err != nil {
		t.Fatalf("bob 创建应成功: %v", err)
	}
	// failed/succeeded 不占用待处理额度。
	store.seed(&repo.ExportJob{ID: testJobID(90), Kind: repo.ExportKindTask, Status: repo.ExportStatusFailed, CreatedBy: "carol"})
	store.seed(&repo.ExportJob{ID: testJobID(91), Kind: repo.ExportKindTask, Status: repo.ExportStatusSucceeded, CreatedBy: "carol"})
	store.seed(&repo.ExportJob{ID: testJobID(92), Kind: repo.ExportKindTask, Status: repo.ExportStatusFailed, CreatedBy: "carol"})
	if _, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "carol"}, testTaskID); err != nil {
		t.Fatalf("终态作业不应占用待处理额度: %v", err)
	}
}

// ---------- worker 状态流转 / 文件落盘 ----------

func TestWorkerTaskExportSucceeds(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	payload := []byte("PK\x03\x04fake-task-xlsx")
	builder := &fakeExportBuilder{data: payload}
	svc := NewExportCenterService(builder, store, dir)
	mustStart(t, svc)

	before := time.Now()
	job, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "alice"}, testTaskID)
	if err != nil {
		t.Fatalf("CreateTaskExport 失败: %v", err)
	}
	if job.Status != repo.ExportStatusQueued || job.Progress != 0 || job.CreatedBy != "alice" || job.ProjectID != 0 {
		t.Errorf("初始 queued 作业不符合预期: %+v", job)
	}
	if !strings.HasPrefix(job.FileName, "task-"+testTaskID+"-") {
		t.Errorf("任务文件名 = %q", job.FileName)
	}

	done := waitExportStatus(t, svc, job.ID, repo.ExportStatusSucceeded, 5*time.Second)
	if done.Progress != 100 || done.FileSize != int64(len(payload)) || done.Error != "" {
		t.Errorf("成功作业字段不符合预期: %+v", done)
	}
	if done.FileName == "" || !strings.HasSuffix(done.FileName, ".xlsx") {
		t.Errorf("成功作业 fileName = %q", done.FileName)
	}
	if done.StartedAt == nil || done.FinishedAt == nil || done.ExpiresAt == nil {
		t.Fatalf("成功作业缺少时间戳: %+v", done)
	}
	if got := done.ExpiresAt.Sub(before); got < ExportJobTTL-2*time.Second || got > ExportJobTTL+2*time.Second {
		t.Errorf("expires_at 距现在 %v, want ≈ %v", got, ExportJobTTL)
	}
	if done.FinishedAt.Before(*done.StartedAt) {
		t.Errorf("finished_at 早于 started_at")
	}

	path, err := svc.DownloadPath(ctx, done)
	if err != nil {
		t.Fatalf("DownloadPath 失败: %v", err)
	}
	if readFileString(t, path) != string(payload) {
		t.Errorf("落盘内容与构建结果不一致")
	}
	absDir, _ := svc.ExportDir()
	if resolved, rerr := filepath.EvalSymlinks(absDir); rerr == nil {
		absDir = resolved
	}
	if filepath.Dir(path) != absDir {
		t.Errorf("文件目录 = %q, want %q", filepath.Dir(path), absDir)
	}
	if filepath.Base(path) != done.FileName {
		t.Errorf("文件名 = %q, want %q", filepath.Base(path), done.FileName)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != int64(len(payload)) {
		t.Errorf("文件信息异常: %+v, err=%v", info, err)
	}
	// 目录在支持 POSIX 权限的文件系统上应为 0700、文件为 0644（DrvFs 可能不保留权限，此时跳过）。
	if dirInfo, derr := os.Stat(absDir); derr == nil && dirInfo.Mode().Perm() == exportDirMode {
		if info.Mode().Perm() != exportFileMode {
			t.Errorf("导出文件权限 = %o, want %o", info.Mode().Perm(), exportFileMode)
		}
	}
	if len(builder.taskCalls) != 1 || builder.taskCalls[0] != testTaskID {
		t.Errorf("builder 调用记录 = %v", builder.taskCalls)
	}
	// 不应遗留临时文件。
	entries, _ := os.ReadDir(absDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".export-") {
			t.Errorf("遗留临时文件: %s", e.Name())
		}
	}
}

func TestWorkerAssetsExportSucceedsWithParams(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	builder := &fakeExportBuilder{data: []byte("PK\x03\x04assets")}
	svc := NewExportCenterService(builder, store, dir)
	mustStart(t, svc)

	actor := ExportActor{UserID: "alice"}
	job, err := svc.CreateAssetsExport(ctx, actor, json.RawMessage(`{"project_id":5,"group_id":8,"scope_tier":"group","workspace_id":"ws","q":"ip:10.0.0.1","starred":false,"tag":"t","sort":"host"}`))
	if err != nil {
		t.Fatalf("CreateAssetsExport 失败: %v", err)
	}
	if job.ProjectID != 5 || !strings.HasPrefix(job.FileName, "assets-") {
		t.Errorf("资产作业字段不符: %+v", job)
	}
	done := waitExportStatus(t, svc, job.ID, repo.ExportStatusSucceeded, 5*time.Second)
	if done.FileSize != int64(len("PK\x03\x04assets")) || done.Progress != 100 {
		t.Errorf("资产作业完成字段不符: %+v", done)
	}
	if len(builder.assetCalls) != 1 {
		t.Fatalf("builder 资产调用次数 = %d", len(builder.assetCalls))
	}
	q := builder.assetCalls[0]
	if q.ProjectID != 5 || q.GroupID != 8 || q.ScopeTier != "group" || q.GroupWorkspaceID != "ws" ||
		q.Q != "ip:10.0.0.1" || q.Tag != "t" || q.Sort != "host" || q.Starred == nil || *q.Starred {
		t.Errorf("传入 builder 的 AssetQuery 不符: %+v", q)
	}
	if _, err := svc.DownloadPath(ctx, done); err != nil {
		t.Errorf("资产导出下载路径解析失败: %v", err)
	}
}

func TestWorkerFailureTruncatesErrorAndRetry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	builder := &fakeExportBuilder{data: []byte("PK\x03\x04retry"), taskErr: errors.New(strings.Repeat("错", 600))}
	svc := NewExportCenterService(builder, store, dir)
	mustStart(t, svc)
	actor := ExportActor{UserID: "alice"}

	job, err := svc.CreateTaskExport(ctx, actor, testTaskID)
	if err != nil {
		t.Fatalf("CreateTaskExport 失败: %v", err)
	}
	failed := waitExportStatus(t, svc, job.ID, repo.ExportStatusFailed, 5*time.Second)
	if n := len([]rune(failed.Error)); n != exportMaxErrorRunes+1 {
		t.Errorf("失败 error 截断后 %d 个字符, want %d", n, exportMaxErrorRunes+1)
	}
	if !strings.HasSuffix(failed.Error, "…") || failed.FilePath != "" || failed.ExpiresAt != nil || failed.FinishedAt == nil {
		t.Errorf("失败作业字段不符合预期: %+v", failed)
	}
	if _, err := svc.DownloadPath(ctx, failed); !errors.Is(err, ErrExportFailed) {
		t.Errorf("失败作业 DownloadPath err = %v, want ErrExportFailed", err)
	}

	// 修复构建器后重试：生成新作业、新 id，原失败作业保留。
	builder.mu.Lock()
	builder.taskErr = nil
	builder.mu.Unlock()
	retried, err := svc.Retry(ctx, actor, job.ID)
	if err != nil {
		t.Fatalf("Retry 失败作业应成功: %v", err)
	}
	if retried.ID == job.ID || retried.Status != repo.ExportStatusQueued || retried.CreatedBy != "alice" || retried.ProjectID != job.ProjectID {
		t.Errorf("重试作业不符合预期: %+v", retried)
	}
	if !strings.Contains(string(retried.Params), testTaskID) {
		t.Errorf("重试作业 params 缺失 task_id: %s", retried.Params)
	}
	done := waitExportStatus(t, svc, retried.ID, repo.ExportStatusSucceeded, 5*time.Second)
	old, err := svc.Get(ctx, testAdmin, job.ID)
	if err != nil || old.Status != repo.ExportStatusFailed {
		t.Errorf("重试不应改动原作业: %+v, err=%v", old, err)
	}
	// succeeded 也可重试。
	again, err := svc.Retry(ctx, actor, done.ID)
	if err != nil {
		t.Fatalf("Retry 成功作业应成功: %v", err)
	}
	if again.ID == done.ID || again.ID == retried.ID {
		t.Errorf("重试应生成新 id: %s", again.ID)
	}
	waitExportStatus(t, svc, again.ID, repo.ExportStatusSucceeded, 5*time.Second)

	// queued / running 不可重试。
	queued := store.seed(&repo.ExportJob{ID: testJobID(801), Kind: repo.ExportKindTask, Params: json.RawMessage(`{"task_id":"` + testTaskID + `"}`), Status: repo.ExportStatusQueued, CreatedBy: "alice"})
	running := store.seed(&repo.ExportJob{ID: testJobID(802), Kind: repo.ExportKindTask, Params: json.RawMessage(`{"task_id":"` + testTaskID + `"}`), Status: repo.ExportStatusRunning, CreatedBy: "alice"})
	for _, id := range []string{queued.ID, running.ID} {
		if _, err := svc.Retry(ctx, actor, id); !errors.Is(err, ErrExportConflict) {
			t.Errorf("Retry(%s) err = %v, want ErrExportConflict", id, err)
		}
	}
}

func TestWorkerContextTimeoutFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := newFakeExportStore()
	block := make(chan struct{})
	builder := &fakeExportBuilder{data: []byte("x"), block: block}
	svc := NewExportCenterService(builder, store, t.TempDir())
	svc.jobTimeout = 40 * time.Millisecond
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	defer func() { cancel(); svc.Stop(); svc.Wait() }()

	job, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "alice"}, testTaskID)
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}
	failed := waitExportStatus(t, svc, job.ID, repo.ExportStatusFailed, 3*time.Second)
	if !strings.Contains(failed.Error, "导出超时") {
		t.Errorf("超时失败文案 = %q", failed.Error)
	}
	if failed.Progress != exportProgressStarted {
		t.Logf("超时作业进度 = %d", failed.Progress)
	}
}

func TestRunningJobCannotBeDeletedAndBlocksDeleteRace(t *testing.T) {
	ctx := context.Background()
	store := newFakeExportStore()
	block := make(chan struct{})
	builder := &fakeExportBuilder{data: []byte("PK\x03\x04slow"), block: block, entered: make(chan struct{}, 1)}
	svc := NewExportCenterService(builder, store, t.TempDir())
	mustStart(t, svc)
	actor := ExportActor{UserID: "alice"}

	job, err := svc.CreateTaskExport(ctx, actor, testTaskID)
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}
	select {
	case <-builder.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("worker 未进入构建")
	}
	running, err := svc.Get(ctx, actor, job.ID)
	if err != nil || running.Status != repo.ExportStatusRunning || running.Progress != exportProgressStarted {
		t.Fatalf("作业应处于 running/20: %+v, err=%v", running, err)
	}
	if err := svc.DeleteForActor(ctx, actor, job.ID); !errors.Is(err, ErrExportConflict) {
		t.Errorf("running 删除 err = %v, want ErrExportConflict", err)
	}
	if _, err := svc.DownloadPath(ctx, running); !errors.Is(err, ErrExportNotReady) {
		t.Errorf("running 下载 err = %v, want ErrExportNotReady", err)
	}
	if _, err := svc.Retry(ctx, actor, job.ID); !errors.Is(err, ErrExportConflict) {
		t.Errorf("running 重试 err = %v, want ErrExportConflict", err)
	}
	// 直接走仓储的 Delete 同样拒绝 running。
	if ok, _ := store.Delete(ctx, job.ID); ok {
		t.Error("fake store 不应允许删除 running 作业")
	}

	close(block)
	done := waitExportStatus(t, svc, job.ID, repo.ExportStatusSucceeded, 5*time.Second)
	path, err := svc.DownloadPath(ctx, done)
	if err != nil {
		t.Fatalf("DownloadPath 失败: %v", err)
	}
	// 非创建者（非 AllScope）不可见、不可删。
	bob := ExportActor{UserID: "bob"}
	if _, err := svc.Get(ctx, bob, job.ID); !errors.Is(err, ErrExportNotFound) {
		t.Errorf("bob Get alice 作业 err = %v, want ErrExportNotFound", err)
	}
	if err := svc.DeleteForActor(ctx, bob, job.ID); !errors.Is(err, ErrExportNotFound) {
		t.Errorf("bob 删除 alice 作业 err = %v, want ErrExportNotFound", err)
	}
	if _, err := svc.Retry(ctx, bob, job.ID); !errors.Is(err, ErrExportNotFound) {
		t.Errorf("bob 重试 alice 作业 err = %v, want ErrExportNotFound", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("他人删除尝试不应影响文件: %v", err)
	}
	// 创建者可删除：记录与文件一并移除。
	if err := svc.DeleteForActor(ctx, actor, job.ID); err != nil {
		t.Fatalf("创建者删除成功作业失败: %v", err)
	}
	if _, err := svc.Get(ctx, testAdmin, job.ID); !errors.Is(err, ErrExportNotFound) {
		t.Errorf("删除后 Get err = %v, want ErrExportNotFound", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("删除后文件仍存在: %v", err)
	}
	// 重复删除返回 NotFound。
	if err := svc.DeleteForActor(ctx, actor, job.ID); !errors.Is(err, ErrExportNotFound) {
		t.Errorf("重复删除 err = %v, want ErrExportNotFound", err)
	}
}

func TestDeleteFailedJobKeepsNoFile(t *testing.T) {
	ctx := context.Background()
	store := newFakeExportStore()
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, store, t.TempDir())
	failed := store.seed(&repo.ExportJob{ID: testJobID(77), Kind: repo.ExportKindTask, Status: repo.ExportStatusFailed, Error: "boom", CreatedBy: "alice"})
	if err := svc.DeleteForActor(ctx, ExportActor{UserID: "alice"}, failed.ID); err != nil {
		t.Fatalf("删除失败作业失败: %v", err)
	}
	if _, err := store.Get(ctx, failed.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("失败作业记录未删除: %v", err)
	}
	// AllScope 可删除他人作业。
	other := store.seed(&repo.ExportJob{ID: testJobID(78), Kind: repo.ExportKindAssets, Status: repo.ExportStatusFailed, Error: "boom", CreatedBy: "alice"})
	if err := svc.DeleteForActor(ctx, testAdmin, other.ID); err != nil {
		t.Fatalf("AllScope 删除他人失败作业失败: %v", err)
	}
}

// ---------- 列表 / 用户隔离 ----------

func TestListUserIsolationAndFilters(t *testing.T) {
	ctx := context.Background()
	store := newFakeExportStore()
	base := time.Now().UTC().Add(-time.Hour)
	seed := []struct {
		id        int
		createdBy string
		kind      string
		status    string
		projectID int64
	}{
		{1, "alice", repo.ExportKindTask, repo.ExportStatusSucceeded, 0},
		{2, "alice", repo.ExportKindAssets, repo.ExportStatusFailed, 3},
		{3, "bob", repo.ExportKindTask, repo.ExportStatusQueued, 0},
		{4, "bob", repo.ExportKindAssets, repo.ExportStatusSucceeded, 3},
	}
	for i, s := range seed {
		store.seed(&repo.ExportJob{
			ID: testJobID(s.id), CreatedBy: s.createdBy, Kind: s.kind, Status: s.status, ProjectID: s.projectID,
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		})
	}
	svc := NewExportCenterService(&fakeExportBuilder{}, store, t.TempDir())
	alice := ExportActor{UserID: "alice"}

	jobs, total, err := svc.List(ctx, alice, repo.ExportJobFilter{})
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	if total != 2 || len(jobs) != 2 {
		t.Fatalf("alice 应只看到 2 条自己的作业, got total=%d len=%d", total, len(jobs))
	}
	for _, j := range jobs {
		if j.CreatedBy != "alice" {
			t.Errorf("alice 列表泄露他人作业: %+v", j)
		}
	}
	if jobs[0].ID != testJobID(2) || jobs[1].ID != testJobID(1) {
		t.Errorf("列表应按创建时间倒序: %s, %s", jobs[0].ID, jobs[1].ID)
	}

	// 即使显式传 CreatedBy=bob，也会被当前用户覆盖。
	jobs, total, _ = svc.List(ctx, alice, repo.ExportJobFilter{CreatedBy: "bob"})
	if total != 2 {
		t.Errorf("alice 指定 CreatedBy=bob 后应仍只看到自己的 2 条, got %d", total)
	}
	for _, j := range jobs {
		if j.CreatedBy != "alice" {
			t.Errorf("CreatedBy 过滤被绕过: %+v", j)
		}
	}

	// AllScope（admin/operator）可看全部，也能按 CreatedBy 过滤。
	jobs, total, _ = svc.List(ctx, testAdmin, repo.ExportJobFilter{})
	if total != 4 || len(jobs) != 4 {
		t.Errorf("admin 应看到 4 条, got total=%d len=%d", total, len(jobs))
	}
	_, total, _ = svc.List(ctx, testAdmin, repo.ExportJobFilter{CreatedBy: "bob"})
	if total != 2 {
		t.Errorf("admin 按 CreatedBy=bob 过滤应得 2 条, got %d", total)
	}

	// 其余过滤条件透传：kind/status/project_id/分页。
	jobs, total, _ = svc.List(ctx, testAdmin, repo.ExportJobFilter{Kinds: []string{repo.ExportKindAssets}, Status: repo.ExportStatusSucceeded, ProjectID: 3})
	if total != 1 || len(jobs) != 1 || jobs[0].ID != testJobID(4) {
		t.Errorf("过滤结果不符: total=%d jobs=%+v", total, jobs)
	}
	jobs, total, _ = svc.List(ctx, testAdmin, repo.ExportJobFilter{Page: 2, PageSize: 3})
	if total != 4 || len(jobs) != 1 || jobs[0].ID != testJobID(1) {
		t.Errorf("分页结果不符: total=%d jobs=%+v", total, jobs)
	}
	// Kinds 非 nil 空切片：无可见类型 → 空集，不查询。
	jobs, total, err = svc.List(ctx, alice, repo.ExportJobFilter{Kinds: []string{}})
	if err != nil || total != 0 || len(jobs) != 0 {
		t.Errorf("空 Kinds 应返回空集: total=%d len=%d err=%v", total, len(jobs), err)
	}
}

func TestApplyActorScope(t *testing.T) {
	svc := &ExportCenterService{}
	f := &repo.ExportJobFilter{CreatedBy: "bob"}
	svc.ApplyActorScope(f, ExportActor{UserID: " alice "})
	if f.CreatedBy != "alice" {
		t.Errorf("非 AllScope 应强制 CreatedBy=alice, got %q", f.CreatedBy)
	}
	f = &repo.ExportJobFilter{CreatedBy: "bob"}
	svc.ApplyActorScope(f, testAdmin)
	if f.CreatedBy != "bob" {
		t.Errorf("AllScope 应保留调用方 CreatedBy, got %q", f.CreatedBy)
	}
}

// ---------- 下载路径校验 ----------

func TestDownloadPathStatesAndSafety(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, newFakeExportStore(), dir)

	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Minute)
	goodName := "task-" + testTaskID + "-20260101-000000-aaaaaaaa.xlsx"
	goodPath := filepath.Join(dir, goodName)
	if err := os.WriteFile(goodPath, []byte("PK\x03\x04"), 0o644); err != nil {
		t.Fatalf("写测试文件失败: %v", err)
	}
	// 导出目录外的“机密”文件：任何情况下都不应被下载/删除。
	outsideDir := t.TempDir()
	secretPath := filepath.Join(outsideDir, "secret.xlsx")
	if err := os.WriteFile(secretPath, []byte("secret"), 0o644); err != nil {
		t.Fatalf("写外部文件失败: %v", err)
	}
	// 导出目录内的软链接，指向外部文件。
	linkName := "assets-20260101-000000-bbbbbbbb.xlsx"
	linkPath := filepath.Join(dir, linkName)
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatalf("创建软链接失败: %v", err)
	}

	cases := []struct {
		name    string
		job     *repo.ExportJob
		wantErr error
	}{
		{"nil", nil, ErrExportNotFound},
		{"queued", &repo.ExportJob{Status: repo.ExportStatusQueued, FileName: goodName, FilePath: goodPath, ExpiresAt: &future}, ErrExportNotReady},
		{"running", &repo.ExportJob{Status: repo.ExportStatusRunning, FileName: goodName, FilePath: goodPath, ExpiresAt: &future}, ErrExportNotReady},
		{"failed", &repo.ExportJob{Status: repo.ExportStatusFailed, FileName: goodName, FilePath: goodPath}, ErrExportFailed},
		{"expired", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: goodName, FilePath: goodPath, ExpiresAt: &past}, ErrExportExpired},
		{"missing-file", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: "assets-20260101-000000-cccccccc.xlsx", FilePath: filepath.Join(dir, "assets-20260101-000000-cccccccc.xlsx"), ExpiresAt: &future}, ErrExportNotFound},
		{"empty-path", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: goodName, FilePath: "", ExpiresAt: &future}, ErrExportNotFound},
		{"traversal-name", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: "../secret.xlsx", FilePath: filepath.Join(dir, "..", "secret.xlsx"), ExpiresAt: &future}, ErrExportNotFound},
		{"traversal-path", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: "secret.xlsx", FilePath: secretPath, ExpiresAt: &future}, ErrExportNotFound},
		{"absolute-name", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: secretPath, FilePath: secretPath, ExpiresAt: &future}, ErrExportNotFound},
		{"mismatched-base", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: goodName, FilePath: secretPath, ExpiresAt: &future}, ErrExportNotFound},
		{"symlink", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: linkName, FilePath: linkPath, ExpiresAt: &future}, ErrExportNotFound},
		{"directory-as-file", &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: goodName, FilePath: goodPath, ExpiresAt: &future}, nil},
	}
	for _, tc := range cases {
		path, err := svc.DownloadPath(ctx, tc.job)
		if tc.name == "directory-as-file" {
			if err != nil || path != goodPath {
				t.Errorf("%s: path=%q err=%v, want %q", tc.name, path, err, goodPath)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
		}
		if path != "" {
			t.Errorf("%s: 出错时不应返回路径, got %q", tc.name, path)
		}
	}
	// 无 ExpiresAt 的成功作业按有效处理（兼容历史数据）。
	if path, err := svc.DownloadPath(ctx, &repo.ExportJob{Status: repo.ExportStatusSucceeded, FileName: goodName, FilePath: goodPath}); err != nil || path != goodPath {
		t.Errorf("无过期时间的成功作业应可下载: path=%q err=%v", path, err)
	}
	// FileName 为空时回退到 file_path 的 basename。
	if path, err := svc.DownloadPath(ctx, &repo.ExportJob{Status: repo.ExportStatusSucceeded, FilePath: goodPath, ExpiresAt: &future}); err != nil || path != goodPath {
		t.Errorf("FileName 为空时应回退 basename: path=%q err=%v", path, err)
	}
}

// ---------- 过期清理 ----------

func seedSucceededFile(t *testing.T, dir, name, content string, expiresAt time.Time) *repo.ExportJob {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写测试文件失败: %v", err)
	}
	finished := expiresAt.Add(-ExportJobTTL)
	return &repo.ExportJob{
		Kind: repo.ExportKindAssets, Status: repo.ExportStatusSucceeded, Progress: 100,
		FileName: name, FilePath: path, FileSize: int64(len(content)),
		CreatedBy: "alice", StartedAt: &finished, FinishedAt: &finished, ExpiresAt: &expiresAt,
	}
}

func TestCleanupExpiredRemovesFilesAndRows(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	now := time.Now()
	svc := NewExportCenterService(&fakeExportBuilder{}, store, dir)

	expiredName := "assets-20260101-000000-aaaaaaaa.xlsx"
	expiredJob := store.seed(seedSucceededFile(t, dir, expiredName, "old", now.Add(-time.Minute)))
	validName := "assets-20260101-000000-bbbbbbbb.xlsx"
	validJob := store.seed(seedSucceededFile(t, dir, validName, "fresh", now.Add(time.Hour)))
	// 过期但文件已不在：只回收记录。
	goneName := "assets-20260101-000000-cccccccc.xlsx"
	goneExpires := now.Add(-2 * time.Hour)
	goneJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindAssets, Status: repo.ExportStatusSucceeded, FileName: goneName,
		FilePath: filepath.Join(dir, goneName), ExpiresAt: &goneExpires, CreatedBy: "alice",
	})
	// 失败且超过保留期：只回收记录。
	oldFinished := now.Add(-repo.ExportFailedRetention - time.Hour)
	oldFailed := store.seed(&repo.ExportJob{Kind: repo.ExportKindTask, Status: repo.ExportStatusFailed, Error: "boom", FinishedAt: &oldFinished, CreatedBy: "alice"})
	// 失败但仍在保留期内：保留。
	freshFinished := now.Add(-time.Hour)
	freshFailed := store.seed(&repo.ExportJob{Kind: repo.ExportKindTask, Status: repo.ExportStatusFailed, Error: "boom", FinishedAt: &freshFinished, CreatedBy: "alice"})
	// 成功且未过期但文件在导出目录外（伪造路径）：不得删除外部文件，记录保留到过期。
	outsideDir := t.TempDir()
	secretPath := filepath.Join(outsideDir, "secret.xlsx")
	if err := os.WriteFile(secretPath, []byte("secret"), 0o644); err != nil {
		t.Fatalf("写外部文件失败: %v", err)
	}
	future := now.Add(time.Hour)
	forged := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindAssets, Status: repo.ExportStatusSucceeded, FileName: "secret.xlsx",
		FilePath: secretPath, ExpiresAt: &future, CreatedBy: "alice",
	})
	// 已过期但路径指向外部文件：只删记录，绝不删除外部文件。
	forgedExpired := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindAssets, Status: repo.ExportStatusSucceeded, FileName: "secret.xlsx",
		FilePath: secretPath, ExpiresAt: &goneExpires, CreatedBy: "alice",
	})
	// 过期的软链接记录：只删记录，不跟随删除目标。
	linkName := "assets-20260101-000000-dddddddd.xlsx"
	linkPath := filepath.Join(dir, linkName)
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatalf("创建软链接失败: %v", err)
	}
	linkExpires := now.Add(-time.Minute)
	linkJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindAssets, Status: repo.ExportStatusSucceeded, FileName: linkName,
		FilePath: linkPath, ExpiresAt: &linkExpires, CreatedBy: "alice",
	})

	removed, err := svc.CleanupExpired(ctx)
	if err != nil {
		t.Fatalf("CleanupExpired 失败: %v", err)
	}
	if removed != 5 {
		t.Errorf("清理记录数 = %d, want 5", removed)
	}
	// 过期的成功作业：文件与记录都删除。
	if _, err := os.Stat(expiredJob.FilePath); !os.IsNotExist(err) {
		t.Errorf("过期文件未删除: %v", err)
	}
	for _, id := range []string{expiredJob.ID, goneJob.ID, oldFailed.ID, forgedExpired.ID, linkJob.ID} {
		if _, err := store.Get(ctx, id); !errors.Is(err, repo.ErrNotFound) {
			t.Errorf("记录 %s 应被清理, err=%v", id, err)
		}
	}
	// 未过期、保留期内、伪造未过期记录保留，文件保留。
	if _, err := os.Stat(validJob.FilePath); err != nil {
		t.Errorf("未过期文件不应删除: %v", err)
	}
	for _, id := range []string{validJob.ID, freshFailed.ID, forged.ID} {
		if _, err := store.Get(ctx, id); err != nil {
			t.Errorf("记录 %s 不应被清理: %v", id, err)
		}
	}
	// 导出目录外的文件内容与软链接目标原封不动。
	if got := readFileString(t, secretPath); got != "secret" {
		t.Errorf("外部文件被改动: %q", got)
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Errorf("软链接不应被跟随删除/误删? lstat err=%v", err)
	}
	// 再跑一次不应重复清理。
	if removed, err := svc.CleanupExpired(ctx); err != nil || removed != 0 {
		t.Errorf("二次清理 removed=%d err=%v, want 0", removed, err)
	}
}

func TestListTriggersLazyCleanupWhenNotStarted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	svc := NewExportCenterService(&fakeExportBuilder{}, store, dir)
	expired := store.seed(seedSucceededFile(t, dir, "assets-20260101-000000-aaaaaaaa.xlsx", "old", time.Now().Add(-time.Minute)))
	// 未 Start 时列表顺手清理过期作业。
	jobs, total, err := svc.List(ctx, testAdmin, repo.ExportJobFilter{})
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	if total != 0 || len(jobs) != 0 {
		t.Errorf("过期作业应已被顺手清理: total=%d len=%d", total, len(jobs))
	}
	if _, err := os.Stat(expired.FilePath); !os.IsNotExist(err) {
		t.Errorf("过期文件应在列表时被清理: %v", err)
	}
}

// ---------- 启动恢复 ----------

func TestResumeExportJobsRecoversQueueAndInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	store := newFakeExportStore()
	builder := &fakeExportBuilder{data: []byte("PK\x03\x04resumed")}
	svc := NewExportCenterService(builder, store, dir)

	// 1) 上次中断遗留的 running：应标 failed 且 error 为中断文案。
	interrupted := store.seed(&repo.ExportJob{
		ID: testJobID(1), Kind: repo.ExportKindTask, Params: json.RawMessage(`{"task_id":"` + testTaskID + `"}`),
		Status: repo.ExportStatusRunning, Progress: 20, CreatedBy: "alice",
		FileName: "stale.xlsx", FilePath: filepath.Join(dir, "stale.xlsx"),
	})
	// 2) 排队中未被处理的 queued：应重新入队并最终成功。
	queued := store.seed(&repo.ExportJob{
		ID: testJobID(2), Kind: repo.ExportKindTask, Params: json.RawMessage(`{"task_id":"` + testTaskID + `"}`),
		Status: repo.ExportStatusQueued, CreatedBy: "alice",
	})
	// 3) 过期成功作业：启动时应清理文件与记录。
	expired := store.seed(seedSucceededFile(t, dir, "assets-20260101-000000-aaaaaaaa.xlsx", "old", time.Now().Add(-time.Minute)))

	if err := svc.ResumeExportJobs(ctx); err != nil {
		t.Fatalf("ResumeExportJobs 失败: %v", err)
	}
	t.Cleanup(func() { cancel(); svc.Stop(); svc.Wait() })

	done := waitExportStatus(t, svc, queued.ID, repo.ExportStatusSucceeded, 5*time.Second)
	if done.Progress != 100 || done.FileSize != int64(len("PK\x03\x04resumed")) {
		t.Errorf("恢复的 queued 作业完成字段不符: %+v", done)
	}
	rec, err := svc.Get(ctx, testAdmin, interrupted.ID)
	if err != nil {
		t.Fatalf("读取中断作业失败: %v", err)
	}
	if rec.Status != repo.ExportStatusFailed || rec.Error != exportInterruptedMessage || rec.FilePath != "" || rec.ExpiresAt != nil {
		t.Errorf("中断作业恢复结果不符: %+v", rec)
	}
	if _, err := svc.DownloadPath(ctx, rec); !errors.Is(err, ErrExportFailed) {
		t.Errorf("中断作业下载 err = %v, want ErrExportFailed", err)
	}
	if _, err := store.Get(ctx, expired.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("过期作业应在启动时被清理: %v", err)
	}
	if _, err := os.Stat(expired.FilePath); !os.IsNotExist(err) {
		t.Errorf("过期文件应在启动时被清理: %v", err)
	}
	// 中断的作业可重试并成功。
	retried, err := svc.Retry(ctx, ExportActor{UserID: "alice"}, interrupted.ID)
	if err != nil {
		t.Fatalf("重试中断作业失败: %v", err)
	}
	waitExportStatus(t, svc, retried.ID, repo.ExportStatusSucceeded, 5*time.Second)

	// 重复调用 ResumeExportJobs 幂等：不重复处理已成功作业。
	callsBefore := len(builder.taskCalls)
	if err := svc.ResumeExportJobs(ctx); err != nil {
		t.Fatalf("二次 ResumeExportJobs 失败: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if len(builder.taskCalls) != callsBefore {
		t.Errorf("二次 Resume 不应重跑已完成作业: calls %d -> %d", callsBefore, len(builder.taskCalls))
	}
}

// ---------- 启停 / 并发安全 ----------

func TestStartStopIsIdempotentAndStoppable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, newFakeExportStore(), t.TempDir())
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("重复 Start 应幂等: %v", err)
	}
	svc.Stop()
	svc.Stop()
	done := make(chan struct{})
	go func() { svc.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop 后 worker/cleaner 未在 3 秒内退出")
	}
	// 允许再次启动（Stop 后重启）。
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("重启 Start 失败: %v", err)
	}
	svc.Stop()
	svc.Wait()
}

func TestStartWithCanceledContextStillReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	svc := NewExportCenterService(&fakeExportBuilder{data: []byte("x")}, newFakeExportStore(), t.TempDir())
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	cancel()
	done := make(chan struct{})
	go func() { svc.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ctx 取消后后台协程未退出")
	}
	svc.Stop()
}

func TestConcurrentCreatesAreSerializedAndUnique(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := newFakeExportStore()
	builder := &fakeExportBuilder{data: []byte("PK\x03\x04concurrent")}
	svc := NewExportCenterService(builder, store, dir)
	// 本测试聚焦并发创建/单 worker 串行构建与文件名唯一性，关闭单用户积压上限。
	svc.maxPending = 0
	mustStart(t, svc)

	const n = 5
	ids := make(chan string, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			job, err := svc.CreateTaskExport(ctx, ExportActor{UserID: "alice"}, testTaskID)
			if err != nil {
				errs <- err
				return
			}
			ids <- job.ID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	for err := range errs {
		t.Fatalf("并发创建失败: %v", err)
	}
	seen := map[string]bool{}
	for id := range ids {
		if seen[id] {
			t.Errorf("重复作业 ID: %s", id)
		}
		seen[id] = true
		done := waitExportStatus(t, svc, id, repo.ExportStatusSucceeded, 5*time.Second)
		if done.FileName == "" {
			t.Errorf("作业 %s 缺少文件名", id)
		}
		if _, err := os.Stat(done.FilePath); err != nil {
			t.Errorf("作业 %s 文件不存在: %v", id, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读导出目录失败: %v", err)
	}
	files := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".xlsx") {
			files++
		}
	}
	if files != n {
		t.Errorf("导出目录文件数 = %d, want %d（文件名不能互相覆盖）", files, n)
	}
}

func TestDefaultExportCenterDirFallback(t *testing.T) {
	// 注入目录优先。
	dir := t.TempDir()
	svc := NewExportCenterService(nil, newFakeExportStore(), dir)
	got, err := svc.ExportDir()
	if err != nil {
		t.Fatalf("ExportDir 失败: %v", err)
	}
	if abs, _ := filepath.Abs(dir); got != abs {
		t.Errorf("ExportDir = %q, want %q", got, abs)
	}
	// 未注入目录时落在数据目录的 exports 子目录（或临时目录回退），且为绝对路径。
	svc2 := NewExportCenterService(nil, newFakeExportStore(), "")
	got2, err := svc2.ExportDir()
	if err != nil {
		t.Fatalf("ExportDir 默认值失败: %v", err)
	}
	if !filepath.IsAbs(got2) {
		t.Errorf("默认导出目录应为绝对路径: %q", got2)
	}
	if filepath.Base(got2) != "exports" {
		t.Errorf("默认导出目录应以 exports 结尾: %q", got2)
	}
}

func TestDecodeAssetQueryRepr(t *testing.T) {
	q, err := decodeAssetQuery(json.RawMessage(`{"project_id":1,"scope_tier":"","starred":true,"tag":"x"}`))
	if err != nil {
		t.Fatalf("decodeAssetQuery 失败: %v", err)
	}
	if q.ScopeTier != "project" {
		t.Errorf("空 scope_tier 应归一为 project, got %q", q.ScopeTier)
	}
	if q.Starred == nil || !*q.Starred || q.Tag != "x" {
		t.Errorf("字段解析不符: %+v", q)
	}
	// JSON null 指针字段：Starred 保持 nil（不过滤）。
	q, err = decodeAssetQuery(json.RawMessage(`{"project_id":1,"starred":null}`))
	if err != nil || q.Starred != nil {
		t.Errorf("starred=null 应解析为 nil: %+v, err=%v", q, err)
	}
}
