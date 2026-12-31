package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// ---------- 导出中心 handler 单测：真实 service + 内存 fake store/builder ----------

var _ service.ExportJobStore = (*ecTestStore)(nil)
var _ service.ExportBuilder = (*ecTestBuilder)(nil)

const ecTaskID = "650000000000000000000010"

// ecTestStore 内存版 ExportJobStore，语义与 service 测试中的 fake 对齐：
// 状态流转仅允许 queued→running→succeeded/failed，running 禁止删除。
type ecTestStore struct {
	mu   sync.Mutex
	jobs map[string]*repo.ExportJob
	seq  int
}

func newECStore() *ecTestStore {
	return &ecTestStore{jobs: map[string]*repo.ExportJob{}}
}

func (s *ecTestStore) cloneLocked(j *repo.ExportJob) *repo.ExportJob {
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

func (s *ecTestStore) seed(j *repo.ExportJob) *repo.ExportJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j.ID == "" {
		s.seq++
		j.ID = fmt.Sprintf("%024x", s.seq)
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
	c := s.cloneLocked(j)
	s.jobs[c.ID] = c
	return s.cloneLocked(c)
}

func (s *ecTestStore) EnsureExportJobsSchema(ctx context.Context) error { return nil }

func (s *ecTestStore) Create(ctx context.Context, job *repo.ExportJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.jobs[job.ID]; exists {
		return repo.ErrDuplicate
	}
	if job.Status == "" {
		job.Status = repo.ExportStatusQueued
	}
	s.jobs[job.ID] = s.cloneLocked(job)
	return nil
}

func (s *ecTestStore) Get(ctx context.Context, id string) (*repo.ExportJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return nil, repo.ErrNotFound
	}
	return s.cloneLocked(job), nil
}

func (s *ecTestStore) List(ctx context.Context, filter repo.ExportJobFilter) ([]*repo.ExportJob, int64, error) {
	if filter.Kinds != nil && len(filter.Kinds) == 0 {
		return []*repo.ExportJob{}, 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	match := make([]*repo.ExportJob, 0)
	for _, job := range s.jobs {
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
		match = append(match, s.cloneLocked(job))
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

func (s *ecTestStore) MarkRunning(ctx context.Context, id string, progress int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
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

func (s *ecTestStore) UpdateProgress(ctx context.Context, id string, progress int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok || job.Status != repo.ExportStatusRunning {
		return false, nil
	}
	job.Progress = progress
	return true, nil
}

func (s *ecTestStore) MarkSucceeded(ctx context.Context, id, fileName, filePath string, fileSize int64, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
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

func (s *ecTestStore) MarkFailed(ctx context.Context, id, msg string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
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

func (s *ecTestStore) Delete(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok || job.Status == repo.ExportStatusRunning {
		return false, nil
	}
	delete(s.jobs, id)
	return true, nil
}

func (s *ecTestStore) CountPendingByUser(ctx context.Context, createdBy string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, job := range s.jobs {
		if job.CreatedBy == createdBy && (job.Status == repo.ExportStatusQueued || job.Status == repo.ExportStatusRunning) {
			n++
		}
	}
	return n, nil
}

func (s *ecTestStore) ListByStatus(ctx context.Context, status string, limit int) ([]*repo.ExportJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*repo.ExportJob, 0)
	for _, job := range s.jobs {
		if job.Status == status {
			out = append(out, s.cloneLocked(job))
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

func (s *ecTestStore) ListExpired(ctx context.Context, now time.Time, limit int) ([]*repo.ExportJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*repo.ExportJob, 0)
	failedBefore := now.UTC().Add(-repo.ExportFailedRetention)
	for _, job := range s.jobs {
		expired := job.Status == repo.ExportStatusSucceeded && job.ExpiresAt != nil && !job.ExpiresAt.After(now)
		staleFailed := job.Status == repo.ExportStatusFailed && job.FinishedAt != nil && !job.FinishedAt.After(failedBefore)
		if expired || staleFailed {
			out = append(out, s.cloneLocked(job))
		}
	}
	return out, nil
}

// ecTestBuilder 立即返回内存 xlsx 字节，并记录收到的参数。
type ecTestBuilder struct {
	mu         sync.Mutex
	data       []byte
	taskCalls  []string
	assetCalls []repo.AssetQuery
}

func (b *ecTestBuilder) BuildTaskWorkbook(ctx context.Context, taskID string) (*service.MultiExportResult, error) {
	b.mu.Lock()
	b.taskCalls = append(b.taskCalls, taskID)
	b.mu.Unlock()
	return &service.MultiExportResult{Data: append([]byte(nil), b.data...), Sheets: []string{"任务"}}, nil
}

func (b *ecTestBuilder) BuildAssetsWorkbook(ctx context.Context, q repo.AssetQuery) (*service.MultiExportResult, error) {
	b.mu.Lock()
	b.assetCalls = append(b.assetCalls, q)
	b.mu.Unlock()
	return &service.MultiExportResult{Data: append([]byte(nil), b.data...), Sheets: []string{"资产"}}, nil
}

func (b *ecTestBuilder) assets() []repo.AssetQuery {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]repo.AssetQuery(nil), b.assetCalls...)
}

func (b *ecTestBuilder) tasks() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.taskCalls...)
}

func newECService(t *testing.T, data []byte) (*service.ExportCenterService, *ecTestStore, *ecTestBuilder, string) {
	t.Helper()
	dir := t.TempDir()
	store := newECStore()
	builder := &ecTestBuilder{data: data}
	svc := service.NewExportCenterService(builder, store, dir)
	t.Cleanup(func() {
		svc.Stop()
		svc.Wait()
	})
	return svc, store, builder, dir
}

// ecTestCan 测试用权限矩阵：admin 全权限；operator 仅 asset:read 但具备全库范围；
// taskviewer 仅 task:read；assetviewer 仅 asset:read；其他角色无权限。
func ecTestCan(c *gin.Context, code string) bool {
	switch c.GetString("role") {
	case "admin":
		return true
	case "operator":
		return code == exportPermAssetRead
	case "assetviewer":
		return code == exportPermAssetRead
	case "taskviewer":
		return code == exportPermTaskRead
	default:
		return false
	}
}

// newECRouter 构造带 /api 前缀、用户头注入与测试权限中间件的路由。
func newECRouter(t *testing.T, svc *service.ExportCenterService) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	oldSvc, oldCan := exportCenterService, exportCenterCan
	exportCenterService = func() *service.ExportCenterService { return svc }
	exportCenterCan = ecTestCan
	t.Cleanup(func() {
		exportCenterService, exportCenterCan = oldSvc, oldCan
	})
	r := gin.New()
	g := r.Group("/api")
	g.Use(func(c *gin.Context) {
		c.Set("user_id", c.GetHeader("X-Test-User"))
		c.Set("role", c.GetHeader("X-Test-Role"))
		c.Next()
	})
	registerExportCenterRoutes(g, func(codes ...string) gin.HandlerFunc {
		return func(c *gin.Context) {
			for _, code := range codes {
				if ecTestCan(c, code) {
					c.Next()
					return
				}
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": http.StatusForbidden, "message": "缺少权限"})
		}
	})
	return r
}

// ecRequest 发请求；body 为 nil、string（原样发送，便于构造非法 JSON）或可 JSON 序列化的对象。
func ecRequest(t *testing.T, r http.Handler, method, path, user, role string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		bs, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
		rd = bytes.NewReader(bs)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.Header.Set("X-Test-User", user)
	}
	if role != "" {
		req.Header.Set("X-Test-Role", role)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

type ecEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
	Total   int64           `json:"total"`
	Page    int             `json:"page"`
	Size    int             `json:"size"`
}

func ecDecode(t *testing.T, w *httptest.ResponseRecorder) ecEnvelope {
	t.Helper()
	var env ecEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应不是合法 JSON（status=%d body=%q）: %v", w.Code, w.Body.String(), err)
	}
	return env
}

type ecJob struct {
	ID         string          `json:"id"`
	ProjectID  int64           `json:"project_id"`
	Kind       string          `json:"kind"`
	Params     json.RawMessage `json:"params"`
	Status     string          `json:"status"`
	Progress   int             `json:"progress"`
	FileName   string          `json:"file_name"`
	FileSize   int64           `json:"file_size"`
	Error      string          `json:"error"`
	CreatedBy  string          `json:"created_by"`
	CreatedAt  time.Time       `json:"created_at"`
	FinishedAt *time.Time      `json:"finished_at"`
	ExpiresAt  *time.Time      `json:"expires_at"`
}

func ecDataJob(t *testing.T, env ecEnvelope) ecJob {
	t.Helper()
	var job ecJob
	if len(env.Data) == 0 {
		t.Fatalf("响应缺少 data: %+v", env)
	}
	if err := json.Unmarshal(env.Data, &job); err != nil {
		t.Fatalf("解析 data 失败: %v (data=%s)", err, string(env.Data))
	}
	return job
}

func ecDataJobs(t *testing.T, env ecEnvelope) []ecJob {
	t.Helper()
	var payload struct {
		Items []ecJob `json:"items"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 data.items 失败: %v (data=%s)", err, string(env.Data))
	}
	return payload.Items
}

func ecWaitStatus(t *testing.T, r http.Handler, id, user, role, want string) ecJob {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last ecJob
	for {
		w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+id, user, role, nil)
		env := ecDecode(t, w)
		if w.Code != http.StatusOK || env.Code != 0 {
			t.Fatalf("查询作业状态失败: status=%d body=%s", w.Code, w.Body.String())
		}
		last = ecDataJob(t, env)
		if last.Status == want {
			return last
		}
		if last.Status == repo.ExportStatusFailed && want == repo.ExportStatusSucceeded {
			t.Fatalf("作业失败: %q", last.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待作业变为 %s 超时，当前 %+v", want, last)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRegisterExportCenterRoutes(t *testing.T) {
	svc, _, _, _ := newECService(t, []byte("PK\x03\x04route"))
	r := newECRouter(t, svc)

	want := map[string]bool{
		"POST /api/exports/jobs":             false,
		"GET /api/exports/jobs":              false,
		"GET /api/exports/jobs/:id":          false,
		"GET /api/exports/jobs/:id/download": false,
		"DELETE /api/exports/jobs/:id":       false,
		"POST /api/exports/jobs/:id/retry":   false,
	}
	for _, rt := range r.Routes() {
		key := rt.Method + " " + rt.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for k, found := range want {
		if !found {
			t.Errorf("未注册路由 %s", k)
		}
	}

	// 缺少 user_id（未登录）→ 401 JSON（即使角色是 admin）。
	w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "", "admin", nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("未登录列表 status = %d, want 401 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusUnauthorized {
		t.Errorf("未登录响应 code = %d, want 401", env.Code)
	}
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "", "admin", map[string]any{"kind": "task", "task_id": ecTaskID})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("未登录创建 status = %d, want 401 (body=%s)", w.Code, w.Body.String())
	}

	// 无任何导出权限的角色 → 403。
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "nobody1", "nobody", nil)
	if w.Code != http.StatusForbidden {
		t.Errorf("无权限列表 status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusForbidden {
		t.Errorf("无权限响应 code = %d, want 403", env.Code)
	}
}

func TestExportCenterTaskLifecycle(t *testing.T) {
	payload := []byte("PK\x03\x04api-task-xlsx-payload")
	svc, _, builder, dir := newECService(t, payload)
	if err := svc.ResumeExportJobs(context.Background()); err != nil {
		t.Fatalf("ResumeExportJobs 失败: %v", err)
	}
	r := newECRouter(t, svc)

	// 1) 创建任务导出作业。
	w := ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "alice1", "taskviewer", map[string]any{"kind": "task", "task_id": ecTaskID})
	if w.Code != http.StatusOK {
		t.Fatalf("创建任务导出 status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "file_path") {
		t.Errorf("响应不应暴露 file_path: %s", w.Body.String())
	}
	env := ecDecode(t, w)
	if env.Code != 0 {
		t.Fatalf("创建任务导出 code=%d message=%s", env.Code, env.Message)
	}
	created := ecDataJob(t, env)
	if len(created.ID) != 24 || created.Kind != repo.ExportKindTask || created.CreatedBy != "alice1" {
		t.Fatalf("创建返回作业字段不符: %+v", created)
	}
	// 2) 轮询到 succeeded，检查 builder 调用/进度/文件元信息/保留期。
	done := ecWaitStatus(t, r, created.ID, "alice1", "taskviewer", repo.ExportStatusSucceeded)
	if len(builder.tasks()) != 1 || builder.tasks()[0] != ecTaskID {
		t.Errorf("builder 收到的任务 ID 不符: %v", builder.tasks())
	}
	if done.Progress != 100 || done.FileSize != int64(len(payload)) {
		t.Errorf("完成作业进度/大小不符: %+v", done)
	}
	if !strings.HasPrefix(done.FileName, "task-"+ecTaskID+"-") || !strings.HasSuffix(done.FileName, ".xlsx") {
		t.Errorf("文件名不符合约定: %q", done.FileName)
	}
	if done.ExpiresAt == nil {
		t.Fatalf("完成作业缺少 expires_at: %+v", done)
	}
	if ttl := time.Until(*done.ExpiresAt); ttl < 7*24*time.Hour-time.Hour || ttl > 7*24*time.Hour+time.Hour {
		t.Errorf("expires_at 应约为 7 天后，实际剩余 %v", ttl)
	}
	if done.FinishedAt == nil || done.Error != "" {
		t.Errorf("完成作业 finished_at/error 不符: %+v", done)
	}

	// 3) 下载：Content-Type/Disposition/Length + 字节一致。
	dl := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+created.ID+"/download", "alice1", "taskviewer", nil)
	if dl.Code != http.StatusOK {
		t.Fatalf("下载 status=%d body=%s", dl.Code, dl.Body.String())
	}
	if ct := dl.Header().Get("Content-Type"); ct != xlsxContentType {
		t.Errorf("Content-Type = %q, want %q", ct, xlsxContentType)
	}
	wantDisp := `attachment; filename="` + done.FileName + `"`
	if cd := dl.Header().Get("Content-Disposition"); cd != wantDisp {
		t.Errorf("Content-Disposition = %q, want %q", cd, wantDisp)
	}
	if cl := dl.Header().Get("Content-Length"); cl != strconv.Itoa(len(payload)) {
		t.Errorf("Content-Length = %q, want %d", cl, len(payload))
	}
	if !bytes.Equal(dl.Body.Bytes(), payload) {
		t.Errorf("下载内容不一致: %q", dl.Body.String())
	}

	// 4) 用户隔离：bob 读取/下载/删除/重试 alice 的作业一律 404；列表为空。
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/exports/jobs/" + created.ID},
		{http.MethodGet, "/api/exports/jobs/" + created.ID + "/download"},
		{http.MethodDelete, "/api/exports/jobs/" + created.ID},
		{http.MethodPost, "/api/exports/jobs/" + created.ID + "/retry"},
	} {
		w := ecRequest(t, r, tc.method, tc.path, "bob1", "taskviewer", nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("bob %s %s status = %d, want 404 (body=%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		if env := ecDecode(t, w); env.Code != http.StatusNotFound {
			t.Errorf("bob %s %s code = %d, want 404", tc.method, tc.path, env.Code)
		}
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "bob1", "taskviewer", nil)
	env = ecDecode(t, w)
	if env.Code != 0 || env.Total != 0 || len(ecDataJobs(t, env)) != 0 || env.Page != 1 || env.Size != 20 {
		t.Errorf("bob 列表应为空: body=%s", w.Body.String())
	}

	// 5) admin 可见全部，返回 data.items + total/page/size。
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "root1", "admin", nil)
	env = ecDecode(t, w)
	if env.Code != 0 || env.Total != 1 || env.Page != 1 || env.Size != 20 {
		t.Fatalf("admin 列表不符: body=%s", w.Body.String())
	}
	items := ecDataJobs(t, env)
	if len(items) != 1 || items[0].ID != created.ID || items[0].Kind != repo.ExportKindTask {
		t.Errorf("admin 列表 items 不符: %+v", items)
	}

	// 6) alice 列表过滤 + 查询参数校验。
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs?kind=task&status=succeeded&page=1&page_size=10", "alice1", "taskviewer", nil)
	env = ecDecode(t, w)
	if env.Code != 0 || env.Total != 1 || env.Page != 1 || env.Size != 10 || len(ecDataJobs(t, env)) != 1 {
		t.Errorf("alice 过滤列表不符: body=%s", w.Body.String())
	}
	for _, q := range []struct {
		query string
		code  int
	}{
		{"kind=assets", http.StatusForbidden},
		{"kind=weird", http.StatusBadRequest},
		{"status=unknown", http.StatusBadRequest},
		{"page=0", http.StatusBadRequest},
		{"page=abc", http.StatusBadRequest},
		{"page_size=0", http.StatusBadRequest},
		{"project_id=0", http.StatusBadRequest},
		{"project_id=abc", http.StatusBadRequest},
	} {
		w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs?"+q.query, "alice1", "taskviewer", nil)
		if w.Code != q.code {
			t.Errorf("列表 ?%s status = %d, want %d (body=%s)", q.query, w.Code, q.code, w.Body.String())
		}
	}

	// 7) 重试 succeeded 作业 → 新作业（新 id），原作业保留。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs/"+created.ID+"/retry", "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("重试 status=%d body=%s", w.Code, w.Body.String())
	}
	env = ecDecode(t, w)
	if env.Code != 0 {
		t.Fatalf("重试 code=%d message=%s", env.Code, env.Message)
	}
	retried := ecDataJob(t, env)
	if retried.ID == created.ID || len(retried.ID) != 24 || retried.Kind != repo.ExportKindTask || retried.CreatedBy != "alice1" {
		t.Errorf("重试应返回新作业: old=%s new=%+v", created.ID, retried)
	}
	ecWaitStatus(t, r, retried.ID, "alice1", "taskviewer", repo.ExportStatusSucceeded)
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+created.ID, "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Errorf("重试后原作业应保留: status=%d body=%s", w.Code, w.Body.String())
	}

	// 8) 删除 succeeded 作业：DB 记录与文件都删除，再查/再下载 404。
	w = ecRequest(t, r, http.MethodDelete, "/api/exports/jobs/"+created.ID, "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("删除 status=%d body=%s", w.Code, w.Body.String())
	}
	env = ecDecode(t, w)
	var delResp struct {
		ID      string `json:"id"`
		Deleted bool   `json:"deleted"`
	}
	if err := json.Unmarshal(env.Data, &delResp); err != nil || env.Code != 0 || delResp.ID != created.ID || !delResp.Deleted {
		t.Errorf("删除响应不符: body=%s", w.Body.String())
	}
	realDir := dir
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		realDir = resolved
	}
	if _, err := os.Stat(filepath.Join(realDir, done.FileName)); !os.IsNotExist(err) {
		t.Errorf("删除作业后导出文件仍存在: %v", err)
	}
	if w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+created.ID, "alice1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("删除后 GET status = %d, want 404", w.Code)
	}
	if w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+created.ID+"/download", "alice1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("删除后下载 status = %d, want 404", w.Code)
	}

	// 9) 创建参数校验：非法 kind / 非法 JSON / 非法 task_id。
	for _, body := range []any{
		map[string]any{"kind": "zip"},
		map[string]any{"task_id": ecTaskID},
		`{`,
		map[string]any{"kind": "task", "task_id": "abc"},
		map[string]any{"kind": "task", "task_id": ""},
	} {
		w := ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "root1", "admin", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("非法创建请求 status = %d, want 400 (body=%s body_req=%v)", w.Code, w.Body.String(), body)
		}
	}
}

func TestExportCenterAssetsAndPermissions(t *testing.T) {
	payload := []byte("PK\x03\x04api-assets-xlsx-payload")
	svc, _, builder, _ := newECService(t, payload)
	if err := svc.ResumeExportJobs(context.Background()); err != nil {
		t.Fatalf("ResumeExportJobs 失败: %v", err)
	}
	r := newECRouter(t, svc)

	// 1) admin 全参数资产导出：蛇形字段必须被正确识别并落库/传给 builder。
	full := map[string]any{
		"kind": "assets",
		"params": map[string]any{
			"project_id": 7, "group_id": 9, "scope_tier": "group", "workspace_id": "ws-1",
			"q": "host:example.com", "catalog": "site", "view": "table", "sort": "-host",
			"starred": true, "tag": "prod", "unknown_field": "dropped",
		},
	}
	w := ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "root1", "admin", full)
	if w.Code != http.StatusOK {
		t.Fatalf("创建资产导出 status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "unknown_field") || strings.Contains(w.Body.String(), "file_path") {
		t.Errorf("响应不应包含 unknown_field/file_path: %s", w.Body.String())
	}
	env := ecDecode(t, w)
	if env.Code != 0 {
		t.Fatalf("创建资产导出 code=%d message=%s", env.Code, env.Message)
	}
	adminGroup := ecDataJob(t, env)
	if adminGroup.Kind != repo.ExportKindAssets || adminGroup.ProjectID != 7 || adminGroup.CreatedBy != "root1" {
		t.Fatalf("资产作业字段不符: %+v", adminGroup)
	}
	var stored repo.AssetQuery
	if err := json.Unmarshal(adminGroup.Params, &stored); err != nil {
		t.Fatalf("作业 params 非法: %v", err)
	}
	if stored.ProjectID != 7 || stored.GroupID != 9 || stored.ScopeTier != "group" || stored.GroupWorkspaceID != "ws-1" ||
		stored.Q != "host:example.com" || stored.Catalog != "site" || stored.View != "table" || stored.Sort != "-host" ||
		stored.Tag != "prod" || stored.Starred == nil || !*stored.Starred {
		t.Errorf("落库 params 不符: %+v", stored)
	}
	ecWaitStatus(t, r, adminGroup.ID, "root1", "admin", repo.ExportStatusSucceeded)
	assets := builder.assets()
	if len(assets) == 0 {
		t.Fatalf("builder 未收到资产参数")
	}
	first := assets[0]
	if first.ProjectID != 7 || first.GroupID != 9 || first.ScopeTier != "group" || first.GroupWorkspaceID != "ws-1" ||
		first.Q != "host:example.com" || first.Catalog != "site" || first.View != "table" || first.Sort != "-host" ||
		first.Tag != "prod" || first.Starred == nil || !*first.Starred {
		t.Errorf("builder 收到的资产参数不符: %+v", first)
	}

	// 2) admin 全库导出（scope_tier=all）成功。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "root1", "admin", map[string]any{
		"kind": "assets", "params": map[string]any{"project_id": 7, "scope_tier": "all"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("admin 全库导出 status=%d body=%s", w.Code, w.Body.String())
	}
	adminAll := ecDataJob(t, ecDecode(t, w))
	ecWaitStatus(t, r, adminAll.ID, "root1", "admin", repo.ExportStatusSucceeded)

	// 3) alice（assetviewer，有 asset:read 但无全库范围）：scope_tier=all → 403；参数错误 → 400。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "alice1", "assetviewer", map[string]any{
		"kind": "assets", "params": map[string]any{"project_id": 7, "scope_tier": "all"},
	})
	if w.Code != http.StatusForbidden {
		t.Errorf("非全库角色请求 all 档 status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusForbidden || !strings.Contains(env.Message, "无权") {
		t.Errorf("all 档越权响应不符: %+v", env)
	}
	for _, body := range []any{
		map[string]any{"kind": "assets", "params": map[string]any{"scope_tier": "group"}},
		map[string]any{"kind": "assets", "params": map[string]any{"project_id": "3"}},
		map[string]any{"kind": "assets", "params": map[string]any{"project_id": -1}},
		map[string]any{"kind": "assets", "params": map[string]any{"group_id": -2}},
		map[string]any{"kind": "assets", "params": map[string]any{"scope_tier": "weird"}},
		map[string]any{"kind": "assets", "params": map[string]any{"starred": "yes"}},
		map[string]any{"kind": "assets", "params": []any{1, 2}},
		map[string]any{"kind": "assets"},
	} {
		w := ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "alice1", "assetviewer", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("非法资产参数 status = %d, want 400 (body=%s req=%v)", w.Code, w.Body.String(), body)
		}
		if env := ecDecode(t, w); env.Code != http.StatusBadRequest || env.Message != "导出参数无效" {
			t.Errorf("非法资产参数响应不符: %+v", env)
		}
	}

	// 4) alice 项目档资产导出成功，builder 收到归一后的 scope_tier=project。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "alice1", "assetviewer", map[string]any{
		"kind": "assets", "params": map[string]any{"project_id": 7},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("alice 资产导出 status=%d body=%s", w.Code, w.Body.String())
	}
	aliceJob := ecDataJob(t, ecDecode(t, w))
	ecWaitStatus(t, r, aliceJob.ID, "alice1", "assetviewer", repo.ExportStatusSucceeded)
	assets = builder.assets()
	last := assets[len(assets)-1]
	if last.ProjectID != 7 || last.ScopeTier != "project" {
		t.Errorf("alice 导出参数不符: %+v", last)
	}

	// 5) operator（asset:read + 全库范围但无 task:read）：可全库导出资产；不能读任务作业/任务导出。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "op1", "operator", map[string]any{
		"kind": "assets", "params": map[string]any{"project_id": 7, "scope_tier": "all"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("operator 全库导出 status=%d body=%s", w.Code, w.Body.String())
	}
	opJob := ecDataJob(t, ecDecode(t, w))
	ecWaitStatus(t, r, opJob.ID, "op1", "operator", repo.ExportStatusSucceeded)
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "op1", "operator", map[string]any{"kind": "task", "task_id": ecTaskID})
	if w.Code != http.StatusForbidden {
		t.Errorf("operator 无 task:read 创建任务导出 status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	// admin 建一个任务导出作业，operator（全库可读）读它时应被 kind 权限拦成 403。
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs", "root1", "admin", map[string]any{"kind": "task", "task_id": ecTaskID})
	if w.Code != http.StatusOK {
		t.Fatalf("admin 任务导出 status=%d body=%s", w.Code, w.Body.String())
	}
	adminTask := ecDataJob(t, ecDecode(t, w))
	ecWaitStatus(t, r, adminTask.ID, "root1", "admin", repo.ExportStatusSucceeded)
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+adminTask.ID, "op1", "operator", nil)
	if w.Code != http.StatusForbidden {
		t.Errorf("operator 读取任务作业 status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusForbidden || !strings.Contains(env.Message, exportPermTaskRead) {
		t.Errorf("operator 读任务作业响应不符: %+v", env)
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs?kind=task", "op1", "operator", nil)
	if w.Code != http.StatusForbidden {
		t.Errorf("operator 按 kind=task 过滤 status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "op1", "operator", nil)
	env = ecDecode(t, w)
	if env.Code != 0 {
		t.Fatalf("operator 列表失败: %s", w.Body.String())
	}
	opItems := ecDataJobs(t, env)
	if env.Total != 4 || len(opItems) != 4 {
		t.Errorf("operator 应只看到 4 条资产作业（看不到任务作业），实际 total=%d len=%d", env.Total, len(opItems))
	}
	for _, it := range opItems {
		if it.Kind != repo.ExportKindAssets {
			t.Errorf("operator 列表不应包含任务作业: %+v", it)
		}
	}

	// 6) bob（taskviewer）看不到 alice/admin 的资产作业；列表为空。
	for _, id := range []string{aliceJob.ID, adminGroup.ID, adminAll.ID, opJob.ID} {
		w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+id, "bob1", "taskviewer", nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("bob 读取他人资产作业 %s status = %d, want 404 (body=%s)", id, w.Code, w.Body.String())
		}
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs", "bob1", "taskviewer", nil)
	env = ecDecode(t, w)
	if env.Total != 0 || len(ecDataJobs(t, env)) != 0 {
		t.Errorf("bob 列表应为空: %s", w.Body.String())
	}

	// 7) 列表过滤/分页：alice 只能看到自己的 project 7 资产作业；admin 可按 project_id 看全部。
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs?kind=assets&project_id=7&status=succeeded", "alice1", "assetviewer", nil)
	env = ecDecode(t, w)
	items := ecDataJobs(t, env)
	if env.Code != 0 || env.Total != 1 || len(items) != 1 || items[0].ID != aliceJob.ID ||
		items[0].Kind != repo.ExportKindAssets || items[0].ProjectID != 7 || items[0].Status != repo.ExportStatusSucceeded {
		t.Errorf("alice 过滤列表不符: body=%s", w.Body.String())
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs?kind=assets&project_id=7", "root1", "admin", nil)
	env = ecDecode(t, w)
	if env.Code != 0 || env.Total != 4 || len(ecDataJobs(t, env)) != 4 {
		t.Errorf("admin project_id=7 过滤不符: body=%s", w.Body.String())
	}
	for _, it := range ecDataJobs(t, env) {
		if it.ProjectID != 7 || it.Kind != repo.ExportKindAssets {
			t.Errorf("admin 过滤结果含不符合项: %+v", it)
		}
	}
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs?kind=assets&project_id=7&page=1&page_size=2", "root1", "admin", nil)
	env = ecDecode(t, w)
	if env.Code != 0 || env.Total != 4 || env.Page != 1 || env.Size != 2 || len(ecDataJobs(t, env)) != 2 {
		t.Errorf("admin 分页不符: body=%s", w.Body.String())
	}

	// 8) 非法路径 ID 一律 400（不 panic、不 500）。
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/exports/jobs/xyz"},
		{http.MethodGet, "/api/exports/jobs/" + ecTaskID[:23]},
		{http.MethodGet, "/api/exports/jobs/xyz/download"},
		{http.MethodDelete, "/api/exports/jobs/xyz"},
		{http.MethodPost, "/api/exports/jobs/xyz/retry"},
	} {
		w := ecRequest(t, r, tc.method, tc.path, "root1", "admin", nil)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %s status = %d, want 400 (body=%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		if env := ecDecode(t, w); env.Code != http.StatusBadRequest {
			t.Errorf("%s %s code = %d, want 400", tc.method, tc.path, env.Code)
		}
	}
}

func TestExportCenterDownloadStates(t *testing.T) {
	svc, store, _, dir := newECService(t, []byte("PK\x03\x04unused"))
	// 不调用 ResumeExportJobs：不启动 worker，直接构造各状态的作业记录。
	r := newECRouter(t, svc)

	now := time.Now().UTC()
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	writeFile := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatalf("写测试文件失败: %v", err)
		}
	}
	taskParams := json.RawMessage(`{"task_id":"` + ecTaskID + `"}`)

	// 1) 正常 succeeded 作业可下载。
	payload := []byte("PK\x03\x04seeded-ok")
	writeFile("seeded-1.xlsx", payload)
	okJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusSucceeded, Progress: 100,
		CreatedBy: "alice1", FileName: "seeded-1.xlsx", FilePath: filepath.Join(dir, "seeded-1.xlsx"),
		FileSize: int64(len(payload)), FinishedAt: &now, ExpiresAt: &future,
	})
	w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+okJob.ID+"/download", "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("下载 seeded 作业 status=%d body=%s", w.Code, w.Body.String())
	}
	if !bytes.Equal(w.Body.Bytes(), payload) {
		t.Errorf("下载内容不一致: %q", w.Body.String())
	}
	if cl := w.Header().Get("Content-Length"); cl != strconv.Itoa(len(payload)) {
		t.Errorf("Content-Length = %q, want %d", cl, len(payload))
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="seeded-1.xlsx"`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+okJob.ID+"/download", "bob1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("bob 下载他人作业 status = %d, want 404", w.Code)
	}

	// 2) 已过期 → 410 JSON。
	writeFile("expired-1.xlsx", []byte("PK\x03\x04expired"))
	expiredJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusSucceeded, Progress: 100,
		CreatedBy: "alice1", FileName: "expired-1.xlsx", FilePath: filepath.Join(dir, "expired-1.xlsx"),
		FileSize: 13, FinishedAt: &past, ExpiresAt: &past,
	})
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+expiredJob.ID+"/download", "alice1", "taskviewer", nil)
	if w.Code != http.StatusGone {
		t.Errorf("过期下载 status = %d, want 410 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusGone || !strings.Contains(env.Message, "过期") {
		t.Errorf("过期下载响应不符: %+v", env)
	}

	// 3) 文件缺失 / 文件名越界 / 文件名与路径不匹配 → 404 JSON。
	missingJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusSucceeded, Progress: 100,
		CreatedBy: "alice1", FileName: "missing-1.xlsx", FilePath: filepath.Join(dir, "missing-1.xlsx"),
		ExpiresAt: &future,
	})
	traversalJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusSucceeded, Progress: 100,
		CreatedBy: "alice1", FileName: "../seeded-1.xlsx", FilePath: "../seeded-1.xlsx",
		ExpiresAt: &future,
	})
	mismatchJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusSucceeded, Progress: 100,
		CreatedBy: "alice1", FileName: "other.xlsx", FilePath: filepath.Join(dir, "seeded-1.xlsx"),
		ExpiresAt: &future,
	})
	for _, id := range []string{missingJob.ID, traversalJob.ID, mismatchJob.ID} {
		w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+id+"/download", "alice1", "taskviewer", nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("不可用文件 %s 下载 status = %d, want 404 (body=%s)", id, w.Code, w.Body.String())
		}
		if env := ecDecode(t, w); env.Code != http.StatusNotFound {
			t.Errorf("不可用文件下载 code = %d, want 404", env.Code)
		}
	}

	// 4) failed → 下载 409、重试生成新作业、bob 重试 404。
	failedJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusFailed, Progress: 80,
		CreatedBy: "alice1", Error: "boom", FinishedAt: &now,
	})
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+failedJob.ID+"/download", "alice1", "taskviewer", nil)
	if w.Code != http.StatusConflict {
		t.Errorf("failed 下载 status = %d, want 409 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusConflict || !strings.Contains(env.Message, "失败") {
		t.Errorf("failed 下载响应不符: %+v", env)
	}
	if w := ecRequest(t, r, http.MethodPost, "/api/exports/jobs/"+failedJob.ID+"/retry", "bob1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("bob 重试他人失败作业 status = %d, want 404", w.Code)
	}
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs/"+failedJob.ID+"/retry", "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("重试 failed status=%d body=%s", w.Code, w.Body.String())
	}
	env := ecDecode(t, w)
	retried := ecDataJob(t, env)
	if env.Code != 0 || retried.ID == failedJob.ID || retried.Status != repo.ExportStatusQueued ||
		retried.Kind != repo.ExportKindTask || retried.CreatedBy != "alice1" {
		t.Errorf("重试 failed 应返回新 queued 作业: %+v", retried)
	}
	if w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+failedJob.ID, "alice1", "taskviewer", nil); w.Code != http.StatusOK {
		t.Errorf("重试后原失败作业应保留: status=%d", w.Code)
	}

	// 5) queued → 下载 409“尚未完成”；删除成功。
	queuedJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusQueued,
		CreatedBy: "alice1",
	})
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+queuedJob.ID+"/download", "alice1", "taskviewer", nil)
	if w.Code != http.StatusConflict {
		t.Errorf("queued 下载 status = %d, want 409 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusConflict || !strings.Contains(env.Message, "尚未完成") {
		t.Errorf("queued 下载响应不符: %+v", env)
	}
	if w := ecRequest(t, r, http.MethodDelete, "/api/exports/jobs/"+queuedJob.ID, "bob1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("bob 删除他人作业 status = %d, want 404", w.Code)
	}
	if w := ecRequest(t, r, http.MethodDelete, "/api/exports/jobs/"+queuedJob.ID, "alice1", "taskviewer", nil); w.Code != http.StatusOK {
		t.Errorf("删除 queued status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if w := ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+queuedJob.ID, "alice1", "taskviewer", nil); w.Code != http.StatusNotFound {
		t.Errorf("删除后 GET status = %d, want 404", w.Code)
	}

	// 6) running → 下载 409、删除 409（且记录仍在）、重试 409。
	runningJob := store.seed(&repo.ExportJob{
		Kind: repo.ExportKindTask, Params: taskParams, Status: repo.ExportStatusRunning, Progress: 20,
		CreatedBy: "alice1",
	})
	w = ecRequest(t, r, http.MethodGet, "/api/exports/jobs/"+runningJob.ID+"/download", "alice1", "taskviewer", nil)
	if w.Code != http.StatusConflict {
		t.Errorf("running 下载 status = %d, want 409 (body=%s)", w.Code, w.Body.String())
	}
	w = ecRequest(t, r, http.MethodDelete, "/api/exports/jobs/"+runningJob.ID, "alice1", "taskviewer", nil)
	if w.Code != http.StatusConflict {
		t.Errorf("running 删除 status = %d, want 409 (body=%s)", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != http.StatusConflict || !strings.Contains(env.Message, "正在运行") {
		t.Errorf("running 删除响应不符: %+v", env)
	}
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs/"+runningJob.ID+"/retry", "alice1", "taskviewer", nil)
	if w.Code != http.StatusConflict {
		t.Errorf("running 重试 status = %d, want 409 (body=%s)", w.Code, w.Body.String())
	}
	w = ecRequest(t, r, http.MethodPost, "/api/exports/jobs/"+queuedJob.ID+"/retry", "alice1", "taskviewer", nil)
	if w.Code != http.StatusNotFound {
		// queuedJob 已删除，重试应 404。
		t.Errorf("已删除作业重试 status = %d, want 404 (body=%s)", w.Code, w.Body.String())
	}
	if _, err := store.Get(context.Background(), runningJob.ID); err != nil {
		t.Errorf("running 作业被误删: %v", err)
	}

	// 7) 删除 succeeded 作业会一并删除导出文件；delete 响应 {id,deleted:true}。
	w = ecRequest(t, r, http.MethodDelete, "/api/exports/jobs/"+okJob.ID, "alice1", "taskviewer", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("删除 succeeded status=%d body=%s", w.Code, w.Body.String())
	}
	if env := ecDecode(t, w); env.Code != 0 || !strings.Contains(string(env.Data), `"deleted":true`) {
		t.Errorf("删除响应不符: %s", w.Body.String())
	}
	realDir := dir
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		realDir = resolved
	}
	if _, err := os.Stat(filepath.Join(realDir, "seeded-1.xlsx")); !os.IsNotExist(err) {
		t.Errorf("删除 succeeded 作业后文件仍存在: %v", err)
	}
	if _, err := store.Get(context.Background(), okJob.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("删除后记录仍存在: %v", err)
	}
}
