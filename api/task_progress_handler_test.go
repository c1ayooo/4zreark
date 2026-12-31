package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

type progressTestProvider struct {
	calls     int
	gotTaskID string
	gotOpts   service.TaskProgressOptions
	matrix    *service.TaskProgressMatrix
	err       error
}

func (p *progressTestProvider) GetTaskProgressMatrix(ctx context.Context, taskID string, opts service.TaskProgressOptions) (*service.TaskProgressMatrix, error) {
	p.calls++
	p.gotTaskID = taskID
	p.gotOpts = opts
	return p.matrix, p.err
}

type progressTestEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func progressTestSmallMatrix() *service.TaskProgressMatrix {
	return &service.TaskProgressMatrix{
		TaskID:      "task-123",
		TaskStatus:  "running",
		GeneratedAt: "2026-01-02T12:00:00Z",
		Truncated:   false,
		Stages:      service.TaskProgressStages(),
		Targets: []service.TargetProgress{
			{
				Target: "example.com",
				Stages: map[string]service.StageCell{
					service.TaskProgressStagePort: {
						Status: "running",
						Count:  2,
						Detail: "任务进行中，已有部分产出，可能仍有新增",
					},
					service.TaskProgressStageVuln: {
						Status: "skipped",
						Count:  0,
						Detail: "未启用",
					},
				},
			},
		},
	}
}

func TestTaskProgressHandler_Success(t *testing.T) {
	gin.SetMode(gin.TestMode)
	provider := &progressTestProvider{matrix: progressTestSmallMatrix()}
	h := NewTaskProgressHandlerWithService(provider)
	r := gin.New()
	r.GET("/tasks/:id/progress-matrix", h.GetTaskProgressMatrix)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/tasks/task-123/progress-matrix?max_targets=10&max_results=abc", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var env progressTestEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v; body=%s", err, w.Body.String())
	}
	if env.Code != 0 || env.Message != "success" {
		t.Errorf("envelope code/message = %d/%q, want 0/success", env.Code, env.Message)
	}
	if provider.gotTaskID != "task-123" {
		t.Errorf("taskID = %q, want task-123", provider.gotTaskID)
	}
	if provider.gotOpts.MaxTargets != 10 || provider.gotOpts.MaxResults != 0 {
		t.Errorf("opts = %+v, want MaxTargets=10 MaxResults=0（非法值回退默认）", provider.gotOpts)
	}

	var data struct {
		TaskID      string `json:"task_id"`
		TaskStatus  string `json:"task_status"`
		GeneratedAt string `json:"generated_at"`
		Truncated   bool   `json:"truncated"`
		Stages      []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Group string `json:"group"`
		} `json:"stages"`
		Targets []struct {
			Target string                            `json:"target"`
			Stages map[string]map[string]interface{} `json:"stages"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatalf("decode data: %v; data=%s", err, env.Data)
	}
	if data.TaskID != "task-123" || data.TaskStatus != "running" || data.Truncated {
		t.Errorf("data header = %+v", data)
	}
	if len(data.Stages) != 15 || len(data.Targets) != 1 || data.Targets[0].Target != "example.com" {
		t.Fatalf("data stages/targets = %d/%d", len(data.Stages), len(data.Targets))
	}
	if data.Stages[0].ID != "subdomain" || data.Stages[0].Label == "" || data.Stages[0].Group == "" {
		t.Errorf("data.stages[0] = %+v", data.Stages[0])
	}
	port := data.Targets[0].Stages["port"]
	if port["status"] != "running" || port["count"] != float64(2) {
		t.Errorf("port cell = %v", port)
	}
	for _, field := range []string{"started_at", "finished_at", "last_seen_at"} {
		if _, ok := port[field]; ok {
			t.Errorf("无结果时间时 %s 应省略，got %v", field, port)
		}
	}
	if _, ok := data.Targets[0].Stages["vuln"]["detail"]; !ok {
		t.Errorf("skipped 单元格应带 detail=未启用")
	}
	if strings.Contains(string(env.Data), `"unattributed"`) {
		t.Errorf("无 unattributed 时应省略该字段: %s", env.Data)
	}
}

func TestTaskProgressHandler_QueryOptionParsing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	provider := &progressTestProvider{matrix: progressTestSmallMatrix()}
	h := NewTaskProgressHandlerWithService(provider)
	r := gin.New()
	r.GET("/tasks/:id/progress-matrix", h.GetTaskProgressMatrix)

	for _, tc := range []struct {
		query   string
		wantMax [2]int
	}{
		{"", [2]int{0, 0}},
		{"?max_targets=0&max_results=-5", [2]int{0, 0}},
		{"?max_targets=abc&max_results=1.5", [2]int{0, 0}},
		{"?max_targets=50&max_results=1000", [2]int{50, 1000}},
	} {
		provider.gotOpts = service.TaskProgressOptions{}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tasks/t/progress-matrix"+tc.query, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("query %q: HTTP status = %d", tc.query, w.Code)
		}
		if provider.gotOpts.MaxTargets != tc.wantMax[0] || provider.gotOpts.MaxResults != tc.wantMax[1] {
			t.Errorf("query %q: opts = %+v, want %v", tc.query, provider.gotOpts, tc.wantMax)
		}
	}
}

func TestTaskProgressHandler_NotFound(t *testing.T) {
	gin.SetMode(gin.TestMode)
	provider := &progressTestProvider{err: repo.ErrNotFound}
	h := NewTaskProgressHandlerWithService(provider)
	r := gin.New()
	r.GET("/tasks/:id/progress-matrix", h.GetTaskProgressMatrix)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tasks/missing/progress-matrix", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("HTTP status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var env progressTestEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Code != http.StatusNotFound || env.Message != "任务不存在" {
		t.Errorf("envelope = %+v, want code 404 message 任务不存在", env)
	}
	if len(env.Data) != 0 {
		t.Errorf("404 响应不应带 data，got %s", env.Data)
	}
}

func TestTaskProgressHandler_MissingTaskID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	provider := &progressTestProvider{matrix: progressTestSmallMatrix()}
	h := NewTaskProgressHandlerWithService(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/tasks/%20/progress-matrix", nil)
	c.Params = gin.Params{{Key: "id", Value: "   "}}
	h.GetTaskProgressMatrix(c)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("HTTP status = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	var env progressTestEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Code != http.StatusBadRequest || env.Message != "任务 ID 不能为空" {
		t.Errorf("envelope = %+v", env)
	}
	if provider.calls != 0 {
		t.Errorf("空任务 ID 不应调用服务层，calls=%d", provider.calls)
	}
}

func TestTaskProgressHandler_ServiceErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("服务缺任务 ID → 400", func(t *testing.T) {
		provider := &progressTestProvider{err: service.ErrTaskProgressMissingTaskID}
		h := NewTaskProgressHandlerWithService(provider)
		r := gin.New()
		r.GET("/tasks/:id/progress-matrix", h.GetTaskProgressMatrix)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tasks/t/progress-matrix", nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("HTTP status = %d, want 400", w.Code)
		}
		var env progressTestEnvelope
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		if env.Code != http.StatusBadRequest || env.Message != service.ErrTaskProgressMissingTaskID.Error() {
			t.Errorf("envelope = %+v", env)
		}
	})

	t.Run("其他错误 → HTTP200 + 业务码 1007", func(t *testing.T) {
		provider := &progressTestProvider{err: errors.New("boom")}
		h := NewTaskProgressHandlerWithService(provider)
		r := gin.New()
		r.GET("/tasks/:id/progress-matrix", h.GetTaskProgressMatrix)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tasks/t/progress-matrix", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("HTTP status = %d, want 200（业务错误沿用项目约定）", w.Code)
		}
		var env progressTestEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode envelope: %v", err)
		}
		if env.Code != utils.ErrCodeDatabaseError {
			t.Errorf("code = %d, want %d", env.Code, utils.ErrCodeDatabaseError)
		}
		if !strings.Contains(env.Message, "获取任务进度矩阵失败") || !strings.Contains(env.Message, "boom") {
			t.Errorf("message = %q", env.Message)
		}
	})

	t.Run("handler 未注入服务 → 业务码 1006", func(t *testing.T) {
		h := &TaskProgressHandler{}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/tasks/t/progress-matrix", nil)
		c.Params = gin.Params{{Key: "id", Value: "t"}}
		h.GetTaskProgressMatrix(c)
		if w.Code != http.StatusOK {
			t.Fatalf("HTTP status = %d, want 200", w.Code)
		}
		var env progressTestEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode envelope: %v", err)
		}
		if env.Code != utils.ErrCodeInternalError {
			t.Errorf("code = %d, want %d", env.Code, utils.ErrCodeInternalError)
		}
	})
}

func TestRegisterTaskProgressRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterTaskProgressRoutes(r.Group("/api/v1"))
	// nil 组不得 panic
	RegisterTaskProgressRoutes(nil)

	found := false
	for _, ri := range r.Routes() {
		if ri.Method == http.MethodGet && ri.Path == "/api/v1/tasks/:id/progress-matrix" {
			found = true
		}
	}
	if !found {
		t.Fatalf("未注册 GET /api/v1/tasks/:id/progress-matrix；实际路由：%+v", r.Routes())
	}
	if len(r.Routes()) != 1 {
		t.Errorf("应只注册 1 条路由，实际 %d 条", len(r.Routes()))
	}
}

func TestNewTaskProgressHandler(t *testing.T) {
	h := NewTaskProgressHandler()
	if h == nil || h.svc == nil {
		t.Fatalf("NewTaskProgressHandler 返回不完整: %+v", h)
	}
	if h2 := NewTaskProgressHandlerWithService(nil); h2 == nil || h2.svc != nil {
		t.Errorf("NewTaskProgressHandlerWithService(nil) 应保留 nil 服务以便 handler 返回 1006，got %+v", h2)
	}
}
