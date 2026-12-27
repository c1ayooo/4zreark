package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// 队列并发热调处理器的守卫单测：已有一轮调整在执行时 PUT 回真实 409（统一 {code,message}
// 包），位归还后同一请求被受理；GET 恒可读。管理器注入不挂进程级 Default 的实例。

func newCapacityTestRouter(t *testing.T) (*gin.Engine, *service.QueueCapacityManager) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	mgr := service.NewQueueCapacityManagerForTest(cfg, service.ComputeConcurrencyBudget(cfg))
	h := NewQueueCapacityHandler()
	h.managerFn = func() *service.QueueCapacityManager { return mgr }
	r := gin.New()
	r.GET("/api/queue/capacity", h.Get)
	r.PUT("/api/queue/capacity", h.Put)
	return r, mgr
}

func doCapacity(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestQueueCapacityPutBusyWhileApplying(t *testing.T) {
	r, mgr := newCapacityTestRouter(t)
	body := `{"queues":{"generic":3}}`

	mgr.LockApplyForTest()
	w := doCapacity(r, http.MethodPut, "/api/queue/capacity", body)
	if w.Code != http.StatusConflict {
		t.Fatalf("已有调整在执行时 PUT 应 409，得到 %d：%s", w.Code, w.Body.String())
	}
	var resp utils.Response
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Code != 409 {
		t.Errorf("409 响应体应是统一 {code,message} 包: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "已有队列容量调整在执行") {
		t.Errorf("文案应说明冲突原因: %s", w.Body.String())
	}
	mgr.UnlockApplyForTest()

	w2 := doCapacity(r, http.MethodPut, "/api/queue/capacity", body)
	if w2.Code != http.StatusOK {
		t.Fatalf("位归还后 PUT 应被受理，得到 %d：%s", w2.Code, w2.Body.String())
	}
}

func TestQueueCapacityPutRejectsBadRequests(t *testing.T) {
	r, _ := newCapacityTestRouter(t)
	if w := doCapacity(r, http.MethodPut, "/api/queue/capacity", `{}`); w.Code != http.StatusBadRequest {
		t.Errorf("缺 queues 字段应 400，得到 %d：%s", w.Code, w.Body.String())
	}
	if w := doCapacity(r, http.MethodPut, "/api/queue/capacity", `{"queues":{"nope":1}}`); w.Code != http.StatusBadRequest {
		t.Errorf("未知队列应 400，得到 %d：%s", w.Code, w.Body.String())
	}
	if w := doCapacity(r, http.MethodGet, "/api/queue/capacity", ""); w.Code != http.StatusOK {
		t.Errorf("GET 应 200，得到 %d：%s", w.Code, w.Body.String())
	}
}
