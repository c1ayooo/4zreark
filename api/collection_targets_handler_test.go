package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// 采集目标合并表的可读源收敛（UI-DESIGN §6.24）：admin 三源全出；只有 asset:read 的
// user/viewer 只见发现候选——发现候选在资产组详情页本就对他们可见，搬进合并表不能丢；
// 种子与企业候选则不放开。显式 ?type= 指到不可读的源时返回空（端点回 403）。
func TestReadableTargetSources(t *testing.T) {
	allow := func(codes ...string) func(string) bool {
		set := map[string]bool{}
		for _, c := range codes {
			set[c] = true
		}
		return func(code string) bool { return set[code] }
	}

	all := readableTargetSources(allow("governance:read", "digital:read", "asset:read"), "")
	if !reflect.DeepEqual(all, repo.AllTargetSrcs) {
		t.Fatalf("三源可读应全出且顺序固定，实得 %v", all)
	}

	viewer := readableTargetSources(allow("asset:read"), "")
	if !reflect.DeepEqual(viewer, []repo.CollectionTargetSrc{repo.TargetSrcDiscovery}) {
		t.Fatalf("只有 asset:read 应只见发现候选，实得 %v", viewer)
	}

	if got := readableTargetSources(allow("asset:read"), "seed"); len(got) != 0 {
		t.Fatalf("显式要不可读的 seed 应返回空，实得 %v", got)
	}
	if got := readableTargetSources(allow("asset:read"), "discovery"); !reflect.DeepEqual(got, []repo.CollectionTargetSrc{repo.TargetSrcDiscovery}) {
		t.Fatalf("显式要可读的 discovery 应只返回它，实得 %v", got)
	}
	if got := readableTargetSources(allow("governance:read", "asset:read"), "enterprise"); len(got) != 0 {
		t.Fatalf("无 digital:read 时 enterprise 不可读，实得 %v", got)
	}
	if got := readableTargetSources(allow(), ""); len(got) != 0 {
		t.Fatalf("一个权限都没有应为空，实得 %v", got)
	}
}

// 合并表端点的参数校验与权限分支（处理器直挂，不连库：过了权限闸门后因仓储未初始化回 500，
// 以此区分「被挡在门外」与「放进来了」）。
func TestListTargetsHandlerGates(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newRouter := func(role string, codes ...string) *gin.Engine {
		allowed := map[string]bool{}
		for _, c := range codes {
			allowed[c] = true
		}
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("role", role)
			c.Set("user_id", "507f1f77bcf86cd799439011")
			c.Next()
		})
		h := &CollectionHandler{
			hasPermission: func(_ context.Context, _ string, code string) bool { return allowed[code] },
		}
		r.GET("/api/collection/targets", h.ListTargets)
		return r
	}
	do := func(r *gin.Engine, query string) (*httptest.ResponseRecorder, map[string]any) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/api/collection/targets"+query, nil))
		body := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w, body
	}

	// type 非法 → 400（先于权限判断）
	if w, body := do(newRouter("admin"), "?type=bogus"); w.Code != http.StatusBadRequest || !strings.Contains(body["message"].(string), "type 只支持") {
		t.Fatalf("type 非法应 400，实得 %d：%s", w.Code, w.Body.String())
	}

	// user/viewer：只有 asset:read，看不到种子与企业候选
	viewer := newRouter("viewer", "asset:read")
	if w, _ := do(viewer, "?type=seed"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer 要 seed 应 403，实得 %d：%s", w.Code, w.Body.String())
	}
	if w, _ := do(viewer, "?type=enterprise"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer 要 enterprise 应 403，实得 %d：%s", w.Code, w.Body.String())
	}
	if w, body := do(viewer, "?type=discovery"); w.Code != http.StatusInternalServerError || !strings.Contains(body["message"].(string), "数据层未初始化") {
		t.Fatalf("viewer 要 discovery 应过闸门进业务层（无库 → 500 数据层未初始化），实得 %d：%s", w.Code, w.Body.String())
	}
	if w, _ := do(viewer, ""); w.Code != http.StatusInternalServerError {
		t.Fatalf("viewer 不指定 type 应过闸门（只出发现候选），实得 %d：%s", w.Code, w.Body.String())
	}

	// 一个可读源都没有（中间件已挡，这里验处理器自身的兜底）→ 403
	if w, _ := do(newRouter("user"), ""); w.Code != http.StatusForbidden {
		t.Fatalf("无任何可读源应 403，实得 %d：%s", w.Code, w.Body.String())
	}

	// admin 恒放行：不查权限表（hasPermission 恒 false 也应过）
	if w, _ := do(newRouter("admin", ""), "?type=seed"); w.Code != http.StatusInternalServerError {
		t.Fatalf("admin 要 seed 应过闸门，实得 %d：%s", w.Code, w.Body.String())
	}

	// operator：三源可读
	if w, _ := do(newRouter("operator", "governance:read", "digital:read", "asset:read"), "?type=enterprise"); w.Code != http.StatusInternalServerError {
		t.Fatalf("operator 要 enterprise 应过闸门，实得 %d：%s", w.Code, w.Body.String())
	}
}

// PUT /api/seeds/:id 的参数校验：非法 ID 与缺 enabled 回 400；参数合法后进业务层
// （无库 → HTTP 200 ＋ 数据层错误码，与 governance 域其他处理器一致）。
func TestUpdateSeedValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("role", "admin")
		c.Set("user_id", "507f1f77bcf86cd799439011")
		c.Next()
	})
	h := NewGovernanceHandler()
	r.PUT("/api/seeds/:id", h.UpdateSeed)

	call := func(id, body string) (*httptest.ResponseRecorder, map[string]any) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("PUT", "/api/seeds/"+id, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w, out
	}

	if w, _ := call("abc", `{"enabled":false}`); w.Code != http.StatusBadRequest {
		t.Fatalf("非法 ID 应 400，实得 %d：%s", w.Code, w.Body.String())
	}
	if w, _ := call("12", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("缺 enabled 应 400，实得 %d：%s", w.Code, w.Body.String())
	}
	if w, _ := call("12", `{"enabled":"yes"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("enabled 非布尔应 400，实得 %d：%s", w.Code, w.Body.String())
	}
	// enabled=false 是合法值：不能被「零值当缺省」误判成 400
	w, body := call("12", `{"enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("合法请求应进业务层（HTTP 200），实得 %d：%s", w.Code, w.Body.String())
	}
	if int(body["code"].(float64)) != utils.ErrCodeDatabaseError {
		t.Fatalf("未初始化数据层应返回业务错误码 %d，实际 %v（%s）",
			utils.ErrCodeDatabaseError, body["code"], body["message"])
	}
}
