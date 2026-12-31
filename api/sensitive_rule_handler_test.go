package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

type sensitiveTestEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// newSensitiveTestRouter 构造带 /api 前缀的测试路由；role 非 nil 时模拟鉴权中间件已写入角色。
func newSensitiveTestRouter(role *string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	protected := r.Group("/api")
	protected.Use(func(c *gin.Context) {
		if role != nil {
			c.Set("role", *role)
		}
		c.Next()
	})
	RegisterSensitiveRuleRoutes(protected)
	return r
}

func doSensitiveRequest(t *testing.T, r *gin.Engine, method, target, body string) (int, sensitiveTestEnvelope) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var env sensitiveTestEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("%s %s 响应不是合法 JSON（status=%d）: %v body=%q", method, target, w.Code, err, w.Body.String())
	}
	return w.Code, env
}

func sensitiveTestRole(role string) *string { return &role }

func TestRegisterSensitiveRuleRoutes(t *testing.T) {
	role := "admin"
	r := newSensitiveTestRouter(&role)
	got := make([]string, 0, len(r.Routes()))
	for _, ri := range r.Routes() {
		got = append(got, ri.Method+" "+ri.Path)
	}
	sort.Strings(got)

	want := []string{
		"DELETE /api/sensitive-rules/:id",
		"GET /api/sensitive-results/:result_id/body",
		"GET /api/sensitive-rules",
		"GET /api/sensitive-rules/stats",
		"POST /api/sensitive-rules",
		"POST /api/sensitive-rules/:id/toggle",
		"POST /api/sensitive-rules/refresh",
		"POST /api/sensitive-rules/test",
		"PUT /api/sensitive-rules/:id",
	}
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("注册路由数不正确: got=%d want=%d\n got=%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("注册路由不正确:\n got=%v\nwant=%v", got, want)
		}
	}

	// 注册应可重复执行（多个引擎/测试实例）且不与 static 与 :param 兄弟路由冲突 panic。
	again := newSensitiveTestRouter(nil)
	if len(again.Routes()) != len(want) {
		t.Fatalf("重复注册后路由数不正确: %d", len(again.Routes()))
	}
}

func TestSensitiveRuleParserHelpers(t *testing.T) {
	idCases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{in: "1", want: 1},
		{in: " 42 ", want: 42},
		{in: "9223372036854775807", want: 9223372036854775807},
		{in: "0", wantErr: true},
		{in: "-3", wantErr: true},
		{in: "abc", wantErr: true},
		{in: "", wantErr: true},
		{in: "1.5", wantErr: true},
		{in: "99999999999999999999", wantErr: true},
		{in: "0x10", wantErr: true},
	}
	for _, tc := range idCases {
		got, err := parseSensitiveRuleID(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseSensitiveRuleID(%q) 应报错, got=%d", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("parseSensitiveRuleID(%q)=%d,%v want=%d", tc.in, got, err, tc.want)
		}
	}

	enabledCases := []struct {
		in      string
		want    *bool
		wantErr bool
	}{
		{in: ""},
		{in: "  "},
		{in: "true", want: boolPointerForSensitiveTest(true)},
		{in: "TRUE", want: boolPointerForSensitiveTest(true)},
		{in: "1", want: boolPointerForSensitiveTest(true)},
		{in: " True ", want: boolPointerForSensitiveTest(true)},
		{in: "false", want: boolPointerForSensitiveTest(false)},
		{in: "False", want: boolPointerForSensitiveTest(false)},
		{in: "0", want: boolPointerForSensitiveTest(false)},
		{in: "yes", wantErr: true},
		{in: "2", wantErr: true},
		{in: "on", wantErr: true},
	}
	for _, tc := range enabledCases {
		got, err := parseSensitiveRuleEnabled(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseSensitiveRuleEnabled(%q) 应报错", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseSensitiveRuleEnabled(%q) 意外报错: %v", tc.in, err)
		}
		if tc.want == nil {
			if got != nil {
				t.Fatalf("parseSensitiveRuleEnabled(%q) 应为 nil, got=%v", tc.in, *got)
			}
			continue
		}
		if got == nil || *got != *tc.want {
			t.Fatalf("parseSensitiveRuleEnabled(%q)=%v want=%v", tc.in, got, *tc.want)
		}
	}

	projectCases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{in: "", want: 0},
		{in: "  ", want: 0},
		{in: "0", want: 0},
		{in: " 7 ", want: 7},
		{in: "123", want: 123},
		{in: "-1", wantErr: true},
		{in: "abc", wantErr: true},
		{in: "1.2", wantErr: true},
	}
	for _, tc := range projectCases {
		got, err := parseSensitiveProjectID(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseSensitiveProjectID(%q) 应报错", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("parseSensitiveProjectID(%q)=%d,%v want=%d", tc.in, got, err, tc.want)
		}
	}

	daysCases := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{in: "", want: service.SensitiveRuleStatsDefaultDays},
		{in: "0", want: service.SensitiveRuleStatsDefaultDays},
		{in: " 7 ", want: 7},
		{in: "3650", want: 3650},
		{in: "999999", want: 999999},
		{in: "-2", wantErr: true},
		{in: "1.5", wantErr: true},
		{in: "abc", wantErr: true},
	}
	for _, tc := range daysCases {
		got, err := parseSensitiveStatsDays(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseSensitiveStatsDays(%q) 应报错", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("parseSensitiveStatsDays(%q)=%d,%v want=%d", tc.in, got, err, tc.want)
		}
	}
}

func boolPointerForSensitiveTest(b bool) *bool { return &b }

func TestWriteSensitiveRuleErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantSubstr string
	}{
		{name: "invalid", err: fmt.Errorf("%w: bad pattern", service.ErrSensitiveRuleInvalid), wantStatus: http.StatusBadRequest, wantSubstr: "bad pattern"},
		{name: "duplicate", err: service.ErrSensitiveRuleDuplicate, wantStatus: http.StatusConflict, wantSubstr: "已存在"},
		{name: "repo duplicate", err: fmt.Errorf("create: %w", repo.ErrDuplicate), wantStatus: http.StatusConflict, wantSubstr: "已存在"},
		{name: "builtin", err: service.ErrSensitiveRuleBuiltin, wantStatus: http.StatusForbidden, wantSubstr: "内置规则"},
		{name: "rule not found", err: service.ErrSensitiveRuleNotFound, wantStatus: http.StatusNotFound, wantSubstr: "不存在"},
		{name: "result not found", err: service.ErrSensitiveResultNotFound, wantStatus: http.StatusNotFound, wantSubstr: "不存在"},
		{name: "repo not found", err: fmt.Errorf("get: %w", repo.ErrNotFound), wantStatus: http.StatusNotFound, wantSubstr: "不存在"},
		{name: "unknown", err: errors.New("db connection refused"), wantStatus: http.StatusInternalServerError, wantSubstr: "db connection refused"},
	}
	for _, tc := range cases {
		gin.SetMode(gin.TestMode)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/sensitive-rules", nil)
		writeSensitiveRuleError(c, tc.err)
		if w.Code != tc.wantStatus {
			t.Fatalf("%s: 状态码=%d want=%d body=%s", tc.name, w.Code, tc.wantStatus, w.Body.String())
		}
		var env sensitiveTestEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: 响应不是 JSON: %v", tc.name, err)
		}
		if env.Code != tc.wantStatus {
			t.Fatalf("%s: 业务 code=%d want=%d", tc.name, env.Code, tc.wantStatus)
		}
		if !strings.Contains(env.Message, tc.wantSubstr) {
			t.Fatalf("%s: message=%q 应包含 %q", tc.name, env.Message, tc.wantSubstr)
		}
	}
}

func TestSensitiveRuleRoutesPermissionDenied(t *testing.T) {
	// 没有鉴权中间件写入 role：权限中间件应在进入 handler 之前拒绝（403），
	// 即使查询参数非法也返回 403 而不是 400（鉴权先于业务校验）。
	r := newSensitiveTestRouter(nil)

	status, env := doSensitiveRequest(t, r, "GET", "/api/sensitive-rules?enabled=maybe", "")
	if status != http.StatusForbidden || env.Code != http.StatusForbidden || !strings.Contains(env.Message, "权限不足") {
		t.Fatalf("未认证角色读接口应 403: status=%d env=%+v", status, env)
	}
	status, env = doSensitiveRequest(t, r, "POST", "/api/sensitive-rules/test", `{"pattern":"tok-[0-9]+","text":"tok-123"}`)
	if status != http.StatusForbidden || env.Code != http.StatusForbidden {
		t.Fatalf("未认证角色写接口应 403: status=%d env=%+v", status, env)
	}
	status, env = doSensitiveRequest(t, r, "GET", "/api/sensitive-results/0123456789abcdef01234567/body", "")
	if status != http.StatusForbidden || env.Code != http.StatusForbidden {
		t.Fatalf("未认证角色回查命中原文应 403: status=%d env=%+v", status, env)
	}
}

func TestSensitiveRuleRoutesValidationWithoutDatabase(t *testing.T) {
	r := newSensitiveTestRouter(sensitiveTestRole("admin"))

	badRequests := []struct {
		name       string
		method     string
		target     string
		body       string
		wantSubstr string
	}{
		{name: "list enabled 非法", method: "GET", target: "/api/sensitive-rules?enabled=maybe", wantSubstr: "enabled"},
		{name: "stats project_id 负数", method: "GET", target: "/api/sensitive-rules/stats?project_id=-1", wantSubstr: "project_id"},
		{name: "stats days 非数字", method: "GET", target: "/api/sensitive-rules/stats?days=abc", wantSubstr: "days"},
		{name: "stats days 负数", method: "GET", target: "/api/sensitive-rules/stats?days=-5", wantSubstr: "days"},
		{name: "update id 非法", method: "PUT", target: "/api/sensitive-rules/abc", body: `{"description":"x"}`, wantSubstr: "规则 ID 不合法"},
		{name: "update id 为 0", method: "PUT", target: "/api/sensitive-rules/0", body: `{"description":"x"}`, wantSubstr: "规则 ID 不合法"},
		{name: "delete id 非法", method: "DELETE", target: "/api/sensitive-rules/0", wantSubstr: "规则 ID 不合法"},
		{name: "toggle id 非法", method: "POST", target: "/api/sensitive-rules/abc/toggle", body: `{}`, wantSubstr: "规则 ID 不合法"},
		{name: "toggle 非法 JSON", method: "POST", target: "/api/sensitive-rules/1/toggle", body: `{bad`, wantSubstr: "请求体不是合法 JSON"},
		{name: "create 非法 JSON", method: "POST", target: "/api/sensitive-rules", body: `{bad`, wantSubstr: "请求体不是合法 JSON"},
		{name: "update 非法 JSON", method: "PUT", target: "/api/sensitive-rules/1", body: `{bad`, wantSubstr: "请求体不是合法 JSON"},
		{name: "test 非法 JSON", method: "POST", target: "/api/sensitive-rules/test", body: `{bad`, wantSubstr: "请求体不是合法 JSON"},
		{name: "test 空表达式", method: "POST", target: "/api/sensitive-rules/test", body: `{"pattern":"","text":"abc"}`, wantSubstr: "不能为空"},
		{name: "test 非法正则", method: "POST", target: "/api/sensitive-rules/test", body: `{"pattern":"(","text":"abc"}`, wantSubstr: "无法编译"},
		{name: "test 可匹配空串", method: "POST", target: "/api/sensitive-rules/test", body: `{"pattern":"a*","text":"aaa"}`, wantSubstr: "空字符串"},
		{name: "test 超长表达式", method: "POST", target: "/api/sensitive-rules/test", body: `{"pattern":"` + strings.Repeat("a", service.SensitivePatternMaxLen+1) + `","text":"abc"}`, wantSubstr: "过长"},
		{name: "test 超长文本", method: "POST", target: "/api/sensitive-rules/test", body: `{"pattern":"tok-[0-9]+","text":"` + strings.Repeat("a", service.SensitiveRuleTestMaxBytes+1) + `"}`, wantSubstr: "待测文本过长"},
		{name: "回查非法 result_id", method: "GET", target: "/api/sensitive-results/not-a-valid-id/body", wantSubstr: "敏感信息结果不存在"},
		{name: "回查非法 task_id", method: "GET", target: "/api/sensitive-results/0123456789abcdef01234567/body?task_id=short", wantSubstr: "敏感信息结果不存在"},
	}
	for _, tc := range badRequests {
		status, env := doSensitiveRequest(t, r, tc.method, tc.target, tc.body)
		if status != http.StatusBadRequest && status != http.StatusNotFound {
			t.Fatalf("%s: 应返回 400/404，got status=%d env=%+v", tc.name, status, env)
		}
		wantStatus := http.StatusBadRequest
		if strings.Contains(tc.target, "/sensitive-results/") {
			wantStatus = http.StatusNotFound
		}
		if status != wantStatus {
			t.Fatalf("%s: 状态码=%d want=%d message=%q", tc.name, status, wantStatus, env.Message)
		}
		if env.Code != wantStatus {
			t.Fatalf("%s: 业务 code=%d want=%d", tc.name, env.Code, wantStatus)
		}
		if !strings.Contains(env.Message, tc.wantSubstr) {
			t.Fatalf("%s: message=%q 应包含 %q", tc.name, env.Message, tc.wantSubstr)
		}
	}
}

func TestSensitiveRuleTestEndpoint(t *testing.T) {
	r := newSensitiveTestRouter(sensitiveTestRole("admin"))

	// 表达式试跑是纯函数：无需数据库即可完成，返回命中明细供规则编辑页预览。
	status, env := doSensitiveRequest(t, r, "POST", "/api/sensitive-rules/test",
		`{"pattern":"tok-[0-9]+","text":"a tok-123 b tok-456"}`)
	if status != http.StatusOK || env.Code != 0 {
		t.Fatalf("test 接口应成功: status=%d code=%d message=%q", status, env.Code, env.Message)
	}
	var res service.SensitivePatternTestResult
	if err := json.Unmarshal(env.Data, &res); err != nil {
		t.Fatalf("解析 test 响应 data 失败: %v data=%s", err, string(env.Data))
	}
	if !res.Matched || res.Count != 2 || res.Truncated || res.Pattern != "tok-[0-9]+" || len(res.Matches) != 2 {
		t.Fatalf("test 响应不正确: %+v", res)
	}
	if res.Matches[0].Value != "tok-123" || res.Matches[0].Start != 2 || res.Matches[0].End != 9 {
		t.Fatalf("test 命中明细不正确: %+v", res.Matches[0])
	}
	if res.Matches[1].Value != "tok-456" {
		t.Fatalf("第二个命中不正确: %+v", res.Matches[1])
	}

	// 多条命中截到 20 条并置 truncated=true。
	many := strings.Repeat("tok-123 ", 30)
	status, env = doSensitiveRequest(t, r, "POST", "/api/sensitive-rules/test",
		`{"pattern":"tok-[0-9]+","text":"`+many+`"}`)
	if status != http.StatusOK || env.Code != 0 {
		t.Fatalf("多条命中应成功: status=%d message=%q", status, env.Message)
	}
	res = service.SensitivePatternTestResult{}
	if err := json.Unmarshal(env.Data, &res); err != nil {
		t.Fatalf("解析 test 响应 data 失败: %v", err)
	}
	if !res.Matched || res.Count != service.SensitiveRuleTestMaxMatches || !res.Truncated || len(res.Matches) != service.SensitiveRuleTestMaxMatches {
		t.Fatalf("多条命中应截到 %d 条: %+v", service.SensitiveRuleTestMaxMatches, res)
	}

	// 无命中：matched=false、matches 为空数组（JSON 中是 [] 而不是 null）。
	status, env = doSensitiveRequest(t, r, "POST", "/api/sensitive-rules/test", `{"pattern":"tok-[0-9]+","text":"no match"}`)
	if status != http.StatusOK || env.Code != 0 {
		t.Fatalf("无命中应成功: status=%d message=%q", status, env.Message)
	}
	var raw struct {
		Matched bool              `json:"matched"`
		Count   int               `json:"count"`
		Matches []json.RawMessage `json:"matches"`
	}
	if err := json.Unmarshal(env.Data, &raw); err != nil {
		t.Fatalf("解析 test 响应 data 失败: %v", err)
	}
	if raw.Matched || raw.Count != 0 || raw.Matches == nil || len(raw.Matches) != 0 {
		t.Fatalf("无命中响应不正确（matches 应为 []）: data=%s", string(env.Data))
	}
}
