package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestParseSnapshotPositiveID(t *testing.T) {
	cases := []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"1", 1, true},
		{" 42 ", 42, true},
		{"0", 0, false},
		{"-5", 0, false},
		{"abc", 0, false},
		{"", 0, false},
		{"9223372036854775808", 0, false}, // int64 溢出
	}
	for _, tc := range cases {
		got, ok := parseSnapshotPositiveID(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseSnapshotPositiveID(%q) = (%d, %v), want (%d, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseSnapshotOptionalID(t *testing.T) {
	if got, ok := parseSnapshotOptionalID(""); got != 0 || !ok {
		t.Fatalf("空串应视为省略: (%d, %v)", got, ok)
	}
	if got, ok := parseSnapshotOptionalID("  "); got != 0 || !ok {
		t.Fatalf("空白应视为省略: (%d, %v)", got, ok)
	}
	if got, ok := parseSnapshotOptionalID("7"); got != 7 || !ok {
		t.Fatalf("正常 ID 解析失败: (%d, %v)", got, ok)
	}
	if _, ok := parseSnapshotOptionalID("0"); ok {
		t.Fatalf("0 应判非法")
	}
	if _, ok := parseSnapshotOptionalID("-1"); ok {
		t.Fatalf("负数应判非法")
	}
	if _, ok := parseSnapshotOptionalID("x"); ok {
		t.Fatalf("非数字应判非法")
	}
}

func TestParseSnapshotQueryInt(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/x?limit=15&neg=-1&bad=abc&empty=", nil)
	if got, ok := parseSnapshotQueryInt(c, "limit", 20); got != 15 || !ok {
		t.Fatalf("limit 解析不符: (%d, %v)", got, ok)
	}
	if got, ok := parseSnapshotQueryInt(c, "offset", 0); got != 0 || !ok {
		t.Fatalf("缺省应取默认值: (%d, %v)", got, ok)
	}
	if got, ok := parseSnapshotQueryInt(c, "empty", 7); got != 7 || !ok {
		t.Fatalf("空串应取默认值: (%d, %v)", got, ok)
	}
	if _, ok := parseSnapshotQueryInt(c, "neg", 0); ok {
		t.Fatalf("负数应判非法")
	}
	if _, ok := parseSnapshotQueryInt(c, "bad", 0); ok {
		t.Fatalf("非数字应判非法")
	}
}

// TestSiteSnapshotHandlersRejectBadInput 不触库：非法路径参数 / query 参数必须在
// 调用 service 之前返回 400。
func TestSiteSnapshotHandlersRejectBadInput(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewSiteSnapshotHandler()

	newCtx := func(target string, params gin.Params) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, target, nil)
		c.Params = params
		return c, w
	}

	// 列表：非法站点 ID。
	c, w := newCtx("/api/sites/abc/snapshots", gin.Params{{Key: "id", Value: "abc"}})
	h.List(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法站点 ID 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}

	// 列表：非法 limit。
	c, w = newCtx("/api/sites/1/snapshots?limit=-1", gin.Params{{Key: "id", Value: "1"}})
	h.List(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 limit 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}

	// 列表：非法 offset。
	c, w = newCtx("/api/sites/1/snapshots?offset=abc", gin.Params{{Key: "id", Value: "1"}})
	h.List(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 offset 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}

	// 详情：非法快照 ID。
	c, w = newCtx("/api/sites/1/snapshots/x", gin.Params{{Key: "id", Value: "1"}, {Key: "snapshotId", Value: "x"}})
	h.Get(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法快照 ID 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}

	// Diff：非法 from / to。
	c, w = newCtx("/api/sites/1/snapshots/diff?from=0", gin.Params{{Key: "id", Value: "1"}})
	h.Diff(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 from 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}
	c, w = newCtx("/api/sites/1/snapshots/diff?to=-2", gin.Params{{Key: "id", Value: "1"}})
	h.Diff(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 to 应返回 400，实得 %d (%s)", w.Code, w.Body.String())
	}
}
