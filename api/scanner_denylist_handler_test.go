package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 黑名单三个数组字段在「一条都没配」时必须是 []，不能是 null：
// 全新安装下前端按 string[] 取 length，null 曾让设置页「扫描与武器库」域整页崩溃。
// 未初始化数据层时 KV 读不到、config 为空，正好是全空场景。
func TestNucleiDenylistEmptyArraysNeverNull(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/nuclei/denylist", func(c *gin.Context) { NewScannerDenylistHandler().GetNucleiDenylist(c) })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/nuclei/denylist", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Code int `json:"code"`
		Data map[string]json.RawMessage
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if resp.Code != 0 {
		t.Fatalf("业务码 = %d: %s", resp.Code, w.Body.String())
	}
	for _, key := range []string{"ids", "kv_ids", "config_ids"} {
		got := strings.TrimSpace(string(resp.Data[key]))
		if got != "[]" {
			t.Fatalf("%s = %s，应为 []", key, got)
		}
	}
}
