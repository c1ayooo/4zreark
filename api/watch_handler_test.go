package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"

	"github.com/gin-gonic/gin"
)

// TestWatchChannelScope 渠道归属口径：UserID 空＝系统级，非空＝个人（契约 §C.10）。
func TestWatchChannelScope(t *testing.T) {
	if got := watchChannelScope(""); got != "system" {
		t.Errorf("watchChannelScope(\"\") = %q, want system", got)
	}
	if got := watchChannelScope("u123"); got != "personal" {
		t.Errorf("watchChannelScope(\"u123\") = %q, want personal", got)
	}
}

// TestWatchUserIDMissing 缺少用户身份时 401（protected 组内的防御性兜底）。
func TestWatchUserIDMissing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, w := testGinContext(t, "")
	_, ok := watchUserID(c)
	if ok {
		t.Fatal("user_id 缺失时应返回 false")
	}
	if w.Code != http.StatusUnauthorized {
		t.Errorf("应写 401，得到 %d", w.Code)
	}
}

// TestWatchUserIDPresent JWT 写入的 user_id 能被读出（middleware/auth.go:57 同键）。
func TestWatchUserIDPresent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := testGinContext(t, "")
	c.Set("user_id", "u123")
	uid, ok := watchUserID(c)
	if !ok || uid != "u123" {
		t.Errorf("watchUserID = (%q,%v), want (u123,true)", uid, ok)
	}
}

// TestSubRuleJSON 订阅规则行 → 响应体：nil 切片输出空数组而不是 null
// （前端契约 §E.3 channels/keywords 是数组），last_delivered_at 只在有值时输出。
func TestSubRuleJSON(t *testing.T) {
	row := &repo.SubRuleRow{}
	row.ID = 3
	row.Name = "r"
	row.MinMaturity = "T2"
	row.MinSeverity = "high"
	out := subRuleJSON(row)
	if kw, ok := out["keywords"].([]string); !ok || len(kw) != 0 {
		t.Errorf("keywords 应为空数组: %v", out["keywords"])
	}
	if ch, ok := out["channels"].([]string); !ok || len(ch) != 0 {
		t.Errorf("channels 应为空数组: %v", out["channels"])
	}
	if _, ok := out["last_delivered_at"]; ok {
		t.Errorf("零值 last_delivered_at 不应输出")
	}
	row.LastDeliveredAt = time.Now()
	if _, ok := subRuleJSON(row)["last_delivered_at"]; !ok {
		t.Errorf("有值 last_delivered_at 应输出")
	}
}
