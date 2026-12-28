package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/middleware"
	"github.com/c1ayooo/4zreark/service"

	"github.com/gin-gonic/gin"
)

// SKILL.md 导出：正文就是服务层按注册表生成的文档，Markdown 类型，
// 带 ETag 供协商缓存——注册表一变文档变、ETag 跟着变，客户端重新验证就能拿到新版。
func TestMCPSkillDocServesMarkdownWithETag(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewMCPHandler()
	r.GET("/api/mcp/skill.md", h.SkillDoc)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/mcp/skill.md", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("状态码 = %d：%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "text/markdown; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := w.Header().Get("Content-Disposition"); !strings.Contains(got, "SKILL.md") {
		t.Errorf("Content-Disposition 应给出文件名 SKILL.md，实际 %q", got)
	}
	etag := w.Header().Get("ETag")
	if etag == "" {
		t.Fatal("缺少 ETag")
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-cache") {
		t.Errorf("应允许缓存但每次重新验证（no-cache），实际 %q", got)
	}
	body := w.Body.String()
	if body != service.NewMCPService().GenerateSkillDoc() {
		t.Errorf("正文应与服务层生成的文档逐字节一致，长度 %d", len(body))
	}
	if !strings.HasPrefix(body, "---\nname: 4zreark-mcp\n") {
		t.Errorf("正文应以 SKILL.md frontmatter 开头，实际 %.60q", body)
	}

	// 同一 ETag 再来：304，无正文。
	w = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/mcp/skill.md", nil)
	req.Header.Set("If-None-Match", etag)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Fatalf("If-None-Match 命中应回 304 且无正文，实际 %d：%q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "" {
		t.Errorf("304 不应带 Content-Type，实际 %q", got)
	}

	// 弱比较也命中；不匹配的 ETag 回完整正文。
	for _, inm := range []string{`W/` + etag, `"other", ` + etag} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest("GET", "/api/mcp/skill.md", nil)
		req.Header.Set("If-None-Match", inm)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %q 应命中 304，实际 %d", inm, w.Code)
		}
	}
	w = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/mcp/skill.md", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "4zreark MCP 协同指南") {
		t.Errorf("ETag 不匹配应回完整正文，实际 %d", w.Code)
	}
}

// 端点走 API Key 中间件：不带 Key、拿 JWT 冒充都被 401 挡在处理器之前。
// 校验里的前缀检查在触库之前，这里不需要数据库。
func TestMCPSkillDocRequiresAPIKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/mcp/skill.md", middleware.APIKeyMiddleware(), NewMCPHandler().SkillDoc)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/mcp/skill.md", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("不带 Key 应 401，实际 %d：%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
		t.Errorf("401 应带 WWW-Authenticate: Bearer，实际 %q", got)
	}
	if strings.Contains(w.Body.String(), "4zreark MCP 协同指南") {
		t.Errorf("未鉴权不应拿到文档正文：%s", w.Body.String())
	}

	w = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/mcp/skill.md", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("登录 JWT 不是 API Key，应 401，实际 %d", w.Code)
	}
}
