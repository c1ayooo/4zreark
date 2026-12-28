package api

// 仓库访问令牌保存的入参闸：占位/示例值必须在落库前拒绝（历史版本把
// config.yaml 模板占位值 YOUR_GITHUB_TOKEN 播种进池的教训，入池与入库同一道闸）。
// 不触网、不依赖库：占位校验在加密落库与 rate_limit 校验之前。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/githubtokens"

	"github.com/gin-gonic/gin"
)

func TestRepoTokenSaveRejectsPlaceholder(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.PUT("/api/github/repo-token", func(c *gin.Context) { NewGitHubTokenHandler().RepoTokenSave(c) })

	// 前置核对：该值确被判为占位（若上游判定变化，本用例的语义就变了，直接失败提醒）。
	if !githubtokens.LooksLikePlaceholderToken("YOUR_GITHUB_TOKEN") {
		t.Fatal("前置失败：YOUR_GITHUB_TOKEN 应被判为占位值")
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/github/repo-token",
		strings.NewReader(`{"token":"YOUR_GITHUB_TOKEN"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("占位值应回 400，实际 %d: %s", w.Code, w.Body.String())
	}
}
