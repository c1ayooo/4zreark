package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/router"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// R-T8（对话模块方案 §2.6）：对话是个人数据，/api/chat/* 登录即可、不挂
// RequirePermission；旧 /api/sentinel/conversations* 与它共用同一个 handler
// 方法，但保留 sentinel:write 档位。路由快照只看「方法+路径+处理器名」，
// 照不出中间件挂错组——本用例起完整路由＋真实 JWT 链，用 viewer 角色把
// 这两档钉死：同一条 POST，走 /api/chat 是 200、走 /api/sentinel 是 403。
// viewer 的角色判定走 roles 表，所以必须带库（无 ZRE_PG_PASSWORD 自动跳过）。
func TestChatRoutePermissionBoundary(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 造一个一次性 viewer：token_version=0、不强制改密，JWT 链的
	// IsTokenRevoked（黑名单＋版本号）查的就是这一行。
	uid := oid.NewObjectID()
	u := &models.User{
		ID:        uid,
		Username:  "rt8-viewer-" + uid.Hex()[:8],
		Role:      "viewer",
		Status:    1,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := r.Users().Create(ctx, u); err != nil {
		t.Fatalf("创建测试 viewer 失败: %v", err)
	}
	cleanup := func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `delete from conversation where user_id = $1`, u.ID.Hex())
		_, _ = r.Pool().Exec(bg, `delete from users where id = $1`, u.ID.Hex())
	}
	// id 每次都是新 oid，不存在残留；只挂 t.Cleanup。（不能先调一遍——
	// 那会把刚建好的用户自己删掉。）
	t.Cleanup(cleanup)

	token, err := utils.GenerateTokenClaims(u.ID.Hex(), u.Username, "viewer", 0, false)
	if err != nil {
		t.Fatalf("签发测试 token 失败: %v", err)
	}

	gin.SetMode(gin.TestMode)
	engine := router.SetupRouter()

	do := func(method, path, body string, withToken bool) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body == "" {
			reader = bytes.NewReader(nil)
		} else {
			reader = bytes.NewReader([]byte(body))
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
		if withToken {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	// 1) 无 token：登录墙生效，401（先于任何角色判定）。
	if w := do(http.MethodPost, "/api/chat/conversations", `{"title":"R-T8"}`, false); w.Code != http.StatusUnauthorized {
		t.Errorf("无 token POST /api/chat/conversations 应 401，实际 %d", w.Code)
	}

	// 2) viewer 走 /api/chat：登录即可 → 200 ＋ code=0，并拿到归属自己的会话。
	w := do(http.MethodPost, "/api/chat/conversations", `{"title":"R-T8 边界"}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("viewer POST /api/chat/conversations 应 200，实际 %d（body=%s）", w.Code, w.Body.String())
	}
	var envelope struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			ID     string `json:"id"`
			UserID string `json:"user_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("响应不是 JSON 信封: %v（body=%s）", err, w.Body.String())
	}
	if envelope.Code != 0 {
		t.Fatalf("viewer POST /api/chat/conversations 业务码应 0，实际 %d（%s）", envelope.Code, envelope.Message)
	}
	if envelope.Data.ID == "" || envelope.Data.UserID != u.ID.Hex() {
		t.Fatalf("会话应归属测试 viewer：id=%q user_id=%q want=%q", envelope.Data.ID, envelope.Data.UserID, u.ID.Hex())
	}

	// 3) 会话是 viewer 的个人数据：本人可读（登录即可）。
	if w := do(http.MethodGet, fmt.Sprintf("/api/chat/conversations/%s", envelope.Data.ID), "", true); w.Code != http.StatusOK {
		t.Errorf("viewer GET 自己的会话应 200，实际 %d", w.Code)
	}

	// 4) 同一个 handler 方法挂在旧路径下（sentinel:write）：viewer 没有
	// sentinel:write，必须 403——这正是「个人页面登录即可用、旧路径档位
	// 不变」的边界，路由拆分时最怕把两组中间件挂反。
	if w := do(http.MethodPost, "/api/sentinel/conversations", `{"title":"R-T8 边界"}`, true); w.Code != http.StatusForbidden {
		t.Errorf("viewer POST /api/sentinel/conversations 应 403（sentinel:write），实际 %d（body=%s）", w.Code, w.Body.String())
	}
}
