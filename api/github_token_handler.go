package api

// GitHub 凭据两域（取号唯一入口 service/github_token.go，路由统一挂 /github 段）：
//   - 检索 Token 池（多条轮换，按剩余配额取号）：列表（掩码）/新增/删除/启停/
//     全池配额刷新。存储是 github_token_pool 统一池——设置页、监控面板、
//     情报检索、sentinel 采集读写的是同一个池子。历史上监控面板另有独立
//     /github-tokens 段，两池并存导致「这里配了、那边看不见」，已收口到本段。
//   - 仓库访问令牌（单条、权限较大、不轮换）：模板仓/指纹仓同步、内核漏洞
//     同步与高危待捕、工具自更新共用。secretbox 加密落 app_settings 键
//     github.repo_token，环境变量（ZRE_GITHUB_TOKEN → github.env）优先级更高。
//
// token 明文只在添加/保存时提交，服务端存储后 GET 只回脱敏串（硬规则 6）。

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/githubtokens"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ghRepoTokenSettingKey 库内仓库访问令牌的设置键（与 service.ghRepoTokenSettingKey
// 同一键名；service 侧常量未导出，api 层按路由契约直接写键名）。
const ghRepoTokenSettingKey = "github.repo_token"

type GitHubTokenHandler struct{}

func NewGitHubTokenHandler() *GitHubTokenHandler { return &GitHubTokenHandler{} }

// ready 返回（store, pool）；池未就绪时直接回 503。启停与配额刷新需要
// pool（HTTP 客户端与采集逻辑），仅 store 不够。
func (h *GitHubTokenHandler) ready(c *gin.Context) (*githubtokens.Store, *githubtokens.Pool, bool) {
	store := service.GitHubTokenStore()
	pool := service.GitHubTokenPool()
	if store == nil || pool == nil {
		utils.InternalError(c, "Token 池未就绪（数据库未初始化）")
		return nil, nil, false
	}
	return store, pool, true
}

// List 统一池内全部 token（掩码，含配额字段供展示）。
func (h *GitHubTokenHandler) List(c *gin.Context) {
	store := service.GitHubTokenStore()
	if store == nil {
		utils.InternalError(c, "Token 池未就绪（数据库未初始化）")
		return
	}
	tokens, err := store.List(c.Request.Context())
	if err != nil {
		utils.InternalError(c, "读取 GitHub token 池失败: "+err.Error())
		return
	}
	if tokens == nil {
		tokens = []githubtokens.Token{}
	}
	utils.Success(c, gin.H{"items": tokens, "total": len(tokens)})
}

// Add 入池一条（占位值拒绝、同号去重在 store 层）；成功后立即采集一次配额。
// 兼容两种备注字段名：label（统一池形状）/ name（本路由历史形状）。
func (h *GitHubTokenHandler) Add(c *gin.Context) {
	var body struct {
		Label string `json:"label"`
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	label := body.Label
	if label == "" {
		label = body.Name
	}
	store := service.GitHubTokenStore()
	if store == nil {
		utils.InternalError(c, "Token 池未就绪（数据库未初始化）")
		return
	}
	t, err := store.Add(c.Request.Context(), label, body.Token)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	if pool := service.GitHubTokenPool(); pool != nil {
		if err := store.Refresh(c.Request.Context(), t.ID, pool.HTTPClient()); err != nil {
			log.Printf("[GitHubTokens] 新 token 配额采集失败: %v", err)
		}
		t, err = store.Get(c.Request.Context(), t.ID)
		if err != nil {
			utils.InternalError(c, err.Error())
			return
		}
	}
	utils.SuccessWithMessage(c, "GitHub token 已加入池", t)
}

// Delete 按 id 从统一池删除。
func (h *GitHubTokenHandler) Delete(c *gin.Context) {
	store := service.GitHubTokenStore()
	if store == nil {
		utils.InternalError(c, "Token 池未就绪（数据库未初始化）")
		return
	}
	if err := store.Delete(c.Request.Context(), c.Param("id")); err != nil {
		utils.InternalError(c, "删除失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已删除", nil)
}

// SetEnabled 启用/停用某账号（停用后不再参与轮换，额度数据保留）。
func (h *GitHubTokenHandler) SetEnabled(c *gin.Context) {
	var req struct {
		Enabled *bool `json:"enabled" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		utils.BadRequest(c, "请求体不合法（需要 enabled 字段）")
		return
	}
	store, _, ok := h.ready(c)
	if !ok {
		return
	}
	if err := store.SetEnabled(c.Request.Context(), c.Param("id"), *req.Enabled); err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已更新", nil)
}

// RefreshAll 全池配额采集（rate_limit 端点不消耗 search/core 配额）。
func (h *GitHubTokenHandler) RefreshAll(c *gin.Context) {
	store, pool, ok := h.ready(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	if errs := pool.RefreshRates(ctx); len(errs) > 0 {
		// 部分号失败不算全失败：返回当前状态，错误信息带出去
		tokens, lerr := store.List(c.Request.Context())
		if lerr != nil {
			utils.InternalError(c, "刷新完成但读取状态失败: "+lerr.Error())
			return
		}
		utils.SuccessWithMessage(c, "部分账号刷新失败： "+errs[0].Error(), tokens)
		return
	}
	tokens, err := store.List(c.Request.Context())
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "全部已刷新", tokens)
}

// RepoTokenGet 仓库访问令牌展示：只回 {configured, masked, source}。处理器
// 自身不做凭据读取——组装在 service.RepoTokenDisplay（repo_access 三腿逐腿、
// masked/source 同源于生效腿，明文不出函数）。
func (h *GitHubTokenHandler) RepoTokenGet(c *gin.Context) {
	configured, masked, source := service.RepoTokenDisplay(c.Request.Context())
	utils.Success(c, gin.H{
		"configured": configured,
		"masked":     masked,
		"source":     source,
	})
}

// RepoTokenSave 保存仓库访问令牌：占位/示例值拒绝（历史版本把模板占位值
// 播种进池的教训，入池与入库同一道闸）；secretbox 加密落 app_settings 键
// github.repo_token；随后用 rate_limit 端点校验一次（不消耗配额）——校验
// 失败不打断保存，只在提示里带出原因（令牌本身可能有效但被限流/网络受限）。
func (h *GitHubTokenHandler) RepoTokenSave(c *gin.Context) {
	var body struct {
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体不合法（需要 token 字段）")
		return
	}
	token := strings.TrimSpace(body.Token)
	if githubtokens.LooksLikePlaceholderToken(token) {
		utils.BadRequest(c, "这看起来是占位/示例值（如 YOUR_GITHUB_TOKEN），不是真实 PAT；请填写 ghp_… 开头的 Personal Access Token")
		return
	}
	if repo.Default() == nil {
		utils.InternalError(c, "数据库未就绪，无法保存仓库访问令牌")
		return
	}
	cipher, err := secretbox.EncryptText(token)
	if err != nil {
		utils.InternalError(c, "加密仓库访问令牌失败: "+err.Error())
		return
	}
	if err := repo.Default().Settings().Set(c.Request.Context(), ghRepoTokenSettingKey, cipher); err != nil {
		utils.InternalError(c, "保存仓库访问令牌失败: "+err.Error())
		return
	}
	msg := "已保存"
	if reason := ghCheckRepoToken(c.Request.Context(), token); reason != "" {
		msg += "；GitHub 校验未通过（" + reason + "），请确认令牌有效"
	}
	utils.SuccessWithMessage(c, msg, nil)
}

// RepoTokenDelete 删除库内仓库访问令牌；环境变量若在配，优先级随之恢复生效。
func (h *GitHubTokenHandler) RepoTokenDelete(c *gin.Context) {
	if repo.Default() == nil {
		utils.InternalError(c, "数据库未就绪，无法删除仓库访问令牌")
		return
	}
	if err := repo.Default().Settings().Delete(c.Request.Context(), ghRepoTokenSettingKey); err != nil {
		utils.InternalError(c, "删除仓库访问令牌失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已删除仓库访问令牌（环境变量优先级恢复生效）", nil)
}

// ghCheckRepoToken 用 rate_limit 端点校验令牌（该端点不消耗任何配额）。
// 客户端走 safehttp strict——携凭据出站统一过私网/回环/云元数据守卫（硬规则 2）。
// 返回失败原因，成功返回空串。
func ghCheckRepoToken(ctx context.Context, token string) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := safehttp.Client(safehttp.ModeStrict, 30*time.Second)
	if _, err := githubtokens.FetchRateLimit(ctx, client, token); err != nil {
		return err.Error()
	}
	return ""
}
