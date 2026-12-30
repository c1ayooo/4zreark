package api

// 发布配置与指纹反哺发布的接口（2026-12-25）：
//   - /api/publish/config：发布仓址 + 独立发布令牌（secretbox 加密落库，
//     界面只显掩码；与 GitHub 监控令牌池分离——监控令牌只读、发布令牌要有
//     repo 写权限，权限面不同不共用）；
//   - /api/governance/fingerprint-publish：learned 指纹规则回灌模板仓的手动
//     触发与发布日志。对外推送动作全部写 operation_logs（硬规则 4/6）。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

type PublishConfigHandler struct{}

func NewPublishConfigHandler() *PublishConfigHandler { return &PublishConfigHandler{} }

// defaultRepo 数据层入口（未初始化时为 nil）。
func defaultRepo() *repo.Repo { return repo.Default() }

// repoLogOperation 写一条发布域操作审计。
func repoLogOperation(c *gin.Context, uid, name, action, detail string) error {
	return repo.Default().LogOperation(c.Request.Context(), repo.OperationLogInput{
		UserID:   uid,
		Username: name,
		Action:   action,
		Module:   "publish",
		Detail:   detail,
	})
}

// publishActor 从鉴权中间件取操作人（审计用）。
func publishActor(c *gin.Context) (string, string) {
	uid, _ := c.Get("user_id")
	name, _ := c.Get("username")
	uidS, _ := uid.(string)
	nameS, _ := name.(string)
	return uidS, nameS
}

// GetConfig 发布配置视图（令牌只有掩码与来源）。GET /api/publish/config
func (h *PublishConfigHandler) GetConfig(c *gin.Context) {
	cfg, err := service.GetPublishConfig(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, cfg)
}

// SaveConfig 保存发布仓址与令牌。PUT /api/publish/config
// body: {repo?, ref?, token?, clear_token?}——repo/ref 运行期生效；
// token 用 secretbox 加密落库，clear_token=true 清除后回退环境变量。
func (h *PublishConfigHandler) SaveConfig(c *gin.Context) {
	var body struct {
		Repo       string `json:"repo"`
		Ref        string `json:"ref"`
		Token      string `json:"token"`
		ClearToken bool   `json:"clear_token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	if err := service.SetPublishConfig(c.Request.Context(), body.Repo, body.Ref, body.Token, body.ClearToken); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "发布配置已更新",
		"clear_token="+strconv.FormatBool(body.ClearToken))
	cfg, err := service.GetPublishConfig(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "发布配置已保存", cfg)
}

// VerifyToken 验证当前生效令牌。POST /api/publish/config/verify
func (h *PublishConfigHandler) VerifyToken(c *gin.Context) {
	msg, err := service.VerifyPublishToken(c.Request.Context())
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.SuccessWithMessage(c, msg, nil)
}

// PublishFingerprintRule 手动触发一条 learned 规则的发布。POST /api/governance/fingerprint-publish
// body: {rule_name}。仅手动；入队即写 operation_logs。
func (h *PublishConfigHandler) PublishFingerprintRule(c *gin.Context) {
	var body struct {
		RuleName string `json:"rule_name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}
	q := service.DefaultPocPublishQueue()
	if q == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "发布队列未就绪（应用重启后重试）")
		return
	}
	if err := q.EnqueueFingerprintPublish(c.Request.Context(), body.RuleName); err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "指纹规则发布已入队（模板仓 fingers/）", "rule="+body.RuleName)
	utils.SuccessWithMessage(c, "已入队，发布结果见指纹库页发布徽标", nil)
}

// PublishLog 最近的指纹发布记录。GET /api/governance/fingerprint-publish/log?limit=
func (h *PublishConfigHandler) PublishLog(c *gin.Context) {
	r := defaultRepo()
	if r == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "数据层未初始化")
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	items, err := r.FingerprintPublishLog().Recent(c.Request.Context(), limit)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, err.Error())
		return
	}
	utils.Success(c, gin.H{"items": items})
}

// GetGitHubUser 调用 GitHub API /user 获取当前 token 对应的登录名，
// 供发布配置页自动带出 repo owner（不返回 token、不存库）。
func (h *PublishConfigHandler) GetGitHubUser(c *gin.Context) {
	token := service.PublishToken(c.Request.Context())
	if token == "" {
		utils.Error(c, utils.ErrCodeDatabaseError, "发布凭据未配置")
		return
	}
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "GitHub API 请求失败: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != 200 {
		utils.Error(c, utils.ErrCodeDatabaseError, fmt.Sprintf("GitHub API 返回 %d（token 无效或过期）", resp.StatusCode))
		return
	}
	var ghUser struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(body, &ghUser); err != nil || ghUser.Login == "" {
		utils.Error(c, utils.ErrCodeDatabaseError, "GitHub API 响应解析失败")
		return
	}
	utils.Success(c, gin.H{"login": ghUser.Login})
}
