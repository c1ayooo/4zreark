package api

import (
	"errors"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

type AuthHandler struct {
	userService *service.UserService
}

func NewAuthHandler() *AuthHandler {
	return &AuthHandler{
		userService: service.NewUserService(),
	}
}

// BootstrapStatus 查询系统是否需要首次初始化：库中没有任何账号时为 true。
// GET /api/auth/bootstrap
func (h *AuthHandler) BootstrapStatus(c *gin.Context) {
	needs, err := h.userService.NeedsBootstrap()
	if err != nil {
		utils.Error(c, utils.ErrCodeInternalError, "查询系统初始化状态失败")
		return
	}
	utils.Success(c, gin.H{"needs_bootstrap": needs})
}

// Bootstrap 首次初始化：创建第一个管理员账号并直接签发登录态。
// 只在库中没有任何账号时有效；账号建好后该入口关闭（返回 403），不再用于建号。
// POST /api/auth/bootstrap
func (h *AuthHandler) Bootstrap(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required,min=3,max=32"`
		Password string `json:"password" binding:"required,min=8,max=64"`
		Email    string `json:"email" binding:"omitempty,email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	user, err := h.userService.BootstrapAdmin(req.Username, req.Password, req.Email)
	if err != nil {
		if errors.Is(err, service.ErrAlreadyInitialized) {
			utils.Error(c, utils.ErrCodeForbidden, err.Error())
			return
		}
		utils.BadRequest(c, err.Error())
		return
	}

	// 创建成功后直接登录，免去再输一次口令。
	token, logged, err := h.userService.Login(user.Username, req.Password)
	if err != nil || logged == nil {
		utils.SuccessWithMessage(c, "管理员账号已创建，请登录", gin.H{"username": user.Username})
		return
	}
	utils.SuccessWithMessage(c, "初始化完成", gin.H{
		"token":                token,
		"must_change_password": false,
		"user": gin.H{
			"id":       logged.ID.Hex(),
			"username": logged.Username,
			"email":    logged.Email,
			"role":     logged.Role,
			"avatar":   logged.Avatar,
		},
	})
}

// Register handles user registration
// POST /api/auth/register
func (h *AuthHandler) Register(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required,min=3,max=32"`
		Password string `json:"password" binding:"required,min=6,max=32"`
		Email    string `json:"email" binding:"required,email"`
		Code     string `json:"code"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误: "+err.Error())
		return
	}

	var user *models.User
	var err error
	if strings.TrimSpace(req.Code) != "" {
		user, err = h.userService.RegisterWithCode(req.Username, req.Password, req.Email, strings.TrimSpace(req.Code))
		if err != nil {
			utils.BadRequest(c, err.Error())
			return
		}
	} else if config.GetConfig().Auth.AllowPublicRegistration {
		// 公开注册默认关闭（审计 H1）：空注册码只有在配置显式开启时才放行。
		// 即便开启，新账号也只是默认只读角色，不获得任何项目数据之外的授权。
		user, err = h.userService.Register(req.Username, req.Password, req.Email)
		if err != nil {
			utils.Error(c, utils.ErrCodeDuplicate, err.Error())
			return
		}
	} else {
		utils.Error(c, utils.ErrCodeForbidden, "注册码必填：本平台默认不开放公开注册，请向管理员获取注册码")
		return
	}

	utils.SuccessWithMessage(c, "注册成功", gin.H{
		"id":       user.ID.Hex(),
		"username": user.Username,
		"email":    user.Email,
	})
}

// loginAttemptLimiter 是登录失败的进程级限速器：按 IP+用户名计数，
// 15 分钟窗口内失败满 10 次锁定 15 分钟，成功登录即清零。
// 只在内存里：重启清零可接受（防在线爆破足够，PG 里已有 token 黑名单等持久状态）。
var loginAttemptLimiter = newFailureLimiter(10, 15*time.Minute)

// loginIPLimiter 独立的按 IP 全局限速（审计 M10）：同一来源换用户名爆破
// 一样会被拦。50 次/15 分钟——正常用户与单人多账号误试远够不到。
var loginIPLimiter = newFailureLimiter(50, 15*time.Minute)

// Login handles user login
// POST /api/auth/login
func (h *AuthHandler) Login(c *gin.Context) {
	var req struct {
		// 审计 M10：用户名限长 64——超长串既无业务意义，也曾是放大
		// 限流器内存的工具。
		Username string `json:"username" binding:"required,max=64"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	// 按 IP 全局限速先行：换用户名也绕不过同一来源的累计失败。
	ipKey := c.ClientIP()
	if loginIPLimiter.blocked(ipKey) {
		utils.Error(c, utils.ErrCodeTooManyRequests, "尝试次数过多，请 15 分钟后再试")
		return
	}

	key := ipKey + "|" + req.Username
	if loginAttemptLimiter.blocked(key) {
		utils.Error(c, utils.ErrCodeTooManyRequests, "尝试次数过多，请 15 分钟后再试")
		return
	}

	token, user, err := h.userService.Login(req.Username, req.Password)
	if err != nil {
		loginAttemptLimiter.fail(key)
		loginIPLimiter.fail(ipKey)
		utils.Error(c, utils.ErrCodePasswordWrong, err.Error())
		return
	}
	loginAttemptLimiter.reset(key)
	loginIPLimiter.reset(ipKey)

	utils.Success(c, gin.H{
		"token": token,
		// must_change_password=true 时前端应引导用户先去改密（后端已拦截其余接口）。
		"must_change_password": user.MustChangePassword,
		"user": gin.H{
			"id":       user.ID.Hex(),
			"username": user.Username,
			"email":    user.Email,
			"role":     user.Role,
			"avatar":   user.Avatar,
		},
	})
}

// Logout handles user logout
// POST /api/auth/logout
func (h *AuthHandler) Logout(c *gin.Context) {
	// Get token from header
	authHeader := c.GetHeader("Authorization")
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && parts[0] == "Bearer" {
			token := parts[1]
			// Blacklist the token in Redis
			if err := h.userService.BlacklistToken(token); err != nil {
				// Log error but don't fail logout
				c.Set("logout_warning", "token blacklist failed")
			}
		}
	}
	utils.SuccessWithMessage(c, "登出成功", nil)
}

// GetProfile gets current user profile
// GET /api/auth/profile
func (h *AuthHandler) GetProfile(c *gin.Context) {
	userID, _ := c.Get("user_id")

	user, err := h.userService.GetUserByID(userID.(string))
	if err != nil {
		utils.NotFound(c, err.Error())
		return
	}

	utils.Success(c, gin.H{
		"id":                   user.ID.Hex(),
		"username":             user.Username,
		"email":                user.Email,
		"phone":                user.Phone,
		"nickname":             user.Nickname,
		"role":                 user.Role,
		"avatar":               user.Avatar,
		"last_login":           user.LastLogin,
		"created_at":           user.CreatedAt,
		"must_change_password": user.MustChangePassword,
	})
}

// UpdateProfile updates current user profile
// PUT /api/auth/profile
func (h *AuthHandler) UpdateProfile(c *gin.Context) {
	userID, _ := c.Get("user_id")

	var req struct {
		Email    string `json:"email"`
		Phone    string `json:"phone"`
		Avatar   string `json:"avatar"`
		Nickname string `json:"nickname"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	updates := make(map[string]interface{})
	if req.Email != "" {
		updates["email"] = req.Email
	}
	if req.Phone != "" {
		updates["phone"] = req.Phone
	}
	if req.Avatar != "" {
		updates["avatar"] = req.Avatar
	}
	if req.Nickname != "" {
		updates["nickname"] = req.Nickname
	}

	if err := h.userService.UpdateUser(userID.(string), updates); err != nil {
		utils.Error(c, utils.ErrCodeInternalError, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "更新成功", nil)
}

// ChangePassword changes current user password
// PUT /api/auth/password
func (h *AuthHandler) ChangePassword(c *gin.Context) {
	userID, _ := c.Get("user_id")

	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required,min=6,max=32"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	if err := h.userService.ChangePassword(userID.(string), req.OldPassword, req.NewPassword); err != nil {
		utils.Error(c, utils.ErrCodePasswordWrong, err.Error())
		return
	}

	utils.SuccessWithMessage(c, "密码修改成功", nil)
}

// RefreshToken refreshes JWT token
// POST /api/auth/refresh
func (h *AuthHandler) RefreshToken(c *gin.Context) {
	var req struct {
		Token string `json:"token" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		utils.BadRequest(c, "参数错误")
		return
	}

	// 与 AuthMiddleware 同一套吊销检查：已登出（进黑名单）或版本号已失效的
	// token 不得换新，否则用户登出无法止损被窃 token。
	claims, err := utils.ParseToken(req.Token)
	if err != nil {
		utils.Error(c, utils.ErrCodeTokenInvalid, "Token无效或已过期")
		return
	}
	// 失败关闭（审计 M2）：吊销检查出错时拒绝续期，不让被吊销令牌换新。
	revoked, rerr := h.userService.IsTokenRevoked(req.Token, claims.UserID, claims.Ver)
	if rerr != nil {
		utils.Error(c, 503, "认证服务暂不可用，请稍后重试")
		return
	}
	if revoked {
		utils.Error(c, utils.ErrCodeTokenInvalid, "Token已失效")
		return
	}

	newToken, err := utils.RefreshToken(req.Token)
	if err != nil {
		utils.Error(c, utils.ErrCodeTokenInvalid, "Token无效或已过期")
		return
	}

	utils.Success(c, gin.H{
		"token": newToken,
	})
}
