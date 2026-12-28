package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// ChatHandler 是对话工作台的主接口：会话持久化 + SSE 流式回答 + 附件上传 + 技能库。
// /api/chat/*（对话独立模块）与旧 /api/sentinel/conversations* 挂同一批方法、同一个
// 服务实现，行为随服务演进；「冻结」仅指旧组的权限码与路径不变（router 注册处注释）。
type ChatHandler struct {
	svc *service.ChatSessionService
}

func NewChatHandler() *ChatHandler {
	var cfg config.LLMConfig
	if loaded := config.Loaded(); loaded != nil {
		cfg = loaded.LLM
	}
	return &ChatHandler{svc: service.NewChatSessionService(cfg)}
}

// ListConversations GET /api/chat/conversations（旧路径 GET /api/sentinel/conversations 同方法）
// ?q=&page=&page_size= → {items,total,page,page_size}；置顶优先（服务层升级语义）。
func (h *ChatHandler) ListConversations(c *gin.Context) {
	var q struct {
		Q        string `form:"q"`
		Page     int    `form:"page"`
		PageSize int    `form:"page_size"`
	}
	_ = c.ShouldBindQuery(&q)
	items, total, err := h.svc.ListConversations(c.Request.Context(), c.GetString("user_id"), q.Q, q.Page, q.PageSize)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	page, size := q.Page, q.PageSize
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		size = 100
	}
	utils.SuccessWithPagination(c, gin.H{"items": items}, total, page, size)
}

// CreateConversation POST /api/sentinel/conversations {title?, skill_id?}
func (h *ChatHandler) CreateConversation(c *gin.Context) {
	var body struct {
		Title   string `json:"title"`
		SkillID string `json:"skill_id"`
	}
	_ = c.ShouldBindJSON(&body)
	conv, err := h.svc.CreateConversation(c.Request.Context(), c.GetString("user_id"), body.Title, body.SkillID)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已新建对话", conv)
}

// GetConversation GET /api/sentinel/conversations/:id
func (h *ChatHandler) GetConversation(c *gin.Context) {
	conv, msgs, err := h.svc.GetConversation(c.Request.Context(), c.Param("id"), c.GetString("user_id"))
	if err != nil {
		utils.NotFound(c, "会话不存在")
		return
	}
	utils.Success(c, gin.H{
		"conversation": conv,
		"messages":     service.ChatMessageHistory(msgs),
	})
}

// PatchConversation PATCH /api/chat/conversations/:id（旧路径同方法）{title?, skill_id?, pinned?}
func (h *ChatHandler) PatchConversation(c *gin.Context) {
	var body struct {
		Title   *string `json:"title"`
		SkillID *string `json:"skill_id"`
		Pinned  *bool   `json:"pinned"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	ctx := c.Request.Context()
	userID := c.GetString("user_id")
	id := c.Param("id")

	if body.Title != nil {
		if err := h.svc.Rename(ctx, id, userID, *body.Title); err != nil {
			utils.BadRequest(c, err.Error())
			return
		}
	}
	if body.SkillID != nil {
		if err := h.svc.SetSkill(ctx, id, userID, *body.SkillID); err != nil {
			utils.BadRequest(c, err.Error())
			return
		}
	}
	if body.Pinned != nil {
		if err := h.svc.SetPinned(ctx, id, userID, *body.Pinned); err != nil {
			utils.NotFound(c, "会话不存在")
			return
		}
	}
	conv, _, err := h.svc.GetConversation(ctx, id, userID)
	if err != nil {
		utils.NotFound(c, "会话不存在")
		return
	}
	utils.SuccessWithMessage(c, "已更新", conv)
}

// DeleteConversation DELETE /api/sentinel/conversations/:id
func (h *ChatHandler) DeleteConversation(c *gin.Context) {
	if err := h.svc.Delete(c.Request.Context(), c.Param("id"), c.GetString("user_id")); err != nil {
		utils.NotFound(c, "会话不存在")
		return
	}
	utils.SuccessWithMessage(c, "已删除", nil)
}

// StreamMessage POST /api/chat/conversations/:id/messages（旧路径同方法）
//
// SSE：每帧 `data: {"seq":n,"type":"...","payload":{...}}`。
// 事件类型与前端渲染层一致：skill.loaded / attachment.loaded / tool.pending /
// tool.call / tool.result / message.delta / message.done / run.finished / error。
// 每 15s 发一行 `: heartbeat` 注释帧防代理断连（方案 §2.9）；事件帧与心跳共用一把
// 写锁，避免两个 goroutine 交错写坏帧。
func (h *ChatHandler) StreamMessage(c *gin.Context) {
	var body struct {
		Content   string   `json:"content"`
		SkillID   string   `json:"skill_id"`
		UploadIDs []string `json:"upload_ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	if strings.TrimSpace(body.Content) == "" && len(body.UploadIDs) == 0 {
		utils.BadRequest(c, "消息不能为空")
		return
	}

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		utils.InternalError(c, "当前连接不支持流式输出")
		return
	}

	c.Writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	c.Writer.Header().Set("Cache-Control", "no-cache, no-transform")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)
	flusher.Flush()

	// SSE 写锁：emit（请求 goroutine）与心跳（后台 goroutine）串行化。
	var wmu sync.Mutex
	closed := false
	emit := func(ev service.ChatStreamEvent) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		if closed {
			return http.ErrHandlerTimeout // 语义：客户端已断开，停止外发
		}
		if _, err := fmt.Fprintf(c.Writer, "data: %s\n\n", b); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	// 心跳：每 15s 一行注释帧；handler 返回前经 hbStop 停掉并等它退出，
	// 不会出现「handler 已返回还写 ResponseWriter」的竞态。
	hbStop := make(chan struct{})
	hbDone := make(chan struct{})
	// 经 service.GoSafe 启动（章程 §6.1）。内层保留静默 recover：写已断开的连接
	// 属预期内，不必每次打堆栈；GoSafe 是章程要求的统一兜底。
	service.GoSafe("chat-sse-heartbeat", func() {
		defer close(hbDone)
		defer func() { _ = recover() }() // 写已断开的连接可能 panic，吞掉即可
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-hbStop:
				return
			case <-t.C:
				wmu.Lock()
				if !closed {
					_, _ = fmt.Fprint(c.Writer, ": heartbeat\n\n")
					flusher.Flush()
				}
				wmu.Unlock()
			}
		}
	})
	defer func() {
		close(hbStop)
		<-hbDone
		wmu.Lock()
		closed = true
		wmu.Unlock()
	}()

	if _, err := h.svc.StreamMessage(
		c.Request.Context(),
		c.Param("id"),
		c.GetString("user_id"),
		body.Content,
		body.UploadIDs,
		body.SkillID,
		emit,
		service.ChatStreamOptions{Role: c.GetString("role"), Username: c.GetString("username")},
	); err != nil {
		// 客户端中途断开：内容已落库、连接已消失，不推错误帧。
		if errors.Is(err, service.ErrChatClientGone) {
			return
		}
		// 已经写了 SSE 头，不能再用 utils 的错误响应，改推一条 error 事件。
		_ = emit(service.ChatStreamEvent{
			Seq:  9999,
			Type: "error",
			Payload: map[string]any{
				"message": err.Error(),
				"hint":    streamErrorHint(err),
			},
		})
	}
}

// streamErrorHint 按错误类别给一句落点提示（前端错误气泡目前只展示 message，hint
// 供调试与后续 UI 消费）。两类文案必须与真实落库语义一致：额度闸在落库之前入口
// 即拒，用户消息并未保存（service.ErrChatQuotaExceeded）；其余错误用户消息均已
// 落库，可整条重试。
func streamErrorHint(err error) string {
	if errors.Is(err, service.ErrChatQuotaExceeded) {
		return "本轮消息未保存：超额请求在入口即被拒绝，不会写入会话；明天额度恢复或管理员在「设置 → 情报凭据 → 对话助手」调整后可重新发送"
	}
	return "模型配置在「设置 → 模型接入」；会话与消息已保存，可直接重试"
}

// GetAssistantSettings GET /api/chat/settings —— 对话助手设置（管理员，settings:write）：
// 三个闸门键的当前生效值（默认全关）＋ 每日 token 额度。读不落审计，改动才落。
func (h *ChatHandler) GetAssistantSettings(c *gin.Context) {
	utils.Success(c, service.GetChatAssistantSettings(c.Request.Context()))
}

// SaveAssistantSettings PUT /api/chat/settings —— 整体保存对话助手设置（管理员）。
// 校验与操作日志审计在 service.SaveChatAssistantSettings（Module=对话，可追溯）。
func (h *ChatHandler) SaveAssistantSettings(c *gin.Context) {
	var in service.ChatAssistantSettingsInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	st, err := service.SaveChatAssistantSettings(c.Request.Context(), in, operatorOf(c))
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已保存对话助手设置，工具面立即生效", st)
}

// ConfirmToolCall POST /api/chat/conversations/:id/tools/:callId/confirm
//
// 确认执行一个待确认的写工具调用（对话模块方案 §2.11）。callId ＝ chat_tool_calls
// 台账行 id；按行 id ＋ 会话 ＋ 用户三键定位，跨用户 404。
//
// 边界①（定案）：本端点不接受任何新参数——刻意不解析请求体，执行一律按台账行
// args 原样进行，confirm 请求体即使塞 project_id 也进不到服务层（服务方法签名
// 没有参数入口），防止确认请求注入参数改写目标。
//
// 错误映射：台账行不存在/非本人 → 404；复核被拒（开关/scope/边界）→ 403；
// 状态不对（重复确认等）→ 400。工具执行本身失败返回 200 ＋ 行（status=error）。
func (h *ChatHandler) ConfirmToolCall(c *gin.Context) {
	callID, err := strconv.ParseInt(c.Param("callId"), 10, 64)
	if err != nil || callID <= 0 {
		utils.BadRequest(c, "工具调用 ID 非法")
		return
	}
	row, err := h.svc.ConfirmToolCall(c.Request.Context(), c.Param("id"), c.GetString("user_id"),
		callID, c.GetString("role"), c.GetString("username"))
	if errors.Is(err, repo.ErrNotFound) {
		utils.NotFound(c, "工具调用记录不存在")
		return
	}
	if err != nil {
		if errors.Is(err, service.ErrChatConfirmDenied) {
			utils.Forbidden(c, err.Error())
			return
		}
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已确认执行", row)
}

// DenyToolCall POST /api/chat/conversations/:id/tools/:callId/deny
//
// 拒绝一个待确认的写工具调用（对话模块方案 §2.11「拒绝同理记 denied」）。与 confirm
// 同构：callId ＝ chat_tool_calls 台账行 id，按行 id ＋ 会话 ＋ 用户三键定位（跨用户
// 404），刻意不解析请求体。拒绝是收敛操作，不复核闸门与边界——把「不想执行」的
// 操作拦下来永远安全；行记 denied、拒绝原因随工具回执消息落库。
//
// 错误映射：台账行不存在/非本人 → 404；状态不对（重复拒绝 / 已执行等）→ 400。
func (h *ChatHandler) DenyToolCall(c *gin.Context) {
	callID, err := strconv.ParseInt(c.Param("callId"), 10, 64)
	if err != nil || callID <= 0 {
		utils.BadRequest(c, "工具调用 ID 非法")
		return
	}
	row, err := h.svc.DenyToolCall(c.Request.Context(), c.Param("id"), c.GetString("user_id"), callID)
	if errors.Is(err, repo.ErrNotFound) {
		utils.NotFound(c, "工具调用记录不存在")
		return
	}
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已拒绝执行", row)
}

// Upload POST /api/sentinel/uploads (multipart: file)
func (h *ChatHandler) Upload(c *gin.Context) {
	// 32MB 上限：足够放下常见源码包，又不至于让单次请求拖垮进程内存。
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 32<<20)

	file, err := c.FormFile("file")
	if err != nil {
		utils.BadRequest(c, "未收到文件或文件超过 32MB")
		return
	}
	src, err := file.Open()
	if err != nil {
		utils.BadRequest(c, "读取上传文件失败")
		return
	}
	defer src.Close()

	data, err := io.ReadAll(src)
	if err != nil {
		utils.BadRequest(c, "读取上传文件失败")
		return
	}

	upload, err := service.SaveChatUpload(c.Request.Context(), c.GetString("user_id"), file.Filename, data)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已解析附件", gin.H{
		"id":      upload.ID,
		"name":    upload.Name,
		"size":    upload.Size,
		"kind":    upload.Kind,
		"summary": upload.Summary,
	})
}

// ListSkills GET /api/sentinel/skills/manage —— 管理视图，带 prompt 与停用项
func (h *ChatHandler) ListSkills(c *gin.Context) {
	utils.Success(c, gin.H{"items": service.LoadSentinelSkills(c.Request.Context())})
}

// SaveSkill POST /api/sentinel/skills —— 新建或修改（body 带 id 即修改）
func (h *ChatHandler) SaveSkill(c *gin.Context) {
	var in service.SentinelSkillInput
	if err := c.ShouldBindJSON(&in); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	skill, err := service.UpsertSentinelSkill(c.Request.Context(), in)
	if err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已保存技能", skill)
}

// DeleteSkill DELETE /api/sentinel/skills/:id
func (h *ChatHandler) DeleteSkill(c *gin.Context) {
	if err := service.DeleteSentinelSkill(c.Request.Context(), c.Param("id")); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, "已删除技能", nil)
}

// ImportSkill POST /api/sentinel/skills/import —— 上传 .json / .yaml / .md 批量导入
func (h *ChatHandler) ImportSkill(c *gin.Context) {
	file, err := c.FormFile("file")
	if err != nil {
		utils.BadRequest(c, "请选择要导入的技能文件")
		return
	}
	const maxSize = 2 << 20 // 2MB：技能是纯文本清单，超过这个体量基本是误传
	if file.Size > maxSize {
		utils.BadRequest(c, "技能文件不能超过 2MB")
		return
	}
	f, err := file.Open()
	if err != nil {
		utils.InternalError(c, "读取文件失败: "+err.Error())
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize))
	if err != nil {
		utils.InternalError(c, "读取文件失败: "+err.Error())
		return
	}

	saved, failed, err := service.ImportSentinelSkills(c.Request.Context(), file.Filename, data)
	if err != nil && len(saved) == 0 {
		utils.BadRequest(c, err.Error())
		return
	}
	utils.SuccessWithMessage(c, fmt.Sprintf("已导入 %d 个技能", len(saved)), gin.H{
		"items":  saved,
		"failed": failed,
	})
}

// SkillUsage GET /api/sentinel/skills/usage —— 技能调用记录（分页 + 汇总）
func (h *ChatHandler) SkillUsage(c *gin.Context) {
	var q service.SkillUsageQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		utils.BadRequest(c, err.Error())
		return
	}
	// 管理员/操作员看全局，普通成员只看自己的调用，避免互相看到会话标题外的行为数据。
	if role := c.GetString("role"); role != "admin" && role != "operator" {
		q.ScopeUserID = c.GetString("user_id")
	}
	page, err := service.ListSkillUsage(c.Request.Context(), q)
	if err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	utils.Success(c, page)
}
