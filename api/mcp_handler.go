package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// MCPHandler 把 MCP Streamable HTTP 传输映射到 JSON-RPC 服务。
//
//	POST /api/mcp          JSON-RPC 请求（initialize / tools/list / tools/call ...）
//	GET  /api/mcp          本服务不主动推送 SSE，返回 405
//	DELETE /api/mcp        无会话状态，返回 204
//	GET  /api/mcp/skill.md 由工具注册表生成的 SKILL.md（外部 agent 的工作指南）
//
// 鉴权不走 JWT：由 middleware.APIKeyMiddleware 校验 API key，
// 并把绑定项目放进 context，后续工具调用只在这个项目内读取。
type MCPHandler struct {
	mcp *service.MCPService
}

func NewMCPHandler() *MCPHandler {
	return &MCPHandler{mcp: service.NewMCPService()}
}

func (h *MCPHandler) Serve(c *gin.Context) {
	switch c.Request.Method {
	case http.MethodPost:
		h.post(c)
	case http.MethodDelete:
		c.Status(http.StatusNoContent)
	case http.MethodGet:
		c.Header("Allow", "POST, DELETE")
		c.JSON(http.StatusMethodNotAllowed, gin.H{
			"error": "本 MCP 服务不使用 SSE 推送，请用 POST 发送 JSON-RPC 请求",
		})
	default:
		c.Header("Allow", "POST, DELETE")
		c.Status(http.StatusMethodNotAllowed)
	}
}

func (h *MCPHandler) post(c *gin.Context) {
	const maxBody = 4 << 20 // 4 MiB，查询请求足够用
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxBody))
	if err != nil {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "请求体过大"})
		return
	}

	var req service.RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		c.JSON(http.StatusOK, service.RPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &service.RPCError{Code: -32700, Message: "JSON 解析失败: " + err.Error()},
		})
		return
	}

	// 通知（notifications/initialized 等）不需要响应体。
	if len(req.ID) == 0 {
		c.Status(http.StatusAccepted)
		return
	}

	keyVal, ok := c.Get("api_key")
	key, _ := keyVal.(*repo.APIKey)
	if !ok || key == nil {
		utils.Unauthorized(c, "缺少 API key 上下文")
		return
	}

	// 速率配额只扣 tools/call：initialize / tools/list / ping 便宜不设闸。
	// 超限回 HTTP 429 + Retry-After（精确到分钟桶结束），客户端可据此退避。
	if req.Method == "tools/call" {
		if err := h.mcp.ConsumeCallQuota(c.Request.Context(), key); err != nil {
			var rl *service.ErrMCPRateLimited
			if errors.As(err, &rl) {
				c.Header("Retry-After", strconv.Itoa(rl.RetryAfterSeconds))
				c.JSON(http.StatusTooManyRequests, gin.H{"error": rl.Error()})
				return
			}
		}
	}

	resp, err := h.mcp.Handle(c.Request.Context(), &req, key)
	if err != nil {
		if errors.Is(err, service.ErrInvalidAPIKey) ||
			errors.Is(err, service.ErrAPIKeyDisabled) ||
			errors.Is(err, service.ErrAPIKeyExpired) {
			utils.Unauthorized(c, err.Error())
			return
		}
		c.JSON(http.StatusOK, service.RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &service.RPCError{Code: -32603, Message: err.Error()},
		})
		return
	}
	if resp == nil {
		c.Status(http.StatusAccepted)
		return
	}
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.JSON(http.StatusOK, resp)
}

// SkillDoc 导出 SKILL.md：正文由服务层按工具注册表生成，工具名、权限、参数
// 都不在这里手写，注册表变了文档自动跟着变。
//
// 可以缓存，但不能用到过期的工具清单：正文带强 ETag（文档内容的 SHA-256），
// Cache-Control: no-cache 要求每次使用前拿 ETag 重新验证，没变回 304。
// 注册表一变，文档内容与 ETag 一起变，客户端重新验证时自然拿到新版。
func (h *MCPHandler) SkillDoc(c *gin.Context) {
	doc := h.mcp.GenerateSkillDoc()
	sum := sha256.Sum256([]byte(doc))
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`

	c.Header("Cache-Control", "no-cache")
	c.Header("ETag", etag)
	c.Header("Content-Disposition", `inline; filename="SKILL.md"`)
	if etagMatches(c.GetHeader("If-None-Match"), etag) {
		c.Status(http.StatusNotModified)
		return
	}
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(doc))
}

// etagMatches 按 If-None-Match 的语义比较：`*` 全匹配，逗号列表里任一项相等即命中，
// 比较用弱形式（忽略 W/ 前缀）——GET 的 If-None-Match 本就允许弱比较。
func etagMatches(header, etag string) bool {
	if strings.TrimSpace(header) == "" {
		return false
	}
	for _, raw := range strings.Split(header, ",") {
		tag := strings.TrimPrefix(strings.TrimSpace(raw), "W/")
		if tag == "*" || tag == etag {
			return true
		}
	}
	return false
}
