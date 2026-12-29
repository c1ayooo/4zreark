package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
)

// auditLLMProxy 只把容器的一次性请求转发到固定模型端点。
// API Key、厂家请求头与真实出网 URL 永远在宿主侧，容器只看到一次性令牌。
type auditLLMProxy struct {
	cfg    config.LLMConfig
	token  string
	client *http.Client // 测试注入；nil 走受控 intel 出站客户端
}

func (p *auditLLMProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || r.Header.Get("X-Poc-Audit-Token") != p.token {
		http.Error(w, "禁止访问", http.StatusForbidden)
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "读取请求失败", http.StatusBadRequest)
		return
	}
	var shape struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &shape); err != nil || shape.Model != p.cfg.Model {
		http.Error(w, "请求模型与配置不符", http.StatusBadRequest)
		return
	}

	upstream := strings.TrimRight(p.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream, strings.NewReader(string(body)))
	if err != nil {
		http.Error(w, "构造模型请求失败", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.cfg.EffectiveAPIKey())
	for k, v := range p.cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}
	if strings.Contains(strings.ToLower(p.cfg.BaseURL), "/inference/go/") && req.Header.Get("x-opencode-session") == "" {
		req.Header.Set("x-opencode-session", "4zreark")
	}
	client := p.client
	if client == nil {
		// 与 internal/llm 的 OpenAI 兼容客户端同通道：模型接入不是扫描出口，
		// 不经过会拒绝手工环回代理的 safehttp 扫描拨号器。
		client = &http.Client{Timeout: 120 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[PocAudit] 模型上游调用失败: %v", err)
		http.Error(w, "模型上游调用失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		http.Error(w, "读取模型上游响应失败", http.StatusBadGateway)
		return
	}
	log.Printf("[PocAudit] 模型上游响应 status=%d bytes=%d", resp.StatusCode, len(payload))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(payload)
}

func newAuditProxyToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// startAuditLLMProxy 在隔离网络网关的随机端口启动一次性代理。
func startAuditLLMProxy(ctx context.Context, gateway string, cfg config.LLMConfig) (endpoint, token string, closeFn func(), err error) {
	token, err = newAuditProxyToken()
	if err != nil {
		return "", "", nil, fmt.Errorf("生成审计代理令牌失败: %w", err)
	}
	ln, err := net.Listen("tcp", gateway+":0")
	if err != nil {
		return "", "", nil, fmt.Errorf("监听审计代理失败: %w", err)
	}
	server := &http.Server{Handler: &auditLLMProxy{cfg: cfg, token: token}}
	GoSafe("poc-audit-llm-proxy", func() { _ = server.Serve(ln) })
	closeFn = func() {
		_ = server.Close()
		_ = ln.Close()
	}
	endpoint = "http://" + ln.Addr().String() + "/v1/chat/completions"
	return endpoint, token, closeFn, nil
}
