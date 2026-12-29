package service

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

func TestAuditRequestBodyContainsNoKey(t *testing.T) {
	body, err := auditRequestBody(config.LLMConfig{Model: "deepseek-v4.1-flash", APIKey: "secret"}, l2Input{Filename: "poc.py", Content: "print(1)"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("secret")) {
		t.Fatal("容器请求体不得包含模型密钥")
	}
	if !bytes.Contains(body, []byte(`"type":"json_object"`)) {
		t.Fatalf("L2 必须要求 JSON 输出: %s", body)
	}
}

func TestAuditLLMProxyInjectsCredentialsOnlyAtHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("宿主代理未注入密钥: %q", got)
		}
		if got := r.Header.Get("x-opencode-session"); got != "4zreark" {
			t.Errorf("宿主代理未注入 OpenCode 会话: %q", got)
		}
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"model":"deepseek-v4.1-flash"`)) {
			t.Errorf("上游模型不符: %s", body)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer upstream.Close()
	proxy := &auditLLMProxy{
		cfg:   config.LLMConfig{BaseURL: upstream.URL + "/inference/go/openai/v1", Model: "deepseek-v4.1-flash", APIKey: "test-key"},
		token: "one-time", client: upstream.Client(),
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"deepseek-v4.1-flash"}`))
	req.Header.Set("X-Poc-Audit-Token", "one-time")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("代理响应异常: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuditDockerArgsIncludeBusyboxSubcommand(t *testing.T) {
	args := auditDockerArgs("poc-audit-1", "/tmp/work", "/poc/poc-audit-runner", "http://172.18.0.1:1234/v1/chat/completions", "one-time")
	foundImage, foundRunner := false, false
	for i, arg := range args {
		if arg == l2AuditImage {
			foundImage = true
			if i+2 >= len(args) || args[i+1] != "/poc/poc-audit-runner" || args[i+2] != "poc-audit-runner" {
				t.Fatalf("busybox 必须同时携带二进制路径与子命令: %v", args)
			}
		}
		if arg == "poc-audit-runner" {
			foundRunner = true
		}
	}
	if !foundImage || !foundRunner {
		t.Fatalf("镜像或 runner 子命令缺失: %v", args)
	}
}

func TestDecodeL2OpenAIResponse(t *testing.T) {
	content, usage, err := decodeL2OpenAIResponse([]byte("WARNING: sonic/ast fallback\n" + `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}`))
	if err != nil || content != "ok" || usage.PromptTokens != 4 || usage.CompletionTokens != 2 {
		t.Fatalf("解析失败 content=%q usage=%+v err=%v", content, usage, err)
	}
}
