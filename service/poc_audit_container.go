package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/internal/sentinelsandbox"
	"github.com/cloudwego/eino/schema"
)

const l2AuditImage = "debian:bookworm-slim" // L2 唯一允许的执行镜像；平台 runner 需要 glibc。

type l2GenerateFunc func(context.Context, config.LLMConfig, l2Input) (string, *schema.TokenUsage, error)

// generateL2Direct 是测试与兼容接缝；生产构造默认走 generateL2Container。
func generateL2Direct(ctx context.Context, cfg config.LLMConfig, in l2Input) (string, *schema.TokenUsage, error) {
	cm, err := llm.NewJSONChatModel(ctx, cfg)
	if err != nil {
		return "", nil, err
	}
	msg, err := cm.Generate(ctx, []*schema.Message{
		schema.SystemMessage(l2SystemPrompt),
		schema.UserMessage(l2UserPrompt(in)),
	})
	if err != nil {
		return "", nil, err
	}
	if msg.ResponseMeta != nil {
		return msg.Content, msg.ResponseMeta.Usage, nil
	}
	return msg.Content, nil, nil
}

func auditRequestBody(cfg config.LLMConfig, in l2Input) ([]byte, error) {
	body := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": l2SystemPrompt},
			{"role": "user", "content": l2UserPrompt(in)},
		},
		"temperature":     cfg.Temperature,
		"max_tokens":      cfg.MaxTokens,
		"response_format": map[string]string{"type": "json_object"},
	}
	return json.Marshal(body)
}

func auditNetworkGateway(ctx context.Context, network string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", network).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("读取审计网络网关失败: %w: %s", err, strings.TrimSpace(string(out)))
	}
	gateway := strings.TrimSpace(string(out))
	if gateway == "" {
		return "", errors.New("审计网络网关为空")
	}
	return gateway, nil
}

func ensureAuditImage(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "docker", "image", "inspect", l2AuditImage).Run(); err == nil {
		return nil
	}
	if out, err := exec.CommandContext(ctx, "docker", "pull", l2AuditImage).CombinedOutput(); err != nil {
		return fmt.Errorf("拉取 L2 审计镜像失败: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func auditLogTail(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > 4000 {
		return raw[len(raw)-4000:]
	}
	return raw
}

func decodeL2OpenAIResponse(raw []byte) (string, *schema.TokenUsage, error) {
	// 平台初始化日志（sonic/ast warning）可能先于 runner 的 JSON 输出。
	if start := bytes.IndexByte(raw, '{'); start > 0 {
		raw = raw[start:]
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
		Error any `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", nil, fmt.Errorf("模型响应不是合法 OpenAI JSON: %w（原始输出 %s）", err, auditLogTail(string(raw)))
	}
	if len(out.Choices) == 0 {
		return "", nil, fmt.Errorf("模型响应缺少 choices: %s", clipSnippet(string(raw)))
	}
	usage := &schema.TokenUsage{PromptTokens: out.Usage.PromptTokens, CompletionTokens: out.Usage.CompletionTokens}
	return out.Choices[0].Message.Content, usage, nil
}

func auditDockerArgs(network, workdir, runner, endpoint, token string) []string {
	return []string{
		"run", "--rm", "--network", network,
		"--memory", "512m", "--cpus", "1",
		"-v", workdir + ":/poc:ro",
		l2AuditImage, runner, "poc-audit-runner",
		"-endpoint", endpoint, "-token", token, "-request", "/poc/request.json",
	}
}

// generateL2Container 在内部网络容器执行单次 L2 请求。容器只持有请求与一次性令牌，
// 模型密钥/真实出网都走宿主代理；原始快照目录不挂载。
func generateL2Container(ctx context.Context, cfg config.LLMConfig, in l2Input) (string, *schema.TokenUsage, error) {
	if err := sentinelsandbox.Available(ctx); err != nil {
		return "", nil, fmt.Errorf("L2 容器审计需要 Docker: %w", err)
	}
	body, err := auditRequestBody(cfg, in)
	if err != nil {
		return "", nil, err
	}
	workdir, err := os.MkdirTemp(datadir.TmpDir(), "poc-audit-")
	if err != nil {
		return "", nil, fmt.Errorf("创建 L2 审计目录失败: %w", err)
	}
	defer os.RemoveAll(workdir)
	// docker -v 拒绝相对路径；datadir.TmpDir 在本仓是相对 data/tmp 的约定。
	workdir, err = filepath.Abs(workdir)
	if err != nil {
		return "", nil, fmt.Errorf("解析 L2 审计目录绝对路径失败: %w", err)
	}
	if err := os.WriteFile(workdir+"/request.json", body, 0o600); err != nil {
		return "", nil, fmt.Errorf("写入 L2 审计请求失败: %w", err)
	}
	sandbox := &sentinelsandbox.VerifySandbox{Workdir: workdir}
	network := fmt.Sprintf("poc-audit-%d", time.Now().UnixNano())
	if err := sandbox.CreateNetwork(ctx, network); err != nil {
		return "", nil, err
	}
	defer sandbox.RemoveNetwork(context.Background(), network)
	gateway, err := auditNetworkGateway(ctx, network)
	if err != nil {
		return "", nil, err
	}
	endpoint, token, closeProxy, err := startAuditLLMProxy(ctx, gateway, cfg)
	if err != nil {
		return "", nil, err
	}
	defer closeProxy()
	if err := ensureAuditImage(ctx); err != nil {
		return "", nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("定位平台二进制失败: %w", err)
	}
	runner, err := sandbox.EnsureRunnerBinaryNamed(executable, "poc-audit-runner")
	if err != nil {
		return "", nil, err
	}
	args := auditDockerArgs(network, workdir, runner, endpoint, token)
	out, runErr := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if runErr != nil {
		return "", nil, fmt.Errorf("L2 容器执行失败: %w: %s", runErr, auditLogTail(string(out)))
	}
	content, usage, err := decodeL2OpenAIResponse(out)
	if err != nil {
		return "", nil, err
	}
	return content, usage, nil
}
