package pocengine

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// AuditRunnerMain 是 L2 容器内最小转发器：只读宿主生成的请求，
// 用一次性令牌访问宿主模型代理。模型密钥与真实出网地址都不进入容器。
func AuditRunnerMain(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("poc-audit-runner", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "宿主模型代理地址")
	token := fs.String("token", "", "一次性代理令牌")
	request := fs.String("request", "", "请求 JSON 文件")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *endpoint == "" || *token == "" || *request == "" {
		fmt.Fprintln(os.Stderr, "poc-audit-runner: 需要 endpoint/token/request")
		return 2
	}
	body, err := os.ReadFile(*request)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取审计请求失败: %v\n", err)
		return 3
	}
	if len(body) > 16<<20 {
		fmt.Fprintln(os.Stderr, "审计请求超过 16MiB")
		return 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *endpoint, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "构造代理请求失败: %v\n", err)
		return 3
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Poc-Audit-Token", *token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "调用模型代理失败: %v\n", err)
		return 4
	}
	defer resp.Body.Close()
	if _, err := io.Copy(stdout, io.LimitReader(resp.Body, 8<<20)); err != nil {
		fmt.Fprintf(os.Stderr, "读取模型代理响应失败: %v\n", err)
		return 5
	}
	return 0
}
