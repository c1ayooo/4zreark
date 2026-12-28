// Package scanegress 是任务级出口的内存态通道（c 代理型节点·任务出口）。
//
// 任务带 egress_id（代理池行）时，端口扫描（gogo）、目录扫描（spray）、爬虫（katana）
// 经该出口出网。出口 URL 含解密后的 SOCKS 凭据，只在本包与进程内存里流动：
//
//   - 远程 worker：master 在派发指令（WebSocket 的 scan 指令）里下发，worker 收到后
//     经 WithProxy 放进任务 ctx；worker 不连库，解析不了 egress_id，这是唯一通道；
//   - 本机执行（master / all）：执行器在启动流水线前现场解析，同样放进 ctx。
//
// 三个外挂工具从 ctx 取出口，以 --proxy / -proxy 传给子进程。出口 URL 绝不进
// tasks.config、任务日志与任何 API 响应（AGENTS.md 硬规则 6）；工具层打印命令行时
// 经 Redact 抹掉 URL 里的凭据。
//
// Go 原生探测不走这里：它们由 internal/outbound 的 scan 域策略决定出口。
// 为什么不用 PipelineConfig 的字段承载：那个结构带 JSON tag、随任务配置流动，
// 把含凭据的串放进去早晚会被人序列化出去。
package scanegress

import (
	"context"
	"net/url"
	"regexp"
	"strings"
)

type key struct{}

// WithProxy 返回带任务出口的 ctx；raw 为空等于不设。调用方负责保证 raw 来自
// 代理池（service 层已解密并校验），本包只做形态校验（能解析、带 scheme 与 host）。
func WithProxy(ctx context.Context, raw string) context.Context {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ctx
	}
	if u, err := url.Parse(raw); err != nil || u.Scheme == "" || u.Host == "" {
		return ctx
	}
	return context.WithValue(ctx, key{}, raw)
}

// Proxy 返回任务出口 URL；空串 = 任务没有指定出口。
func Proxy(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(key{}).(string)
	return v
}

// IsSOCKS5 报告出口是不是 socks5。三个外挂工具里只有 gogo 明确只收 socks5 代理；
// 任务出口目前只放行 socks5 节点（代理型节点的隧道出口都是 socks5）。
func IsSOCKS5(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.EqualFold(u.Scheme, "socks5") && u.Host != ""
}

// userinfoRe 匹配 URL 里的凭据段：scheme://user[:pass]@。日志里出现命令行时把它
// 整段抹掉——只抹凭据，主机与端口保留，排障时还看得到「走的是哪个出口」。
var userinfoRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@`)

// Redact 把文本里所有 URL 的凭据段抹成 ***:***@。
func Redact(s string) string {
	if s == "" || !strings.Contains(s, "://") {
		return s
	}
	return userinfoRe.ReplaceAllString(s, "$1***:***@")
}

// HostPort 返回出口去掉凭据后的 scheme://host:port 形态，供日志与任务日志展示
// 「走哪个出口」而不带凭据；解析失败返回空串。
func HostPort(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
