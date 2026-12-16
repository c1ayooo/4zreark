package httpprobe

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/useragent"
)

// Request 是一次 HTTP 探测请求（报告与差分探测共用的最小形态）。
type Request struct {
	Label             string            `json:"label,omitempty"`
	Method            string            `json:"method,omitempty"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers,omitempty"`
	Body              string            `json:"body,omitempty"`
	Proxy             string            `json:"proxy,omitempty"`
	TimeoutSeconds    int               `json:"timeout_seconds,omitempty"`
	RandomFingerprint string            `json:"random_fingerprint,omitempty"`
}

// Result 是一次探测的结果。
type Result struct {
	StatusCode   int         `json:"status_code"`
	StatusText   string      `json:"status_text"`
	DurationMS   int64       `json:"duration_ms"`
	RespHeaders  http.Header `json:"-"`
	RespBody     string      `json:"resp_body"`
	RequestText  string      `json:"request_text"`
	ResponseText string      `json:"response_text"`
	Transcript   string      `json:"transcript"`
	FinalURL     string      `json:"final_url,omitempty"`
}

// probeVariant 控制请求姿态的内部选项：默认零值与 DoRequest 的历史行为
// 完全一致（不跟随跳转、Go 默认 UA）。
type probeVariant struct {
	// followRedirects 跟随重定向（最多 5 跳）。
	followRedirects bool
	// siteSession 应用 useragent 站点会话（同站同 UA）。
	siteSession bool
}

// DoRequest 执行一次探测并生成完整报文。调用方负责 URL 已通过 scope 校验。
// 探活/自动验证等既有调用方保持原行为：不跟随跳转、Go 默认 UA。
func DoRequest(ctx context.Context, req Request) (*Result, error) {
	return doRequest(ctx, req, probeVariant{})
}

// DoRequestVisible 面向页面内容巡检的探测变体：跟随重定向（最多 5 跳）+
// useragent 站点会话（同站同 UA）。与真实访客姿态一致，避免 WAF 把
// 「Go 默认 UA / 不接跳转」的巡检请求拦在门外，导致内容巡检对活站整轮
// 失败、误判页面变更。探活链路继续走 DoRequest，行为不变。
func DoRequestVisible(ctx context.Context, req Request) (*Result, error) {
	return doRequest(ctx, req, probeVariant{followRedirects: true, siteSession: true})
}

func doRequest(ctx context.Context, req Request, v probeVariant) (*Result, error) {
	if strings.TrimSpace(req.URL) == "" {
		return nil, fmt.Errorf("URL 不能为空")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = bytes.NewBufferString(req.Body)
	}
	hreq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range req.Headers {
		hreq.Header.Set(k, v)
	}
	if req.RandomFingerprint != "" && hreq.Header.Get("User-Agent") == "" {
		hreq.Header.Set("User-Agent", req.RandomFingerprint)
	}
	if v.siteSession && hreq.Header.Get("User-Agent") == "" {
		// 站点会话：无任务 seed（后台巡检）时 ForSite 用固定盐兜底，
		// 同一站永远得到同一个 UA，跨轮可复现
		useragent.ForSite("", req.URL).Apply(hreq)
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	if req.Proxy != "" {
		if pu, perr := url.Parse(req.Proxy); perr == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	timeout := 15 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if v.followRedirects {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// 站点会话显式声明了 Accept-Encoding，Transport 不会再自动解压；
	// gzip 响应在这里手动解包，否则正文是二进制、hash 全部失真
	var raw io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if zr, zerr := gzip.NewReader(resp.Body); zerr == nil {
			defer zr.Close()
			raw = zr
		}
	}
	rawBody, err := io.ReadAll(io.LimitReader(raw, 8<<20))
	if err != nil {
		return nil, err
	}
	res := &Result{
		StatusCode:  resp.StatusCode,
		StatusText:  resp.Status,
		DurationMS:  time.Since(start).Milliseconds(),
		RespHeaders: resp.Header,
		RespBody:    string(rawBody),
		FinalURL:    resp.Request.URL.String(),
	}
	if dump, derr := httputil.DumpRequestOut(hreq, true); derr == nil {
		res.RequestText = string(dump)
	}
	if dump, derr := httputil.DumpResponse(resp, true); derr == nil {
		res.ResponseText = string(dump)
	}
	if res.RequestText != "" || res.ResponseText != "" {
		res.Transcript = RequestMarker + "\n" + res.RequestText + "\n" + ResponseMarker + "\n" + res.ResponseText
	}
	return res, nil
}
