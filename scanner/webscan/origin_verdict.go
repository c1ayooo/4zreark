package webscan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/useragent"
)

// 站点头部形态判定（来自文章「403/404 该不该扫」）：
//
//	随机路径探针 3 个 → 响应一致说明站点对任意路径都返回同一页面，此时按状态码区分：
//	  2xx 同形  → soft_200（软 404），整站跳过（扫了只会被软404基线剔光）
//	  3xx 同形  → soft_redirect，整站跳过
//	  401 同形  → uniform_auth（全站鉴权墙），整站跳过
//	  403 同形  → uniform_403（WAF/统一访问控制层拦截），整站跳过，改走 bypass 探测
//	  400/418/421/502/503/504 同形 → uniform_error（网关统一错误页），整站跳过
//	  404/410 同形 → native_404（正常行为）：可扫，失败路径由 baseline 过滤兜底
//	  其余统一状态 → uniform_error，跳过
//
// 响应不一致 → normal（可扫）；探测成功不足 2 个 → unknown（保守按可扫处理）。
// 判定结果作为站点资产字段落库并透传给下游，后续模块直接复用，不再各自探测。

// Soft404Class 站点对随机路径的统一响应分类。
type Soft404Class string

const (
	ClassNormal       Soft404Class = "normal"
	ClassUnknown      Soft404Class = "unknown"
	ClassNative404    Soft404Class = "native_404"
	ClassSoft200      Soft404Class = "soft_200"
	ClassSoftRedirect Soft404Class = "soft_redirect"
	ClassUniformError Soft404Class = "uniform_error"
	ClassUniformAuth  Soft404Class = "uniform_auth"
	ClassUniform403   Soft404Class = "uniform_403"
)

// Soft404Verdict 站点抗扫形态判定结果。
type Soft404Verdict struct {
	Origin      string       `json:"origin"`
	Class       Soft404Class `json:"class"`
	Status      int          `json:"status,omitempty"`
	Title       string       `json:"title,omitempty"`
	ContentType string       `json:"content_type,omitempty"`
	BodyLen     int64        `json:"body_len,omitempty"`
	Reason      string       `json:"reason,omitempty"`
	Scannable   bool         `json:"scannable"`
	Probes      int          `json:"probes"`
	// Owner 统一响应的归属层：web_server / app_framework / gateway / cdn_waf / unknown。
	Owner string `json:"owner,omitempty"`
	// Layer 拦截/错误发生的位置：waf / access_control / app_auth / reverse_proxy /
	// app_404 / soft_404 / soft_redirect / gateway_error / none。
	Layer string `json:"layer,omitempty"`
	// Server 观测到的 Server 头（脱敏展示用，不参与一致性比较）。
	Server string `json:"server,omitempty"`
}

// SkipDirScan 报告目录扫描是否应整站跳过。
func (v Soft404Verdict) SkipDirScan() bool { return !v.Scannable }

// NeedsBaseline 报告是否需要软 404 基线过滤结果（2xx/3xx/错误态统一响应）。
func (v Soft404Verdict) NeedsBaseline() bool {
	return v.Class == ClassSoft200 || v.Class == ClassSoftRedirect || v.Class == ClassUniformError
}

// ClassifyOrigin 对 origin 做随机路径探针并给出形态判定。client 为 nil 时
// 使用 8s 超时、不跟随跳转的默认客户端（与软 404 基线一致）。
func ClassifyOrigin(ctx context.Context, origin string, client *http.Client) Soft404Verdict {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return Soft404Verdict{Class: ClassUnknown, Scannable: true, Reason: "空 origin"}
	}
	if client == nil {
		client = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	const probes = 3
	sigs := make([]soft404Signature, 0, probes)
	okCount := 0
	for i := 0; i < probes; i++ {
		u := fmt.Sprintf("%s/zre-soft404-%d-%d", origin, time.Now().UnixNano(), i)
		sig, ok := probeOriginShape(ctx, u, client)
		if ok {
			okCount++
			sigs = append(sigs, sig)
		}
	}
	v := Soft404Verdict{Origin: origin, Probes: okCount, Scannable: true}
	if len(sigs) < 2 {
		v.Class = ClassUnknown
		v.Owner = "unknown"
		v.Layer = "none"
		v.Reason = "随机路径探测成功不足 2 次，无法判定，按可扫处理"
		return v
	}
	// 检查所有成功响应是否同形：状态/标题/内容类型一致且正文长度相近。
	first := sigs[0]
	for _, s := range sigs[1:] {
		if s.status != first.status || s.title != first.title || s.contentType != first.contentType ||
			!lengthSimilar(s.bodyLen, first.bodyLen) {
			v.Class = ClassNormal
			v.Status = first.status
			v.Title = first.title
			v.ContentType = first.contentType
			v.BodyLen = first.bodyLen
			v.Reason = "随机路径响应不一致（正常站点），可扫"
			v.Owner, v.Layer, v.Server = classifyOriginOwnerLayer(first, v.Class)
			return v
		}
	}
	v.Status = first.status
	v.Title = first.title
	v.ContentType = first.contentType
	v.BodyLen = first.bodyLen
	switch {
	case first.status >= 200 && first.status < 300:
		v.Class = ClassSoft200
		v.Scannable = false
		v.Reason = fmt.Sprintf("随机路径统一返回 %d 同形页面（软404），整站跳过", first.status)
	case first.status >= 300 && first.status < 400:
		v.Class = ClassSoftRedirect
		v.Scannable = false
		v.Reason = fmt.Sprintf("随机路径统一返回 %d 重定向，整站跳过", first.status)
	case first.status == http.StatusUnauthorized:
		v.Class = ClassUniformAuth
		v.Scannable = false
		v.Reason = "随机路径统一返回 401（全站鉴权墙），整站跳过"
	case first.status == http.StatusForbidden:
		v.Class = ClassUniform403
		v.Scannable = false
		v.Reason = "随机路径统一返回 403（WAF/统一访问控制层拦截），整站跳过，改走 bypass 探测"
	case first.status == http.StatusNotFound || first.status == http.StatusGone:
		v.Class = ClassNative404
		v.Scannable = true
		v.Reason = fmt.Sprintf("随机路径统一返回 %d（原生404行为），可扫，失败路径由基线过滤兜底", first.status)
	default:
		v.Class = ClassUniformError
		v.Scannable = false
		v.Reason = fmt.Sprintf("随机路径统一返回 %d 同形响应（统一错误/挑战页），整站跳过", first.status)
	}
	v.Owner, v.Layer, v.Server = classifyOriginOwnerLayer(first, v.Class)
	return v
}

// probeOriginShape 探测单个随机路径，不限状态码——403/404 也是有效观测。
func probeOriginShape(ctx context.Context, rawURL string, client *http.Client) (soft404Signature, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return soft404Signature{}, false
	}
	useragent.Apply(req)
	resp, err := client.Do(req)
	if err != nil {
		return soft404Signature{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	title := ""
	if m := soft404TitleRE.FindStringSubmatch(string(body)); len(m) == 2 {
		title = normalizeSoftTitle(m[1])
	}
	ct := resp.Header.Get("Content-Type")
	if idx := strings.Index(ct, ";"); idx >= 0 {
		ct = ct[:idx]
	}
	sample := string(body)
	if len(sample) > 8<<10 {
		sample = sample[:8<<10]
	}
	return soft404Signature{
		status:      resp.StatusCode,
		title:       title,
		contentType: strings.ToLower(strings.TrimSpace(ct)),
		bodyLen:     int64(len(body)),
		server:      resp.Header.Get("Server"),
		powered:     resp.Header.Get("X-Powered-By"),
		via:         resp.Header.Get("Via"),
		cfRay:       resp.Header.Get("CF-Ray"),
		bodySample:  sample,
	}, true
}

// classifyOriginOwnerLayer 把统一响应的特征归属到 Web服务器/应用框架/网关/CDN-WAF，
// 并给出 401/403/404 等场景下拦截发生的层次（WAF、统一访问控制、应用鉴权、
// 反代路由、应用原生 404、软 404、网关错误页）。
func classifyOriginOwnerLayer(sig soft404Signature, class Soft404Class) (owner, layer, server string) {
	server = strings.TrimSpace(sig.server)
	srv := strings.ToLower(server)
	via := strings.ToLower(sig.via)
	body := strings.ToLower(sig.bodySample)
	title := strings.ToLower(sig.title)
	text := body + "\n" + title

	switch {
	case sig.cfRay != "" || containsAnyStr(srv, "cloudflare", "akamai", "safedog", "yunsuo", "wzws", "bigip", "imperva", "incapsula", "yunaq", "cloudfront", "aliyungf", "secsdk") ||
		containsAnyStr(via, "cloudflare", "akamai", "fastly", "cdn"):
		owner = "cdn_waf"
	case containsAnyStr(srv, "kong", "apisix", "tyk", "envoy", "traefik", "haproxy") ||
		containsAnyStr(text, "kong gateway", "apisix", "tyk gateway"):
		owner = "gateway"
	case containsAnyStr(srv, "tomcat", "jetty", "undertow", "uvicorn", "gunicorn", "werkzeug", "kestrel", "hypercorn", "waitress") ||
		containsAnyStr(text, "whitelabel error page", "django", "__next_data__", "cannot get ", "laravel", "thinkphp", "系统发生错误"):
		owner = "app_framework"
	case containsAnyStr(srv, "nginx", "apache", "microsoft-iis", "iis", "lighttpd", "tengine", "openresty", "caddy", "litespeed", "gws", "cloudfront"):
		owner = "web_server"
	default:
		owner = "unknown"
	}

	layer = "none"
	switch class {
	case ClassSoft200:
		layer = "soft_404"
	case ClassSoftRedirect:
		layer = "soft_redirect"
	case ClassNative404:
		layer = "app_404"
	case ClassUniform403:
		switch owner {
		case "cdn_waf":
			layer = "waf"
		case "gateway":
			layer = "reverse_proxy"
		default:
			layer = "access_control"
		}
	case ClassUniformAuth:
		layer = "app_auth"
	case ClassUniformError:
		if sig.status >= 500 && sig.status <= 504 {
			layer = "gateway_error"
		} else {
			layer = "uniform_error"
		}
	case ClassNormal, ClassUnknown:
		layer = "none"
	}
	return owner, layer, server
}

func containsAnyStr(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
