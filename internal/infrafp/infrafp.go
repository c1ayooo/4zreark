// Package infrafp 基础设施指纹判定：CDN / WAF / 网关（反向代理、负载均衡、
// 通用 Web 服务器）类指纹不携带业务信号，不能作为「这是业务站点」的凭据。
//
// 用途（ARL-Next v1.5.4 autoTag 的判定思路，词表全部自建、未复制其数据）：
//   - 指纹模块据此给「只命中基础设施类指纹」的站点打 infra_only 标；
//   - 流水线 catch-all 去噪对命中业务指纹的站点特赦（不剔除不打标），
//     infra_only 站点无特赦，参与同形收敛判定。
//
// 判定口径：指纹名整体是通用服务器名，或按分隔符切词后每个词都落在
// 基础设施/厂商/噪声三类词表内，才算基础设施。单个厂商词（如「阿里云」）
// 不足以判 infra，必须配合基础设施类词（cdn/waf/网关…）或整体命中通用
// 服务器名——方向上宁可将业务指纹判为业务（保特赦）也不反向误判。
package infrafp

import "strings"

// genericServers 通用 Web 服务器 / 反向代理名（整体小写匹配）。它们只说明
// 「有个 HTTP 服务」，说明不了业务。
var genericServers = map[string]bool{
	"nginx": true, "apache": true, "httpd": true, "iis": true,
	"tomcat": true, "jetty": true, "undertow": true, "weblogic": true,
	"caddy": true, "lighttpd": true, "openresty": true, "tengine": true,
	"kestrel": true, "gunicorn": true, "uwsgi": true,
	"haproxy": true, "envoy": true, "traefik": true, "istio": true,
	"varnish": true, "squid": true, "kong": true, "apisix": true,
	"resin": true, "weblogicserver": true, "frp": true, "nps": true,
}

// infraTokens 基础设施类词：命中这些词才谈得上 infra。
var infraTokens = map[string]bool{
	"cdn": true, "waf": true, "firewall": true, "防火墙": true,
	"网关": true, "gateway": true, "proxy": true, "代理": true,
	"cache": true, "缓存": true, "lb": true, "load": true,
	"balancer": true, "balance": true, "负载": true, "均衡": true,
	"edge": true, "ddos": true, "shield": true, "盾": true,
	"防护": true, "防御": true, "security": true, "安全": true,
	"kubernetes": true, "k8s": true, "ingress": true,
	"defaultbackend": true, "default": true, "backend": true,
}

// vendorTokens 厂商词：单独出现不判 infra，与 infra 词同现时参与全词命中。
var vendorTokens = map[string]bool{
	"cloudflare": true, "akamai": true, "cloudfront": true, "fastly": true,
	"maxcdn": true, "jsdelivr": true, "cdn77": true, "bunny": true,
	"keycdn": true, "stackpath": true, "gocdn": true, "edgeone": true,
	"aliyun": true, "alibaba": true, "阿里云": true, "aliyuncs": true,
	"腾讯云": true, "tencent": true, "qcloud": true, "百度": true, "baidu": true,
	"网宿": true, "chinanetcenter": true, "wangsu": true,
	"七牛": true, "qiniu": true, "又拍": true, "upyun": true,
	"天翼云": true, "ctyun": true, "华为云": true, "huawei": true,
	"aws": true, "amazon": true, "azure": true, "google": true, "gcp": true,
	"microsoft": true, "volcengine": true, "火山": true, "京东": true, "jd": true,
	"cloud": true, "加速乐": true, "jiasule": true, "知道创宇": true, "创宇": true,
	"安全狗": true, "safedog": true, "云锁": true, "yunsuo": true,
	"长亭": true, "chaitin": true, "雷池": true, "safeline": true,
	"imperva": true, "f5": true, "fortinet": true, "fortress": true,
	"barracuda": true, "citrix": true, "juniper": true, "sophos": true,
	"nsfocus": true, "绿盟": true, "山石": true, "hillstone": true,
	"深信服": true, "sangfor": true, "paloalto": true, "checkpoint": true,
	"radware": true, "安达通": true, "adtsec": true, "h3c": true,
	"华为": true, "byzoro": true, "网御": true, "leadsec": true,
	"dptech": true, "迪普": true, "venustech": true, "启明星辰": true,
	"topsec": true, "天融信": true, "安恒": true, "dbapp": true,
	"mcafee": true, "kaspersky": true, "symantec": true, "comodo": true,
	"ibm": true, "oracle": true, "cisco": true, "dlink": true, "d-link": true,
	"tp-link": true, "mikrotik": true, "huaweicloud": true, "cdn302": true,
	"多吉云": true, "duojitiankong": true, "白鹭云": true, "upai": true,
}

// noiseTokens 噪声词：页面/服务器描述词，与 infra 词同现时参与全词命中。
var noiseTokens = map[string]bool{
	"server": true, "service": true, "web": true, "http": true, "https": true,
	"vhost": true, "page": true, "platform": true, "network": true,
	"com": true, "net": true, "org": true, "app": true, "api": true,
	"online": true, "cloud": true, "public": true, "private": true,
	// sg：安全网关产品型号里的惯用段（SecGateway/ISG/SG 系列），单独成词
	// 时几乎不出现在业务指纹里。
	"sg": true,
}

// tokenInfra 判单个词是否落在三类词表内。允许前缀/后缀命中：指纹名常把
// 基础设施词黏进产品名（CloudFlareWAF、aliyuncdn、IAM网关），按分隔符切
// 不开，靠首尾黏着判定。
func tokenInfra(t string) bool {
	if infraTokens[t] || vendorTokens[t] || noiseTokens[t] {
		return true
	}
	for kw := range infraTokens {
		// 前后缀黏着：关键词至少 3 字节才参与，防止 lb 这类短词误伤
		// LBCMS 之类的业务名（lb 单独成词仍是全词命中）。中文关键词
		// 宽度按字节比较同样成立。
		if len(kw) >= 3 && len(t) > len(kw) &&
			(strings.HasPrefix(t, kw) || strings.HasSuffix(t, kw)) {
			return true
		}
	}
	return false
}

// tokenize 按常见分隔符切词。中文指纹名内部的分隔多为空格/横线/斜杠，
// 全角符号一并处理。
func tokenize(name string) []string {
	splitFn := func(r rune) bool {
		switch r {
		case ' ', '\t', '-', '_', '/', '\\', '(', ')', '+', '.', ',', ':',
			'：', '、', '·', '（', '）', '－':
			return true
		}
		return false
	}
	parts := strings.FieldsFunc(name, splitFn)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// IsInfra 判定指纹名是否属于基础设施（CDN/WAF/网关/负载均衡/通用 Web 服务器）。
// 空名不是 infra：空指纹列表连「有指纹」都谈不上。
func IsInfra(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if genericServers[lower] {
		return true
	}
	tokens := tokenize(lower)
	if len(tokens) == 0 {
		return false
	}
	for _, t := range tokens {
		if !tokenInfra(t) {
			return false
		}
	}
	return true
}

// HasBusinessFingerprint 判断指纹列表里是否至少有一个业务（CMS/框架/应用）
// 指纹。有业务指纹的站点在 catch-all 去噪里获得特赦。
func HasBusinessFingerprint(names []string) bool {
	for _, n := range names {
		if strings.TrimSpace(n) != "" && !IsInfra(n) {
			return true
		}
	}
	return false
}

// OnlyInfra 判定「命中了指纹、且全部是基础设施类」：infra_only 标的判定口径。
// 一个指纹都没有时返回 false——那说明什么都没识别出来，不能下结论。
func OnlyInfra(names []string) bool {
	has := false
	for _, n := range names {
		if strings.TrimSpace(n) == "" {
			continue
		}
		has = true
		if !IsInfra(n) {
			return false
		}
	}
	return has
}
