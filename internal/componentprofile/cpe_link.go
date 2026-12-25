package componentprofile

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 站点指纹产品名 ↔ CPE product 的键归一（AGENTS §3.3「命中我方资产」资产级）。
//
// 来源：移植自 c1ayooo/4zrecon 的 intel/link.go（techTokens / cpeTokens /
// techAliases，AGPL-3.0）。内核版本没有导出，且读的是它自己的 assets.technologies
// 表；这里只搬纯函数。为什么不用内核现成的入口：LinkAssetsToVulns 绑定内核的
// assets / task_asset_links 表，本平台的资产在 sites × fingerprint_hits。
//
// 为什么要别名表：真实世界的资产指纹写 "Apache-Httpd" / "IIS"，CPE product 是
// "http_server" / "internet_information_services"，纯 token 交集永远空。
//
// 与内核版本的三处差别（本平台的资产级命中是「宁缺毋滥」，内核是「宁可多报」，
// 见 intel/link.go 头注与 AGENTS §2-5 指纹相似 ≠ 漏洞存在）：
//   - 只做「键相等」匹配，不做子串匹配；
//   - 站点侧丢弃通用词、厂商词、版本样 token 与 <3 字符的 token；
//   - 按驼峰切分（SpringBoot → spring boot），相邻词补下划线连写形态
//     （"Spring Boot" → spring_boot）。

var (
	// 连续大写缩写后接单词：HTTPServer → HTTP Server。必须先于 linkCamelLower 执行，
	// 且 linkCamelLower 只认「小写/数字 → 大写」——否则缩写内部的 H-T-T-P 也会被拆散。
	linkCamelAcronym = regexp.MustCompile(`([\p{Lu}])([\p{Lu}][\p{Ll}])`)
	// 小写/数字后接大写：SpringBoot → Spring Boot。
	linkCamelLower = regexp.MustCompile(`([\p{Ll}\p{N}])([\p{Lu}])`)
	// 中文与 ASCII 相邻：东软Neusoft → 东软 Neusoft（中文产品名常把厂商与英文混写）。
	linkHanLatin = regexp.MustCompile(`([\p{Han}])([a-z0-9])|([a-z0-9])([\p{Han}])`)
	// linkNonAlnum 键的规范形态：非 [a-z0-9] 一律折成下划线。
	linkNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)
	// linkDigits 用于版本样判定。
	linkDigits = regexp.MustCompile(`[0-9]`)
)

// techAliases 站点指纹的常用叫法 → CPE product 形态（小写；含下划线的整体入集）。
// 与内核 link.go 的同名表保持同一批基础项，按 Web 资产常见产品补了 struts / esx。
var techAliases = map[string][]string{
	"httpd":      {"http_server"},
	"http":       {"http_server"},
	"iis":        {"internet_information_services"},
	"exchange":   {"exchange_server"},
	"sqlserver":  {"sql_server"},
	"win":        {"windows"},
	"winserver":  {"windows"},
	"cent":       {"centos"},
	"ubuntu":     {"ubuntu_linux"},
	"debian":     {"debian_linux"},
	"vmwareesxi": {"esxi"},
	"esx":        {"esxi"},
	"tomcat":     {"apache_tomcat"},
	"struts":     {"apache_struts"},
	"struts2":    {"struts"},
	"log4j":      {"apache_log4j", "log4j2"},
	"spring":     {"spring_framework", "spring_boot", "vmware_spring", "pivotal_spring"},
}

// linkWeakTokens 站点指纹名里不足以定位产品的词（叠加 genericTokens /
// vendorTokens）：产品名后缀与设备页面的通用叫法，CPE 里也不会有同名 product。
var linkWeakTokens = map[string]bool{
	"console": true, "manager": true, "management": true, "admin": true, "administrator": true,
	"ui": true, "portal": true, "report": true, "reports": true, "reporting": true,
	"exporter": true, "proxy": true, "gateway": true, "monitor": true, "monitoring": true,
	"dashboard": true, "login": true, "enterprise": true, "community": true, "edition": true,
	"software": true, "tool": true, "tools": true, "toolkit": true, "version": true,
	"release": true, "client": true, "connector": true, "control": true, "controller": true,
	"center": true, "central": true, "suite": true, "express": true, "professional": true,
	"standard": true, "premium": true, "ultimate": true, "free": true, "team": true,
	"site": true, "sites": true, "page": true, "pages": true, "icon": true, "logo": true,
	"default": true, "example": true, "sample": true, "demo": true, "dev": true,
	"develop": true, "development": true, "production": true, "online": true, "office": true,
	"analysis": true, "analytics": true, "stats": true, "statistics": true, "status": true,
	"health": true, "info": true, "information": true, "news": true, "blog": true,
	"forum": true, "board": true, "mail": true, "webmail": true, "email": true,
	"storage": true, "file": true, "files": true, "share": true, "sharing": true,
	"transfer": true, "download": true, "downloads": true, "upload": true, "backup": true,
	"sync": true, "meeting": true, "video": true, "voice": true, "call": true, "chat": true,
	"vpn": true, "ssl": true, "tls": true, "firewall": true, "waf": true, "net": true,
	"www": true, "home": true, "main": true, "index": true, "search": true, "engine": true,
	"workflow": true, "flow": true, "process": true, "task": true, "tasks": true,
	"project": true, "projects": true, "issue": true, "issues": true, "tracker": true,
	"wiki": true, "docs": true, "document": true, "documents": true, "doc": true,
	"cms": true, "crm": true, "erp": true, "oa": true, "under": true, "construction": true,
	"port": true, "ports": true,
	"detect": true, "detected": true, "logo_small": true, "favicon": true,
}

// linkWords 把产品名切成小写词：驼峰、中英边界、常见分隔符都算边界。
func linkWords(s string) []string {
	s = strings.TrimSpace(s)
	s = linkCamelAcronym.ReplaceAllString(s, "$1 $2")
	s = linkCamelLower.ReplaceAllString(s, "$1 $2")
	s = strings.ToLower(s)
	s = linkHanLatin.ReplaceAllStringFunc(s, splitFirstRune)
	s = strings.NewReplacer("/", " ", "_", " ", "-", " ", "(", " ", ")", " ",
		".", " ", ",", " ", ":", " ", "+", " ", "#", " ", "[", " ", "]", " ").Replace(s)
	return strings.Fields(s)
}

func splitFirstRune(m string) string {
	_, size := utf8.DecodeRuneInString(m)
	return m[:size] + " " + m[size:]
}

// linkVersionish 俩数字 ＋ 有点或 v 前缀 → "1.24"、"v12"、"2.4.49"（移植）。
func linkVersionish(s string) bool {
	return len(linkDigits.FindAllStringIndex(s, -1)) >= 2 &&
		(strings.Contains(s, ".") || strings.HasPrefix(s, "v"))
}

func linkASCII(w string) bool {
	for _, r := range w {
		if r >= unicode.MaxASCII {
			return false
		}
	}
	return w != ""
}

// linkKey 把任意串折成键的规范形态（小写、非字母数字折成下划线、去首尾下划线）。
func linkKey(s string) string {
	return strings.Trim(linkNonAlnum.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_"), "_")
}

// keySet 是去重键集合，输出时字典序（结果稳定，便于测试与证据文案）。
type keySet map[string]bool

func (k keySet) add(keys ...string) {
	for _, s := range keys {
		if s = strings.TrimSpace(s); s != "" {
			k[s] = true
		}
	}
}

// addAlias 登记一个别名及其下划线 / 连写两种形态。
func (k keySet) addAlias(alias string) {
	if alias = strings.ToLower(alias); alias == "" {
		return
	}
	k.add(alias, strings.ReplaceAll(alias, "_", ""))
}

func (k keySet) list() []string {
	out := make([]string, 0, len(k))
	for s := range k {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// linkKeep 判断站点侧 / CPE 侧的一个词是否足以定位产品。
func linkKeep(w string, minLen int) bool {
	return linkASCII(w) && len(w) >= minLen && !linkVersionish(w) &&
		!IsGenericToken(w) && !IsVendorToken(w) && !linkWeakTokens[w]
}

// TechProductKeys 把站点指纹的产品名归一成「可能与 CPE product 相等」的键。
// 没有有区分度的词时返回空（宁可不匹配，也不乱匹配）。
func TechProductKeys(name string) []string {
	words := linkWords(name)
	kept := make([]string, 0, len(words))
	for _, w := range words {
		// 站点侧门槛更严：<3 字符的 token（go / nc / oa）撞 CPE product 的概率高。
		if linkKeep(w, 3) {
			kept = append(kept, w)
		}
	}
	// 光秃秃的 "Apache" 指的是 HTTP Server 本体；带其它词时厂商词已在上一步丢弃
	//（"Apache Tomcat" 不会连带命中 http_server）。
	if len(kept) == 0 && linkKey(name) == "apache" {
		kept = append(kept, "httpd")
	}
	if len(kept) == 0 {
		return nil
	}
	k := keySet{}
	for _, w := range kept {
		k.add(w)
		for _, a := range techAliases[w] {
			k.addAlias(a)
		}
	}
	// 相邻词的下划线 / 连写形态："Spring Boot" → spring_boot / springboot。
	for i := 0; i+1 < len(kept); i++ {
		k.add(kept[i]+"_"+kept[i+1], kept[i]+kept[i+1])
	}
	return k.list()
}

// CPEProductKeys 把 CPE product 段（或受影响组件对里的 product 部分）归一成键：
// 整串与连写形态必入，各段里有区分度的词也入（"spring_boot" 也认 "spring"）。
func CPEProductKeys(product string) []string {
	p := linkKey(product)
	if p == "" {
		return nil
	}
	k := keySet{}
	k.add(p, strings.ReplaceAll(p, "_", ""))
	for _, w := range strings.Fields(strings.ReplaceAll(p, "_", " ")) {
		if !linkKeep(w, 2) {
			continue
		}
		k.add(w)
		for _, a := range techAliases[w] {
			k.addAlias(a)
		}
	}
	// 反向：product 正好是某别名的目标形态时带上源词（"http_server" → httpd / http）。
	for key, vals := range techAliases {
		for _, v := range vals {
			if strings.ToLower(v) == p {
				k.add(key)
			}
		}
	}
	return k.list()
}

// KeysIntersect 返回两组键里字典序最小的公共键；没有公共键时第二个返回值为 false。
func KeysIntersect(a, b []string) (string, bool) {
	if len(a) == 0 || len(b) == 0 {
		return "", false
	}
	set := make(map[string]bool, len(a))
	for _, s := range a {
		set[s] = true
	}
	shared := keySet{}
	for _, s := range b {
		if set[s] {
			shared[s] = true
		}
	}
	if len(shared) == 0 {
		return "", false
	}
	return shared.list()[0], true
}
