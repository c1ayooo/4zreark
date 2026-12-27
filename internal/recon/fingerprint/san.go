package fingerprint

// san.go 证书 SAN 域名清洗（§3.3「证书 SAN 回灌子域」的提取侧）。
//
// TLS 证书的 DNSNames 是回灌子域解析的高价值来源——通配符/多域名证书会把
// 同一服务器上的兄弟站点列出来，其中不少是字典爆破漏掉的深层子域。清洗后
// 的候选必须再过调用方的 scope/DenyList（硬规则 1：项目种子即授权边界），
// 本函数只做与授权无关的形态清洗。

import (
	"net"
	"sort"
	"strings"
)

// MaxCertSANName 单个 SAN 主机名长度上限（DNS 域名规范上限 253，收紧一点）。
const MaxCertSANName = 253

// NormalizeCertSANs 清洗证书 DNSNames，返回可回灌的子域候选：
//   - 小写、去空白、去尾点；
//   - 通配符（*.dev.example.com）剥掉星号，回灌其父域 dev.example.com；
//   - 排除裸 IP、无点单标签、含下划线/空白等非法主机名、超长名；
//   - 排除 localhost 与 .local/.internal 等内网后缀；
//   - 去重后按字典序排序（调用方 scope 过滤后再保序使用）。
func NormalizeCertSANs(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		name = strings.TrimSuffix(name, ".")
		// 通配符 SAN：剥星号回灌父域
		if strings.HasPrefix(name, "*.") {
			name = strings.TrimPrefix(name, "*.")
		}
		if !validSANHost(name) {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// validSANHost SAN 主机名形态校验：有点、无空段、无非法字符、非 IP、
// 非 localhost/内网后缀。
func validSANHost(name string) bool {
	if name == "" || len(name) > MaxCertSANName || !strings.Contains(name, ".") {
		return false
	}
	if net.ParseIP(name) != nil {
		return false
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return false
	}
	for _, bad := range []string{".local", ".internal", ".lan", ".home", ".corp"} {
		if strings.HasSuffix(name, bad) {
			return false
		}
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
			if !ok {
				return false // 下划线、Unicode、空格等一律拒收
			}
		}
	}
	return true
}
