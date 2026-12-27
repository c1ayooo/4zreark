package infrafp

import "testing"

// TestIsInfra 词表判定的正反例：infra 名（含中文厂商复合词、黏着复合词）
// 与业务名（CMS/框架/应用）的方向都要对。
func TestIsInfra(t *testing.T) {
	infra := []string{
		"nginx", "Nginx", "Apache", "Tomcat", "HAProxy", "Traefik",
		"CloudFlareWAF", "AWS-WAF", "F5WAF", "ImpervaWAF",
		"aliyuncdn", "阿里云cdn", "腾讯云CDN", "百度cdn", "网宿", "七牛cdn",
		"天翼云cdn", "加速乐CDN", "cdn-cache-server", "fastly cdn", "maxcdn",
		"Barracuda WAF", "Fortinet-WAF", "NSFOCUS SG-Security-Gateway",
		"H3C-下一代防火墙", "ADTsec 安达通 IAM网关", "McAfee Web Gateway",
		"Web Server", "Kubernetes", "k8s_ingress", "default-backend",
		"CCProxy", "Mikrotik HttpProxy", "Firewall", "Kong", "APISIX",
	}
	for _, n := range infra {
		if !IsInfra(n) {
			t.Errorf("IsInfra(%q) = false, 应为 true", n)
		}
	}
	business := []string{
		"WordPress", "Joomla", "Drupal", "ThinkPHP", "Spring Boot",
		"Apache JMeter", "Apache Solr", "GitLab", "Jenkins", "Kubeflow",
		"Harbor", "Nacos", "MinIO", "用友NC", "泛微OA", "通达OA",
		"Nacos-Console", "Shiro", "Struts2", "vmware Horizon", "LBCMS",
	}
	for _, n := range business {
		if IsInfra(n) {
			t.Errorf("IsInfra(%q) = true, 应为 false", n)
		}
	}
	if IsInfra("") || IsInfra("   ") {
		t.Error("空名不是 infra")
	}
}

// TestHasBusinessFingerprint 特赦判定：任一业务指纹即特赦；全 infra 无特赦。
func TestHasBusinessFingerprint(t *testing.T) {
	if !HasBusinessFingerprint([]string{"Nginx", "WordPress"}) {
		t.Error("混有业务指纹应特赦")
	}
	if HasBusinessFingerprint([]string{"Nginx", "阿里云cdn"}) {
		t.Error("全 infra 不应特赦")
	}
	if HasBusinessFingerprint(nil) || HasBusinessFingerprint([]string{}) {
		t.Error("无指纹谈不上业务指纹")
	}
}

// TestOnlyInfra infra_only 标的口径：命中 ≥1 条且全为 infra；空列表为 false。
func TestOnlyInfra(t *testing.T) {
	if !OnlyInfra([]string{"Nginx", "CloudFlareWAF"}) {
		t.Error("全 infra 应为 true")
	}
	if OnlyInfra([]string{"Nginx", "WordPress"}) {
		t.Error("混入业务指纹应为 false")
	}
	if OnlyInfra(nil) || OnlyInfra([]string{"", " "}) {
		t.Error("空指纹不应为 true")
	}
}
