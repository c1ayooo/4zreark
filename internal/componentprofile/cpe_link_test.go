package componentprofile

import (
	"reflect"
	"slices"
	"testing"
)

// 站点指纹产品名归一：常见写法都要落到 CPE product 的键上，且不夹带厂商词。
func TestTechProductKeys(t *testing.T) {
	cases := []struct {
		name string
		want []string // 必须包含
		bad  []string // 必须不包含
	}{
		{name: "Apache-Httpd", want: []string{"httpd", "http_server", "httpserver"}, bad: []string{"apache"}},
		{name: "Apache Tomcat", want: []string{"tomcat", "apache_tomcat"}, bad: []string{"apache", "http_server"}},
		{name: "Apache", want: []string{"http_server", "httpd"}},
		{name: "microsoft iis", want: []string{"iis", "internet_information_services"}, bad: []string{"microsoft"}},
		{name: "SpringBoot", want: []string{"spring", "boot", "spring_boot", "springboot", "spring_framework"}},
		{name: "spring security", want: []string{"spring"}, bad: []string{"security"}},
		{name: "struts2", want: []string{"struts", "struts2"}},
		{name: "Log4j", want: []string{"log4j", "log4j2", "apache_log4j"}},
		{name: "weblogic-console", want: []string{"weblogic"}, bad: []string{"console"}},
		{name: "activemq-manager", want: []string{"activemq"}, bad: []string{"manager"}},
		{name: "nginx/1.24.0", want: []string{"nginx"}},
		{name: "vmware esxi", want: []string{"esxi"}, bad: []string{"vmware"}},
		{name: "exchange", want: []string{"exchange", "exchange_server"}},
		{name: "sqlserver", want: []string{"sqlserver", "sql_server"}},
		{name: "DockerUI", want: []string{"docker"}, bad: []string{"ui"}},
		{name: "HTTPServer", want: []string{"http", "http_server", "httpserver"}, bad: []string{"server"}},
		{name: "jboss application server 7", want: []string{"jboss"}, bad: []string{"application", "server", "7"}},
		{name: "wordpress under construction icon", want: []string{"wordpress"}, bad: []string{"under", "construction", "icon"}},
		{name: "东软Neusoft SEnginx", want: []string{"neusoft"}, bad: []string{"nginx", "senginx"}},
	}
	for _, c := range cases {
		got := TechProductKeys(c.name)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("TechProductKeys(%q) = %v，缺少键 %q", c.name, got, w)
			}
		}
		for _, b := range c.bad {
			if slices.Contains(got, b) {
				t.Errorf("TechProductKeys(%q) = %v，不应包含键 %q", c.name, got, b)
			}
		}
	}
}

// 没有区分度的名字不产出键（宁可不匹配）。
func TestTechProductKeysNoDistinctiveToken(t *testing.T) {
	for _, name := range []string{"", "   ", "Go-Proxy", "v2.1", "统一身份认证管理平台", "NPort web console"} {
		if got := TechProductKeys(name); len(got) != 0 {
			t.Errorf("TechProductKeys(%q) = %v，应为空", name, got)
		}
	}
}

// CPE product 段归一：整串、连写、有区分度的段、反向别名都入键。
func TestCPEProductKeys(t *testing.T) {
	cases := []struct {
		product string
		want    []string
		bad     []string
	}{
		{product: "spring_boot", want: []string{"spring_boot", "springboot", "spring", "boot"}},
		{product: "http_server", want: []string{"http_server", "httpserver", "httpd", "http"}, bad: []string{"server"}},
		{product: "apache_tomcat", want: []string{"apache_tomcat", "apachetomcat", "tomcat"}, bad: []string{"apache"}},
		{product: "internet_information_services", want: []string{"internet_information_services", "iis"}, bad: []string{"information", "services"}},
		{product: "log4j2", want: []string{"log4j2", "log4j"}},
		{product: "sql_server", want: []string{"sql_server", "sqlserver"}, bad: []string{"sql"}},
		{product: "gitlab_ce", want: []string{"gitlab_ce", "gitlabce", "gitlab"}},
		{product: "go", want: []string{"go"}},
		{product: "", want: nil},
	}
	for _, c := range cases {
		got := CPEProductKeys(c.product)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("CPEProductKeys(%q) = %v，缺少键 %q", c.product, got, w)
			}
		}
		for _, b := range c.bad {
			if slices.Contains(got, b) {
				t.Errorf("CPEProductKeys(%q) = %v，不应包含键 %q", c.product, got, b)
			}
		}
	}
}

// 站点产品 × CPE product 的配对判定：该对的要对，不该对的不能对。
func TestKeysIntersect(t *testing.T) {
	type pair struct {
		tech    string
		product string
	}
	shouldMatch := []pair{
		{"Apache-Httpd", "http_server"},
		{"Apache HTTP Server", "http_server"},
		{"Microsoft iis", "internet_information_services"},
		{"tomcat", "tomcat"},
		{"tomcat", "apache_tomcat"},
		{"struts2", "struts"},
		{"Log4j", "log4j"},
		{"Log4j", "log4j2"},
		{"spring", "spring_framework"},
		{"springboot", "spring_boot"},
		{"Spring Security", "spring_framework"},
		{"activemq-manager", "activemq"},
		{"DockerUI", "docker"},
		{"GitLab", "gitlab_ce"},
		{"sonatype nexus repository manager", "nexus"},
		{"exchange", "exchange_server"},
		{"sqlserver", "sql_server"},
		{"redis", "redis"},
		{"websphere", "websphere_application_server"},
	}
	for _, p := range shouldMatch {
		if key, ok := KeysIntersect(TechProductKeys(p.tech), CPEProductKeys(p.product)); !ok {
			t.Errorf("站点产品 %q 应与 CPE product %q 相交", p.tech, p.product)
		} else if key == "" {
			t.Errorf("相交键为空：%q × %q", p.tech, p.product)
		}
	}
	shouldNotMatch := []pair{
		{"Apache Tomcat", "http_server"},   // 厂商词不能把 Tomcat 站点连到 httpd
		{"nginx", "apache_tomcat"},         // 不同产品
		{"Redis", "redislabs"},             // 前缀相同不算（只做键相等）
		{"东软Neusoft SEnginx", "nginx"},     // 混写名里没有独立的 nginx
		{"Go-Proxy", "go"},                 // 短词不参与
		{"统一身份认证管理平台", "active_directory"}, // 中文设备页没有可用的 CPE 键
		{"wordpress under construction icon", "drupal"},
	}
	for _, p := range shouldNotMatch {
		if _, ok := KeysIntersect(TechProductKeys(p.tech), CPEProductKeys(p.product)); ok {
			t.Errorf("站点产品 %q 不应与 CPE product %q 相交", p.tech, p.product)
		}
	}
	if _, ok := KeysIntersect(nil, []string{"x"}); ok {
		t.Error("空键集合不应相交")
	}
}

// 键集合输出稳定（字典序、去重），证据文案与测试都依赖这一点。
func TestProductKeysAreSortedUnique(t *testing.T) {
	got := TechProductKeys("Spring Boot spring boot")
	want := dedupSorted(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("键集合应有序去重：got=%v want=%v", got, want)
	}
}

func dedupSorted(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return slices.Compact(out)
}
