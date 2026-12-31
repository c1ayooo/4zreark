package exposure

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func managementTarget(t *testing.T, srv *httptest.Server, service string) Target {
	t.Helper()
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("解析测试服务地址失败: %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	return Target{Host: host, Port: port, Service: service}
}

func TestProbeManagementPositive(t *testing.T) {
	cases := []struct {
		service string
		path    string
		body    string
	}{
		{"prometheus", "/api/v1/targets", `{"status":"success","data":{"activeTargets":[]}}`},
		{"kong-admin", "/status", `{"database":{"reachable":true},"server":{"connections_accepted":1}}`},
		{"apisix-admin", "/apisix/admin/routes", `{"total":0,"list":[]}`},
		{"grafana", "/api/health", `{"database":"ok","version":"10.4.0"}`},
		{"pprof", "/debug/pprof/", `<html><title>/debug/pprof/</title>Types of profiles available:</html>`},
		{"druid", "/druid/index.html", `<html><title>Druid Stat Index</title></html>`},
		{"spring-boot-admin", "/instances", `[{"registration":{},"statusInfo":{}}]`},
		{"spring-actuator", "/actuator/env", `{"activeProfiles":[],"propertySources":[]}`},
	}
	for _, c := range cases {
		c := c
		t.Run(c.service, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			got := probeManagement(context.Background(), managementTarget(t, srv, c.service), 2*time.Second)
			if got == nil {
				t.Fatalf("服务 %s 应命中所测管理面端点 %s", c.service, c.path)
			}
			if got.Service != c.service || got.Port == 0 {
				t.Fatalf("结论字段不符: %+v", got)
			}
		})
	}
}

func TestProbeManagementNegative(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 登录页/401 不算未授权：特征不匹配或非 200。
		if r.URL.Path == "/api/v1/targets" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`<html>login page</html>`))
	}))
	defer srv.Close()
	target := managementTarget(t, srv, "prometheus")
	if got := probeManagement(context.Background(), target, 2*time.Second); got != nil {
		t.Fatalf("登录页/401 不应判为未授权访问: %+v", got)
	}
}

func TestManagementServicesSupported(t *testing.T) {
	for _, svc := range []string{"kong-admin", "apisix-admin", "spring-boot-admin", "druid", "prometheus", "grafana", "pprof", "spring-actuator",
		"gitlab", "jenkins", "yapi", "eureka", "nacos-service", "yarn-rest", "xxl-job"} {
		if !Supported(svc) {
			t.Errorf("服务 %s 应被 Supported 接受", svc)
		}
	}
}

func TestProbeManagementConsoles(t *testing.T) {
	cases := []struct {
		service string
		path    string
		body    string
	}{
		{"gitlab", "/api/v4/projects", `[{"path_with_namespace":"team/app","web_url":"https://gitlab.example/team/app"}]`},
		{"jenkins", "/api/json", `{"_class":"hudson.model.Hudson","jobs":[{"name":"build"}]}`},
		{"yapi", "/api/project/list", `{"errcode":0,"data":{"list":[{"basepath":"/api"}]}}`},
		{"eureka", "/eureka/apps", `<applications><application><name>ORDER</name><instance><status>UP</status></instance></application></applications>`},
		{"nacos-service", "/nacos/v1/ns/service/list", `{"count":2,"doms":["a","b"]}`},
		{"yarn-rest", "/ws/v1/cluster/info", `{"clusterInfo":{"state":"STARTED","resourceManagerVersion":"3.3.6"}}`},
		{"xxl-job", "/xxl-job-admin/toLogin", `<html><title>XXL-JOB</title><body>登录</body></html>`},
	}
	for _, c := range cases {
		t.Run(c.service, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			got := probeManagement(context.Background(), managementTarget(t, srv, c.service), 2*time.Second)
			if got == nil {
				t.Fatalf("服务 %s 应命中管理面端点 %s", c.service, c.path)
			}
			if got.Service != c.service || got.Finding == "" {
				t.Fatalf("结论字段不符: %+v", got)
			}
		})
	}
}
