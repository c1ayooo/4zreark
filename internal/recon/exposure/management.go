package exposure

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// managementChecks 管理面/调试端口的无凭据只读探测集。
// 仅做 GET 页面且要求返回 200 + 强特征同时出现；不做登录、不做写操作。
// 这些是文章里反复强调的高价值「边缘资产」：管控台、监控、调试端点。
type httpProbeCheck struct {
	Path     string
	Finding  string
	Features []string
}

var managementChecks = map[string][]httpProbeCheck{
	"kong-admin": {
		{Path: "/status", Finding: "Kong Admin API 未授权访问", Features: []string{`"database"`, `"server"`}},
		{Path: "/routes", Finding: "Kong Admin API 未授权访问（可读路由表）", Features: []string{`"data"`, `"next"`}},
	},
	"apisix-admin": {
		{Path: "/apisix/admin/routes", Finding: "APISIX Admin API 未授权访问", Features: []string{`"list"`, `"total"`}},
	},
	"spring-boot-admin": {
		{Path: "/instances", Finding: "Spring Boot Admin 未授权访问", Features: []string{`"registration"`}},
		{Path: "/applications", Finding: "Spring Boot Admin 未授权访问", Features: []string{`"instances"`}},
	},
	"druid": {
		{Path: "/druid/index.html", Finding: "Druid 监控台未授权访问", Features: []string{"Druid Stat"}},
	},
	"prometheus": {
		{Path: "/api/v1/targets", Finding: "Prometheus 未授权访问（监控目标列表）", Features: []string{`"activeTargets"`, `"status"`}},
		{Path: "/api/v1/status/config", Finding: "Prometheus 未授权访问（配置泄露）", Features: []string{`"yaml"`, `"status"`}},
	},
	"grafana": {
		{Path: "/api/health", Finding: "Grafana 未授权访问（版本/健康信息泄露）", Features: []string{`"database"`, `"version"`}},
	},
	"pprof": {
		{Path: "/debug/pprof/", Finding: "Go pprof 调试端点未授权访问", Features: []string{"Types of profiles available"}},
	},
	"spring-actuator": {
		{Path: "/actuator/env", Finding: "Spring Actuator env 端点未授权访问", Features: []string{`"propertySources"`}},
		{Path: "/actuator/configprops", Finding: "Spring Actuator configprops 端点未授权访问", Features: []string{`"beans"`}},
		{Path: "/actuator/mappings", Finding: "Spring Actuator mappings 端点未授权访问", Features: []string{`"mappings"`}},
	},
	// 开发协作 / CI-CD / 注册中心（文章「用开发运维的视角看资产」）：
	// 仅只读 GET，要求 200 + 强特征；返回登录页或 401/403 不算未授权。
	"gitlab": {
		{Path: "/api/v4/projects?per_page=1&simple=true", Finding: "GitLab 未授权访问（可读公开项目列表）", Features: []string{`"path_with_namespace"`, `"web_url"`}},
	},
	"jenkins": {
		{Path: "/api/json?tree=jobs[name]", Finding: "Jenkins 未授权访问（可读任务列表）", Features: []string{"hudson.model.Hudson", `"jobs"`}},
	},
	"yapi": {
		{Path: "/api/project/list?page=1&limit=10", Finding: "YApi 未授权访问（可读项目列表）", Features: []string{`"errcode"`, `"basepath"`}},
	},
	"eureka": {
		{Path: "/eureka/apps", Finding: "Eureka 未授权访问（可读服务注册表）", Features: []string{"<applications", "<instance"}},
	},
	"nacos-service": {
		{Path: "/nacos/v1/ns/service/list?pageNo=1&pageSize=10", Finding: "Nacos 未授权访问（可读服务列表）", Features: []string{`"doms"`, `"count"`}},
	},
	"yarn-rest": {
		{Path: "/ws/v1/cluster/info", Finding: "Hadoop YARN REST 未授权访问", Features: []string{`"clusterInfo"`, `"resourceManagerVersion"`}},
	},
	"xxl-job": {
		{Path: "/xxl-job-admin/toLogin", Finding: "XXL-Job 管控台页面暴露（默认口令需人工核查）", Features: []string{"XXL-JOB"}},
	},
}

// probeManagement 依次按管理面路径探测 HTTP/HTTPS。
// 超时/连接失败/非 200 均视为不命中；只有 200 且全部特征串命中才出结论。
func probeManagement(ctx context.Context, t Target, timeout time.Duration) *Result {
	service := strings.ToLower(strings.TrimSpace(t.Service))
	checks := managementChecks[service]
	if len(checks) == 0 {
		return nil
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// 重定向到登录页/统一认证说明不是未授权访问。
			return http.ErrUseLastResponse
		},
	}
	for _, scheme := range []string{"http", "https"} {
		for _, c := range checks {
			if r := probeManagementCheck(ctx, client, t, scheme, service, c); r != nil {
				return r
			}
		}
	}
	return nil
}

func probeManagementCheck(ctx context.Context, client *http.Client, t Target, scheme, service string, c httpProbeCheck) *Result {
	url := fmt.Sprintf("%s://%s:%d%s", scheme, t.Host, t.Port, c.Path)
	req, err := httpNewRequestWithContext(ctx, "GET", url)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	text := string(body)
	for _, f := range c.Features {
		if !strings.Contains(text, f) {
			return nil
		}
	}
	return &Result{
		Host: t.Host, Port: t.Port, Service: service,
		Finding: c.Finding,
		Detail:  fmt.Sprintf("HTTP 200 %s://%s:%d%s", scheme, t.Host, t.Port, c.Path),
	}
}
