package service

// nuclei_workbench_test.go：受限协议守卫与调试目标校验的单元测试。
// 不依赖数据库：守卫、目标校验都在入库/执行之前执行，测试直接走这些纯函数。

import (
	"fmt"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/models"
)

const goodHTTPTemplate = `id: probe-demo
info:
  name: Demo Probe
  author: zre
  severity: low
http:
  - method: GET
    path: "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "demo-marker"
        part: body
`

func blockTemplate(block string) string {
	return `id: probe-` + block + `
info:
  name: Probe ` + block + `
  author: zre
  severity: high
` + block + `:
  - dummy: true
`
}

// 干净的 http 模板：守卫放行，parseTemplate 正常出 POC。
func TestGuardAllowsPlainHTTPTemplate(t *testing.T) {
	if err := ValidateNucleiTemplateSafety([]byte(goodHTTPTemplate)); err != nil {
		t.Fatalf("干净 http 模板不应被拒绝: %v", err)
	}
	parsed, err := parseTemplate([]byte(goodHTTPTemplate), "template")
	if err != nil {
		t.Fatalf("parseTemplate 失败: %v", err)
	}
	if parsed.templateID != "probe-demo" || parsed.poc.Type != "nuclei" {
		t.Fatalf("解析结果不符: id=%s type=%s", parsed.templateID, parsed.poc.Type)
	}
}

// 四类受限协议块（code/headless/file/workflows）全部拒绝，错误信息含块名。
func TestGuardRejectsRestrictedBlocks(t *testing.T) {
	for _, block := range []string{"code", "headless", "file", "workflows"} {
		err := ValidateNucleiTemplateSafety([]byte(blockTemplate(block)))
		var safety *TemplateSafetyError
		if err == nil {
			t.Fatalf("受限协议块 %s 应被拒绝", block)
		}
		if !asSafety(err, &safety) {
			t.Fatalf("%s: 应返回 TemplateSafetyError，得到 %T", block, err)
		}
		if !strings.Contains(err.Error(), block) {
			t.Fatalf("拒绝信息应列出命中块 %s: %v", block, err)
		}
		if !strings.Contains(err.Error(), "不支持") {
			t.Fatalf("拒绝信息应说明原因（本平台不支持）: %v", err)
		}
		// 协议块单独校验（Update 旁路）同样拒绝
		if err := ValidateNucleiProtocolBlocks([]byte(blockTemplate(block))); err == nil {
			t.Fatalf("受限协议块 %s 在协议块校验下也应被拒绝", block)
		}
	}
}

// 嵌套在 http 块里的受限键也要抓到（遍历全部协议块）。
func TestGuardRejectsNestedRestrictedBlock(t *testing.T) {
	doc := `id: probe-nested
info:
  name: Nested
  severity: info
http:
  - method: GET
    path: "{{BaseURL}}/"
    code:
      - engine: python
    matchers:
      - type: status
        status:
          - 200
`
	err := ValidateNucleiTemplateSafety([]byte(doc))
	if err == nil {
		t.Fatal("嵌套 code 块应被拒绝")
	}
	if !strings.Contains(err.Error(), "http[0].code") {
		t.Fatalf("拒绝信息应给出嵌套路径 http[0].code: %v", err)
	}
}

// severity 白名单：白名单外与缺失拒绝，大小写不敏感。
func TestGuardSeverityWhitelist(t *testing.T) {
	withSev := func(sev string) string {
		return strings.Replace(goodHTTPTemplate, "severity: low", "severity: "+sev, 1)
	}
	for _, bad := range []string{"unknown", "critical,high", "123"} {
		if err := ValidateNucleiTemplateSafety([]byte(withSev(bad))); err == nil {
			t.Fatalf("severity %q 应被拒绝", bad)
		} else if !strings.Contains(err.Error(), "白名单") {
			t.Fatalf("severity 拒绝信息应说明白名单: %v", err)
		}
	}
	// 缺失 severity 拒绝
	noSev := strings.Replace(goodHTTPTemplate, "  severity: low\n", "", 1)
	if err := ValidateNucleiTemplateSafety([]byte(noSev)); err == nil {
		t.Fatal("缺失 severity 应被拒绝")
	}
	// 大小写不敏感放行
	if err := ValidateNucleiTemplateSafety([]byte(withSev("INFO"))); err != nil {
		t.Fatalf("severity INFO（大小写不敏感）应放行: %v", err)
	}
}

// 多文档 YAML：藏在第二个文档里的受限块同样拒绝。
func TestGuardChecksAllYAMLDocuments(t *testing.T) {
	doc := goodHTTPTemplate + "\n---\n" + blockTemplate("code")
	if err := ValidateNucleiTemplateSafety([]byte(doc)); err == nil {
		t.Fatal("第二文档中的 code 块应被拒绝")
	}
}

// 拒绝信息包含 YAML 路径与行号（工作台定位用）。
func TestGuardErrorListsPathAndLine(t *testing.T) {
	err := ValidateNucleiTemplateSafety([]byte(blockTemplate("workflows")))
	var safety *TemplateSafetyError
	if !asSafety(err, &safety) {
		t.Fatalf("应返回 TemplateSafetyError: %v", err)
	}
	if len(safety.Violations) == 0 {
		t.Fatal("应至少一条命中记录")
	}
	if !strings.Contains(safety.Violations[0], "第") || !strings.Contains(safety.Violations[0], "行") {
		t.Fatalf("命中记录应带行号: %s", safety.Violations[0])
	}
}

// parseTemplate 漏斗带出守卫（保存/校验/导入的公共路径）。
func TestParseTemplateFunnelsGuard(t *testing.T) {
	_, err := parseTemplate([]byte(blockTemplate("headless")), "evil.yaml")
	if err == nil {
		t.Fatal("parseTemplate 应拒绝含 headless 块的模板")
	}
	if !strings.Contains(err.Error(), "evil.yaml") {
		t.Fatalf("错误应带来源标签: %v", err)
	}
}

// Create / Update 旁路封堵：nuclei 内容直写也被拦。
func TestPOCServiceCreateUpdateGuardBypass(t *testing.T) {
	s := NewPOCService()
	err := s.Create(newGuardProbePOC(blockTemplate("file")))
	var safety *TemplateSafetyError
	if !asSafety(err, &safety) {
		t.Fatalf("Create 的 nuclei 内容应被守卫拦截（先于数据库访问），得到: %v", err)
	}
	err = s.Update("1234567890abcdef12345678", map[string]interface{}{"content": blockTemplate("code")})
	if !asSafety(err, &safety) {
		t.Fatalf("Update 的 content 应被协议块检查拦截（先于数据库访问），得到: %v", err)
	}
	// 非 nuclei 类型的 Create 内容不拦（xray/custom 不适用 nuclei 守卫）
	poc := newGuardProbePOC("request: |\n  GET / HTTP/1.1\n")
	poc.Type = "xray"
	if err := s.Create(poc); err != nil && asSafety(err, &safety) {
		t.Fatalf("xray 类型不应触发 nuclei 守卫: %v", err)
	}
}

// 调试目标校验：元数据字面量/格式类拒绝不依赖 safehttp，直接测；
// 回环/链路本地/DNS 复检依赖 safehttp.Forbidden 的真实判定——service 包
// 测试二进制被 probe_test.go 的 init() 全局设了 ZRE_SAFEHTTP_ALLOW_PRIVATE=1
// （safehttp 恒放行），所以 safehttp 依赖的部分用注入接缝 stub 验证接线，
// 真实判定行为在 internal/safehttp 包内的 TestCheckHost 覆盖。
func TestValidateDebugTarget(t *testing.T) {
	if config.Loaded() == nil {
		config.LoadConfig("../config/config.yaml")
	}
	reject := []string{
		"", // 空
		"http://169.254.169.254/latest/meta-data/", // 云元数据字面量（MetadataTargetGuard 同款正则）
		"http://100.100.100.200/latest",            // 阿里云元数据（字面量正则）
		"target\r\nwith\r\ncrlf",                   // 控制字符
		strings.Repeat("http://x/", 600),           // 超长
	}
	for _, tgt := range reject {
		if _, err := validateDebugTarget(tgt); err == nil {
			t.Fatalf("目标 %q 应被拒绝", tgt)
		}
	}
	// 公网 IP 字面量：不依赖 DNS，safehttp（测试二进制内恒放行）与禁扫名单
	// （config 默认不 deny 公网）都不拦 → 放行。
	if _, err := validateDebugTarget("http://8.8.8.8:8080/x"); err != nil {
		t.Fatalf("公网 IP 字面量应放行: %v", err)
	}
}

// SSRF 接缝接线：debugTargetSSRFCheck 收到的是提取后的主机名，其错误原样
// 透传为拒绝。回环/解析受限的真实判定行为见 internal/safehttp 的 TestCheckHost。
func TestValidateDebugTargetCallsSSRFCheckWithHost(t *testing.T) {
	if config.Loaded() == nil {
		config.LoadConfig("../config/config.yaml")
	}
	orig := debugTargetSSRFCheck
	defer func() { debugTargetSSRFCheck = orig }()
	var gotHost string
	debugTargetSSRFCheck = func(mode safehttp.Mode, host string) error {
		gotHost = host
		return fmt.Errorf("目标地址 %s 被安全策略拒绝（stub）", host)
	}
	if _, err := validateDebugTarget("http://example.com:8080/path"); err == nil || !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("safehttp 接缝的错误应透传且主机名正确，得到: %v (host=%q)", err, gotHost)
	}
	if gotHost != "example.com" {
		t.Fatalf("接缝应收到解析后的主机名 example.com，得到 %q", gotHost)
	}
}

// 主机名提取：URL / host:port / IPv6 / 带 userinfo 等形态。
func TestDebugTargetHostExtraction(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://example.com/path?q=1", "example.com"},
		{"example.com:8443", "example.com"},
		{"http://user:pass@example.com:8080/x", "example.com"},
		{"[::1]:9000", "::1"},
		{"http://[2001:db8::1]/", "2001:db8::1"},
		{"10.1.2.3", "10.1.2.3"},
	}
	for _, c := range cases {
		if got := debugTargetHost(c.in); got != c.want {
			t.Fatalf("debugTargetHost(%q) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}

// 错误摘要截断：单行化 + 长度上限。
func TestTruncateErrText(t *testing.T) {
	long := strings.Repeat("a", 500)
	out := truncateErrText(long)
	if len(out) > 320 {
		t.Fatalf("截断后应不超过 ~300 字符: %d", len(out))
	}
	if !strings.HasSuffix(out, "…(截断)") {
		t.Fatalf("截断应有标记: %q", out)
	}
	multi := "line1\nline2\nline3"
	if got := truncateErrText(multi); strings.Contains(got, "\n") {
		t.Fatalf("错误摘要应单行化: %q", got)
	}
}

func newGuardProbePOC(content string) *models.POC {
	return &models.POC{
		TemplateID: "guard-probe",
		Name:       "guard-probe",
		Type:       "nuclei",
		Severity:   models.VulnSeverityHigh,
		Content:    content,
		Enabled:    true,
	}
}

func asSafety(err error, target **TemplateSafetyError) bool {
	if err == nil {
		return false
	}
	s, ok := err.(*TemplateSafetyError)
	if !ok {
		return false
	}
	*target = s
	return true
}
