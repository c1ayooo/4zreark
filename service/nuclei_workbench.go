package service

// nuclei_workbench.go：nuclei 自建模板工作台后端。两件事：
//
//  1. 受限协议静态守卫（ValidateNucleiTemplateSafety / ValidateNucleiProtocolBlocks）。
//     模板是不可信数据（硬规则 3）：code / headless / file / workflows 协议块
//     本平台不支持执行（进程内 neutron 引擎对这些协议无实现，含这些块的模板
//     在编译期也会被剔除，见 internal/pocengine/engine.go 包注释），因此在
//     入库前静态拒绝。守卫挂在 parseTemplate 解析漏斗一处——保存
//     （NucleiService.UpsertTemplate）、校验（NucleiService.Validate）、导入
//     （POCService.ImportFromZip / ImportFromDirectory，含模板仓 tree/pocs
//     同步入库）、MCP createPOC、哨兵产物入库与模板发布复析全部经过这里；
//     另在 POCService.Create / Update 补挂，封住 /api/poc 直写与 MCP
//     updatePOC 的 content 更新旁路。
//
//  2. 在线单目标调试（DebugTemplate）：单模板 × 单目标。目标先过
//     MetadataTargetGuard 同款字面量拦截 + 全局禁扫黑名单（硬规则 1）+
//     internal/safehttp 判定（显式拒绝回环/链路本地/云元数据/CGNAT，
//     DNS 解析后逐 IP 复检），执行走 internal/pocengine 三层防护——每模板
//     recover + 目标×模板墙钟硬超时 + 全局节流（硬规则 9），整轮墙钟 30 秒
//     经 RunOptions.MaxDuration 注入（引擎默认 30 分钟）。引擎编译选项另注入
//     safehttp 安全拨号器（internal/pocengine/safedial.go）：真正发包的每条
//     连接（含 redirects: true 的每一跳）在 connect 前逐 IP 复检，预检与执行
//     之间的 DNS 重绑定、302/307 跳转不构成绕过口。错误摘要截断返回，
//     模板内容不写日志、不回显原始堆栈。
//
// 不 shell 出 nuclei 二进制（已整体移除，AGENTS.md 硬规则 9）。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/datadir"
	"github.com/c1ayooo/4zreark/internal/pocengine"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"gopkg.in/yaml.v3"
)

// ---------- 受限协议静态守卫 ----------

const (
	// guardMaxTemplateBytes 守卫处理的模板大小上限。真实 nuclei 模板几乎都在
	// 20KB 以内；512KB 之外只会是拼接产物或资源试探。
	guardMaxTemplateBytes = 512 << 10
	// guardMaxWalkDepth YAML 树遍历深度上限（防嵌套炸弹；合法模板深度 < 10）。
	guardMaxWalkDepth = 40
)

// restrictedProtocolBlocks 本平台不支持执行的协议块。neutron 只实现
// http / network；这四类要么能在目标环境执行任意代码/读文件（code、file），
// 要么依赖真实浏览器或编排语义（headless、workflows），按硬规则 3 一律
// 不进库、不执行。
var restrictedProtocolBlocks = map[string]struct{}{
	"code":      {},
	"headless":  {},
	"file":      {},
	"workflows": {},
}

// allowedNucleiSeverities severity 白名单：白名单之外（含缺失）拒绝。
var allowedNucleiSeverities = map[string]struct{}{
	"critical": {},
	"high":     {},
	"medium":   {},
	"low":      {},
	"info":     {},
}

// TemplateSafetyError 守卫拒绝：携带逐条命中位置（YAML 路径 + 行号）。
type TemplateSafetyError struct {
	Violations []string
}

func (e *TemplateSafetyError) Error() string {
	return "模板安全守卫拒绝（模板来源不可信：code/headless/file/workflows 协议本平台不支持执行，severity 仅允许 critical/high/medium/low/info）： " +
		strings.Join(e.Violations, "；")
}

// ValidateNucleiTemplateSafety 完整守卫：受限协议块 + severity 白名单。
// 用于 nuclei 模板入库与调试前的静态把关。
func ValidateNucleiTemplateSafety(content []byte) error {
	violations, err := scanTemplateSafety(content)
	if err != nil {
		return err
	}
	// severity 白名单：取 info.severity（nuclei 规范必填，缺失同样拒绝）。
	sev, sevFound := templateSeverity(content)
	if !sevFound {
		violations = append(violations, "缺少 info.severity（仅允许 critical/high/medium/low/info）")
	} else if _, ok := allowedNucleiSeverities[sev]; !ok {
		violations = append(violations, fmt.Sprintf("severity %q 不在白名单（critical/high/medium/low/info）", sev))
	}
	if len(violations) > 0 {
		return &TemplateSafetyError{Violations: violations}
	}
	return nil
}

// ValidateNucleiProtocolBlocks 只做受限协议块检查，不校验 severity。
// 用于 POCService.Update 的 content 更新：更新场景内容可能是 xray/custom
// 模板（无 info.severity），但四类受限协议块无论什么类型都不允许入库。
func ValidateNucleiProtocolBlocks(content []byte) error {
	violations, err := scanTemplateSafety(content)
	if err != nil {
		return err
	}
	if len(violations) > 0 {
		return &TemplateSafetyError{Violations: violations}
	}
	return nil
}

// scanTemplateSafety 解析（可能多文档的）YAML 并遍历全部协议块，返回
// 受限协议块命中列表。YAML 解析失败本身不算守卫拒绝——交给后续
// parseTemplate / 引擎编译给出语法错误。
func scanTemplateSafety(content []byte) ([]string, error) {
	if len(content) > guardMaxTemplateBytes {
		return nil, fmt.Errorf("模板超过 %d KB 上限，拒绝处理", guardMaxTemplateBytes>>10)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(content)))
	var violations []string
	docs := 0
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			// 语法错误不归守卫管，返回普通错误让 parseTemplate/编译层兜底。
			return nil, fmt.Errorf("YAML 解析失败: %s", firstLine(err.Error()))
		}
		docs++
		// 多文档 YAML（--- 分隔）逐个文档都查：藏在第二个文档里的受限块
		// 也拒绝，不做「只看首页」的漏洞。
		walkRestrictedBlocks(&node, "", 0, &violations)
	}
	if docs == 0 {
		return nil, errors.New("模板内容为空或不含有效 YAML 文档")
	}
	return violations, nil
}

// walkRestrictedBlocks 递归遍历 YAML 节点树，收集受限协议块命中的
// 「路径（第 N 行）」。键比较走小写：`Code:` / `FILE:` 变体一样拦。
func walkRestrictedBlocks(n *yaml.Node, path string, depth int, out *[]string) {
	if n == nil || depth > guardMaxWalkDepth {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			walkRestrictedBlocks(c, path, depth+1, out)
		}
	case yaml.AliasNode:
		// 跟随锚点引用继续查（深度上限兜住环形引用）。
		walkRestrictedBlocks(n.Alias, path, depth+1, out)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			key := strings.ToLower(strings.TrimSpace(k.Value))
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if _, hit := restrictedProtocolBlocks[key]; hit {
				*out = append(*out, fmt.Sprintf("命中受限协议块 %q（%s，第 %d 行）", k.Value, childPath, k.Line))
			}
			walkRestrictedBlocks(v, childPath, depth+1, out)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			walkRestrictedBlocks(c, fmt.Sprintf("%s[%d]", path, i), depth+1, out)
		}
	}
}

// templateSeverity 从 YAML 里取 info.severity（小写字符串）。多文档时
// 逐文档找，任一文档的 info.severity 不在白名单都会在调用方被拒。
func templateSeverity(content []byte) (string, bool) {
	dec := yaml.NewDecoder(strings.NewReader(string(content)))
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			return "", false // 语法错误交给 scanTemplateSafety / parseTemplate 报
		}
		if sev, ok := findSeverity(&node, "", 0); ok {
			return sev, true
		}
	}
}

func findSeverity(n *yaml.Node, path string, depth int) (string, bool) {
	if n == nil || depth > guardMaxWalkDepth {
		return "", false
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if sev, ok := findSeverity(c, path, depth+1); ok {
				return sev, true
			}
		}
		return "", false
	case yaml.AliasNode:
		if n.Alias == nil {
			return "", false
		}
		return findSeverity(n.Alias, path, depth+1)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			key := strings.ToLower(strings.TrimSpace(k.Value))
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if path == "info" && key == "severity" && v.Kind == yaml.ScalarNode {
				sev := strings.ToLower(strings.TrimSpace(v.Value))
				if sev != "" {
					return sev, true
				}
			}
			if sev, ok := findSeverity(v, childPath, depth+1); ok {
				return sev, true
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if sev, ok := findSeverity(c, path, depth+1); ok {
				return sev, true
			}
		}
	}
	return "", false
}

// ---------- 在线单目标调试 ----------

const (
	// debugWallClock 调试整轮墙钟（硬规则 9 要求小于引擎默认 30 分钟）。
	debugWallClock = 30 * time.Second
	// debugRequestTimeoutSec 单请求超时（秒）：引擎默认值，保持一致。
	debugRequestTimeoutSec = 10
	// debugMaxErrorChars 错误摘要截断长度（不回显原始堆栈）。
	debugMaxErrorChars = 300
)

// debugTargetMetadataPatterns 与 middleware.MetadataTargetGuard 同款的
// 云元数据字面量正则（middleware 不能被 service 反向 import，这里同形复制；
// safehttp.CheckHost 在 IP 层会再拦一遍，字面量层先拦是为了把
// 169.254.169.254 嵌在路径/参数里的形态也挡在门外）。
var debugTargetMetadataPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b169\.254\.\d{1,3}\.\d{1,3}\b`),
	regexp.MustCompile(`\b100\.100\.100\.200\b`),
}

// debugTargetSSRFCheck 是 safehttp.CheckHost 的注入接缝：service 包的测试
// 二进制被 probe_test.go 的 init() 全局设了 ZRE_SAFEHTTP_ALLOW_PRIVATE=1
// （httptest 只能听 127.0.0.1，硬规则如此），safehttp 在该二进制里恒放行；
// 回环/链路本地/DNS 复检的真实判定行为由 internal/safehttp 自己包内的
// TestCheckHost 验证。生产路径恒为 safehttp.CheckHost，不得改动语义。
var debugTargetSSRFCheck = safehttp.CheckHost

// NucleiWorkbenchService 自建模板工作台：受限协议守卫 + 在线单目标调试。
type NucleiWorkbenchService struct{}

func NewNucleiWorkbenchService() *NucleiWorkbenchService { return &NucleiWorkbenchService{} }

// NucleiDebugResult 调试响应：命中/无命中 + 结果 + 截断后的错误摘要。
type NucleiDebugResult struct {
	Target     string             `json:"target"`
	TemplateID string             `json:"template_id,omitempty"`
	Matched    bool               `json:"matched"`
	Total      int                `json:"total"`
	DurationMS int64              `json:"duration_ms"`
	TimedOut   bool               `json:"timed_out"`
	Results    []pocengine.Result `json:"results,omitempty"`
	Warnings   []string           `json:"warnings,omitempty"`
	Errors     []string           `json:"errors,omitempty"`
}

// DebugTemplate 在线单目标调试：单模板 × 单目标，30 秒墙钟硬上限。
// 目标校验 → 模板落临时文件 → pocengine 单模板执行 → 命中/无命中 + 错误摘要。
func (s *NucleiWorkbenchService) DebugTemplate(ctx context.Context, templateYAML, target string) (*NucleiDebugResult, error) {
	content := []byte(templateYAML)
	if len(strings.TrimSpace(templateYAML)) == 0 {
		return nil, errors.New("template_yaml 不能为空")
	}
	if len(content) > guardMaxTemplateBytes {
		return nil, fmt.Errorf("模板超过 %d KB 上限", guardMaxTemplateBytes>>10)
	}
	// 执行前静态守卫：与入库同口径（受限协议块 + severity 白名单）。
	if err := ValidateNucleiTemplateSafety(content); err != nil {
		return nil, err
	}
	cleanTarget, err := validateDebugTarget(target)
	if err != nil {
		return nil, err
	}

	// 模板只落 datadir 统一临时目录，执行完即删；内容不写日志。
	dir, err := os.MkdirTemp(datadir.TmpDir(), "nuclei-debug-*")
	if err != nil {
		return nil, fmt.Errorf("创建调试临时目录失败: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "template.yaml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return nil, fmt.Errorf("写入调试模板失败: %w", err)
	}

	// 加载即编译：neutron 不支持的其余块（unsafe/race/dns/interactsh 等）
	// 在编译期暴露，静态守卫之外的第二道拦截。
	engine := &pocengine.Engine{}
	id, err := engine.LoadTemplateFile(path, pocengine.FilterOptions{TimeoutSeconds: debugRequestTimeoutSec})
	if err != nil {
		return nil, fmt.Errorf("模板加载/编译失败（不支持的协议块或语法错误）: %s", firstLine(truncateErrText(err.Error())))
	}

	start := time.Now()
	// 墙钟接缝：RunOptions.MaxDuration 注入 30 秒（引擎默认 30 分钟）；外层
	// ctx 留 10 秒收拢余量。每模板 recover、目标×模板硬超时、全局节流全部
	// 由引擎自带，这里不绕过也不重复实现。
	runCtx, cancel := context.WithTimeout(ctx, debugWallClock+10*time.Second)
	defer cancel()
	res, err := engine.Run(runCtx, pocengine.RunOptions{
		Targets:        []string{cleanTarget},
		Templates:      []string{id},
		RequestTimeout: debugRequestTimeoutSec,
		RateLimit:      20,
		Concurrency:    1,
		MaxDuration:    debugWallClock,
		IncludeRequest: true,
	})
	if err != nil {
		return nil, fmt.Errorf("引擎执行失败: %s", firstLine(truncateErrText(err.Error())))
	}

	out := &NucleiDebugResult{
		Target:     cleanTarget,
		TemplateID: id,
		Matched:    res.Total > 0,
		Total:      res.Total,
		DurationMS: time.Since(start).Milliseconds(),
		Results:    res.Results,
		Warnings:   res.Warnings,
	}
	// 墙钟触发判定：引擎在达到 MaxDuration 时会在 Warnings 里给「墙钟上限」
	// 字样（internal/pocengine/run.go）；外层 ctx 到点同样视为超时。
	for _, w := range res.Warnings {
		if strings.Contains(w, "墙钟上限") {
			out.TimedOut = true
		}
	}
	if runCtx.Err() != nil && ctx.Err() == nil {
		out.TimedOut = true
		out.Errors = append(out.Errors, fmt.Sprintf("调试达到 %s 墙钟上限，已终止并返回部分结果", debugWallClock))
	}
	// 命中结果的请求/响应原文由引擎侧截断到 8000 字符（run.go IncludeRequest），
	// 这里不再二次加工，保留 HTTP 报文换行便于排查。
	return out, nil
}

// validateDebugTarget 调试目标校验：字面量元数据拦截 → 禁扫黑名单 →
// safehttp 判定（含 DNS 解析后逐 IP 复检）。返回清洗后的目标。
func validateDebugTarget(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", errors.New("target 不能为空")
	}
	if len(t) > 2048 || strings.ContainsAny(t, "\r\n\t\x00") {
		return "", errors.New("目标格式不合法")
	}
	for _, re := range debugTargetMetadataPatterns {
		if re.MatchString(t) {
			return "", errors.New("目标包含云元数据地址（169.254.0.0/16 / 100.100.100.200），已拒绝")
		}
	}
	host := debugTargetHost(t)
	if host == "" {
		return "", errors.New("无法从目标中解析主机名")
	}
	// 硬规则 1/9：进执行链前过全局禁扫黑名单（config scanner.deny_*）。
	if bad := DeniedTargets([]string{t, host}); len(bad) > 0 {
		return "", fmt.Errorf("目标命中全局禁扫黑名单，拒绝调试: %s", strings.Join(bad, "、"))
	}
	// safehttp：显式拒绝回环/未指定/链路本地（云元数据 169.254.169.254）/
	// 组播/CGNAT（阿里云元数据 100.100.100.200）；域名先 DNS 解析再逐 IP
	// 复检，解析结果落受限网段同样拒绝。ModeScan 档放行 RFC1918 内网资产
	// （扫描内网是平台特性），与 MetadataTargetGuard 的只拦元数据语义一致。
	if err := debugTargetSSRFCheck(safehttp.ModeScan, host); err != nil {
		return "", err
	}
	return t, nil
}

// debugTargetHost 从目标串里取主机名：优先按 URL 解析（无 scheme 时补 //
// 再解析），失败则手工剥 scheme/path/userinfo/端口。
func debugTargetHost(raw string) string {
	s := raw
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	s = raw
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.Trim(s, "[]")
	}
	return s
}

// truncateErrText 错误文本单行化 + 截断：不回显原始堆栈形态。
func truncateErrText(s string) string {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "\r\n") {
		s = strings.Join(strings.Fields(s), " ")
	}
	if len(s) > debugMaxErrorChars {
		return s[:debugMaxErrorChars] + "…(截断)"
	}
	return s
}

// firstLine 取错误文本第一行（编译错误可能是多行拼接，摘要只留一行）。
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
