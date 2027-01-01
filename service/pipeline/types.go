package pipeline

import (
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/devfinger"
	reconsub "github.com/c1ayooo/4zreark/internal/recon/subdomain"
)

// 流水线数据类型定义
// 定义模块间传递的数据结构，实现流式处理

// SubdomainResult 子域名扫描结果
// 由子域名扫描模块输出，传递给子域名安全检测模块
type SubdomainResult struct {
	Host       string   `json:"host"`        // 子域名
	Domain     string   `json:"domain"`      // 根域名
	IPs        []string `json:"ips"`         // 解析的IP地址列表
	CNAMEs     []string `json:"cnames"`      // CNAME记录
	Type       string   `json:"type"`        // 记录类型: A, AAAA, CNAME
	Source     string   `json:"source"`      // 来源: fofa, hunter, brute, httpx
	TaskID     string   `json:"task_id"`     // 任务ID
	TaskName   string   `json:"task_name"`   // 任务名称
	RootDomain string   `json:"root_domain"` // 根域名
	// History 被动源附带的历史解析记录（每主机封顶）。执行器把它落进
	// scan_results.data.dns_history 并写入 dns_history 表——挂 CDN 之前的
	// A 记录是源站发现的首选证据。
	History []reconsub.HistoryRecord `json:"history,omitempty"`
	// HTTP 探测结果
	Title        string   `json:"title"`        // 页面标题
	StatusCode   int      `json:"status_code"`  // HTTP 状态码
	WebServer    string   `json:"web_server"`   // Web 服务器
	Technologies []string `json:"technologies"` // 技术栈/指纹
	CDN          bool     `json:"cdn"`          // 是否为 CDN
	CDNName      string   `json:"cdn_name"`     // CDN 名称
	URL          string   `json:"url"`          // 完整 URL
}

// DomainResolve 域名解析结果
// 由子域名安全检测模块输出，传递给端口扫描预处理模块
type DomainResolve struct {
	Domain string   `json:"domain"` // 域名
	IP     []string `json:"ip"`     // 解析的IP
}

// DomainSkip 端口扫描预处理结果
// 由端口扫描预处理模块输出，传递给端口扫描模块
// 包含CDN检测结果，决定是否跳过该域名的端口扫描
type DomainSkip struct {
	Domain string   `json:"domain"` // 域名
	IP     []string `json:"ip"`     // 解析的IP
	Skip   bool     `json:"skip"`   // 是否跳过端口扫描（如CDN）
	IsCDN  bool     `json:"is_cdn"` // 是否为CDN
	CDN    string   `json:"cdn"`    // CDN提供商名称
	CIDR   bool     `json:"cidr"`   // 是否为CIDR格式
}

// PortAlive 端口存活结果
// 由端口扫描模块输出，传递给端口指纹识别模块
type PortAlive struct {
	Host    string `json:"host"`    // 域名或IP
	IP      string `json:"ip"`      // IP地址
	Port    string `json:"port"`    // 端口号
	Service string `json:"service"` // 初步识别的服务
}

// AssetOther 非HTTP资产
// 由端口指纹识别模块输出
type AssetOther struct {
	Host    string `json:"host"`    // 域名
	IP      string `json:"ip"`      // IP地址
	Port    string `json:"port"`    // 端口
	Service string `json:"service"` // 服务类型
	Type    string `json:"type"`    // 资产类型: http, other
	Banner  string `json:"banner"`  // Banner信息
	Version string `json:"version"` // 版本信息
}

// AssetHttp HTTP资产
// 由资产测绘模块输出，传递给URL扫描和漏洞扫描模块
type AssetHttp struct {
	Host         string    `json:"host"`                     // 域名
	IP           string    `json:"ip"`                       // IP地址
	Port         string    `json:"port"`                     // 端口
	URL          string    `json:"url"`                      // 完整URL
	Title        string    `json:"title"`                    // 页面标题
	StatusCode   int       `json:"status_code"`              // 状态码
	Server       string    `json:"server"`                   // Web服务器
	ContentType  string    `json:"content_type"`             // 内容类型
	BodyHash     string    `json:"body_hash,omitempty"`      // 响应体 MD5：页面模板/版本指纹（fpmine body 聚类用）
	CertOrg      string    `json:"cert_org,omitempty"`       // TLS 证书 Organization（资产归属）
	CertNotAfter time.Time `json:"cert_not_after,omitempty"` // TLS 证书到期时间（证书到期提醒用）
	CookieNames  []string  `json:"cookie_names,omitempty"`   // Set-Cookie 名集合（框架/网关特征）
	JSFrameworks []string  `json:"js_frameworks,omitempty"`  // JS 框架@版本（页面版本指纹）
	APIHosts     []string  `json:"api_hosts,omitempty"`      // JS 引用的域名（跨域 API 归属线索）
	Technologies []string  `json:"technologies"`             // 识别的技术栈
	Fingerprints []string  `json:"fingerprints"`             // 指纹信息
	// BodyLength 响应体字节长度：catch-all 去噪按「长度数量级」分桶比较用，
	// 与基线探针的观测同口径。
	BodyLength int64 `json:"body_length,omitempty"`
	// DevFindings 二开特征证据（自研头/组织包名/调试错误页/API 错误信封/
	// 微前端标记），由 internal/recon/devfinger 纯静态提取；对应 token
	// 已追加进 Technologies（dev: 前缀）。
	DevFindings []devfinger.Finding `json:"dev_findings,omitempty"`
	// InfraOnly 仅命中基础设施类指纹（CDN/WAF/网关，internal/infrafp 词表），
	// 无业务指纹：catch-all 去噪不做业务特赦，也不作为业务站点凭据。
	InfraOnly bool `json:"infra_only,omitempty"`
	// CatchAllSuspect 疑似 catch-all 默认页（同 IP 同形态聚类或跨 IP 桶命中，
	// 阈值 vhostdedup.ClusterMinGroup）：只打标不剔除，随资产流给下游与任务
	// 结果消费方做人工复核。
	CatchAllSuspect bool `json:"catch_all_suspect,omitempty"`
	// 图标：扫描阶段顺手抓到就随资产一起入库，前端按 sha256 取图。
	IconSHA256      string `json:"icon_sha256,omitempty"`
	IconMMH3        int64  `json:"icon_mmh3,omitempty"`
	IconContentType string `json:"icon_content_type,omitempty"`
	IconData        []byte `json:"-"`
}

// UrlResult URL扫描结果
// 由URL扫描模块输出
type UrlResult struct {
	Input       string `json:"input"`        // 输入URL
	Output      string `json:"output"`       // 发现的URL
	Source      string `json:"source"`       // 来源: katana, wayback, rad
	Method      string `json:"method"`       // HTTP方法
	StatusCode  int    `json:"status_code"`  // HTTP状态码
	ContentType string `json:"content_type"` // 内容类型
	Length      int64  `json:"length"`       // 响应长度
	// 发现位置：页面里的哪个标签/属性、来自哪个页面。
	// jsluice-fetch / xhr 这类来源是接口判定最可靠的信号。
	Tag       string `json:"tag,omitempty"`
	Attribute string `json:"attribute,omitempty"`
	Referrer  string `json:"referrer,omitempty"`
	ResultId  string `json:"result_id"` // 结果ID (用于去重)
}

// JSEndpoints JS 产物词法提取的接口候选（JSAudit 模块产出）。
// 候选已按 JS 来源归一化为同源绝对路径；WIH 消费时只做受控探测，
// 不再重新抓取这批 JS——此前瀑布展开与 JS 审计各抓一遍同一文件。
type JSEndpoints struct {
	Target    string   `json:"target"`              // 站点目标（JS 产物 URL）
	Endpoints []string `json:"endpoints"`           // 同源绝对路径（去重、去 query）
	EnvHosts  []string `json:"env_hosts,omitempty"` // JS 中残留的测试/预发/灰度等环境 origin（只登记不探测）
}

// JSAuthHint JS 中提取到的 C 端→B 端权限/管理端线索（JSAudit 模块产出）。
// 纯词法提取：不执行 JS、不发起探测；admin_host 只作候选回流（人工确认），
// 不自动进入授权范围或扫描范围。
type JSAuthHint struct {
	Kind     string `json:"kind"`               // role_field / admin_path / admin_host
	Value    string `json:"value"`              // 字段名 / 路径 / 同根 B 端子域候选
	Evidence string `json:"evidence,omitempty"` // 来源上下文截断窗口
}

// JSAuthHintResult JS 权限线索结果。
type JSAuthHintResult struct {
	Target string       `json:"target"` // JS 产物 URL
	Hints  []JSAuthHint `json:"hints"`  // 线索列表
}

// SensitiveInfoResult 敏感信息检测结果
type SensitiveInfoResult struct {
	Target     string   `json:"target"`     // 目标URL
	URL        string   `json:"url"`        // 发现位置
	Type       string   `json:"type"`       // 敏感信息类型: api_key, password, token, email, phone, id_card, etc
	Pattern    string   `json:"pattern"`    // 匹配的模式名称
	Matches    []string `json:"matches"`    // 匹配到的内容
	Location   string   `json:"location"`   // 位置: body, header, js, url
	Severity   string   `json:"severity"`   // 严重程度: critical, high, medium, low, info
	Confidence int      `json:"confidence"` // 置信度 0-100
	Source     string   `json:"source"`     // 来源
	// 以下为命中原文/上下文回查字段（受限、不记日志）：Context 是首个命中词
	// 周边的上下文片段，Line 是首个命中在响应体中的行号；BodyExcerpt 是响应体
	// 原文快照（最多 256KB，仅附加到首个 body 命中，避免每条命中重复保存）。
	Context       string `json:"context,omitempty"`
	Line          int    `json:"line,omitempty"`
	BodyExcerpt   string `json:"body_excerpt,omitempty"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`
	BodySize      int    `json:"body_size,omitempty"`
}

// FileLeakResult 备份/敏感文件泄露检测结果
type FileLeakResult struct {
	Target     string `json:"target"`      // 站点 origin
	URL        string `json:"url"`         // 泄露文件完整 URL
	Kind       string `json:"kind"`        // git / svn / env / backup / docs / debug
	Name       string `json:"name"`        // 规则名
	Evidence   string `json:"evidence"`    // 命中证据摘要
	Severity   string `json:"severity"`    // high / medium / low / critical
	StatusCode int    `json:"status_code"` // HTTP 状态码
	Length     int64  `json:"length"`      // 响应长度
	Source     string `json:"source"`      // 固定 fileleak
}

// VhostResult 虚拟主机绑定发现结果：
// 某 IP:端口 的默认站点之外，用已知候选域名改 Host 头探测出的隐藏绑定。
type VhostResult struct {
	IP         string `json:"ip"`          // 服务 IP
	Port       string `json:"port"`        // 服务端口
	Domain     string `json:"domain"`      // Host 绑定的域名
	URL        string `json:"url"`         // 形如 http://ip:port/（Host 由 domain 决定）
	Title      string `json:"title"`       // 响应标题
	StatusCode int    `json:"status_code"` // HTTP 状态码
	Length     int64  `json:"length"`      // 响应长度
	Source     string `json:"source"`      // 固定 vhost
}

// SubTakeResult 子域名接管检测结果 (旧版，保留兼容)
type SubTakeResult struct {
	Input    string `json:"input"`    // 输入子域名
	Value    string `json:"value"`    // 接管类型
	Cname    string `json:"cname"`    // CNAME记录
	Response string `json:"response"` // 响应特征
	TaskName string `json:"task_name"`
}

// TakeoverResult 子域名接管检测结果
type TakeoverResult struct {
	Domain       string   `json:"domain"`       // 子域名
	CNAME        string   `json:"cname"`        // CNAME记录
	Service      string   `json:"service"`      // 可接管的云服务
	Vulnerable   bool     `json:"vulnerable"`   // 是否存在接管风险
	Fingerprints []string `json:"fingerprints"` // 匹配的指纹
	Reason       string   `json:"reason"`       // 判定原因
}

// VulnResult 漏洞扫描结果
type VulnResult struct {
	Target      string            `json:"target"`
	VulnID      string            `json:"vuln_id"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity"` // critical, high, medium, low, info
	Type        string            `json:"type"`
	Description string            `json:"description,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	POC         string            `json:"poc,omitempty"`
	Detail      string            `json:"detail,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	Reference   []string          `json:"reference,omitempty"`
	MatchedAt   string            `json:"matched_at,omitempty"`
	ExtractInfo map[string]string `json:"extract_info,omitempty"`
	Source      string            `json:"source"` // nuclei, custom
	Timestamp   time.Time         `json:"timestamp"`
	Request     string            `json:"request,omitempty"`
	Response    string            `json:"response,omitempty"`
	VulnType    string            `json:"vuln_type,omitempty"`
}

// VulnCoverageResult 是一次「目标 × 模板集」漏洞扫描的覆盖回执。
// 只有 Complete=true（所有配对都明确执行且无失败/超时/截断）时，上层才允许
// 把本目标在该模板集上“无命中”当作复测排除依据；失败、空执行、取消都不关闭旧漏洞。
type VulnCoverageResult struct {
	Target        string   `json:"target"`
	Templates     []string `json:"templates,omitempty"`
	PairsTotal    int      `json:"pairs_total"`
	PairsMatched  int      `json:"pairs_matched"`
	PairsClean    int      `json:"pairs_clean"`
	PairsExecuted int      `json:"pairs_executed"`
	PairsFailed   int      `json:"pairs_failed"`
	Complete      bool     `json:"complete"`
	Reason        string   `json:"reason,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// SiteVerdictResult 站点抗扫形态判定（DirScan 前置探测产出）：
// 把「这个 origin 对随机路径返回什么」作为站点级字段透传给执行器，
// 由执行器落 sites.soft404_verdict 与 scan_results。Class 取值见
// scanner/webscan.ClassifyOrigin（normal/native_404/soft_200/uniform_403 等）。
type SiteVerdictResult struct {
	Origin      string `json:"origin"`
	Host        string `json:"host"`
	Class       string `json:"class"`
	Status      int    `json:"status,omitempty"`
	Title       string `json:"title,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	BodyLen     int64  `json:"body_len,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Scannable   bool   `json:"scannable"`
	Probes      int    `json:"probes"`
	Owner       string `json:"owner,omitempty"`
	Layer       string `json:"layer,omitempty"`
	Server      string `json:"server,omitempty"`
}

// PipelineStats 流水线统计信息
type PipelineStats struct {
	SubdomainsFound int `json:"subdomains_found"`
	PortsFound      int `json:"ports_found"`
	URLsFound       int `json:"urls_found"`
	VulnsFound      int `json:"vulns_found"`
	TotalResults    int `json:"total_results"`
}
