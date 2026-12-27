package pipeline

import (
	"strings"

	"github.com/c1ayooo/4zreark/config"
)

// ModuleSet 是「扫什么」的单一真源。
//
// 改造前各任务类型在 task_executor 里各自散落布尔开关，applyScanTypes 又用
// 「先全部清零再按列表置位」的方式覆盖，导致 takeover/api_probe 这类值要么
// 没有映射、要么被静默清掉。这里把模块选择收敛成结构体：
//   - CollectionModuleSet 产出「信息收集」默认全集（不含漏洞验证）；
//   - ModuleSetFromScanTypes 只负责把用户勾选映射成集合；
//   - ResolveDependencies 集中补齐模块间依赖；
//   - ApplyTo 一次性写回 PipelineConfig。
type ModuleSet struct {
	Subdomain   bool
	Takeover    bool
	HTTPProbe   bool
	PortScan    bool
	Fingerprint bool
	Crawler     bool
	JSAudit     bool
	APIProbe    bool
	DirScan     bool
	Sensitive   bool
	FileLeak    bool
	Vhost       bool
	VulnScan    bool
	GogoPOC     bool
	// WeakCred 弱口令验证（SSH/MySQL/Redis）。危险能力（硬规则 4）：
	// 只能由 scan_types 显式勾选 weak_pwd/bruteforce 打开，任何预设都
	// 不得默认包含。
	WeakCred bool

	// Explicit 表示用户显式给了模块列表（而不是走任务类型预设）。
	Explicit bool
}

// CollectionModuleSet 是「信息收集」默认模块集：除漏洞验证外全开。
//
// 模块全集可被 config 的 collection.default_modules 收窄、collection.exclude_modules
// 排除（名称与 scan_types 一致）。配置未写 default_modules/exclude_modules 时
// Normalize 会填默认值，效果与这里的硬编码全集一致：默认排除
// VulnScan（nuclei/PoC）、GogoPOC（端口模块内置 poc 旁路）与 WeakCred
// （弱口令验证，硬规则 4 危险能力默认关）——这三项只能由调用方显式打开，
// 避免「信息收集」名义下产生漏洞条目或对目标做认证爆破。
func CollectionModuleSet() ModuleSet {
	ms := ModuleSet{
		Subdomain:   true,
		Takeover:    true,
		HTTPProbe:   true,
		PortScan:    true,
		Fingerprint: true,
		Crawler:     true,
		// JSAudit 使用 nuclei 官方 file/keys 规则（156 条），
		// 执行器会按 custom-templates/keys → templates/file/keys 回退解析。
		JSAudit:   true,
		APIProbe:  true,
		DirScan:   true,
		Sensitive: true,
		FileLeak:  true,
		VulnScan:  false,
		GogoPOC:   false,
		WeakCred:  false, // 弱口令验证：默认关（硬规则 4）
	}
	cfg := config.Loaded()
	if cfg != nil {
		applyModuleNames(&ms, cfg.Collection.DefaultModules, true)
		applyModuleNames(&ms, cfg.Collection.ExcludeModules, false)
	}
	return ms.ResolveDependencies()
}

// weakCredModuleName 判断是否弱口令验证的 scan_type 名称。
// 硬规则 4：弱口令只能显式勾选开启（weak_pwd / weakpwd / weak_cred /
// bruteforce 四种写法），任何预设映射都不得隐式置位。
func weakCredModuleName(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "weak_pwd", "weakpwd", "weak_cred", "bruteforce":
		return true
	}
	return false
}

// ScanTypesWantWeakCred 判断任务的 scan_types 是否显式勾选弱口令验证。
// 凭据词表物化（master 派单前展开）以此为闸门：未勾选的任务不展开
// user_dict/pass_dict，词表不进任务下发体（models.TaskConfig「只有显式勾选
// 才消费」的口径）。
func ScanTypesWantWeakCred(scanTypes []string) bool {
	for _, raw := range scanTypes {
		if weakCredModuleName(raw) {
			return true
		}
	}
	return false
}

// applyModuleNames 按模块名批量置位/清位。未知名称忽略。
func applyModuleNames(ms *ModuleSet, names []string, on bool) {
	for _, raw := range names {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "subdomain":
			ms.Subdomain = on
		case "takeover":
			ms.Takeover = on
		case "http_probe", "probe":
			ms.HTTPProbe = on
		case "port_scan", "portscan", "port":
			ms.PortScan = on
		case "fingerprint":
			ms.Fingerprint = on
		case "vuln_scan", "vulnscan", "vuln":
			ms.VulnScan = on
		case "crawler":
			ms.Crawler = on
		case "dir_scan", "dirscan", "directory":
			ms.DirScan = on
		case "sensitive":
			ms.Sensitive = on
		case "file_leak", "fileleak":
			ms.FileLeak = on
		case "vhost", "findvhost":
			ms.Vhost = on
		case "api_probe", "wih":
			ms.APIProbe = on
		case "js_audit", "js_secret", "jsaudit":
			ms.JSAudit = on
		case "gogo_poc", "port_poc":
			ms.GogoPOC = on
		case "weak_pwd", "weakpwd", "weak_cred", "bruteforce":
			ms.WeakCred = on
		}
	}
}

// AnyModule 报告集合里是否选了任何流水线模块。用来在创建任务时就拒绝「自定义组合但
// 一个流水线模块都没选」的请求，而不是等任务启动后才失败。
func (m ModuleSet) AnyModule() bool {
	return m.Subdomain || m.Takeover || m.HTTPProbe || m.PortScan || m.Fingerprint || m.Crawler ||
		m.JSAudit || m.APIProbe || m.DirScan || m.Sensitive || m.FileLeak || m.Vhost ||
		m.VulnScan || m.GogoPOC || m.WeakCred
}

// ModuleSetFromScanTypes 把任务配置里的模块列表映射为集合。
//
// 兼容旧值：service_detect/exposure_scan/clue_hunt 是独立任务类型，不进入
// 流水线模块集；domain_only/no_probe 是阶段编排专用值，用于「只收集域名、
// 不主动探活」的 S1 阶段。
func ModuleSetFromScanTypes(scanTypes []string) ModuleSet {
	ms := ModuleSet{Explicit: true}
	for _, raw := range scanTypes {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "subdomain":
			ms.Subdomain = true
			ms.HTTPProbe = true
		case "takeover":
			ms.Subdomain = true
			ms.Takeover = true
			ms.HTTPProbe = true
		case "domain_only", "no_probe":
			ms.Subdomain = true
			ms.HTTPProbe = false
		case "http_probe", "probe":
			ms.HTTPProbe = true
		case "port_scan", "portscan", "port":
			ms.PortScan = true
		case "fingerprint":
			ms.Fingerprint = true
		case "vuln_scan", "vulnscan", "vuln":
			ms.VulnScan = true
		case "crawler":
			ms.Crawler = true
		case "dir_scan", "dirscan", "directory":
			ms.DirScan = true
		case "sensitive":
			ms.Sensitive = true
		case "vhost", "findvhost":
			ms.Vhost = true
		case "file_leak", "fileleak":
			ms.FileLeak = true
		case "api_probe", "wih":
			ms.APIProbe = true
		case "js_audit", "js_secret", "jsaudit":
			ms.JSAudit = true
		case "gogo_poc", "port_poc":
			ms.GogoPOC = true
		case "weak_pwd", "weakpwd", "weak_cred", "bruteforce":
			ms.WeakCred = true
		}
	}
	return ms.ResolveDependencies()
}

// ResolveDependencies 补齐模块间依赖。只处理「少了上游整条链就断」的关系，
// 不在这里改速率或端口档位（那些属于任务配置）。
func (m ModuleSet) ResolveDependencies() ModuleSet {
	// 接管检测必须挂在子域枚举后面。
	if m.Takeover {
		m.Subdomain = true
	}
	// JS 审计只消费爬虫产出的 JS URL。
	if m.JSAudit {
		m.Crawler = true
	}
	// vhost 探测吃 PortAlive（端口扫描产物）；弱口令验证同样只碰端口扫描
	// 产出的服务端口（不需要指纹）；指纹/爬虫/目录/敏感/文件泄露/接口/JS
	// 都要吃 HTTP 端点，依赖端口发现。
	if m.Vhost || m.WeakCred || m.Fingerprint || m.Crawler || m.DirScan || m.Sensitive || m.FileLeak || m.APIProbe || m.JSAudit || m.VulnScan {
		m.PortScan = true
	}
	// 除端口/子域外的模块需要指纹结果做服务判断。
	if m.Crawler || m.DirScan || m.Sensitive || m.FileLeak || m.APIProbe || m.JSAudit || m.VulnScan {
		m.Fingerprint = true
	}
	return m
}

// ApplyTo 把集合写回流水线配置。
//
// 注意：GogoPOC 单独控制端口模块是否把 gogo 内置 poc 命中写成漏洞结果；
// 它不受 VulnScan 影响，默认 false，只有显式勾选 gogo_poc 才打开。
// WeakCred（弱口令验证）同理：默认 false，只有显式勾选 weak_pwd/bruteforce
// 才打开（硬规则 4）。
func (m ModuleSet) ApplyTo(cfg *PipelineConfig) {
	if cfg == nil {
		return
	}
	cfg.SubdomainScan = m.Subdomain
	cfg.SubdomainCheckTakeover = m.Takeover
	cfg.SubdomainHTTPProbe = m.HTTPProbe
	cfg.HTTPProbeScan = m.HTTPProbe && !m.Subdomain
	cfg.PortScan = m.PortScan
	cfg.Fingerprint = m.Fingerprint
	cfg.VulnScan = m.VulnScan
	cfg.WebCrawler = m.Crawler
	cfg.DirScan = m.DirScan
	cfg.SensitiveScan = m.Sensitive
	cfg.FileLeak = m.FileLeak
	cfg.Vhost = m.Vhost
	cfg.ApiProbe = m.APIProbe
	cfg.JsAudit = m.JSAudit
	cfg.GogoPOC = m.GogoPOC
	cfg.WeakCred = m.WeakCred
}
