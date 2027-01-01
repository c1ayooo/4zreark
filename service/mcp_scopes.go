package service

import (
	"errors"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// MCP / 外部平台的权限点。命名统一为「域:动作」，写权限天然包含同域读权限的判断由工具各自声明，
// 这里只做白名单校验，不做隐式继承，避免授权结果依赖实现细节。
const (
	ScopeAssetsRead      = "assets:read"
	ScopeAssetsWrite     = "assets:write"
	ScopeProjectsRead    = "projects:read"
	ScopeProjectsWrite   = "projects:write"
	ScopeGovernanceRead  = "governance:read"
	ScopeGovernanceWrite = "governance:write"
	ScopeTasksRead       = "tasks:read"
	ScopeTasksWrite      = "tasks:write"
	ScopeScansRun        = "scans:run"
	ScopeVulnsRead       = "vulns:read"
	ScopeVulnsWrite      = "vulns:write"
	ScopePOCsRead        = "pocs:read"
	ScopePOCsWrite       = "pocs:write"
	ScopeEnterpriseRead  = "enterprise:read"
	ScopeEnterpriseWrite = "enterprise:write"
	ScopeSentinelRead    = "sentinel:read"
	ScopeSentinelWrite   = "sentinel:write"
	// ScopeIntelRead / ScopeIntelWrite 是统一情报实体（vuln_intel，vp_id 非空）的
	// 读写权限点（对话模块方案 §2.2）。读面只给查询：实体、载体、命中、态势；
	// 写面目前只有一个工具（request_intel_analysis，触发 AI 研判），刻意不提供
	// 任何修改成熟度或验真状态的工具——T0–T4 晋级只能由数据库按证据放行（AGENTS §4.6）。
	ScopeIntelRead  = "intel:read"
	ScopeIntelWrite = "intel:write"
	// ScopeLLMInvoke 是密钥级「平台模型调用」开关：默认不授，
	// 授予后才能调用消耗平台自身 LLM 的工具（判定排队、模板生成等）。
	ScopeLLMInvoke = "llm:invoke"
)

// ScopeInfo 是设置页渲染权限选项与说明的唯一来源。
type ScopeInfo struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Group       string `json:"group"`
	Description string `json:"description"`
	Dangerous   bool   `json:"dangerous"`
}

var ScopeCatalog = []ScopeInfo{
	{ScopeAssetsRead, "读资产", "资产", "查询资产组、资产列表、资产详情、站点路由与变更事件", false},
	{ScopeAssetsWrite, "改资产", "资产", "导入资产、人工验证、探测、保护与失联归档", true},
	{ScopeProjectsRead, "读资产组", "资产组", "读取资产组采集状态等扩展信息", false},
	{ScopeProjectsWrite, "改资产组", "资产组", "新建/编辑/暂停/恢复/删除资产组", true},
	{ScopeGovernanceRead, "读治理", "治理", "查看种子、采集目标合并表、计划、巡航、批次与执行单元", false},
	{ScopeGovernanceWrite, "改治理", "治理", "维护种子/计划/巡航、触发种子采集与批次、重建关系与回放结果（vuln_scan/bruteforce 巡航另需 scans:run）", true},
	{ScopeTasksRead, "读任务", "任务", "查看任务、日志、结果、统计与策略（任务模板）", false},
	{ScopeTasksWrite, "改任务", "任务", "创建/编辑/删除/启停/重试/续扫任务、调整运行节奏", true},
	{ScopeScansRun, "执行扫描", "扫描", "直接执行端口、子域名、指纹、漏洞（PoC）、目录、爬虫、弱口令、接管扫描", true},
	{ScopeVulnsRead, "读漏洞", "漏洞", "查看漏洞列表、详情与统计（仅全资产组 key）", false},
	{ScopeVulnsWrite, "改漏洞", "漏洞", "创建/编辑/删除漏洞、改状态与复核（仅全资产组 key）", true},
	{ScopePOCsRead, "读 POC", "POC", "查看 POC 模板与统计（仅全资产组 key）", false},
	{ScopePOCsWrite, "改 POC", "POC", "创建/编辑/删除/启停 POC（仅全资产组 key）", true},
	{ScopeEnterpriseRead, "读企业", "企业", "查看企业数据源、企业画像（企业实体 / ICP 备案 / 数字资产）、深度采集任务状态与采集上限", false},
	{ScopeEnterpriseWrite, "企业采集", "企业", "发起/取消子公司深度采集、调整采集上限（热更新，立即生效）", true},
	{ScopeSentinelRead, "读代码审计", "代码审计", "查看哨兵仓库、提交与 diff、判定、发现、复现批次与审计技能（仅全资产组 key）", false},
	{ScopeSentinelWrite, "代码审计", "代码审计", "纳管仓库、触发采集、提交外部判定、挂产物、请求沙箱复现（仅全资产组 key）", true},
	{ScopeIntelRead, "读威胁情报", "威胁情报", "查看统一情报实体（vp_id 非空）、PoC 载体索引、命中我方记录与威胁态势（只读，PoC 正文按文本返回）", false},
	{ScopeIntelWrite, "情报研判", "威胁情报", "触发统一情报实体的 AI 研判（消耗平台自身模型；还需 llm:invoke，且受 intel.analysis.enabled 开关约束，默认关）", true},
	{ScopeLLMInvoke, "调用平台模型", "模型", "调用消耗平台自身 LLM 的工具（内部判定排队、Neutron 模板生成）；默认不授，按密钥单独勾选", true},
}

// AllScopes 按目录顺序返回全部权限点，供 UI 或校验使用。
func AllScopes() []string {
	out := make([]string, 0, len(ScopeCatalog))
	for _, s := range ScopeCatalog {
		out = append(out, s.Name)
	}
	return out
}

var scopeSet = func() map[string]bool {
	m := make(map[string]bool, len(ScopeCatalog))
	for _, s := range ScopeCatalog {
		m[s.Name] = true
	}
	return m
}()

// ValidateScopes 去重、trim 并校验白名单；空列表回落到只读资产，
// 保证老客户端不传 scopes 时行为与旧版本一致。
func ValidateScopes(scopes []string) ([]string, error) {
	seen := make(map[string]bool, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		if !scopeSet[s] {
			return nil, errors.New("未知权限点: " + s)
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		out = []string{ScopeAssetsRead}
	}
	return out, nil
}

func hasScope(key *repo.APIKey, scope string) bool {
	if key == nil {
		return false
	}
	for _, s := range key.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}
