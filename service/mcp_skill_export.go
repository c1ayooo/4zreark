package service

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SKILL.md 导出：给外部 agent 的工作指南，内容由工具注册表（toolRegistry）与审计技能目录生成。
//
// 框架是「索引 ＋ 按需取用」（渐进披露，2026-12-27 定案）：文档只回答三件事——有哪些
// 能力域、各自何时用、从哪个工具入手。参数 schema 走 tools/list，审计技能的检查清单走
// sentinel_get_skill，这两处是唯一事实源，文档不复制。
//
// 文档里任何工具、任何技能都不标「默认开 / 默认关 / 推荐」：工具能否调用由这把 Key 的
// scope 与 MCP 中心的工具有效开关决定，技能按任务对号取用——写进文档的「默认」只会随
// 版本漂移，还会让 agent 跳过对号这一步。
//
// 为什么由服务端生成、而不是手写一份 Markdown 随版本维护：工具名、权限点、参数
// 只有注册表一个事实源，手写清单必然漂移——文档里多一个不存在的工具，agent 就会
// 照着调用然后拿到「未知工具」。
//
// 为什么不用 GitHub 上的现成方案（AGENTS.md §2.13）：能找到的都是客户端侧的
// 「MCP → skill」转换器（fenwei-dev/mcp2skill 是 Go CLI，GBSOSS/-mcp-to-skill-converter
// 是 Python ＋ executor.py），产物依赖它们自己的执行器，且在转换那一刻固化，
// 工具一变就过期；mudler/skillserver 方向相反（把已有 SKILL.md 经 MCP 提供出去）。
// 本仓需要的是「进程内按注册表实时渲染 ＋ 本域的工作方法与错误契约」，没有可引入的
// 库，自研只做渲染，不新增依赖。

// 文档标题与章名。测试用字面量断言结构，这里不导出，避免「常量等于自身」的同义反复。
const (
	skillDocTitle = "# 4zreark MCP 协同指南"
	skillTAccess  = "服务名与接入"
	skillTIndex   = "能力域索引"
	skillTMethod  = "工作方法"
	skillTSkills  = "代码审计技能：按需取用"
	skillTErrors  = "错误契约"
)

// 审计技能相关的 MCP 工具（目录 / 清单 / 平台模型判定）。文档里点名它们之前都先在
// 注册表里核对（见 skillSkillsSection），没注册就不写。
const (
	skillToolList  = "sentinel_list_skills"
	skillToolGet   = "sentinel_get_skill"
	skillToolJudge = "sentinel_judge_commit"
)

// skillDomain 是能力域索引里的一个域。域由权限点定义：Group 取 ScopeCatalog 的分组名，
// 域的权限点就是该分组下的 scope，注册表里的工具按权限点归域——新增工具不必回来改
// 这份文档，只要它的权限点挂在对的分组上。
type skillDomain struct {
	Group string // ScopeCatalog 的分组名；frontmatter 里用它
	Title string // 章节标题里的域名
	What  string // 这个域做什么
	When  string // 何时该用：按任务描述写触发场景，不评价哪个工具更好
	// Adopt 是权限点跨域的聚合工具（只声明「任一」权限），编辑上归本域。
	// 名字只是意向：注册表里没有的自动忽略，测试保证这里不留已经下线的名字。
	Adopt []string
}

// skillDomains 是能力域索引，按文档里的陈列顺序。
var skillDomains = []skillDomain{
	{
		Group: "资产", Title: "资产",
		What: "盘点资产组与集团的攻击面：一次鸟瞰拿到全貌，按维度检索站点、域名、IP、服务等资产，" +
			"下钻单个站点的证据链、路由与变更时间线；以及资产的导入、人工验证、真实探测、保护期与失联归档。",
		When: "需要盘点一组资产或一个集团的暴露面时；需要按指纹、端口或其它条件找出特定站点时；" +
			"需要某一个站点的完整证据（入口、验证历史、变更事件）时。",
	},
	{
		Group: "资产组", Title: "资产组",
		What: "资产组本身的资料与生命周期：新建、编辑、暂停与恢复采集、删除，以及采集状态。" +
			"资产组是授权边界，只有它范围内的目标才可以发包。",
		When: "需要确认某个资产组是否在采集、为什么暂停时；需要新建或调整资产组时。",
	},
	{
		Group: "治理", Title: "治理",
		What: "种子与计划——决定「扫什么、多久扫一次」：采集种子、监控计划、执行批次与关系图谱，" +
			"含批次执行、关系重建与历史结果回放。",
		When: "需要为一个资产组添加或调整采集范围、设置周期监控时；需要查看或推进某个执行批次时；" +
			"需要读取或重建资产关系图谱时。",
	},
	{
		Group: "任务", Title: "任务与策略",
		What: "扫描任务与策略（策略＝任务模板）：按策略创建任务，启动、暂停、重试与续扫，读取任务的日志、结果与统计。" +
			"启动的任务会发起真实扫描。",
		When: "需要发起一轮扫描并跟进到结束、取回结果时；需要知道某个任务跑到了哪一步、产出了什么时；" +
			"需要查看有哪些可用策略时。",
		Adopt: []string{"list_policies"},
	},
	{
		Group: "扫描", Title: "即时扫描",
		What: "对明确的目标同步执行端口、子域、指纹、漏洞（PoC）、目录、敏感信息、爬虫、弱口令、接管扫描，" +
			"返回结果但不落库；以及域名解析查询。这类工具都会向目标发包。",
		When: "需要对一两个已授权的目标做即时探测、不必建任务时。目标必须在授权范围内。",
	},
	{
		Group: "漏洞", Title: "漏洞",
		What: "扫描发现的漏洞台账：列表、详情与统计；人工录入、编辑、状态流转（已修复 / 已忽略 / 误报）与真实复核。",
		When: "需要了解有哪些漏洞、修没修时；需要录入一条漏洞或更新它的处置状态时。",
	},
	{
		Group: "POC", Title: "POC 模板",
		What: "POC 模板库：列表、详情与统计；新建、编辑、启停与删除。",
		When: "需要确认平台有没有某个组件的检测模板时；需要维护 POC 模板时。",
	},
	{
		Group: "企业", Title: "企业测绘",
		What:  "企业测绘：已接入的数据源、企业检索、企业画像（工商信息、ICP 备案、数字资产）、子公司深度采集及其采集上限。",
		When:  "需要盘点一个企业及其子公司、备案域名、APP/小程序名下有什么时；需要发起或跟进子公司深度采集时。",
		Adopt: []string{"get_enterprise_profile"},
	},
	{
		Group: "代码审计", Title: "代码审计",
		What: "代码审计哨兵：纳管仓库、提交 diff、判定、发现、复现批次与产物。你可以自己读 diff 下结论再回写，" +
			"也可以把提交排入平台模型判定；审计技能按需取用（见「" + skillTSkills + "」一章）。",
		When: "需要判断某次提交是否引入漏洞时；需要跟进一个仓库的安全修复与发现、取 PoC 与复现结论时；" +
			"需要纳管新仓库或上传代码包分析时。",
	},
	{
		Group: "威胁情报", Title: "威胁情报",
		What: "统一漏洞情报实体（多源归并后 vp_id 非空的实体，被吸收的源记录不在此列）的查询与研判：" +
			"实体列表与详情（严重度、成熟度 T0–T4、紧迫度、KEV、EPSS）、PoC 载体索引与归档快照正文" +
			"（按文本阅读，平台不执行任何 PoC 内容）、命中我方资产的记录、威胁态势总览；" +
			"以及触发一次 AI 研判生成结构化报告（消耗平台模型，受平台开关约束）。命中只产事件，不代表漏洞存在。",
		When: "需要查一个 CVE 或漏洞情报的详情、载体与研判结论时；需要盘点当前威胁态势与高危待捕时；" +
			"需要确认哪些情报命中我方资产时。",
	},
}

// skillReadRoles 是只读工具在域内的陈列分组，按工具名里的词归组，空组不显示。
// 只认整词（按下划线切分），「overview」「profile」这类词不会被子串误伤。
var skillReadRoles = []struct {
	label string
	words []string
}{
	{"鸟瞰", []string{"summary", "overview"}},
	{"画像", []string{"profile"}},
	{"统计", []string{"stats", "statistics"}},
	{"列表与检索", []string{"list", "search"}},
	{"详情", []string{"get"}},
	{"等待", []string{"wait"}},
}

// skillFieldLabels 是技能目录里值得在文档里点出的字段及其中文注解：只写对号用得上的
// 几个，其余字段以工具返回为准。键必须是 SentinelSkill 真实存在的 json 字段名，
// 测试盯着不留陈旧键。signals / path_signals 是平台选择器打分的依据，文档里的对号口径
// 必须与它一致（service/sentinel_skill_select.go），否则外部 agent 会按另一套规则选技能。
var skillFieldLabels = map[string]string{
	"id":           "技能标识",
	"name":         "名称",
	"desc":         "检查顺序的一句话描述",
	"vuln_classes": "适用的漏洞类",
	"signals":      "词信号，在改动后的代码文本里命中",
	"path_signals": "路径信号，在变更文件路径上命中",
}

// skillReadOnly 与 ToolMetas.Write、callTool 的审计判定是同一口径（readOnlyHint）。
func skillReadOnly(h *mcpToolHandler) bool {
	return h.Tool.Annotations["readOnlyHint"] == true
}

// GenerateSkillDoc 从工具注册表生成 SKILL.md 全文。输出是确定性的：
// 工具按注册表顺序、域按 skillDomains 顺序，注册表不变则文档逐字节不变，
// 下游用它算 ETag。
func (s *MCPService) GenerateSkillDoc() string {
	return renderSkillDoc(s.toolRegistry())
}

// renderSkillDoc 是纯函数：注册表进、Markdown 出。单独拆出来是为了能用合成注册表
// 验证「工具注册后文档自动跟随」，不必等真实工具落地。
func renderSkillDoc(reg []mcpToolHandler) string {
	byName := make(map[string]*mcpToolHandler, len(reg))
	reads, writes := 0, 0
	for i := range reg {
		byName[reg[i].Tool.Name] = &reg[i]
		if skillReadOnly(&reg[i]) {
			reads++
		} else {
			writes++
		}
	}
	shown, stray := skillShownDomains(reg)

	var b strings.Builder
	skillFrontmatter(&b, shown)
	b.WriteString(skillDocTitle + "\n\n")
	b.WriteString("本文档是索引，由服务端按工具注册表生成：当前共 " + strconv.Itoa(len(reg)) + " 个工具（只读 " +
		strconv.Itoa(reads) + "、写 " + strconv.Itoa(writes) + "），全部按能力域列在「" + skillTIndex + "」一章。" +
		"这里只回答「有哪些能力、何时用、从哪个工具入手」；工具的完整说明与参数 schema 以 `tools/list` 为准。\n\n")

	no := 1
	skillAccessSection(&b, no)
	no++
	skillIndexSection(&b, no, shown, stray)
	no++
	skillMethodSection(&b, byName, no)
	no++
	if skillSkillsSection(&b, byName, no) {
		no++
	}
	skillErrorSection(&b, byName, no)
	return b.String()
}

// skillInstructionsGuide 是 instructions 指向完整指南的路径，与 api/mcp_handler.go
// 的 SkillDoc 路由同址；这里用常量，测试盯住文案不与路由脱钩。
const skillInstructionsGuide = "/api/mcp/skill.md"

// skillInstructions 生成 MCP initialize 的 instructions（对话模块方案 §2.4）：
// 按这把 key 可见的工具集回答「能用什么」——能力域清单与各域工具数，完整指南
// 指向 /api/mcp/skill.md。为什么不在提示词里复制工作方法与错误契约：SKILL.md 是
// 唯一完整事实源，提示词再抄一份必然随版本漂移（旧版 instructions 硬编码整套
// 哨兵工作流，还残留一句编辑脱漏的悬空残句）；600 字上限让 instructions 只做
// 目录、不做教程。viewer 等只读 key 的可见集不含写工具，摘要自然不含——这里
// 不做任何按角色的特判，过滤全部来自 visibleTools 的同一语义。
// 输出确定性要求与 renderSkillDoc 相同：同一可见集逐字节一致，否则 MCP 客户端
// 每次握手拿到的系统提示都在抖动。
func skillInstructions(reg []mcpToolHandler) string {
	if len(reg) == 0 {
		return "这把 API key 当前没有任何可用工具：权限点为空，或工具已被管理员停用。" +
			"请管理员在 Key 上追加权限点或启用工具；完整指南见 " + skillInstructionsGuide + "。"
	}
	shown, _ := skillShownDomains(reg)
	var b strings.Builder
	b.WriteString("按这把 API key 的权限操作 4zreark（资产侦察与漏洞管理平台）。当前可用工具 ")
	b.WriteString(strconv.Itoa(len(reg)))
	b.WriteString(" 个，按能力域：")
	for i, g := range shown {
		if i > 0 {
			b.WriteString("、")
		}
		b.WriteString(g.domain.Title)
		b.WriteString(" ")
		b.WriteString(strconv.Itoa(len(g.reads) + len(g.writes)))
	}
	b.WriteString("。工具全表与参数以 tools/list 为准；写操作与扫描类工具会在描述中标注，" +
		"调用前确认目标在授权范围内，未绑定资产组的 key 需显式传 project_id。" +
		"完整工作指南（能力域索引、工作方法与错误契约）见 " + skillInstructionsGuide + "，用同一 API key 获取。")
	return b.String()
}

func skillHeading(no int, title string) string {
	return fmt.Sprintf("## %d. %s", no, title)
}

func skillSubHeading(no, sub int, title string) string {
	return fmt.Sprintf("### %d.%d %s", no, sub, title)
}

// skillFrontmatter 写 Agent Skills 规范的 YAML 头：name ＋ description。
// description 只写能力域与触发场景，不写工具数量——数量随版本变，写在正文里。
func skillFrontmatter(b *strings.Builder, shown []skillDomainTools) {
	groups := make([]string, 0, len(shown))
	for _, g := range shown {
		groups = append(groups, g.domain.Group)
	}
	b.WriteString("---\nname: 4zreark-mcp\ndescription: ")
	b.WriteString(skillYAMLQuote("通过 4zreark MCP 查询与操作资产侦察与漏洞管理平台（能力域：" +
		strings.Join(groups, " / ") + "）。" +
		"当需要盘点一个企业或一组资产的暴露面、按条件检索站点/子域/端口/指纹、查看或下发扫描任务与策略、" +
		"复核漏洞与 POC、判断某次提交是否引入漏洞，或用户提到 4zreark、资产组、企业测绘时使用。"))
	b.WriteString("\n---\n\n")
}

// skillDomainTools 是一个域在注册表里归到的工具，保持注册表顺序。
type skillDomainTools struct {
	domain skillDomain
	scopes []string          // 该域在 ScopeCatalog 里的权限点，按目录顺序
	reads  []*mcpToolHandler // 只读工具
	writes []*mcpToolHandler // 写工具
}

// skillGroupScopes 取某个 ScopeCatalog 分组下的全部权限点，按目录顺序。
func skillGroupScopes(group string) []string {
	var out []string
	for _, info := range ScopeCatalog {
		if info.Group == group {
			out = append(out, info.Name)
		}
	}
	return out
}

// skillHomeScope 是工具的主权限点：Scopes 的第一项（其后的都是附加条件，如发包类工具的
// scans:run）；只声明「任一」权限的工具取第一项候选。
func skillHomeScope(h *mcpToolHandler) string {
	if len(h.Scopes) > 0 {
		return h.Scopes[0]
	}
	if len(h.AnyScopes) > 0 {
		return h.AnyScopes[0]
	}
	return ""
}

// skillShownDomains 把注册表按权限点归域，只返回有工具的域；主权限点落在任何域之外、
// 也没被 Adopt 的工具原样进第二个返回值——文档不能因为归不了类就把一个真实存在的
// 工具藏起来（真注册表不该出现这种情况，测试盯着）。
func skillShownDomains(reg []mcpToolHandler) ([]skillDomainTools, []*mcpToolHandler) {
	out := make([]skillDomainTools, 0, len(skillDomains))
	for _, d := range skillDomains {
		out = append(out, skillDomainTools{domain: d, scopes: skillGroupScopes(d.Group)})
	}
	var stray []*mcpToolHandler
	for i := range reg {
		h := &reg[i]
		j := slices.IndexFunc(out, func(g skillDomainTools) bool { return slices.Contains(g.domain.Adopt, h.Tool.Name) })
		if j < 0 {
			scope := skillHomeScope(h)
			j = slices.IndexFunc(out, func(g skillDomainTools) bool { return slices.Contains(g.scopes, scope) })
		}
		if j < 0 {
			stray = append(stray, h)
			continue
		}
		if skillReadOnly(h) {
			out[j].reads = append(out[j].reads, h)
		} else {
			out[j].writes = append(out[j].writes, h)
		}
	}
	shown := make([]skillDomainTools, 0, len(out))
	for _, g := range out {
		if len(g.reads)+len(g.writes) > 0 {
			shown = append(shown, g)
		}
	}
	return shown, stray
}

func skillAccessSection(b *strings.Builder, no int) {
	b.WriteString(skillHeading(no, skillTAccess) + "\n\n")
	b.WriteString("| 项 | 值 |\n| --- | --- |\n")
	row := func(k, v string) { b.WriteString("| " + k + " | " + v + " |\n") }
	row("服务", "`"+MCPServerName+"`（`initialize` 返回的 `serverInfo.name`，版本 `"+MCPServerVersion+"`）")
	row("端点", "`POST <服务根地址>/api/mcp`：Streamable HTTP，一次请求一条 JSON-RPC 2.0 消息"+
		"（`initialize` / `ping` / `tools/list` / `tools/call`）。本文档由哪台主机返回，MCP 端点就在同一主机的 `/api/mcp`")
	row("鉴权", "请求头 `Authorization: Bearer "+APIKeyPrefix+"…`，或 `X-API-Key: "+APIKeyPrefix+"…`。"+
		"只认 API Key，不接受登录 JWT；缺少或无效回 HTTP 401")
	row("协议版本", "`"+strings.Join(mcpProtocolVersions, "` / `")+"`（其余回落到 `"+mcpProtocolVersions[0]+"`）")
	row("无会话", "`GET /api/mcp` 回 HTTP 405（不做 SSE 推送）；`DELETE /api/mcp` 回 204")
	row("请求体上限", "4 MiB")
	row("术语", "「资产组」即工具名、参数名里的 `project` / `project_id`；界面、本文档与工具说明统一叫资产组")
	row("本文档", "`GET /api/mcp/skill.md`（同一套 API Key 鉴权；响应带 `ETag`，注册表一变内容与 `ETag` 一起变）")
	b.WriteString("\n")
	b.WriteString("- **资产组绑定是授权边界**。Key 可以绑定单个资产组。绑定后所有资产组内资源只能在该资产组内读写，" +
		"工具说明里的「绑定资产组的 key 可省略 project_id」说的就是这个。未绑定（「全部资产组」）的 Key 调用单个资产组的工具要显式传 `project_id`，" +
		"列表类工具省略 `project_id` 表示全部。\n")
	b.WriteString("- **工具能否调用**取决于这把 API Key 的 scope 与管理员在 MCP 中心设置的工具有效开关。" +
		"`tools/list` 只列出这把 Key 当前能调用的工具；被拒（`denied`，见「" + skillTErrors + "」一章）时不要重试，" +
		"向操作者说明需要哪项授权。\n\n")
}

func skillIndexSection(b *strings.Builder, no int, shown []skillDomainTools, stray []*mcpToolHandler) {
	b.WriteString(skillHeading(no, skillTIndex) + "\n\n")
	b.WriteString("按手头的任务找到对应的域，从该域的「只读入口」开始，完整说明与参数以 `tools/list` 为准。" +
		"标题括号里是该域的权限点（scope）：只读工具对应 `…:read`，写工具对应 `…:write`，只有一个权限点的域两者相同；" +
		"个别工具另有一并具备或「任一」的权限点，以 `tools/list` 与报错为准。" +
		"〔破坏性〕取自工具注解，指删除、取消、归档一类难以撤销的操作。\n\n")
	b.WriteString("写工具只对用户明确授权、且在这把 Key 的资产组范围内的目标调用；每次写调用都记入操作审计。\n\n")

	for i, g := range shown {
		title := g.domain.Title
		if len(g.scopes) > 0 {
			title += "（" + strings.Join(skillBacktick(g.scopes), " / ") + "）"
		}
		b.WriteString(skillSubHeading(no, i+1, title) + "\n\n")
		b.WriteString("- 做什么：" + g.domain.What + "\n")
		b.WriteString("- 何时该用：" + g.domain.When + "\n")
		if skillAllGlobalOnly(g.reads, g.writes) {
			b.WriteString("- 可见范围：仅对「全部资产组」的 Key 开放。\n")
		}
		if line := skillReadLine(g.reads); line != "" {
			b.WriteString("- 只读入口：" + line + "\n")
		}
		if line := skillWriteLine(g.writes); line != "" {
			b.WriteString("- 写工具：" + line + "\n")
		}
		b.WriteString("\n")
	}

	if len(stray) > 0 {
		names := make([]string, 0, len(stray))
		for _, h := range stray {
			names = append(names, "`"+h.Tool.Name+"`")
		}
		b.WriteString(skillSubHeading(no, len(shown)+1, "未归域的工具") + "\n\n")
		b.WriteString("- 其它：" + strings.Join(names, "、") + "（权限点不在以上任何能力域里，说明以 `tools/list` 为准）\n\n")
	}
}

// skillAllGlobalOnly 判断一个域是不是只对「全部项目」的 Key 开放：域内每个工具的说明里
// 都写明了才算。这是从注册表说明推出来的事实，不在这里另抄一份；少一个工具写明就不下
// 这个结论，宁可少说。
func skillAllGlobalOnly(groups ...[]*mcpToolHandler) bool {
	n := 0
	for _, hs := range groups {
		for _, h := range hs {
			if !strings.Contains(h.Tool.Description, "全部资产组") {
				return false
			}
			n++
		}
	}
	return n > 0
}

// skillReadLine 渲染一个域的只读入口：按工具名里的词分组，组内保持注册表顺序。
func skillReadLine(reads []*mcpToolHandler) string {
	if len(reads) == 0 {
		return ""
	}
	var parts []string
	rest := reads
	for _, role := range skillReadRoles {
		hit := make([]*mcpToolHandler, 0, len(rest))
		keep := make([]*mcpToolHandler, 0, len(rest))
		for _, h := range rest {
			if skillNameHasAny(h.Tool.Name, role.words) {
				hit = append(hit, h)
			} else {
				keep = append(keep, h)
			}
		}
		if len(hit) > 0 {
			parts = append(parts, role.label+" "+strings.Join(skillNames(hit), "、"))
		}
		rest = keep
	}
	if len(rest) > 0 {
		parts = append(parts, "其它 "+strings.Join(skillNames(rest), "、"))
	}
	return strings.Join(parts, "；")
}

// skillWriteLine 渲染一个域的写工具；破坏性的按注册表注解标出。
func skillWriteLine(writes []*mcpToolHandler) string {
	if len(writes) == 0 {
		return ""
	}
	names := make([]string, 0, len(writes))
	for _, h := range writes {
		n := "`" + h.Tool.Name + "`"
		if h.Tool.Annotations["destructiveHint"] == true {
			n += "〔破坏性〕"
		}
		names = append(names, n)
	}
	return strings.Join(names, "、")
}

func skillNames(hs []*mcpToolHandler) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, "`"+h.Tool.Name+"`")
	}
	return out
}

// skillNameHasAny 判断工具名里是否含有其中某个整词（按下划线切分，大小写不敏感）。
func skillNameHasAny(name string, words []string) bool {
	for _, tok := range strings.Split(strings.ToLower(name), "_") {
		if slices.Contains(words, tok) {
			return true
		}
	}
	return false
}

// skillMethodSection 写「工作方法」：鸟瞰 → 定向检索 → 画像收敛。
// 正文里点名的工具都先在注册表里核对，没注册的不写——方法可以先行，工具名不能虚指。
func skillMethodSection(b *strings.Builder, byName map[string]*mcpToolHandler, no int) {
	has := func(name string) bool { return byName[name] != nil }
	tool := func(name string) string {
		if has(name) {
			return "`" + name + "`"
		}
		return ""
	}
	join := func(parts ...string) string {
		var keep []string
		for _, p := range parts {
			if p != "" {
				keep = append(keep, p)
			}
		}
		return strings.Join(keep, "、")
	}
	sub := func(i int, title string) string { return skillSubHeading(no, i, title) }

	b.WriteString(skillHeading(no, skillTMethod) + "\n\n")
	b.WriteString("一次排查走三步：先鸟瞰拿到全貌，再用结构化条件定向检索，最后只对少数高价值目标取画像。" +
		"每一步的产出是下一步的输入；跳步或重复调用只会白耗配额。\n\n")

	b.WriteString(sub(1, "先鸟瞰，别一上来就翻列表") + "\n\n")
	b.WriteString("- 定位范围：" + join(tool("list_asset_groups"), tool("list_projects")) +
		" 看这把 Key 能访问哪些资产组。\n")
	if has("get_attack_surface_summary") {
		b.WriteString("- 取全貌：对选定的资产组调一次 `get_attack_surface_summary`，一次拿到攻击面的整体结构" +
			"（各类资产规模与重点分布，返回字段以该工具的 `tools/list` 描述为准），据此决定下一步往哪个方向下钻。\n")
	} else {
		b.WriteString("- 取全貌：" + join(tool("get_project"), tool("list_tasks")) + " 先看资产计数与已有任务，据此决定下一步往哪个方向下钻。\n")
	}
	b.WriteString("- 上下文里已经有这份全貌（上游任务、已有结果里给了）就不要重复调用，直接进下一步。\n")
	if has("get_enterprise_profile") {
		b.WriteString("- 目标是一家企业而不是某个资产组时：先 `get_enterprise_profile` 取企业画像，再对它关联的资产组回到「取全貌」。\n\n")
	} else {
		b.WriteString("- 目标是一家企业而不是某个资产组时：先 " + join(tool("enterprise_search")) + " 找到根企业，再按资产组走上面的步骤。\n\n")
	}

	b.WriteString(sub(2, "结构化定向检索：盲翻页不如换过滤参数") + "\n\n")
	var narrow []string
	if has("search_assets") {
		narrow = append(narrow, "`search_assets` 按资产维度与条件检索")
	}
	if notes := skillFilterNoteText(byName["list_assets"]); len(notes) > 0 {
		narrow = append(narrow, "`list_assets` 用 "+strings.Join(notes, "、")+"把范围压小")
	}
	b.WriteString("- 先用结构化条件收窄，再取页。" + strings.Join(narrow, "；") + "。\n")
	b.WriteString("- 什么时候不该翻页：本页大多不是目标，或者翻到第 2–3 页还没收敛——这是条件不对，不是数据太多。" +
		"停下来换参数（换粒度或视图、加查询条件、改排序），而不是把页码一路加下去。翻页和有效调用扣的是同一份配额。\n")
	pageCap := "单页条数有上限"
	if h := byName["list_assets"]; h != nil {
		if max := skillParamMax(h, "page_size"); max != "" {
			pageCap = "`list_assets` 单页最高 " + max + " 条"
		}
	}
	b.WriteString("- " + pageCap + "，要更多数据就分多次取，但先确认是否真的需要全量。\n\n")

	b.WriteString(sub(3, "画像只给高价值目标：3–8 个") + "\n\n")
	b.WriteString("- 上一步会给出一批候选。先按暴露面与业务价值排序，只对前 3–8 个调 " + join(tool("get_asset")) +
		" 取单站点的完整证据链（入口、验证历史、指纹命中、原始记录、变更事件、关系边与漏洞摘要）；其余保留列表级信息即可。\n")
	b.WriteString("- 不要对几十台主机逐台循环调详情工具：每次调用都扣配额，长循环容易撞上 HTTP 429，也会把上下文撑满。\n")
	b.WriteString("- 下钻看到的疑点回到上一步用更严的条件复核，分清是个点的问题还是一片的问题。\n\n")
}

// skillFilterNotes 是「定向检索」一句里要点名的 list_assets 过滤参数及其一句话说明，
// 按使用顺序排列。
var skillFilterNotes = []struct{ name, note string }{
	{"kind", "`kind`（资产粒度）"},
	{"view", "`view`（线索/接口/爬虫/失联视图）"},
	{"catalog", "`catalog`（是否只看已确认）"},
	{"q", "`q`（平台 DSL 查询）"},
}

// skillFilterNoteText 只返回 list_assets 在注册表里真实声明的过滤参数说明，保持上面的顺序。
func skillFilterNoteText(h *mcpToolHandler) []string {
	if h == nil {
		return nil
	}
	declared := map[string]bool{}
	for _, p := range skillParams(h) {
		declared[p.name] = true
	}
	var out []string
	for _, n := range skillFilterNotes {
		if declared[n.name] {
			out = append(out, n.note)
		}
	}
	return out
}

// skillParamMax 返回某个参数 schema 里的 maximum；没有则返回空串。
func skillParamMax(h *mcpToolHandler, name string) string {
	for _, p := range skillParams(h) {
		if p.name == name {
			if mx, ok := p.prop["maximum"]; ok {
				return skillScalar(mx)
			}
		}
	}
	return ""
}

// skillDeclaresParam 判断工具的参数 schema 里是否声明了某个参数。
func skillDeclaresParam(h *mcpToolHandler, name string) bool {
	if h == nil {
		return false
	}
	for _, p := range skillParams(h) {
		if p.name == name {
			return true
		}
	}
	return false
}

// skillSkillsSection 写「代码审计技能：按需取用」。审计技能是按任务对号调用的，没有
// 「默认」一说（2026-12-27 定案）：文档只教取用顺序，不内嵌任何技能的检查清单——正文
// 走 sentinel_get_skill 取，目录与正文只有服务端这一份事实源。两个技能工具都没注册时
// 整章不写，返回 false。
func skillSkillsSection(b *strings.Builder, byName map[string]*mcpToolHandler, no int) bool {
	list, get := byName[skillToolList], byName[skillToolGet]
	if list == nil && get == nil {
		return false
	}
	b.WriteString(skillHeading(no, skillTSkills) + "\n\n")
	b.WriteString("审计技能是一份份检查清单——看什么、按什么顺序看。它们按需取用：先看目录，判断手头的提交属于哪个技能，" +
		"属于才取清单，再开始审计。清单正文只在服务端，本文档不复制。\n\n")

	if list != nil {
		b.WriteString("1. **看目录**：调 `" + skillToolList + "`，每个技能带 " + strings.Join(skillCatalogFieldNotes(), "、") +
			"等字段（完整字段以返回为准）。\n")
		// 对号口径与平台选择器逐条对齐（分值、过线分取自 service/sentinel_skill_select.go 的常量）：
		// 外部 agent 若只按名称 / 漏洞类猜，和判定链自动选出来的技能会是两套。
		b.WriteString("2. **对号**：拿提交的 diff 对照两组信号——`signals` 在改动后的代码文本里找，`path_signals` 在变更文件路径上找" +
			"（「*.扩展名」按文件名后缀，其余按路径子串）。每命中一条记 " + strconv.Itoa(skillSignalScore) +
			" 分（同一个信号跨文件只记一次；词信号与同名的扩展名路径信号是同一个事实，如 java 与 *.java，只算一条），" +
			"命中 ≥" + strconv.Itoa(skillSelectMinScore/skillSignalScore) + " 条（" + strconv.Itoa(skillSelectMinScore) + " 分）才取这个技能的清单。" +
			"名称、适用的漏洞类与描述只用来在过线的技能里取舍，不算分。拿 diff 对照这些信息判断这次任务属于哪个技能；" +
			"哪个都不过线，就按通用思路审计，不必硬套。\n")
	}
	if get != nil {
		step := 1
		if list != nil {
			step = 3
		}
		idArg := "它的 id"
		for _, p := range skillParams(get) {
			if p.required {
				idArg = "`" + p.name + "`"
				break
			}
		}
		text := "调 `" + skillToolGet + "`，把该技能的 `id` 作为 " + idArg + " 传入，取回的就是检查清单，按它开始审计。"
		if _, hasPrompt := skillCatalogFields(); hasPrompt {
			text = "调 `" + skillToolGet + "`，把该技能的 `id` 作为 " + idArg +
				" 传入，返回的 `prompt` 就是检查清单，按它开始审计。"
		}
		// 「judge_commit 可传 skill_ids」只在注册表真的声明了这个参数时才写：
		// 没声明却教 agent 传，参数会被静默忽略。
		if judge := byName[skillToolJudge]; judge != nil && skillDeclaresParam(judge, "skill_ids") {
			text += "走平台模型判定时，`" + skillToolJudge + "` 可传 `skill_ids` 显式指定技能。"
		}
		b.WriteString(strconv.Itoa(step) + ". **取清单**：" + text + "\n")
	}
	b.WriteString("\n")
	return true
}

// skillCatalogFields 按声明顺序返回技能目录项对外的 JSON 字段名。目录接口下发的就是
// SentinelSkill 去掉 prompt，所以这里反射结构体的 json tag，而不是手写一份字段清单：
// 技能目录加了字段，文档自动跟上。
func skillCatalogFields() (fields []string, hasPrompt bool) {
	t := reflect.TypeOf(SentinelSkill{})
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		switch name {
		case "", "-":
			continue
		case "prompt":
			hasPrompt = true
		default:
			fields = append(fields, name)
		}
	}
	return fields, hasPrompt
}

// skillCatalogFieldNotes 把要点的目录字段渲染成文档文本，按结构体声明顺序。
// 只写 skillFieldLabels 里有的字段；结构体里已经不存在的键会被跳过（测试另行报错）。
func skillCatalogFieldNotes() []string {
	fields, _ := skillCatalogFields()
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if label, ok := skillFieldLabels[f]; ok {
			out = append(out, "`"+f+"`（"+label+"）")
		}
	}
	return out
}

// skillErrorSection 写「错误契约」。识别列引的是服务端真实的报错文案
// （mcp_service.go 的权限门与各工具的 toolError），「…」代表随请求变化的部分；
// TestMCPSkillDocErrorContractMatchesRealErrors 会拿真实报错逐条核对。
func skillErrorSection(b *strings.Builder, byName map[string]*mcpToolHandler, no int) {
	rateLimited := (&ErrMCPRateLimited{RetryAfterSeconds: 30}).Error()
	sub := func(i int, title string) string { return skillSubHeading(no, i, title) }
	b.WriteString(skillHeading(no, skillTErrors) + "\n\n")
	b.WriteString("错误分两层：传输层看 HTTP 状态码；工具层永远是 HTTP 200，要看结果里的 `isError`。" +
		"两层都不表示「再试一次」，只有下表写明可以重试的才重试。\n\n")

	b.WriteString(sub(1, "传输层（HTTP 状态码，没有 JSON-RPC 结果）") + "\n\n")
	b.WriteString("| 信号 | 含义 | 应对 |\n| --- | --- | --- |\n")
	b.WriteString("| HTTP 401 | 没带 Key，或 Key 无效/已禁用/已过期 | 不要重试；请操作者换一把有效的 API Key |\n")
	b.WriteString("| HTTP 405 | 对 `/api/mcp` 发了 GET：本服务不做 SSE 推送 | 改用 POST 发 JSON-RPC |\n")
	b.WriteString("| HTTP 413 | 请求体超过 4 MiB | 拆小参数（如分批导入） |\n")
	b.WriteString("| HTTP 429 ＋ `Retry-After: <秒>` | 该 Key 本分钟的 `tools/call` 次数超限" +
		"（`initialize` / `ping` / `tools/list` 不计），响应体 error 形如「" + rateLimited + "」 | " +
		"不要立刻重试：等 `Retry-After` 指定的秒数再发，并降低并发。持续触顶请管理员调高配额或拆分 Key |\n")
	b.WriteString("| HTTP 202 | 通知（不带 id 的消息）已受理，没有响应体 | 正常现象，不是失败 |\n\n")

	b.WriteString(sub(2, "工具层（HTTP 200，`isError: true`，`content[0].text` 是中文说明）") + "\n\n")
	b.WriteString("| 语义 | 识别（text 片段） | 含义 | 应对 |\n| --- | --- | --- | --- |\n")
	b.WriteString("| not_found | 「不存在或不在该 API key 的授权范围内」 | 资源不存在，或存在于这把 Key 无权的资产组里。" +
		"平台刻意不区分，避免泄露别的资产组有没有某个资源 | 不要换 ID 猜。回到列表工具核对 ID 与所属资产组；确认无误就如实告知操作者「不存在或无权」 |\n")
	// 「先 list_projects 选项目」只是近路：没注册这个工具时退回通用说法，不虚指。
	pick := "核对资产组 ID 后"
	if byName["list_projects"] != nil {
		pick = "先 `list_projects` 选资产组，"
	}
	b.WriteString("| not_found | 「未绑定资产组的 API key 需要显式传 project_id」 | 「全部资产组」的 Key 调单个资产组的工具时没传 `project_id` | " +
		pick + "补上 `project_id` 重调——这类可以直接重试 |\n")
	// create_task 的同目标幂等以其注册表描述为准：描述里写了 duplicate=true 才提，
	// 实现与本文件不在同一笔改动里落地时也不会替它背书。
	dup := "| duplicate | 返回里带已有记录（如 `inserted: false`"
	dupMeaning := " | 命中了唯一性/幂等保护：同一仓库、同一密钥对同一提交的判定、同一分钟的计划触发都只算一次"
	if t := byName["create_task"]; t != nil && strings.Contains(t.Tool.Description, "duplicate=true") {
		dup += "、`duplicate=true`"
		dupMeaning += "；`create_task` 对同目标重复提交会返回既有任务并带 `duplicate=true`"
	}
	b.WriteString(dup + "）；或「已存在」「（并发重复）」" + dupMeaning +
		" | 复用返回的已有记录接着往下走；不要换参数反复提交 |\n")
	b.WriteString("| denied | 「该 API key 缺少 … 权限」「该 API key 缺少以下任一权限: …」 | Key 没有该工具声明的权限点 | " +
		"不要重试。确有需要，请管理员在 Key 上追加权限点 |\n")
	b.WriteString("| denied | 「该工具已被管理员停用」 | 管理员在 MCP 中心停用了这个工具 | 不要重试，告知操作者 |\n")
	b.WriteString("| denied | 「该 API key 只能访问资产组 …」「该工具只对「全部资产组」的 API key 开放」「不在该资产组的资产/种子范围内」 | " +
		"请求越出了 Key 的资产组边界，或该工具只对「全部资产组」的 Key 开放 | 只操作绑定资产组内的资源；确有需要请管理员换 Key |\n")
	b.WriteString("| denied | 「未启用（…enabled=false）」「未开启」 | 平台对应的能力开关没有打开 | 不要重试；告知操作者，由管理员评估后开启 |\n")
	b.WriteString("| bad_request | 「…必填」「参数格式错误」「…非法」 | 参数校验失败 | " +
		"按 `tools/list` 里该工具的参数 schema 修正后重调——这类可以直接重试 |\n")
	b.WriteString("| bad_request | 「解析工具参数失败」 | `tools/call` 的 `params` 本身不是合法 JSON | 修正 JSON 编码后重调——这类可以直接重试 |\n")
	b.WriteString("| unknown_tool | 「未知工具: …」 | 工具名不在注册表：拼错了，或来自别的版本 | 重新读 `tools/list`，只用列出的名字 |\n\n")

	b.WriteString(sub(3, "JSON-RPC 层（HTTP 200，顶层 `error` 对象）") + "\n\n")
	b.WriteString("| code | 含义 | 应对 |\n| --- | --- | --- |\n")
	b.WriteString("| -32700 | 请求体不是合法 JSON | 检查请求体编码 |\n")
	b.WriteString("| -32600 | `jsonrpc` 字段存在但不是 `2.0`，或缺少 `method` | 修正请求 |\n")
	b.WriteString("| -32601 | 方法名未知：本服务只实现 `initialize` / `ping` / `tools/list` / `tools/call` | 不要调用资源、提示词类方法 |\n")
	b.WriteString("| -32603 | 服务端内部错误 | 带上 message 告知操作者，稍后重试一次 |\n")
}

func skillBacktick(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, "`"+s+"`")
	}
	return out
}

// skillYAMLQuote 把文本包成 YAML 双引号标量。
func skillYAMLQuote(s string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\""
}

type skillParam struct {
	name     string
	prop     map[string]any
	required bool
}

// skillParams 按稳定顺序取参数：必填在前（按 schema.required 的顺序），其余按字母序。
// InputSchema.properties 是 map，遍历顺序随机；不排序文档每次都会不一样。
func skillParams(h *mcpToolHandler) []skillParam {
	props, _ := h.Tool.InputSchema["properties"].(map[string]any)
	required := skillStringList(h.Tool.InputSchema["required"])
	out := make([]skillParam, 0, len(props))
	for _, name := range required {
		m, _ := props[name].(map[string]any)
		out = append(out, skillParam{name: name, prop: m, required: true})
	}
	rest := make([]string, 0, len(props))
	for name := range props {
		if !slices.Contains(required, name) {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	for _, name := range rest {
		m, _ := props[name].(map[string]any)
		out = append(out, skillParam{name: name, prop: m})
	}
	return out
}

// skillStringList 兼容进程内构造（[]string）与 JSON 反序列化（[]any）两种形态。
func skillStringList(v any) []string {
	switch t := v.(type) {
	case []string:
		return append([]string(nil), t...)
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			out = append(out, skillScalar(e))
		}
		return out
	}
	return nil
}

// skillScalar 渲染 schema 里的标量；JSON 反序列化的数字是 float64，整数值不带小数点。
func skillScalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	}
	return fmt.Sprint(v)
}
