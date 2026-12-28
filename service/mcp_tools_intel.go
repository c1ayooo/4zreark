package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// mcp_tools_intel.go —— 统一情报实体的 MCP 工具组（对话模块方案 §2.2）。
//
// 六个工具挂进 toolRegistry() 后自动纳入三处治理：工具总闸（mcp_governance_service
// 的 ToolMetas 全量注册表）、tools/list 的 scope 过滤、SKILL.md 的能力域归档。
// 统一实体口径只有一条：只看 vp_id 非空的实体（repo.IntelFilter.EntitiesOnly）——
// 被归并器吸收的源记录行不是实体，绝不从这个工具面漏出去。
//
// 两条硬边界（AGENTS 硬规则 3/5）：
//   - PoC 正文按文本返回（截断 12KB），没有任何执行入口；本组不提供修改成熟度
//     或验真状态的工具，唯一带 intel:write 的是 request_intel_analysis（触发 AI
//     研判），且要同时持有 llm:invoke 并受 intel.analysis.enabled（默认关）约束。
//   - 严重度 / 成熟度 / 分层 / 排序全部走白名单校验，排序键由 repo 内插，
//     用户输入不进 SQL。

const (
	// mcpIntelPageSizeMax 是本组列表工具的单页上限（方案 §2.2：page_size ≤ 50；
	// 比 HTTP 面的 100 更紧，对话上下文按 token 预算组装，大页只会白耗预算）。
	mcpIntelPageSizeMax = 50
	// mcpIntelContentMaxBytes 是 PoC 正文与研判报告的返回截断（12KB，与对话
	// 上下文的单条工具结果预算一致，方案 §1/§2.2）。
	mcpIntelContentMaxBytes = 12 * 1024
	// mcpIntelArchiveRoot 是归档快照的本地根目录（契约 §A.4，与 api 包的
	// intelArchiveRoot、service/intel_archive.go 同一约定；storage_path 是相对
	// 进程工作目录的路径，读取前经 ResolveSnapshotPath 校验落在根目录内）。
	mcpIntelArchiveRoot = "data/intel/archives"
	// mcpIntelSnapshotMaxFiles 是目录型快照列举的条目上限（与 api 包同值口径）。
	mcpIntelSnapshotMaxFiles = 500
	// mcpIntelAnalyzeTimeout 是 request_intel_analysis 的墙钟上限（研判同步
	// 120s 级，见 api/intel_v2_handler.go Analyze 注释；给余量防慢模型悬挂）。
	mcpIntelAnalyzeTimeout = 150 * time.Second
)

// 本组的参数白名单（值集与 api/intel_v2_handler.go 同一套口径，这里复制为
// service 层常量——api import service，方向不允许反过来共享）。
var (
	mcpIntelSeverities = map[string]bool{
		"critical": true, "high": true, "medium": true, "low": true, "unknown": true,
	}
	mcpIntelMaturities  = map[string]bool{"T0": true, "T1": true, "T2": true, "T3": true, "T4": true}
	mcpIntelSorts       = map[string]bool{"": true, "cve": true, "urgency": true, "first_seen": true, "created": true}
	mcpIntelTiers       = map[string]bool{"all": true, "t4": true, "t2t4": true, "hunting": true, "t0": true}
	mcpIntelPocKinds    = map[string]bool{"nuclei_yaml": true, "script": true, "http_pair": true, "advisory": true}
	mcpIntelPocPurposes = map[string]bool{"": true, "attack": true, "verify": true}
	mcpIntelAuditStates = map[string]bool{"": true, "pending": true, "pass": true, "suspicious": true, "dangerous": true}
	mcpIntelYearRe      = regexp.MustCompile(`^\d{4}$`)
)

// mcpUserIDCtxKey 是对话主体在 ctx 里携带当前用户 ID 的键（方案 §2.1：用户身份
// 走 ctx，不进虚拟 key）。Run 签名只有 (ctx, key, args)，用户私有的查询
// （命中我方、词库命中）从这里取身份；外部 API key 路径没有这个值，
// 需要用户身份的分支会明确报错，绝不静默退化成「看全部」。
type mcpUserIDCtxKey struct{}

// WithMCPUserID 由对话工具循环（chat 来源的适配层）在调用 Dispatch 前注入
// 当前平台用户 ID；外部 API key 路径不注入。
func WithMCPUserID(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, mcpUserIDCtxKey{}, userID)
}

// MCPUserIDFromCtx 读当前用户 ID；无对话主体身份时返回空串。
func MCPUserIDFromCtx(ctx context.Context) string {
	v, _ := ctx.Value(mcpUserIDCtxKey{}).(string)
	return v
}

// mcpIntelAnalyzer 是 request_intel_analysis 的执行接缝（与 mcpGovernance /
// mcpAuditSink 同款）。默认实现把「实体解析 → 研判」作为整体：不存在的引用、
// 未归并的源记录在这里挡住，不消耗模型调用；解析出的 vp_id 带 150s 墙钟交
// 契约构造 NewIntelAnalysisService().Analyze。离线单测注入受控实现
// （AGENTS §6.4，LLM 调用不真发请求）。
var mcpIntelAnalyzer = func(ctx context.Context, ref string) (*IntelAnalysisResult, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	it, err := mcpIntelEntity(ctx, r, ref)
	if err != nil {
		return nil, err
	}
	if it.VPID == "" {
		return nil, errors.New("该情报尚未归并成统一实体（没有 VP 编号），请先运行归并")
	}
	actx, cancel := context.WithTimeout(ctx, mcpIntelAnalyzeTimeout)
	defer cancel()
	return NewIntelAnalysisService().Analyze(actx, it.VPID)
}

// intelTools 是威胁情报工具组；Scopes 全满足语义，request_intel_analysis
// 同时要求 intel:write 与 llm:invoke（缺一即拒，见 Dispatch 的 scope 校验）。
func (s *MCPService) intelTools() []mcpToolHandler {
	return []mcpToolHandler{
		{
			Tool: mcpTool{
				Name:  "search_intel",
				Title: "情报实体检索",
				Description: "分页检索统一情报实体（只读；只含已归并的实体，vp_id 非空）。参数全部白名单：" +
					"severity=critical/high/medium/low/unknown；maturity=T0..T4；tier 分层=all/t4/t2t4/hunting/t0" +
					"（hunting=高危待捕：critical/high 且成熟度<T2，该档忽略其它筛选，按紧迫度降序）；" +
					"mine=true 只看命中我方资产（需要对话主体身份，按当前用户的关注词库与系统级资产命中过滤）；" +
					"year=四位年份（按首次收录）；sort=cve（编号新→旧）/urgency/first_seen/created；" +
					"page_size 最大 50。每条返回 vp_id/cve/title/severity/maturity/urgency/kev/epss/summary_zh/" +
					"first_seen_at/mine_hit 等投影字段。先 search_intel 找到 vp_id，再用 get_intel 下钻详情、" +
					"list_intel_pocs 看载体。",
				InputSchema: inputSchema(map[string]any{
					"q":         map[string]any{"type": "string", "description": "关键字，匹配标题/描述/CVE 编号"},
					"severity":  map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "unknown"}, "description": "严重度过滤"},
					"maturity":  map[string]any{"type": "string", "enum": []string{"T0", "T1", "T2", "T3", "T4"}, "description": "成熟度精确过滤（T0 公告 / T1 线索 / T2 归档 / T3 权威 / T4 实战验真）；显式 maturity 优先于 tier 翻译"},
					"tier":      map[string]any{"type": "string", "enum": []string{"all", "t4", "t2t4", "hunting", "t0"}, "description": "分层芯片：t4=已验真、t2t4=已归档及以上、hunting=高危待捕（忽略其它筛选）、t0=仅有公告"},
					"mine":      map[string]any{"type": "boolean", "description": "true=只看命中我方资产的实体（仅对话主体可用：按当前用户身份过滤）"},
					"year":      map[string]any{"type": "string", "description": "四位年份 YYYY，按首次收录年份过滤"},
					"sort":      map[string]any{"type": "string", "enum": []string{"cve", "urgency", "first_seen", "created"}, "description": "排序：cve=编号新→旧；urgency=紧迫度降序；first_seen=新收录在前；created=入库时间"},
					"page":      map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": mcpIntelPageSizeMax, "default": 10},
				}),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeIntelRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelSearch(ctx, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "get_intel",
				Title: "情报实体详情",
				Description: "按 vp_id 取一个统一情报实体的全投影 ＋ 外部编号别名表（只读）。vp_id 也收源 unique_key" +
					"（先按 vp_id 查，未命中按源键兜底）。返回 entity{vp_id,cve,title,description,severity,maturity," +
					"urgency,kev,epss,cvss,summary_zh,verify_form,affected,tags,references,source_url,mine_hit,…} 与 " +
					"aliases[{id_type,id_value,source}]。尚未归并的源记录（vp_id 为空）不在此工具面内，会明确报错。下钻载体用 list_intel_pocs。",
				InputSchema: inputSchema(map[string]any{
					"vp_id": map[string]any{"type": "string", "description": "VP 编号（VP-YYYY-NNNNNN）或源 unique_key"},
				}, "vp_id"),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeIntelRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelGet(ctx, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "list_intel_pocs",
				Title: "情报载体列表",
				Description: "列出一个统一情报实体下的 PoC / 模板 / 脚本 / HTTP 报文载体索引（只读）。过滤参数全白名单：" +
					"kind=nuclei_yaml/script/http_pair/advisory；purpose=attack/verify；audit_state=pending/pass/suspicious/dangerous；" +
					"page_size 最大 50。include_content=true 时随每条附最新归档快照的文本正文（目录型快照带 path 取单文件、" +
					"省略则返回文件清单），正文按文本返回并截断到 12KB——只供静态阅读与研判，平台不执行任何 PoC 内容。" +
					"尚未归档的载体没有正文（content 为空）。需要人工复核时引导用户到情报详情页，不要替用户「运行」任何脚本。",
				InputSchema: inputSchema(map[string]any{
					"vp_id":           map[string]any{"type": "string", "description": "VP 编号或源 unique_key（来自 search_intel / get_intel）"},
					"kind":            map[string]any{"type": "string", "enum": []string{"nuclei_yaml", "script", "http_pair", "advisory"}, "description": "载体类型"},
					"purpose":         map[string]any{"type": "string", "enum": []string{"attack", "verify"}, "description": "用途：attack=攻击 / verify=验证"},
					"audit_state":     map[string]any{"type": "string", "enum": []string{"pending", "pass", "suspicious", "dangerous"}, "description": "防投毒审计结论"},
					"include_content": map[string]any{"type": "boolean", "description": "true=附最新归档快照的文本正文（12KB 截断）"},
					"path":            map[string]any{"type": "string", "description": "快照为目录时的相对文件路径；可先 include_content=true 省略 path 拿文件清单"},
					"page":            map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size":       map[string]any{"type": "integer", "minimum": 1, "maximum": mcpIntelPageSizeMax, "default": 10},
				}, "vp_id"),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeIntelRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelListPocs(ctx, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "list_intel_asset_matches",
				Title: "命中我方资产记录",
				Description: "查询「情报 × 我方资产」的命中记录（只读，用户私有）。两种用法：" +
					"① 传 vp_id：该实体上「当前用户的命中 ＋ 系统级资产命中」；② 不传：当前用户词库命中的分页列表" +
					"（需要对话主体身份，外部 API key 无用户身份会明确报错）。返回体附 status 状态卡" +
					"（词库命中数 / 资产命中数 / 站点数 / 产品规则数 / 值得关注实体数），" +
					"空状态时提示用户去「威胁情报 → 关注与订阅 → 关注清单」配置。命中只产事件，不代表漏洞存在。",
				InputSchema: inputSchema(map[string]any{
					"vp_id":     map[string]any{"type": "string", "description": "可选；传则查该实体的命中"},
					"page":      map[string]any{"type": "integer", "minimum": 1, "default": 1},
					"page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": mcpIntelPageSizeMax, "default": 10},
				}),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeIntelRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelListMatches(ctx, args)
			},
		},
		{
			Tool: mcpTool{
				Name:  "get_intel_stats",
				Title: "威胁情报态势",
				Description: "威胁情报态势一次取全（只读，无参数）：实体总数、严重度分布、成熟度分布、高危待捕数、" +
					"KEV 在野利用数、疑似投毒预警数、噪音拦截数、归档载体数与占用、CVSS/EPSS 覆盖。适合作为情报问题的开场：先看态势，" +
					"再用 search_intel 定向下钻。",
				InputSchema: inputSchema(map[string]any{}),
				Annotations: readOnlyAnnotations(),
			},
			Scopes: []string{ScopeIntelRead},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelStats(ctx)
			},
		},
		{
			Tool: mcpTool{
				Name:  "request_intel_analysis",
				Title: "触发 AI 研判",
				Description: "对一个统一情报实体同步跑一次 AI 研判（写操作：产出五段结构 Markdown 报告、质量分、投毒风险并落库）。" +
					"约束三道闸：① 本工具需要 intel:write ＋ llm:invoke 两个权限点；② 平台开关 intel.analysis.enabled 默认关，" +
					"未开启时返回明确中文错误（管理员在威胁情报设置里开启）；③ 一次会话至多触发一次。耗时可达分钟级。" +
					"返回 report_md（12KB 截断）/quality_score/poison_risk/summary_zh/usage/ai_generated=true——" +
					"这是 AI 生成内容，结论必须与情报证据对应后才能采信；研判的模型用量按用途 intel_report 另账记录，不计入对话每日额度。",
				InputSchema: inputSchema(map[string]any{
					"vp_id": map[string]any{"type": "string", "description": "VP 编号或源 unique_key（来自 search_intel / get_intel）"},
				}, "vp_id"),
				Annotations: writeAnnotations(false),
			},
			Scopes: []string{ScopeIntelWrite, ScopeLLMInvoke},
			Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult {
				return s.intelRequestAnalysis(ctx, args)
			},
		},
	}
}

// ---------------------------------------------------------------- 参数归一与白名单

// mcpIntelPage 归一分页：page<1→1，page_size<1→10；超过上限报错而不是静默截断
// ——对 agent 来说「传 500 拿到 50 条却按 500 翻页」比一次明确的拒绝更容易纠偏。
func mcpIntelPage(page, pageSize int) (int, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}
	if pageSize > mcpIntelPageSizeMax {
		return 0, 0, fmt.Errorf("page_size 最大 %d", mcpIntelPageSizeMax)
	}
	return page, pageSize, nil
}

// mcpIntelTierFilter 把 tier 分层芯片翻译成 maturity/min_maturity 条件（契约 §B.1：
// 翻译放调用侧，repo 不消费 Tier 字段）；hunting=true 时列表分流到 ListHunting。
func mcpIntelTierFilter(tier string) (maturity, minMaturity string, hunting bool) {
	switch tier {
	case "t4":
		return "T4", "", false
	case "t2t4":
		return "", "T2", false
	case "t0":
		return "T0", "", false
	case "hunting":
		return "", "", true
	default: // all / 空
		return "", "", false
	}
}

// mcpIntelSearchArgs 是 search_intel 的入参。
type mcpIntelSearchArgs struct {
	Q        string `json:"q"`
	Severity string `json:"severity"`
	Maturity string `json:"maturity"`
	Tier     string `json:"tier"`
	Mine     bool   `json:"mine"`
	Year     string `json:"year"`
	Sort     string `json:"sort"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// mcpIntelSearchFilter 把 search_intel 入参收口成仓储过滤器（纯函数，离线可测）。
// 统一实体口径在这里钉死：EntitiesOnly 恒为 true。uid 是当前用户 ID（可空）。
func mcpIntelSearchFilter(args mcpIntelSearchArgs, uid string) (repo.IntelFilter, bool, error) {
	if args.Severity != "" && !mcpIntelSeverities[args.Severity] {
		return repo.IntelFilter{}, false, errors.New("severity 只能是 critical/high/medium/low/unknown")
	}
	if args.Maturity != "" && !mcpIntelMaturities[args.Maturity] {
		return repo.IntelFilter{}, false, errors.New("maturity 只能是 T0..T4")
	}
	if !mcpIntelSorts[args.Sort] {
		return repo.IntelFilter{}, false, errors.New("sort 只能是 cve/urgency/first_seen/created")
	}
	if args.Tier != "" && !mcpIntelTiers[args.Tier] {
		return repo.IntelFilter{}, false, errors.New("tier 只能是 all/t4/t2t4/hunting/t0")
	}
	if args.Year != "" && !mcpIntelYearRe.MatchString(args.Year) {
		return repo.IntelFilter{}, false, errors.New("year 只能是四位年份")
	}
	page, pageSize, err := mcpIntelPage(args.Page, args.PageSize)
	if err != nil {
		return repo.IntelFilter{}, false, err
	}

	// 分层翻译：显式 maturity 优先于 tier 翻译结果（与 HTTP 列表同口径）。
	tierMaturity, tierMinMaturity, hunting := mcpIntelTierFilter(args.Tier)
	maturity := args.Maturity
	minMaturity := ""
	if maturity == "" {
		minMaturity = tierMinMaturity
	} else {
		tierMaturity = maturity
	}
	f := repo.IntelFilter{
		Keyword:      strings.TrimSpace(args.Q),
		Maturity:     tierMaturity,
		MinMaturity:  minMaturity,
		Severity:     args.Severity,
		Year:         args.Year,
		Sort:         args.Sort,
		Page:         page,
		PageSize:     pageSize,
		EntitiesOnly: true, // 统一实体口径：被吸收的源记录行不进结果
	}
	if args.Mine {
		if uid == "" {
			return repo.IntelFilter{}, false, errors.New("mine 过滤需要当前用户身份（对话主体经上下文提供；外部 API key 无用户身份）")
		}
		f.MineOfUser = uid
	}
	return f, hunting, nil
}

// mcpIntelEntity 按 vp_id 取统一实体，未命中按源 unique_key 兜底（契约 §B.1，
// 与 api 的 intelEntityByRef 同款：旧通知/旧列表带的是源键，不兜底会误报不存在）。
func mcpIntelEntity(ctx context.Context, r *repo.Repo, ref string) (*repo.IntelRow, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("缺少 vp_id")
	}
	it, err := r.Intels().GetByVPID(ctx, ref)
	if err == nil {
		return it, nil
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, fmt.Errorf("查询情报实体失败: %w", err)
	}
	it, err = r.Intels().GetByUniqueKey(ctx, ref)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, errors.New("情报实体不存在")
		}
		return nil, fmt.Errorf("查询情报实体失败: %w", err)
	}
	return it, nil
}

// ---------------------------------------------------------------- 投影

// mcpIntelBrief 是列表行的实体投影（方案 §2.2：vp_id/title/severity/maturity/
// urgency/kev/epss/summary_zh/first_seen/mine_hit ＋ 检索定位所需的标识字段）。
func mcpIntelBrief(it *repo.IntelRow, mineHit bool) map[string]any {
	out := map[string]any{
		"vp_id":       it.VPID,
		"unique_key":  it.UniqueKey,
		"cve":         it.CVE,
		"title":       it.Title,
		"severity":    it.Severity,
		"maturity":    it.Maturity,
		"urgency":     it.Urgency,
		"kev":         it.Kev,
		"verify_form": it.VerifyForm,
		"poison_risk": it.PoisonRisk,
		"source_name": it.SourceName,
		"created_at":  it.CreatedAt,
		"mine_hit":    mineHit,
	}
	if it.SummaryZh != "" {
		out["summary_zh"] = it.SummaryZh
	}
	if it.EpssSet {
		out["epss"] = it.Epss
		if it.EpssPercentile > 0 {
			out["epss_percentile"] = it.EpssPercentile
		}
	}
	if !it.FirstSeenAt.IsZero() {
		out["first_seen_at"] = it.FirstSeenAt
	}
	if !it.KevDateAdded.IsZero() {
		out["kev_date_added"] = it.KevDateAdded
	}
	return out
}

// mcpIntelFull 是详情投影：brief 全量 ＋ 正文与富化列。
func mcpIntelFull(it *repo.IntelRow, mineHit bool) map[string]any {
	out := mcpIntelBrief(it, mineHit)
	tags := it.Tags
	if tags == nil {
		tags = []string{}
	}
	refs := it.References
	if refs == nil {
		refs = []string{}
	}
	out["description"] = it.Description
	out["disclosure"] = it.Disclosure
	out["solutions"] = it.Solutions
	out["source"] = it.Source
	out["source_url"] = it.SourceURL
	out["tags"] = tags
	out["references"] = refs
	out["lab_only"] = it.LabOnly
	out["updated_at"] = it.UpdatedAt
	if it.CVSSScore > 0 {
		out["cvss_score"] = it.CVSSScore
		if it.CVSSVector != "" {
			out["cvss_vector"] = it.CVSSVector
		}
	}
	if len(it.CWEs) > 0 {
		out["cwes"] = it.CWEs
	}
	if len(it.Affected) > 0 {
		out["affected"] = it.Affected
	}
	if !it.EnrichedAt.IsZero() {
		out["enriched_at"] = it.EnrichedAt
		out["has_poc"] = len(it.GithubPoc) > 0
	}
	if it.AiQualityScore >= 0 {
		out["ai_quality_score"] = it.AiQualityScore
	}
	return out
}

// mcpIntelHitRow 是一条命中记录的投影（watch_hits 行）。
func mcpIntelHitRow(h *repo.WatchHitRow) map[string]any {
	return map[string]any{
		"id":         h.ID,
		"intel_id":   h.IntelID,
		"match_type": h.MatchType,
		"slug":       h.Slug,
		"word":       h.Word,
		"site_id":    h.SiteID,
		"project_id": h.ProjectID,
		"evidence":   h.Evidence,
		"matched_at": h.MatchedAt,
	}
}

// ---------------------------------------------------------------- 工具实现

// intelSearch 实现 search_intel。命中我方的行级标记走 CountByIntelIDsForUser
// （个人命中 ＋ 系统级资产命中，别人的关注词不算——AGENTS 硬规则 7）。
func (s *MCPService) intelSearch(ctx context.Context, raw json.RawMessage) *mcpToolResult {
	var args mcpIntelSearchArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	uid := MCPUserIDFromCtx(ctx)
	f, hunting, err := mcpIntelSearchFilter(args, uid)
	if err != nil {
		return toolError(err.Error())
	}
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()

	var items []*repo.IntelRow
	var total int64
	if hunting {
		items, total, err = r.Intels().ListHunting(ctx, f.PageSize, (f.Page-1)*f.PageSize)
	} else {
		items, total, err = r.Intels().List(ctx, f)
	}
	if err != nil {
		return toolError("查询情报实体失败: " + err.Error())
	}

	ids := make([]int64, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	mine, err := r.WatchHits().CountByIntelIDsForUser(ctx, uid, ids)
	if err != nil {
		return toolError("统计命中失败: " + err.Error())
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, mcpIntelBrief(it, mine[it.ID] > 0))
	}
	return toolOK(map[string]any{
		"items": out, "total": total, "page": f.Page, "page_size": f.PageSize,
	})
}

// intelGet 实现 get_intel：实体全投影 ＋ 别名表 ＋ 命中我方标记。
func (s *MCPService) intelGet(ctx context.Context, raw json.RawMessage) *mcpToolResult {
	var args struct {
		VPID string `json:"vp_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if strings.TrimSpace(args.VPID) == "" {
		return toolError("缺少 vp_id")
	}
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()
	it, err := mcpIntelEntity(ctx, r, args.VPID)
	if err != nil {
		return toolError(err.Error())
	}
	if it.VPID == "" {
		// 统一实体口径：vp_id 为空的行是被吸收的源记录，不进工具面。
		return toolError("该情报尚未归并成统一实体（没有 VP 编号），请先运行归并")
	}
	uid := MCPUserIDFromCtx(ctx)
	mineHit, err := r.WatchHits().ExistsForUserIntel(ctx, uid, it.ID)
	if err != nil {
		return toolError("统计命中失败: " + err.Error())
	}
	aliases, err := r.IntelAliases().ListByIntelID(ctx, it.ID)
	if err != nil {
		return toolError("查询外部编号失败: " + err.Error())
	}
	aliasOut := make([]map[string]any, 0, len(aliases))
	for _, a := range aliases {
		aliasOut = append(aliasOut, map[string]any{"id_type": a.IDType, "id_value": a.IDValue, "source": a.Source})
	}
	return toolOK(map[string]any{
		"entity":  mcpIntelFull(it, mineHit),
		"aliases": aliasOut,
	})
}

// mcpIntelSnapshotFile 把用户给的目录内相对路径限制在 base 之内：拒绝 ..、
// 绝对路径与反斜杠（与 api 包 resolveArchivePath 同语义，路径穿越拒绝，硬规则 2）。
func mcpIntelSnapshotFile(base, name string) (string, bool) {
	if name == "" || strings.Contains(name, "..") || strings.Contains(name, "\\") ||
		strings.HasPrefix(name, "/") || filepath.IsAbs(name) {
		return "", false
	}
	full := filepath.Join(base, filepath.FromSlash(filepath.Clean(name)))
	if full == base {
		return "", false
	}
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return full, true
}

// intelSnapshotContent 读取一份归档快照的文本内容（12KB 截断，PoC 只按文本处理，
// 硬规则 3）。root 是归档根目录（相对进程工作目录，内部转绝对路径）；
// 目录型快照省略 name 时返回文件清单。文件缺失按业务态返回（err 为「缺失」类
// 提示），不按系统故障处理。
func intelSnapshotContent(root string, snap *repo.IntelPocSnapshotRow, name string) (string, bool, []string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false, nil, errors.New("解析归档根目录失败: " + err.Error())
	}
	base, err := ResolveSnapshotPath(snap.StoragePath, absRoot)
	if err != nil {
		return "", false, nil, errors.New("归档快照路径不合法")
	}
	info, err := os.Stat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil, errors.New("归档快照文件缺失（可能已被清理）")
		}
		return "", false, nil, fmt.Errorf("读取归档快照失败: %w", err)
	}
	target := base
	if info.IsDir() {
		if name == "" {
			entries, lerr := os.ReadDir(base)
			if lerr != nil {
				return "", false, nil, fmt.Errorf("读取归档目录失败: %w", lerr)
			}
			files := make([]string, 0, len(entries))
			for i, e := range entries {
				if i >= mcpIntelSnapshotMaxFiles {
					break
				}
				files = append(files, e.Name())
			}
			return "", false, files, nil
		}
		t, ok := mcpIntelSnapshotFile(base, name)
		if !ok {
			return "", false, nil, errors.New("path 不合法")
		}
		target = t
	}
	data, rerr := os.ReadFile(target)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return "", false, nil, errors.New("文件不存在")
		}
		return "", false, nil, fmt.Errorf("读取文件失败: %w", rerr)
	}
	text := truncateUTF8(string(data), mcpIntelContentMaxBytes)
	return text, len(text) < len(data), nil, nil
}

// mcpIntelPocsArgs 是 list_intel_pocs 的入参。
type mcpIntelPocsArgs struct {
	VPID           string `json:"vp_id"`
	Kind           string `json:"kind"`
	Purpose        string `json:"purpose"`
	AuditState     string `json:"audit_state"`
	IncludeContent bool   `json:"include_content"`
	Path           string `json:"path"`
	Page           int    `json:"page"`
	PageSize       int    `json:"page_size"`
}

// intelListPocs 实现 list_intel_pocs：载体索引 ＋ 可选的快照文本正文。
func (s *MCPService) intelListPocs(ctx context.Context, raw json.RawMessage) *mcpToolResult {
	var args mcpIntelPocsArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if strings.TrimSpace(args.VPID) == "" {
		return toolError("缺少 vp_id")
	}
	if args.Kind != "" && !mcpIntelPocKinds[args.Kind] {
		return toolError("kind 只能是 nuclei_yaml/script/http_pair/advisory")
	}
	if !mcpIntelPocPurposes[args.Purpose] {
		return toolError("purpose 只能是 attack/verify")
	}
	if args.AuditState != "" && !mcpIntelAuditStates[args.AuditState] {
		return toolError("audit_state 只能是 pending/pass/suspicious/dangerous")
	}
	page, pageSize, err := mcpIntelPage(args.Page, args.PageSize)
	if err != nil {
		return toolError(err.Error())
	}
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()
	it, err := mcpIntelEntity(ctx, r, args.VPID)
	if err != nil {
		return toolError(err.Error())
	}
	if it.VPID == "" {
		return toolError("该情报尚未归并成统一实体（没有 VP 编号），请先运行归并")
	}
	pocs, total, err := r.IntelPocs().ListPocs(ctx, it.ID, repo.IntelPocFilter{
		Kind: args.Kind, Purpose: args.Purpose, AuditState: args.AuditState,
		Page: page, PageSize: pageSize,
	})
	if err != nil {
		return toolError("查询载体失败: " + err.Error())
	}
	items := make([]map[string]any, 0, len(pocs))
	for _, p := range pocs {
		row := map[string]any{
			"id": p.ID, "kind": p.Kind, "purpose": p.Purpose, "origin": p.Origin,
			"external_key": p.ExternalKey, "title": p.Title,
			"repo_full_name": p.RepoFullName, "repo_path": p.RepoPath,
			"url": p.URL, "stars": p.Stars, "verdict": p.Verdict, "triage_score": p.TriageScore,
			"audit_state": p.AuditState, "verified": p.Verified, "lang": p.Lang, "best": p.Best,
			"created_at": p.CreatedAt, "updated_at": p.UpdatedAt,
		}
		if !p.VerifiedAt.IsZero() {
			row["verified_at"] = p.VerifiedAt
		}
		if args.IncludeContent {
			snaps, serr := r.IntelPocs().ListSnapshots(ctx, p.ID)
			switch {
			case serr != nil:
				row["content_error"] = "查询归档快照失败: " + serr.Error()
			case len(snaps) == 0:
				row["content"] = nil
				row["content_note"] = "载体尚未归档，没有可读的快照"
			default:
				text, truncated, files, cerr := intelSnapshotContent(mcpIntelArchiveRoot, snaps[0], args.Path)
				switch {
				case cerr != nil:
					row["content_error"] = cerr.Error()
				case files != nil:
					row["files"] = files
					row["content_note"] = "目录型快照：用 path 参数取单个文件的文本"
				default:
					row["content"] = text
					row["truncated"] = truncated
					row["snapshot_id"] = snaps[0].ID
				}
			}
		}
		items = append(items, row)
	}
	return toolOK(map[string]any{
		"entity":    map[string]any{"vp_id": it.VPID, "title": it.Title, "cve": it.CVE},
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"note":      "载体正文按文本返回（12KB 截断），仅供静态阅读；平台不执行任何 PoC 内容",
	})
}

// mcpIntelMatchesArgs 是 list_intel_asset_matches 的入参。
type mcpIntelMatchesArgs struct {
	VPID     string `json:"vp_id"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// intelListMatches 实现 list_intel_asset_matches。用户身份只来自 ctx（方案 §2.1），
// 参数里没有 user_id——别人的关注词命中是用户私有数据（AGENTS 硬规则 7）。
func (s *MCPService) intelListMatches(ctx context.Context, raw json.RawMessage) *mcpToolResult {
	var args mcpIntelMatchesArgs
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	page, pageSize, err := mcpIntelPage(args.Page, args.PageSize)
	if err != nil {
		return toolError(err.Error())
	}
	uid := MCPUserIDFromCtx(ctx)
	if args.VPID == "" && uid == "" {
		return toolError("查询当前用户的词库命中需要用户身份（对话主体经上下文提供；外部 API key 请改用 vp_id 查单实体命中）")
	}
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()

	wordHits, assetHits, sites, products, notable, err := r.IntelMatch().MatchStatusCounts(ctx, uid)
	if err != nil {
		return toolError("统计命中状态失败: " + err.Error())
	}
	status := map[string]any{
		"word_hits": wordHits, "asset_hits": assetHits, "sites": sites,
		"products": products, "notable": notable,
		"note": "空状态请到「威胁情报 → 关注与订阅 → 关注清单」配置关注词与内置分组",
	}

	if args.VPID != "" {
		it, err := mcpIntelEntity(ctx, r, args.VPID)
		if err != nil {
			return toolError(err.Error())
		}
		if it.VPID == "" {
			return toolError("该情报尚未归并成统一实体（没有 VP 编号），请先运行归并")
		}
		hits, err := r.WatchHits().ListByIntelForUser(ctx, it.ID, uid, pageSize)
		if err != nil {
			return toolError("查询命中失败: " + err.Error())
		}
		rows := make([]map[string]any, 0, len(hits))
		for _, h := range hits {
			rows = append(rows, mcpIntelHitRow(h))
		}
		return toolOK(map[string]any{
			"entity": map[string]any{"vp_id": it.VPID, "title": it.Title, "cve": it.CVE},
			"hits":   rows, "truncated": len(hits) >= pageSize, "status": status,
		})
	}

	hits, total, err := r.WatchHits().ListByUser(ctx, uid, repo.WatchHitFilter{Page: page, PageSize: pageSize})
	if err != nil {
		return toolError("查询命中失败: " + err.Error())
	}
	rows := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		rows = append(rows, mcpIntelHitRow(h))
	}
	return toolOK(map[string]any{
		"hits": rows, "total": total, "page": page, "page_size": pageSize, "status": status,
	})
}

// intelStats 实现 get_intel_stats（组装口径与态势页 OverviewKpis 一致）。
func (s *MCPService) intelStats(ctx context.Context) *mcpToolResult {
	r := repo.Default()
	if r == nil {
		return toolError("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpAggregateTimeout)
	defer cancel()

	_, total, err := r.Intels().List(ctx, repo.IntelFilter{Page: 1, PageSize: 1, EntitiesOnly: true})
	if err != nil {
		return toolError("统计失败: " + err.Error())
	}
	sev, err := r.IntelStats().SeverityDist(ctx)
	if err != nil {
		return toolError("统计失败: " + err.Error())
	}
	mat, err := r.IntelStats().MaturityDist(ctx)
	if err != nil {
		return toolError("统计失败: " + err.Error())
	}
	if mat == nil {
		mat = map[string]int64{}
	}
	_, hunting, err := r.Intels().ListHunting(ctx, 1, 0)
	if err != nil {
		return toolError("统计失败: " + err.Error())
	}
	st, err := r.IntelStats().Overview(ctx)
	if err != nil {
		return toolError("统计失败: " + err.Error())
	}
	// 噪音拦截：最新审计结论为 suspicious / dangerous 的载体数（AGENTS §4.6 投毒口径）。
	var intercepted int64
	if latest, err := r.IntelStats().LatestAudits(ctx, 0); err == nil {
		for _, a := range latest {
			if a.RiskLevel == "suspicious" || a.RiskLevel == "dangerous" {
				intercepted++
			}
		}
	}
	bySev := make([]map[string]any, 0, len(sev))
	for _, sd := range sev {
		bySev = append(bySev, map[string]any{"severity": sd.Severity, "count": sd.Count})
	}
	return toolOK(map[string]any{
		"total":             total,
		"by_severity":       bySev,
		"maturity_dist":     mat,
		"hunting":           hunting,
		"archived_valid":    st.ArchivedValid,
		"archived_t4":       st.MaturityT4,
		"archived_t3":       st.MaturityT3,
		"archive_mb":        math.Round(float64(st.ArchiveBytes)/(1<<20)*100) / 100, // 保留两位小数
		"kev":               st.KEV,
		"poison_warning":    st.PoisonWarning,
		"noise_intercepted": intercepted,
		"cvss_covered":      st.CVSSCovered,
		"epss_covered":      st.EPSSCovered,
		"no_cve_sources":    st.NoCVESources,
		"note":              "只统计统一实体（vp_id 非空）；统计失败不冒充 0，缺段见错误信息",
	})
}

// intelRequestAnalysis 实现 request_intel_analysis（唯一 intel:write 工具）。
// 三道闸的顺序：scope（Dispatch 校验）→ 实体存在且已归并（接缝内解析，
// 不白烧模型调用）→ intel.analysis.enabled（Analyze 内部的总闸，缺省关）。
// 研判错误里的「未开启 / 未配置」是业务拒绝，原样透传；其余按系统故障包装。
func (s *MCPService) intelRequestAnalysis(ctx context.Context, raw json.RawMessage) *mcpToolResult {
	var args struct {
		VPID string `json:"vp_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	if strings.TrimSpace(args.VPID) == "" {
		return toolError("缺少 vp_id")
	}
	res, err := mcpIntelAnalyzer(ctx, args.VPID)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "未开启") || strings.Contains(msg, "未配置") {
			return toolError(msg)
		}
		return toolError("AI 研判失败: " + msg)
	}

	reportMD, truncated := res.ReportMD, false
	if len(res.ReportMD) > mcpIntelContentMaxBytes {
		reportMD = truncateUTF8(res.ReportMD, mcpIntelContentMaxBytes)
		truncated = true
	}
	return toolOK(map[string]any{
		"vp_id":         res.VPID,
		"report_md":     reportMD,
		"truncated":     truncated,
		"quality_score": res.QualityScore,
		"poison_risk":   res.PoisonRisk,
		"summary_zh":    res.SummaryZh,
		"usage":         res.Usage,
		"ai_generated":  true,
		"ai_note":       "本报告由平台模型生成（AI 标识），结论须与情报证据对应后采信",
		"quota_note":    "本次研判的模型用量按用途 intel_report 另账记录，不计入对话每日 token 额度",
	})
}
