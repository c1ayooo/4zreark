package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// ---------------------------------------------------------------- 取正文的辅助

// skillFindHeading 按章名找到二级标题整行（「## N. 章名」）。章号按实际渲染的章数排，
// 测试不写死。
func skillFindHeading(t *testing.T, doc, title string) string {
	t.Helper()
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "## ") && strings.HasSuffix(line, ". "+title) {
			return line
		}
	}
	t.Fatalf("文档缺少章节 %q", title)
	return ""
}

// skillFindSubHeading 按标题找到三级标题整行（「### N.M 标题（…）」），跳过编号按前缀匹配。
func skillFindSubHeading(t *testing.T, doc, title string) string {
	t.Helper()
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, "### ") {
			continue
		}
		rest := strings.TrimPrefix(line, "### ")
		if i := strings.IndexByte(rest, ' '); i > 0 && strings.HasPrefix(rest[i+1:], title) {
			return line
		}
	}
	t.Fatalf("文档缺少小节 %q", title)
	return ""
}

func skillHeadingLevel(line string) int {
	n := 0
	for n < len(line) && line[n] == '#' {
		n++
	}
	if n > 0 && n < len(line) && line[n] == ' ' {
		return n
	}
	return 0
}

// skillSection 取某个标题（整行）到下一个同级或更高级标题之间的正文；找不到标题返回空串。
func skillSection(doc, heading string) string {
	lines := strings.Split(doc, "\n")
	start := slices.Index(lines, heading)
	if start < 0 {
		return ""
	}
	level := skillHeadingLevel(heading)
	var out []string
	for _, line := range lines[start+1:] {
		if l := skillHeadingLevel(line); l > 0 && l <= level {
			break
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// skillLine 取正文里以 prefix 开头的那一行；没有返回空串。
func skillLine(section, prefix string) string {
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// skillCodeSpans 取文本里全部反引号包起来的片段。
func skillCodeSpans(s string) []string {
	var out []string
	for {
		i := strings.IndexByte(s, '`')
		if i < 0 {
			return out
		}
		rest := s[i+1:]
		j := strings.IndexByte(rest, '`')
		if j < 0 {
			return out
		}
		out = append(out, rest[:j])
		s = rest[j+1:]
	}
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------- 合成注册表

// skillFakeTool 造一个只带元数据的注册表项，用来喂渲染函数。
func skillFakeTool(name string, readOnly bool, scopes ...string) mcpToolHandler {
	ann := readOnlyAnnotations()
	if !readOnly {
		ann = writeAnnotations(false)
	}
	h := mcpToolHandler{
		Tool: mcpTool{
			Name: name, Title: "T-" + name, Description: "D-" + name,
			InputSchema: inputSchema(map[string]any{
				"project_id": map[string]any{"type": "integer", "minimum": 1},
				"page_size":  map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
				"kind":       map[string]any{"type": "string", "enum": []string{"site", "domain"}, "default": "site"},
				"view":       map[string]any{"type": "string", "enum": []string{"", "clues"}},
			}),
			Annotations: ann,
		},
		Run: func(ctx context.Context, key *repo.APIKey, args json.RawMessage) *mcpToolResult { return toolOK(nil) },
	}
	h.Scopes = scopes
	return h
}

// skillFakeAny 同 skillFakeTool（只读），但只声明「任一」权限。
func skillFakeAny(name string, any ...string) mcpToolHandler {
	h := skillFakeTool(name, true)
	h.Scopes = nil
	h.AnyScopes = any
	return h
}

// skillRegistry 里按名字取工具；没有返回 nil。
func skillRegistryGet(reg []mcpToolHandler, name string) *mcpToolHandler {
	if i := slices.IndexFunc(reg, func(h mcpToolHandler) bool { return h.Tool.Name == name }); i >= 0 {
		return &reg[i]
	}
	return nil
}

// ---------------------------------------------------------------- 索引 ↔ 注册表

// 索引里的一个工具出现在哪个域、哪一行（read ＝ 只读入口，write ＝ 写工具，stray ＝ 未归域）。
type skillIndexEntry struct {
	domain string
	kind   string
}

// skillParseIndex 解析「能力域索引」：工具名 → 所在域（「2.1 资产（…）」）与行。
func skillParseIndex(t *testing.T, doc string) map[string]skillIndexEntry {
	t.Helper()
	index := skillSection(doc, skillFindHeading(t, doc, "能力域索引"))
	entries := make(map[string]skillIndexEntry)
	domain := ""
	record := func(line, kind string) {
		for _, span := range skillCodeSpans(line) {
			if strings.ContainsAny(span, ":/…") { // 权限点、方法名与占位符不是工具
				continue
			}
			if prev, dup := entries[span]; dup {
				t.Errorf("工具 %s 在索引里出现两次（%s/%s 与 %s/%s）", span, prev.domain, prev.kind, domain, kind)
			}
			entries[span] = skillIndexEntry{domain: domain, kind: kind}
		}
	}
	for _, line := range strings.Split(index, "\n") {
		switch {
		case strings.HasPrefix(line, "### "):
			domain = strings.TrimPrefix(line, "### ")
		case strings.HasPrefix(line, "- 只读入口："):
			record(line, "read")
		case strings.HasPrefix(line, "- 写工具："):
			record(line, "write")
		case strings.HasPrefix(line, "- 其它："):
			record(line, "stray")
		}
	}
	return entries
}

// skillInDomain 判断索引条目是否落在某个域的小节里（小节标题以「N.M 域名（」开头）。
func skillInDomain(e skillIndexEntry, title string) bool {
	return strings.Contains(e.domain, " "+title+"（")
}

// 文档必须覆盖整张注册表：每个工具在索引里恰好出现一次，只读的进「只读入口」、
// 写的进「写工具」，开头声明的数量与注册表一致（数量是算出来的，不写死）。
func TestMCPSkillDocIndexMatchesRegistry(t *testing.T) {
	s := NewMCPService()
	reg := s.toolRegistry()
	doc := s.GenerateSkillDoc()
	entries := skillParseIndex(t, doc)

	read, write := 0, 0
	for _, h := range reg {
		e, ok := entries[h.Tool.Name]
		if !ok {
			t.Errorf("工具 %s 没有出现在索引里", h.Tool.Name)
			continue
		}
		if skillReadOnly(&h) {
			read++
			if e.kind != "read" {
				t.Errorf("只读工具 %s 应在「只读入口」行，实际 %s（%s）", h.Tool.Name, e.kind, e.domain)
			}
		} else {
			write++
			if e.kind != "write" {
				t.Errorf("写工具 %s 应在「写工具」行，实际 %s（%s）", h.Tool.Name, e.kind, e.domain)
			}
		}
	}
	for name := range entries {
		if skillRegistryGet(reg, name) == nil {
			t.Errorf("索引里的 %s 不在注册表里", name)
		}
	}
	want := fmt.Sprintf("当前共 %d 个工具（只读 %d、写 %d）", len(reg), read, write)
	if !strings.Contains(doc, want) {
		t.Errorf("文档应声明「%s」，与注册表一致", want)
	}

	// 归不进任何域的工具不能被文档藏起来：原样列进「未归域的工具」。
	orphan := renderSkillDoc([]mcpToolHandler{
		skillFakeTool("list_assets", true, ScopeAssetsRead),
		skillFakeTool("mystery_tool", true),
	})
	e := skillParseIndex(t, orphan)
	if got := e["mystery_tool"]; got.kind != "stray" || !strings.Contains(got.domain, "未归域") {
		t.Errorf("没有权限点的工具应列进「未归域的工具」，实际 %+v", got)
	}
	if e["list_assets"].kind != "read" {
		t.Errorf("有权限点的工具照常归域，实际 %+v", e["list_assets"])
	}
}

// 跨域工具落在哪个域是编辑决定，不能随 ScopeCatalog 或注册表的顺序漂：
// 附加权限点（scans:run / llm:invoke）不改变主域，「任一」权限的聚合工具由 Adopt 指定。
func TestMCPSkillDocDomainPlacement(t *testing.T) {
	s := NewMCPService()
	reg := s.toolRegistry()
	doc := s.GenerateSkillDoc()
	entries := skillParseIndex(t, doc)

	want := map[string]string{
		"probe_asset": "资产", "archive_lost": "资产", "recheck_assets": "资产",
		"list_projects": "资产", "get_project": "资产", "get_attack_surface_summary": "资产", "list_asset_groups": "资产",
		"execute_run":            "治理",
		"list_policies":          "任务与策略",
		"get_domain_info":        "即时扫描",
		"verify_vulnerability":   "漏洞",
		"get_enterprise_profile": "企业测绘",
		"sentinel_judge_commit":  "代码审计", "sentinel_generate_nuclei": "代码审计",
	}
	for tool, title := range want {
		if got := entries[tool].domain; !skillInDomain(entries[tool], title) {
			t.Errorf("工具 %s 应归入「%s」，实际在 %q", tool, title, got)
		}
	}

	// 域的权限点就是 ScopeCatalog 里该分组的 scope；每个域的分组都必须真实存在，
	// Adopt 不留已经下线的工具名。
	for _, d := range skillDomains {
		scopes := skillGroupScopes(d.Group)
		if len(scopes) == 0 {
			t.Errorf("能力域 %s 的分组 %q 不在 ScopeCatalog 里", d.Title, d.Group)
		}
		heading := skillFindSubHeading(t, doc, d.Title)
		if got := strings.Join(skillCodeSpans(heading), ","); got != strings.Join(scopes, ",") {
			t.Errorf("「%s」标题应列权限点 %v，实际标题 %q", d.Title, scopes, heading)
		}
		for _, name := range d.Adopt {
			if skillRegistryGet(reg, name) == nil {
				t.Errorf("能力域 %s 的 Adopt 引用了注册表里不存在的工具 %s", d.Title, name)
			}
		}
	}

	// 「仅对全部项目开放」是从工具说明推出来的：域内每个工具都写明才下这个结论；
	// 漏洞 / POC / 代码审计没有项目维度，三域都要写明。
	for name, e := range entries {
		section := skillSection(doc, "### "+e.domain)
		note := skillLine(section, "- 可见范围：")
		if h := skillRegistryGet(reg, name); h != nil && !strings.Contains(h.Tool.Description, "全部资产组") && note != "" {
			t.Errorf("「%s」里的 %s 没写明仅全部资产组，域不应下「可见范围」结论", e.domain, name)
		}
	}
	for _, title := range []string{"漏洞", "POC 模板", "代码审计"} {
		section := skillSection(doc, skillFindSubHeading(t, doc, title))
		if skillLine(section, "- 可见范围：") == "" {
			t.Errorf("「%s」域应写明仅对「全部资产组」的 Key 开放", title)
		}
	}
}

// 文档里点到的工具名必须在注册表里：agent 照着调一个不存在的工具只会拿到「未知工具」。
// 真注册表与合成注册表都查——后者能抓到「没注册却被正文点名」的虚指。
func skillAssertNoPhantomTools(t *testing.T, doc string, reg []mcpToolHandler) {
	t.Helper()
	known := make(map[string]bool, len(reg))
	for _, h := range reg {
		known[h.Tool.Name] = true
	}
	// 技能目录字段名长得像工具名（带下划线的小写词），按结构体真实字段放行。
	fields, _ := skillCatalogFields()
	nonTools := append(fields, "project_id", "skill_id", "skill_ids")
	for _, span := range skillCodeSpans(doc) {
		if !strings.Contains(span, "_") || strings.ContainsAny(span, " :./=[]()*+<>") {
			continue
		}
		if known[span] || slices.Contains(nonTools, span) {
			continue
		}
		t.Errorf("文档点名了注册表里没有的工具 %q", span)
	}
}

// ---------------------------------------------------------------- 文案与结构

// 文档里任何工具、任何技能都不得标「默认开 / 默认关 / 推荐」（2026-12-27 定案）。
// 「默认」一词一并禁掉：这份文档里出现它只可能是在说哪个工具或技能是默认的。
func TestMCPSkillDocHasNoDefaultOrRecommendLabels(t *testing.T) {
	docs := []struct{ name, doc string }{
		{"真注册表", NewMCPService().GenerateSkillDoc()},
		{"合成注册表", renderSkillDoc([]mcpToolHandler{
			skillFakeTool("list_assets", true, ScopeAssetsRead), skillFakeTool("create_task", false, ScopeTasksWrite),
			skillFakeTool(skillToolList, true, ScopeSentinelRead), skillFakeTool(skillToolGet, true, ScopeSentinelRead),
		})},
	}
	for _, d := range docs {
		for _, banned := range []string{"默认开", "默认关", "推荐", "默认"} {
			if strings.Contains(d.doc, banned) {
				t.Errorf("%s：文档不应出现 %q", d.name, banned)
			}
		}
	}
}

// 文档骨架：frontmatter ＋ 五章依序；接入章写明端点、鉴权与协议版本，
// 取值来自服务端常量（改名/升版后文档自动跟随）。
func TestMCPSkillDocSectionStructure(t *testing.T) {
	s := NewMCPService()
	doc := s.GenerateSkillDoc()

	if !strings.HasPrefix(doc, "---\nname: 4zreark-mcp\ndescription: \"") || !strings.Contains(doc, "\n---\n\n# 4zreark MCP 协同指南\n") {
		t.Fatalf("文档应以合法 frontmatter 开头，实际开头:\n%s", firstLines(doc, 4))
	}

	last := -1
	var headings []string
	for i, title := range []string{"服务名与接入", "能力域索引", "工作方法", "代码审计技能：按需取用", "错误契约"} {
		h := skillFindHeading(t, doc, title)
		if want := fmt.Sprintf("## %d. %s", i+1, title); h != want {
			t.Errorf("章标题应为 %q，实际 %q", want, h)
		}
		if i := strings.Index(doc, h); i < last {
			t.Errorf("章节 %q 顺序不对", h)
		} else {
			last = i
		}
		headings = append(headings, h)
	}

	access := skillSection(doc, headings[0])
	for _, want := range []string{
		"POST", "`/api/mcp`", "Authorization: Bearer", APIKeyPrefix, "X-API-Key",
		MCPServerName, MCPServerVersion, "405", "4 MiB",
		"未绑定", "`project_id`",
		"取决于这把 API Key 的 scope 与管理员在 MCP 中心设置的工具有效开关",
		"不要重试，向操作者说明需要哪项授权",
	} {
		if !strings.Contains(access, want) {
			t.Errorf("接入章应包含 %q", want)
		}
	}
	for _, v := range mcpProtocolVersions {
		if !strings.Contains(access, v) {
			t.Errorf("接入章应列出协议版本 %s", v)
		}
	}

	// 索引章：有工具的域按 skillDomains 的顺序各占一小节，每段都有「做什么 / 何时该用」，
	// 触发场景按任务描述写（「…时」）。frontmatter 的能力域 = 这些域的分组名。
	shown, stray := skillShownDomains(s.toolRegistry())
	if len(stray) > 0 {
		t.Fatalf("真注册表里有工具归不进能力域：%v", stray)
	}
	var groups []string
	for _, g := range shown {
		groups = append(groups, g.domain.Group)
	}
	if want := "能力域：" + strings.Join(groups, " / ") + "）"; !strings.Contains(firstLines(doc, 5), want) {
		t.Errorf("frontmatter 应列出能力域 %q", want)
	}
	lastIdx := -1
	for _, g := range shown {
		h := skillFindSubHeading(t, doc, g.domain.Title)
		i := strings.Index(doc, h)
		if i < lastIdx {
			t.Errorf("域 %s 的顺序不对", g.domain.Title)
		}
		lastIdx = i
		section := skillSection(doc, h)
		if skillLine(section, "- 做什么：") == "" || skillLine(section, "- 何时该用：") == "" {
			t.Errorf("域 %s 应写明做什么与何时该用", g.domain.Title)
		}
		if !strings.Contains(skillLine(section, "- 何时该用："), "时。") {
			t.Errorf("域 %s 的触发场景应按任务描述写（「…时」）", g.domain.Title)
		}
	}
	skillAssertNoPhantomTools(t, doc, s.toolRegistry())
}

// 工作方法三步依次点名鸟瞰、定向检索、画像工具。点名的工具必须在注册表里：
// 没注册的聚合工具全文不得出现，注册了的必须被点名。真注册表里五个 P5 聚合工具
// 是否已落地以注册表为准，所以这里按「是否注册」逐个断言；再用合成注册表把
// 「全部已注册」这一半钉死。
func TestMCPSkillDocWorkMethodNamesOnlyRegisteredTools(t *testing.T) {
	p5 := []string{"get_attack_surface_summary", "get_enterprise_profile", "search_assets", "list_asset_groups", "list_policies"}

	s := NewMCPService()
	skillAssertWorkMethod(t, s.GenerateSkillDoc(), skillRegistered(s.toolRegistry(), p5), "`kind`", "`view`", "`catalog`", "`q`")

	synthetic := []mcpToolHandler{
		skillFakeAny("list_projects", ScopeAssetsRead, ScopeProjectsRead),
		skillFakeTool("get_project", true, ScopeAssetsRead),
		skillFakeAny("list_asset_groups", ScopeAssetsRead, ScopeProjectsRead),
		skillFakeAny("get_attack_surface_summary", ScopeAssetsRead, ScopeProjectsRead),
		skillFakeTool("search_assets", true, ScopeAssetsRead),
		skillFakeAny("get_enterprise_profile", ScopeAssetsRead, ScopeProjectsRead, ScopeEnterpriseRead),
		skillFakeAny("list_policies", ScopeProjectsRead, ScopeAssetsRead, ScopeTasksRead),
		skillFakeTool("list_assets", true, ScopeAssetsRead),
		skillFakeTool("get_asset", true, ScopeAssetsRead),
		skillFakeTool("create_task", false, ScopeTasksWrite),
	}
	doc := renderSkillDoc(synthetic)
	skillAssertWorkMethod(t, doc, skillRegistered(synthetic, p5), "`kind`", "`view`")
	skillAssertNoPhantomTools(t, doc, synthetic)

	// 只读入口按工具名里的词分组：鸟瞰在最前，详情在最后，组内保持注册表顺序。
	line := skillLine(skillSection(doc, skillFindSubHeading(t, doc, "资产")), "- 只读入口：")
	for _, want := range []string{
		"鸟瞰 `get_attack_surface_summary`",
		"列表与检索 `list_projects`、`list_asset_groups`、`search_assets`、`list_assets`",
		"详情 `get_project`、`get_asset`",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("资产域的只读入口应含 %q，实际: %s", want, line)
		}
	}
	// 权限点跨域的聚合工具按 Adopt 归域，不在「任一」权限的第一个候选域里打转。
	entries := skillParseIndex(t, doc)
	for tool, title := range map[string]string{"get_enterprise_profile": "企业测绘", "list_policies": "任务与策略"} {
		if !skillInDomain(entries[tool], title) {
			t.Errorf("聚合工具 %s 应按 Adopt 归入 %s，实际 %q", tool, title, entries[tool].domain)
		}
	}
	// 破坏性标签来自注册表注解。
	destructive := skillFakeTool("delete_seed", false, ScopeGovernanceWrite)
	destructive.Tool.Annotations = writeAnnotations(true)
	docs := renderSkillDoc([]mcpToolHandler{destructive, skillFakeTool("create_seed", false, ScopeGovernanceWrite)})
	row := skillLine(skillSection(docs, skillFindSubHeading(t, docs, "治理")), "- 写工具：")
	if !strings.Contains(row, "`delete_seed`〔破坏性〕") || strings.Contains(row, "`create_seed`〔") {
		t.Errorf("只有注解为破坏性的工具应带标签，实际: %s", row)
	}
	if want := "当前共 10 个工具（只读 9、写 1）"; !strings.Contains(doc, want) {
		t.Errorf("文档应声明「%s」", want)
	}
}

// skillRegistered 标记这些工具在注册表里是否已注册。
func skillRegistered(reg []mcpToolHandler, names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = skillRegistryGet(reg, n) != nil
	}
	return out
}

func skillAssertWorkMethod(t *testing.T, doc string, registered map[string]bool, filters ...string) {
	t.Helper()
	for name := range registered {
		if got := strings.Contains(doc, "`"+name+"`"); got != registered[name] {
			t.Errorf("工具 %s 出现在文档 = %v，注册表里已注册 = %v", name, got, registered[name])
		}
	}
	method := skillSection(doc, skillFindHeading(t, doc, "工作方法"))
	s1 := skillSection(doc, skillFindSubHeading(t, method, "先鸟瞰"))
	s2 := skillSection(doc, skillFindSubHeading(t, method, "结构化定向检索"))
	s3 := skillSection(doc, skillFindSubHeading(t, method, "画像只给高价值目标"))

	// 点名与否必须与注册表一致：在就被点名，不在就一个字不提。
	iff := func(label, section, tool string, want bool) {
		t.Helper()
		if got := strings.Contains(section, "`"+tool+"`"); got != want {
			t.Errorf("%s 点名 %s = %v，应为 %v", label, tool, got, want)
		}
	}
	for _, tool := range []string{"get_attack_surface_summary", "list_asset_groups", "get_enterprise_profile"} {
		iff("3.1", s1, tool, registered[tool])
	}
	// 聚合工具缺席时退化到既有读工具；在场时不绕路。
	iff("3.1", s1, "get_project", !registered["get_attack_surface_summary"])
	iff("3.1", s1, "enterprise_search", !registered["get_enterprise_profile"])
	iff("3.2", s2, "search_assets", registered["search_assets"])
	if !strings.Contains(s1, "`list_projects`") {
		t.Errorf("3.1 应点名 `list_projects`")
	}
	for _, want := range append([]string{"`list_assets`"}, filters...) {
		if !strings.Contains(s2, want) {
			t.Errorf("3.2 应点名 %s", want)
		}
	}
	for _, want := range []string{"`get_asset`", "3–8"} {
		if !strings.Contains(s3, want) {
			t.Errorf("3.3 应包含 %s", want)
		}
	}
}

// 文档是确定性输出：同一注册表反复渲染逐字节一致，否则 ETag 会无意义地抖动。
func TestMCPSkillDocIsDeterministic(t *testing.T) {
	s := NewMCPService()
	first := s.GenerateSkillDoc()
	for i := 0; i < 20; i++ {
		if again := s.GenerateSkillDoc(); again != first {
			t.Fatalf("第 %d 次渲染与首次不一致（参数或工具顺序泄漏了 map 遍历顺序）", i+1)
		}
	}
}

// ---------------------------------------------------------------- 审计技能：按需取用

// 代码审计技能按需取用：文档只写「list_skills 看目录 → 对号 → get_skill 取清单」，
// 不内嵌任何技能的检查清单，不点名任何技能、更不写哪个是默认。
func TestMCPSkillDocSkillsOnDemand(t *testing.T) {
	s := NewMCPService()
	reg := s.toolRegistry()
	doc := s.GenerateSkillDoc()
	skills := skillSection(doc, skillFindHeading(t, doc, "代码审计技能：按需取用"))

	get := skillRegistryGet(reg, skillToolGet)
	if get == nil || skillRegistryGet(reg, skillToolList) == nil {
		t.Fatalf("真注册表应有审计技能工具 %s / %s", skillToolList, skillToolGet)
	}
	for _, want := range []string{
		"`" + skillToolList + "`", "`" + skillToolGet + "`", "按需取用", "**看目录**", "**对号**", "**取清单**",
		"`name`（名称）", "`vuln_classes`（适用的漏洞类）", "`desc`（检查顺序的一句话描述）",
		// 对号口径与平台选择器一致：两组信号都点到，分值与过线分取自选择器的常量。
		"`signals`（词信号，在改动后的代码文本里命中）", "`path_signals`（路径信号，在变更文件路径上命中）",
		"每命中一条记 " + strconv.Itoa(skillSignalScore) + " 分",
		"命中 ≥" + strconv.Itoa(skillSelectMinScore/skillSignalScore) + " 条（" + strconv.Itoa(skillSelectMinScore) + " 分）",
		"判断这次任务属于哪个技能", "按它开始审计",
	} {
		if !strings.Contains(skills, want) {
			t.Errorf("技能章应包含 %q，实际:\n%s", want, skills)
		}
	}
	// 字段注解里的键必须是 SentinelSkill 真实存在的 json 字段（不留陈旧键）。
	fields, _ := skillCatalogFields()
	for f := range skillFieldLabels {
		if !slices.Contains(fields, f) {
			t.Errorf("skillFieldLabels 里的 %q 不是 SentinelSkill 的目录字段 %v", f, fields)
		}
	}
	// 点到的取清单参数以注册表为准：get_skill 的必填参数。
	if req := skillStringList(get.Tool.InputSchema["required"]); len(req) == 1 && !strings.Contains(skills, "作为 `"+req[0]+"` 传入") {
		t.Errorf("技能章应点名 get_skill 的必填参数 %v", req)
	}
	// 目录与清单正文都不进文档：内置技能的 id、名称、检查项，一个都不能出现。
	for _, sk := range builtinSentinelSkills {
		for _, leak := range append([]string{sk.ID, sk.Name}, strings.Split(sk.Prompt, "\n")...) {
			if strings.TrimSpace(leak) != "" && strings.Contains(doc, leak) {
				t.Errorf("文档不应内嵌技能 %s 的目录项或检查清单，发现 %q", sk.ID, leak)
			}
		}
	}

	// 「judge_commit 可传 skill_ids」只在注册表真的声明了这个参数时才写。
	skillIDsLine := func(d string) string {
		return skillLine(skillSection(d, skillFindHeading(t, d, "代码审计技能：按需取用")), "3. **取清单**：")
	}
	judge := func(schema map[string]any) mcpToolHandler {
		h := skillFakeTool(skillToolJudge, false, ScopeSentinelWrite, ScopeLLMInvoke)
		h.Tool.InputSchema = schema
		return h
	}
	base := []mcpToolHandler{
		skillFakeTool(skillToolList, true, ScopeSentinelRead),
		skillFakeTool(skillToolGet, true, ScopeSentinelRead),
	}
	withIDs := judge(inputSchema(map[string]any{
		"commit_id": map[string]any{"type": "integer"}, "skill_ids": map[string]any{"type": "array"},
	}, "commit_id"))
	if got := skillIDsLine(renderSkillDoc(append(slices.Clone(base), withIDs))); !strings.Contains(got, "`"+skillToolJudge+"` 可传 `skill_ids` 显式指定技能") {
		t.Errorf("judge 声明了 skill_ids 时应写明显式指定，实际: %s", got)
	}
	noIDs := judge(inputSchema(map[string]any{"commit_id": map[string]any{"type": "integer"}}, "commit_id"))
	if got := skillIDsLine(renderSkillDoc(append(slices.Clone(base), noIDs))); strings.Contains(got, "skill_ids") {
		t.Errorf("judge 没声明 skill_ids 时不应教 agent 传它，实际: %s", got)
	}
	// 真注册表：写不写跟着注册表走。
	realDeclares := slices.ContainsFunc(reg, func(h mcpToolHandler) bool { return skillDeclaresParam(&h, "skill_ids") })
	if got := strings.Contains(skills, "skill_ids"); got != realDeclares {
		t.Errorf("真注册表：技能章提 skill_ids = %v，但注册表里有工具声明它 = %v", got, realDeclares)
	}

	// 两个技能工具都没注册：整章不写、不点名，错误契约顺延为第 4 章。
	without := renderSkillDoc([]mcpToolHandler{skillFakeTool("list_assets", true, ScopeAssetsRead)})
	if strings.Contains(without, "代码审计技能") || strings.Contains(without, "`"+skillToolList+"`") || strings.Contains(without, "`"+skillToolGet+"`") {
		t.Errorf("技能工具未注册时不应出现技能章")
	}
	if !strings.Contains(without, "\n## 4. 错误契约\n") {
		t.Errorf("技能章缺席时错误契约应顺延为第 4 章，实际:\n%s", firstLines(without, 60))
	}
}

// ---------------------------------------------------------------- 错误契约

// 错误契约必须和服务端的真实报错对齐：文档教 agent 识别的文案片段，逐条拿服务
// 实际返回的报错文本核对。能不触库触发的都走 Handle 取真实报错；要触库的几类
// （real 留空）只断言文档里有这一行，文案以源码为准。
func TestMCPSkillDocErrorContractMatchesRealErrors(t *testing.T) {
	s := NewMCPService()
	doc := s.GenerateSkillDoc()
	errs := skillSection(doc, skillFindHeading(t, doc, "错误契约"))

	call := func(key *repo.APIKey, name, args string) string {
		t.Helper()
		params, _ := json.Marshal(map[string]any{"name": name, "arguments": json.RawMessage(args)})
		resp, err := s.Handle(context.Background(), &RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
		}, key)
		if err != nil {
			t.Fatalf("Handle(%s): %v", name, err)
		}
		res, ok := resp.Result.(*mcpToolResult)
		if !ok || !res.IsError {
			t.Fatalf("工具 %s 应返回 isError，实际 %#v", name, resp.Result)
		}
		return res.Content[0].Text
	}
	global := func(scopes ...string) *repo.APIKey { return &repo.APIKey{ID: 1, Scopes: scopes} }
	bound := int64(7)

	cases := []struct{ label, fragment, real string }{
		{"denied", "该 API key 缺少 … 权限", call(global(ScopeAssetsRead), "create_project", `{}`)},
		{"denied", "该 API key 缺少以下任一权限: …", call(global(ScopeTasksRead), "list_projects", `{}`)},
		{"not_found", "未绑定资产组的 API key 需要显式传 project_id", call(global(ScopeAssetsRead), "get_project", `{}`)},
		{"denied", "该 API key 只能访问资产组 …", call(&repo.APIKey{ID: 1, Scopes: []string{ScopeAssetsRead}, ProjectID: &bound}, "get_project", `{"project_id":8}`)},
		{"denied", "该工具只对「全部资产组」的 API key 开放", call(&repo.APIKey{ID: 1, Scopes: []string{ScopeVulnsRead}, ProjectID: &bound}, "list_vulnerabilities", `{}`)},
		{"unknown_tool", "未知工具: …", call(global(ScopeAssetsRead), "no_such_tool", `{}`)},
		{"bad_request", "…必填", call(global(ScopeAssetsRead), "get_asset", `{"site_id":0}`)},
		// arguments 类型不对（字符串塞给整数字段）走 decodeArgs，报「参数格式错误」。
		{"bad_request", "参数格式错误", call(global(ScopeAssetsRead), "get_asset", `{"site_id":"abc"}`)},
		// params 本身不是合法 JSON，在 callTool 入口就被挡下。
		{"bad_request", "解析工具参数失败", callRawParams(t, s, global(ScopeAssetsRead), `{"name":"get_asset","arguments":`)},
		{"denied", "该工具已被管理员停用", ErrMCPToolDisabled.Error()},
		// 以下三类要连库才能触发：只断言文档里有这一行。
		{"not_found", "不存在或不在该 API key 的授权范围内", ""},
		{"denied", "不在该资产组的资产/种子范围内", ""},
		{"duplicate", "已存在", ""},
	}
	for _, c := range cases {
		var row string
		for _, line := range strings.Split(errs, "\n") {
			if strings.HasPrefix(line, "| "+c.label+" |") && strings.Contains(line, "「"+c.fragment+"」") {
				row = line
				break
			}
		}
		if row == "" {
			t.Errorf("错误契约应有「%s」行并引用「%s」", c.label, c.fragment)
			continue
		}
		for _, piece := range strings.Split(c.fragment, "…") {
			if piece = strings.TrimSpace(piece); c.real != "" && piece != "" && !strings.Contains(c.real, piece) {
				t.Errorf("文档教 agent 用「%s」识别 %s，但服务实际报错「%s」里没有它", piece, c.label, c.real)
			}
		}
	}

	// 429 是传输层错误：引的必须是 ErrMCPRateLimited 的真实文案。
	rateLimited := (&ErrMCPRateLimited{RetryAfterSeconds: 30}).Error()
	row429 := skillLine(errs, "| HTTP 429")
	if row429 == "" {
		t.Fatal("错误契约应有 HTTP 429 行")
	}
	for _, want := range []string{"「" + rateLimited + "」", "`Retry-After`", "不要立刻重试"} {
		if !strings.Contains(row429, want) {
			t.Errorf("429 行应包含 %q，实际: %s", want, row429)
		}
	}

	// 被拒的应对统一是「不重试 ＋ 告知操作者」：denied 各行的应对栏不得给出重试建议。
	for _, line := range strings.Split(errs, "\n") {
		if !strings.HasPrefix(line, "| denied |") {
			continue
		}
		if action := line[strings.LastIndex(line, " | "):]; strings.Contains(action, "重试") && !strings.Contains(action, "不要重试") {
			t.Errorf("denied 行不应建议重试: %s", line)
		}
	}
}

// callRawParams 发一条 params 不是合法 JSON 的 tools/call，返回工具层的报错文本。
func callRawParams(t *testing.T, s *MCPService, key *repo.APIKey, params string) string {
	t.Helper()
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: json.RawMessage(params),
	}, key)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	res, ok := resp.Result.(*mcpToolResult)
	if !ok || !res.IsError {
		t.Fatalf("非法 params 应返回 isError，实际 %#v", resp.Result)
	}
	return res.Content[0].Text
}

// duplicate 行里对 create_task 幂等的说明跟着注册表走：工具描述里写了 duplicate=true
// 才提，没写就不提——这段说明对应的实现可能与本文档不在同一笔改动里落地。
func TestMCPSkillDocDuplicateRowFollowsCreateTask(t *testing.T) {
	dupRow := func(doc string) string {
		return skillLine(skillSection(doc, skillFindHeading(t, doc, "错误契约")), "| duplicate |")
	}
	real := NewMCPService()
	desc := ""
	for _, h := range real.toolRegistry() {
		if h.Tool.Name == "create_task" {
			desc = h.Tool.Description
		}
	}
	if got := strings.Contains(dupRow(real.GenerateSkillDoc()), "`create_task`"); got != strings.Contains(desc, "duplicate=true") {
		t.Errorf("真注册表：duplicate 行提 create_task = %v，但工具描述写了 duplicate=true = %v", got, !got)
	}

	withIDem := skillFakeTool("create_task", false, ScopeTasksWrite)
	withIDem.Tool.Description = "创建扫描任务。幂等：重复调用返回既有任务并带 duplicate=true。"
	row := dupRow(renderSkillDoc([]mcpToolHandler{skillFakeTool("list_tasks", true, ScopeTasksRead), withIDem}))
	if !strings.Contains(row, "`create_task`") || !strings.Contains(row, "`duplicate=true`") {
		t.Errorf("create_task 声明了幂等时 duplicate 行应说明，实际: %s", row)
	}
	row = dupRow(renderSkillDoc([]mcpToolHandler{skillFakeTool("create_task", false, ScopeTasksWrite)}))
	if strings.Contains(row, "create_task") {
		t.Errorf("create_task 没声明幂等时 duplicate 行不应替它背书，实际: %s", row)
	}
}
