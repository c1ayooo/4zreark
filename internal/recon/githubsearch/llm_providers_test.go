package githubsearch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// llmWordPackExpectedSlugs 内置词包覆盖的国内大模型厂商（slug 固定，伪规则与
// 模板 ID 都依赖这些短名）。
var llmWordPackExpectedSlugs = []string{
	"deepseek", "moonshot", "dashscope", "zhipu", "minimax", "siliconflow", "ark", "spark",
}

func TestLLMWordPackData(t *testing.T) {
	providers := LLMProviders()
	if len(providers) != len(llmWordPackExpectedSlugs) {
		t.Fatalf("内置词包厂商数 = %d, want %d", len(providers), len(llmWordPackExpectedSlugs))
	}
	bySlug := make(map[string]LLMProvider, len(providers))
	for _, p := range providers {
		bySlug[p.Slug] = p
	}
	for _, slug := range llmWordPackExpectedSlugs {
		p, ok := bySlug[slug]
		if !ok {
			t.Fatalf("词包缺少厂商 %s", slug)
		}
		if p.Name == "" {
			t.Fatalf("厂商 %s 缺展示名", slug)
		}
		if len(p.EnvVars) == 0 {
			t.Fatalf("厂商 %s 缺 env 变量", slug)
		}
		if len(p.Keywords) == 0 {
			t.Fatalf("厂商 %s 缺关键词", slug)
		}
		if len(p.Endpoints) == 0 {
			t.Fatalf("厂商 %s 缺端点", slug)
		}
	}
	// 抽查公开事实：DeepSeek 主变量与端点、MiniMax 双端点、讯飞含密钥对变量。
	if bySlug["deepseek"].EnvVars[0] != "DEEPSEEK_API_KEY" || bySlug["deepseek"].Endpoints[0] != "api.deepseek.com" {
		t.Fatalf("deepseek 词包事实不符: %+v", bySlug["deepseek"])
	}
	if len(bySlug["minimax"].Endpoints) != 2 {
		t.Fatalf("minimax 端点数 = %d, want 2", len(bySlug["minimax"].Endpoints))
	}
	if !contains(bySlug["spark"].EnvVars, "SPARK_API_SECRET") {
		t.Fatalf("spark 缺 SPARK_API_SECRET: %+v", bySlug["spark"].EnvVars)
	}
}

func TestLLMEndpointsDeduped(t *testing.T) {
	endpoints := LLMEndpoints()
	seen := make(map[string]struct{}, len(endpoints))
	for _, ep := range endpoints {
		if ep == "" || ep != strings.ToLower(ep) {
			t.Fatalf("端点未规整: %q", ep)
		}
		if _, dup := seen[ep]; dup {
			t.Fatalf("端点重复: %q", ep)
		}
		seen[ep] = struct{}{}
	}
	if len(endpoints) != 9 {
		t.Fatalf("内置端点数 = %d, want 9（每厂商至少一个，MiniMax 两个）", len(endpoints))
	}
}

func TestLLMTemplatesShapeAndBudget(t *testing.T) {
	providers := LLMProviders()
	templates := buildLLMTemplates(providers)
	if !llmTemplateBudgetGuaranteed(templates) {
		t.Fatalf("LLM 词包模板 %d 条超出预算 %d；扩厂商需先调预算并写明理由", len(templates), llmTemplateBudget)
	}
	// 由词包直接推导期望 ID 集合（ID 规范：llm-<slug>-env-<小写env名> /
	// llm-<slug>-ep-<host> / llm-<slug>-dotenv），逐条核对分类、Note 与 Query。
	type expectation struct {
		note  string
		query string
		kind  string // env / ep / dotenv
	}
	want := make(map[string]expectation, len(templates))
	for _, p := range providers {
		for _, env := range p.EnvVars {
			want[fmt.Sprintf("llm-%s-env-%s", p.Slug, strings.ToLower(env))] = expectation{note: p.Name, query: env, kind: "env"}
		}
		for _, ep := range p.Endpoints {
			want[fmt.Sprintf("llm-%s-ep-%s", p.Slug, strings.ToLower(ep))] = expectation{note: p.Name, query: strings.ToLower(ep), kind: "ep"}
		}
		want[fmt.Sprintf("llm-%s-dotenv", p.Slug)] = expectation{note: p.Name, kind: "dotenv"}
	}
	seenID := make(map[string]struct{}, len(templates))
	envCount, epCount, dotenvCount := 0, 0, 0
	for _, tpl := range templates {
		if tpl.Category != llmTemplateCategory {
			t.Fatalf("模板 %s 分类 = %q, want %q", tpl.ID, tpl.Category, llmTemplateCategory)
		}
		exp, ok := want[tpl.ID]
		if !ok {
			t.Fatalf("模板 %q 不在期望集合中（ID 规范破坏或词包漏推导）", tpl.ID)
		}
		if tpl.Note != exp.note {
			t.Fatalf("模板 %s Note = %q, want 厂商名 %q", tpl.ID, tpl.Note, exp.note)
		}
		if _, dup := seenID[tpl.ID]; dup {
			t.Fatalf("模板 ID 重复: %q", tpl.ID)
		}
		seenID[tpl.ID] = struct{}{}
		switch exp.kind {
		case "env":
			envCount++
			if tpl.Query != exp.query {
				t.Fatalf("env 模板 Query 应为 env 变量名本身: %q -> %q", tpl.ID, tpl.Query)
			}
		case "ep":
			epCount++
			if tpl.Query != exp.query {
				t.Fatalf("ep 模板 Query 应为小写 host: %q -> %q", tpl.ID, tpl.Query)
			}
		case "dotenv":
			dotenvCount++
			if !strings.Contains(tpl.Query, `"api_key" filename:.env`) {
				t.Fatalf("dotenv 模板 Query 缺组合因子: %q", tpl.Query)
			}
		}
	}
	if len(seenID) != len(want) {
		t.Fatalf("模板条数 = %d, want 词包推导 %d", len(seenID), len(want))
	}
	// env 去重后全量（内置词包 22 个互异 env 变量）、endpoint 全量（9 个）、
	// dotenv 每厂商 1 条。
	if envCount != 22 {
		t.Fatalf("env 模板数 = %d, want 22", envCount)
	}
	if epCount != 9 {
		t.Fatalf("endpoint 模板数 = %d, want 9", epCount)
	}
	if dotenvCount != len(providers) {
		t.Fatalf("dotenv 模板数 = %d, want 每厂商 1 条（%d）", dotenvCount, len(providers))
	}
	// 抽查 ID 规范与 dotenv 引号语义（含连字符的 keyword 必须加引号）。
	if _, ok := seenID["llm-deepseek-env-deepseek_api_key"]; !ok {
		t.Fatal("缺少 llm-deepseek-env-deepseek_api_key")
	}
	if _, ok := seenID["llm-ark-ep-ark.cn-beijing.volces.com"]; !ok {
		t.Fatal("缺少 llm-ark-ep-ark.cn-beijing.volces.com")
	}
	if _, ok := seenID["llm-spark-dotenv"]; !ok {
		t.Fatal("缺少 llm-spark-dotenv")
	}
	for _, tpl := range templates {
		if tpl.ID != "llm-spark-dotenv" {
			continue
		}
		if !strings.HasPrefix(tpl.Query, `"xf-yun"`) {
			t.Fatalf("含连字符的 dotenv keyword 应加引号: %q", tpl.Query)
		}
	}
}

func TestLLMTemplatesEnvDedupAcrossProviders(t *testing.T) {
	// 同一 env 变量名出现在两家厂商词包时只生成一条模板。
	providers := []LLMProvider{
		{Slug: "a", Name: "厂商A", EnvVars: []string{"SHARED_API_KEY", "A_ONLY_KEY"}, Keywords: []string{"a"}, Endpoints: []string{"a.example.com"}},
		{Slug: "b", Name: "厂商B", EnvVars: []string{"SHARED_API_KEY"}, Keywords: []string{"b"}, Endpoints: []string{"a.example.com"}},
	}
	templates := buildLLMTemplates(providers)
	shared := 0
	for _, tpl := range templates {
		if tpl.Query == "SHARED_API_KEY" {
			shared++
		}
	}
	if shared != 1 {
		t.Fatalf("跨厂商重复 env 变量生成了 %d 条模板, want 1", shared)
	}
}

func TestTemplatesAndTemplateByIDIncludeLLMPack(t *testing.T) {
	llm := LLMTemplates()
	all := Templates()
	if len(all) != len(dorkLibrary)+len(llm) {
		t.Fatalf("Templates() = %d, want 内置 %d + LLM %d", len(all), len(dorkLibrary), len(llm))
	}
	tpl, ok := TemplateByID("llm-deepseek-env-deepseek_api_key")
	if !ok {
		t.Fatal("TemplateByID 找不到 LLM 词包模板")
	}
	if tpl.Query != "DEEPSEEK_API_KEY" {
		t.Fatalf("env 模板 Query = %q, want 环境变量名", tpl.Query)
	}
	if _, ok := TemplateByID("llm-moonshot-dotenv"); !ok {
		t.Fatal("TemplateByID 找不到 dotenv 组合模板")
	}
}

func TestLoadLLMProvidersFallbackOnBadOrMissingFile(t *testing.T) {
	dir := t.TempDir()
	missing := loadLLMProviders(filepath.Join(dir, "absent.json"), defaultLLMProvidersJSON)
	if len(missing) != len(llmWordPackExpectedSlugs) {
		t.Fatalf("缺省路径应回退内置词包: %d", len(missing))
	}
	bad := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(bad, []byte("{不是 JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromBad := loadLLMProviders(bad, defaultLLMProvidersJSON)
	if len(fromBad) != len(llmWordPackExpectedSlugs) {
		t.Fatalf("坏文件应记日志并回退内置词包: %d", len(fromBad))
	}
	// 合法覆盖文件生效（部署方加厂商/删厂商）。
	override := filepath.Join(dir, "override.json")
	payload := []LLMProvider{{Slug: "custom", Name: "自定义厂商", EnvVars: []string{"CUSTOM_API_KEY"}, Keywords: []string{"custom"}, Endpoints: []string{"api.custom.example"}}}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(override, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fromOverride := loadLLMProviders(override, defaultLLMProvidersJSON)
	if len(fromOverride) != 1 || fromOverride[0].Slug != "custom" {
		t.Fatalf("合法覆盖文件未生效: %+v", fromOverride)
	}
	// 空数组视为坏配置，回退内置（词包清空会静默关掉整类扫描，风险太高）。
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromEmpty := loadLLMProviders(empty, defaultLLMProvidersJSON)
	if len(fromEmpty) != len(llmWordPackExpectedSlugs) {
		t.Fatalf("空词包应回退内置: %d", len(fromEmpty))
	}
	// 内置兜底本身损坏时返回空词包而非 panic。
	fromBrokenEmbedded := loadLLMProviders(filepath.Join(dir, "absent2.json"), []byte("nonsense"))
	if len(fromBrokenEmbedded) != 0 {
		t.Fatalf("内置兜底损坏应返回空词包: %d", len(fromBrokenEmbedded))
	}
}

// TestConfigsWordpackMatchesEmbedded 磁盘词包（部署可见、可改）与 go:embed 内置
// 默认必须保持同一份内容——embed 无法引用包外文件才复制了一份，此测试防止两份
// 漂移。部署方有意分化时删掉磁盘文件即可回退内置。
func TestConfigsWordpackMatchesEmbedded(t *testing.T) {
	disk, err := os.ReadFile("../../../configs/llm_providers.json")
	if err != nil {
		t.Fatalf("configs/llm_providers.json 缺失或不可读: %v", err)
	}
	diskProviders, err := parseLLMProviders(disk)
	if err != nil {
		t.Fatalf("磁盘词包解析失败: %v", err)
	}
	embedded, err := parseLLMProviders(defaultLLMProvidersJSON)
	if err != nil {
		t.Fatalf("内置词包解析失败: %v", err)
	}
	diskJSON, _ := json.Marshal(diskProviders)
	embeddedJSON, _ := json.Marshal(embedded)
	if string(diskJSON) != string(embeddedJSON) {
		t.Fatal("configs/llm_providers.json 与包内 llm_providers.json 内容漂移，请同步两份")
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
