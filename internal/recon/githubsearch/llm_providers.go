package githubsearch

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

// llm_providers.go — 国内大模型厂商 API Key 词包（数据驱动）。
//
// 词包事实（env 变量名 / 端点 host）来自各厂商公开的 SDK 与文档惯例，属于公开
// 常识性数据；模板推导与打分思路受 GitHub 开源扫描器启发，代码全部自行实现。
//
// 词包三处消费：
//  1. LLMTemplates()：推导 dork 模板（env 变量 / endpoint host / .env 组合），
//     并入 Templates() 供交互检索直接选用；
//  2. LLMEndpoints()：端点 host 清单，供泄露打分器做「端点同现」加分；
//  3. service 层：把主 env 变量编译为监控伪规则（全局，不随项目）。
//
// 加载策略与 service 层 defaultExtraRulesPath 同风格：优先读磁盘
// configs/llm_providers.json（相对 master 工作目录，部署可自行增删厂商），
// 缺失或解析失败回退 go:embed 内置默认；坏文件只记日志，绝不让调用方失败。

// LLMProviderDiskPath 厂商词包磁盘覆盖路径（相对工作目录）。
const LLMProviderDiskPath = "configs/llm_providers.json"

// llmTemplateCategory LLM 词包模板的统一分类名。
const llmTemplateCategory = "大模型密钥"

// llmTemplateBudget 词包模板总量预算：env 模板去重后全量（22）+ endpoint 全量
// （9）+ dotenv 每厂商 1 条（8）= 39 条，控制在 ~60 内。不压到更少的理由：
// env 变量名是命中率最高的检索词（.env/配置文件里逐字出现），任何一家缺位都会
// 漏检；endpoint host 是「密钥同现」的强上下文信号；dotenv 组合只保留每厂商
// 1 条是因为 filename:.env 结果集大，更多组合只会烧配额。
const llmTemplateBudget = 60

// LLMProvider 词包条目：一家国内大模型厂商的检索事实。
type LLMProvider struct {
	Slug      string   `json:"slug"`      // 规则/模板 ID 用短名（如 deepseek）
	Name      string   `json:"name"`      // 展示名（含中文，如 月之暗面 Kimi）
	EnvVars   []string `json:"env_vars"`  // 官方 SDK/文档惯例的环境变量名（首位为主变量）
	Keywords  []string `json:"keywords"`  // 检索关键词（英文在前，中文别名在后）
	Endpoints []string `json:"endpoints"` // 公开 API 端点 host
}

//go:embed llm_providers.json
var defaultLLMProvidersJSON []byte

var (
	llmProvidersOnce   sync.Once
	llmProvidersCached []LLMProvider
)

// LLMProviders 返回生效词包：优先磁盘 configs/llm_providers.json，缺失或解析
// 失败回退内置默认（进程内缓存一次，热改词包需重启——词包变更频率极低，
// 换取每次检索/打分零 IO）。
func LLMProviders() []LLMProvider {
	llmProvidersOnce.Do(func() {
		llmProvidersCached = loadLLMProviders(LLMProviderDiskPath, defaultLLMProvidersJSON)
	})
	return append([]LLMProvider(nil), llmProvidersCached...)
}

// LLMEndpoints 去重后的 LLM API 端点 host 清单（打分器「端点同现」加分用）。
func LLMEndpoints() []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	for _, p := range LLMProviders() {
		for _, ep := range p.Endpoints {
			host := strings.ToLower(strings.TrimSpace(ep))
			if host == "" {
				continue
			}
			if _, dup := seen[host]; dup {
				continue
			}
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out
}

// loadLLMProviders 磁盘优先 + 内置兜底。坏文件/空词包记日志回退内置（解析容错），
// 调用方永不失败。
func loadLLMProviders(diskPath string, embedded []byte) []LLMProvider {
	if data, err := os.ReadFile(diskPath); err == nil {
		providers, perr := parseLLMProviders(data)
		if perr == nil && len(providers) > 0 {
			return providers
		}
		log.Printf("[githubsearch] %s 解析失败或为空(%v)，回退内置 LLM 厂商词包", diskPath, perr)
	} else if !os.IsNotExist(err) {
		log.Printf("[githubsearch] %s 读取失败(%v)，回退内置 LLM 厂商词包", diskPath, err)
	}
	providers, err := parseLLMProviders(embedded)
	if err != nil || len(providers) == 0 {
		// 内置词包随二进制发布，走到这里只可能是构建产物损坏；返回空并在
		// 模板推导处自然退化为「无 LLM 模板」，不 panic。
		log.Printf("[githubsearch] 内置 LLM 厂商词包解析失败(%v)，词包为空", err)
		return nil
	}
	return providers
}

// parseLLMProviders 解析并清洗词包：丢弃 slug/name 缺失的条目，trim 各字段。
func parseLLMProviders(data []byte) ([]LLMProvider, error) {
	var providers []LLMProvider
	if err := json.Unmarshal(data, &providers); err != nil {
		return nil, err
	}
	out := make([]LLMProvider, 0, len(providers))
	for _, p := range providers {
		p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
		p.Name = strings.TrimSpace(p.Name)
		if p.Slug == "" || p.Name == "" {
			continue
		}
		p.EnvVars = trimList(p.EnvVars)
		p.Keywords = trimList(p.Keywords)
		p.Endpoints = trimList(p.Endpoints)
		out = append(out, p)
	}
	return out, nil
}

func trimList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// LLMTemplates 由生效词包推导 LLM dork 模板（env 变量 / endpoint host / .env
// 组合三类），追加在 Templates() 之后供交互检索选用。
func LLMTemplates() []DorkTemplate {
	return buildLLMTemplates(LLMProviders())
}

// buildLLMTemplates 纯函数推导（单测直接喂词包）。ID 规范：
//   - env:  llm-<slug>-env-<小写 env 名>
//   - ep:   llm-<slug>-ep-<host>
//   - dotenv: llm-<slug>-dotenv
//
// 同名 env 变量跨厂商只生成一条（去重）；模板 ID 撞车跳过后者。
func buildLLMTemplates(providers []LLMProvider) []DorkTemplate {
	templates := make([]DorkTemplate, 0, len(providers)*5)
	seenID := make(map[string]struct{}, len(providers)*5)
	seenEnv := make(map[string]struct{}, len(providers)*4)
	add := func(t DorkTemplate) {
		if _, dup := seenID[t.ID]; dup {
			return
		}
		seenID[t.ID] = struct{}{}
		templates = append(templates, t)
	}
	for _, p := range providers {
		// ① 每个 env 变量名一条：env 名是 .env/配置文件里逐字出现的最强检索词。
		for _, env := range p.EnvVars {
			envKey := strings.ToLower(env)
			if _, dup := seenEnv[envKey]; dup {
				continue
			}
			seenEnv[envKey] = struct{}{}
			add(DorkTemplate{
				ID:       fmt.Sprintf("llm-%s-env-%s", p.Slug, envKey),
				Category: llmTemplateCategory,
				Title:    fmt.Sprintf("%s %s（env 变量）", p.Name, env),
				Query:    env,
				Note:     p.Name,
			})
		}
		// ② endpoint host 各一条：代码里直连端点的文件往往带着配套密钥。
		for _, ep := range p.Endpoints {
			host := strings.ToLower(ep)
			add(DorkTemplate{
				ID:       fmt.Sprintf("llm-%s-ep-%s", p.Slug, host),
				Category: llmTemplateCategory,
				Title:    fmt.Sprintf("%s API 端点 %s", p.Name, host),
				Query:    host,
				Note:     p.Name,
			})
		}
		// ③ 每厂商一条 .env 组合：primary 英文 keyword + api_key + filename:.env。
		// filename:.env 结果集大，只保留这一条组合，避免烧 search 配额。
		if primary := primaryEnglishKeyword(p.Keywords); primary != "" {
			add(DorkTemplate{
				ID:       fmt.Sprintf("llm-%s-dotenv", p.Slug),
				Category: llmTemplateCategory,
				Title:    fmt.Sprintf("%s .env 密钥组合（%s × api_key）", p.Name, primary),
				Query:    fmt.Sprintf("%s \"api_key\" filename:.env", quoteIfUnsafe(primary)),
				Note:     p.Name,
			})
		}
	}
	return templates
}

// primaryEnglishKeyword 关键词里第一个纯 ASCII 项（dotenv 组合用英文词，
// 中文关键词在 Code Search 里召回差且易碎）。
func primaryEnglishKeyword(keywords []string) string {
	for _, kw := range keywords {
		kw = strings.TrimSpace(kw)
		if kw == "" {
			continue
		}
		ascii := true
		for _, r := range kw {
			if r > 127 {
				ascii = false
				break
			}
		}
		if ascii {
			return kw
		}
	}
	return ""
}

// quoteIfUnsafe 含连字符等非字母数字字符的词加引号，避免 Code Search 分词。
func quoteIfUnsafe(term string) string {
	if term == "" {
		return term
	}
	for _, r := range term {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return `"` + term + `"`
		}
	}
	return term
}

// llmTemplateBudgetGuaranteed 内置词包体积断言（编译期常量、运行期单测复核）：
// 内置 8 厂商推导 39 条模板（env 22 + endpoint 9 + dotenv 8），必须落在
// llmTemplateBudget 预算内；扩厂商时超预算应先调预算并写明理由。
func llmTemplateBudgetGuaranteed(templates []DorkTemplate) bool {
	return len(templates) <= llmTemplateBudget
}
