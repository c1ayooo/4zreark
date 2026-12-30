package service

// 情报 PoC → 模板工坊：分级处置（intel-module 契约 §C.14）。
//
// 情报载体（vuln_intel_pocs，T2+）按配置分流：
//   - disposition=convert（高危好利用）：severity 达标 ∧ 载体可直接驱动利用
//     （kind=nuclei_yaml/http_pair，verify_form 非 local/logic）→ 转成
//     neutron(nuclei YAML) 模板；T3+/T4 自动入 pocs 库（origin='intel'），
//     T2 进工坊待审人工确认；T4 实体产物自动入 poc_publish 发布队列。
//   - disposition=archive（其余，含全部 script）：归档（发布时写模板仓
//     archive/<CVE|VP>/，不进扫描链）；发布走 intel_archive_publish 作业
//     （template_publisher.go），受 poc_publish.enabled 总闸。
//
// 闸门纪律（硬规则 3/4/5/9）：转换开关默认关（Audit）；合成/收编的模板一律
// 过 parseTemplate（受限协议守卫＋结构校验）；发布沿用既有总闸与闸门链；
// T0/T1 永不进候选。台账 vuln_intel_template_converts 以
// UNIQUE(poc_id, origin_hash) 幂等——重复跑一轮不会重复入库。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/cloudwego/eino/schema"
	"gopkg.in/yaml.v3"
)

// 转换配置键（vuln_intel_settings）。
const (
	convertEnabledKey       = "intel.convert.enabled"
	convertSeveritiesKey    = "intel.convert.severities"
	convertExploitableKey   = "intel.convert.exploitable_only"
	convertAutoPublishT4Key = "intel.convert.auto_publish_t4"
	convertAIEnabledKey     = "intel.convert.ai_enabled"
)

// IntelConvertConfig 自动转换配置（工坊发布配置页读写）。
type IntelConvertConfig struct {
	Enabled         bool     `json:"enabled"`
	Severities      []string `json:"severities"`       // 进转模板分支的危害等级（归档分支不受此限）
	ExploitableOnly bool     `json:"exploitable_only"` // 只转「好利用」载体
	AutoPublishT4   bool     `json:"auto_publish_t4"`
	AIEnabled       bool     `json:"ai_enabled"` // script 载体走 LLM 转模板（机械翻译脚本只会产出不能用的垃圾，用户拍板走 AI）
}

// DefaultIntelConvertConfig 默认配置：开关关（硬规则 4：自动生成模板默认 off），
// 高危可配，只转好利用载体，T4 自动发布。
func DefaultIntelConvertConfig() IntelConvertConfig {
	return IntelConvertConfig{
		Enabled:         false,
		Severities:      []string{"critical", "high"},
		ExploitableOnly: true,
		AutoPublishT4:   true,
		// AIEnabled 默认关：每个 script 载体一次 LLM 往返（真实成本），用户在
		// 工坊显式开启后才烧 token（2026-12-30 验证时按规模估出）。
		AIEnabled: false,
	}
}

// GetIntelConvertConfig 读转换配置（缺键补默认）。
func GetIntelConvertConfig(ctx context.Context) (IntelConvertConfig, error) {
	cfg := DefaultIntelConvertConfig()
	r := repo.Default()
	if r == nil {
		return cfg, fmt.Errorf("数据层未初始化")
	}
	settings, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return cfg, err
	}
	if v, ok := settings[convertEnabledKey]; ok {
		cfg.Enabled = v == "true"
	}
	if v, ok := settings[convertSeveritiesKey]; ok && strings.TrimSpace(v) != "" {
		cfg.Severities = splitConvertList(v)
	}
	if v, ok := settings[convertExploitableKey]; ok {
		cfg.ExploitableOnly = v == "true"
	}
	if v, ok := settings[convertAutoPublishT4Key]; ok {
		cfg.AutoPublishT4 = v == "true"
	}
	if v, ok := settings[convertAIEnabledKey]; ok {
		cfg.AIEnabled = v == "true"
	}
	return cfg, nil
}

// SetIntelConvertConfig 写转换配置（布尔序列化成 "true"/"false"）。
func SetIntelConvertConfig(ctx context.Context, cfg IntelConvertConfig) error {
	r := repo.Default()
	if r == nil {
		return fmt.Errorf("数据层未初始化")
	}
	sev := splitConvertList(strings.Join(cfg.Severities, ","))
	if len(sev) == 0 {
		sev = DefaultIntelConvertConfig().Severities
	}
	sets := map[string]string{
		convertEnabledKey:       strconv.FormatBool(cfg.Enabled),
		convertSeveritiesKey:    strings.Join(sev, ","),
		convertExploitableKey:   strconv.FormatBool(cfg.ExploitableOnly),
		convertAutoPublishT4Key: strconv.FormatBool(cfg.AutoPublishT4),
		convertAIEnabledKey:     strconv.FormatBool(cfg.AIEnabled),
	}
	for k, v := range sets {
		if err := r.Intels().SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	return nil
}

func splitConvertList(v string) []string {
	out := make([]string, 0, 4)
	for _, part := range strings.Split(v, ",") {
		if s := strings.ToLower(strings.TrimSpace(part)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// isConvertEligible 判定是否进「转模板」分支（纯函数，单测覆盖）：
//   - nuclei_yaml/http_pair：severity 达标 ∧ 载体可直接驱动利用 ∧ verify_form
//     非 local/logic（关掉 exploitable_only 时不限形态）；
//   - script：severity 达标 ∧ AI 转换开启（LLM 读脚本语义生成模板——机械
//     翻译脚本只会产出不能用的垃圾，用户拍板走 AI；AI 失败回退归档）。
func isConvertEligible(severity, kind, verifyForm string, cfg IntelConvertConfig) bool {
	if !severityInConfig(severity, cfg.Severities) {
		return false
	}
	switch kind {
	case "nuclei_yaml", "http_pair":
		if !cfg.ExploitableOnly {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(verifyForm)) {
		case "local", "logic":
			return false
		}
		return true
	case "script":
		if !cfg.AIEnabled {
			return false
		}
		if !cfg.ExploitableOnly {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(verifyForm)) {
		case "local", "logic":
			return false
		}
		return true
	default:
		return false
	}
}

func severityInConfig(severity string, allow []string) bool {
	s := strings.ToLower(strings.TrimSpace(severity))
	for _, a := range allow {
		if a == s {
			return true
		}
	}
	return false
}

// RunIntelConvertRound 跑一轮候选扫描与分级处置，返回 (扫描数, 处置数, error)。
// 幂等：台账 UNIQUE(poc_id, origin_hash)＋upsert 只动 candidate 状态行——
// T2+ 载体数量级为几百，每轮全量扫描即可，不需要水线。
func RunIntelConvertRound(ctx context.Context, budget time.Duration) (scanned, acted int, err error) {
	cfg, err := GetIntelConvertConfig(ctx)
	if err != nil {
		return 0, 0, err
	}
	if !cfg.Enabled {
		return 0, 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, 0, fmt.Errorf("数据层未初始化")
	}
	// budget<=0 = 不限预算（手动 API 整轮跑完）；队列作业传 6 分钟预算。
	// 注意不能拿零值 time.Time 当「无限远」——公元 1 年早就过了，After 恒真
	// 会一个候选都不处置（2026-12-30 首轮验证抓到）。
	var deadline time.Time
	if budget > 0 {
		deadline = time.Now().Add(budget)
	}
	cands, err := r.IntelConverts().ListConvertCandidates(ctx)
	if err != nil {
		return 0, 0, err
	}
	scanned = len(cands)
	hasDeadline := budget > 0
	for _, c := range cands {
		if hasDeadline && time.Now().After(deadline) {
			// 预算用尽：剩余候选下一轮（调用方 JobSnooze 续排）。
			return scanned, acted, nil
		}
		originHash, err := carrierOriginHash(ctx, r, c.PocID)
		if err != nil {
			log.Printf("[IntelConvert] 载体 %d 内容指纹失败: %v", c.PocID, err)
			continue
		}
		disposition := "archive"
		if isConvertEligible(c.Severity, c.Kind, c.VerifyForm, cfg) {
			disposition = "convert"
		}
		created, err := r.IntelConverts().UpsertCandidate(ctx, repo.IntelConvertUpsert{
			IntelID: c.IntelID, PocID: c.PocID, VPID: c.VPID, CVE: c.CVE,
			SourceKind: c.Kind, Severity: c.Severity, MaturityAtConvert: c.Maturity,
			Disposition: disposition, OriginHash: originHash,
		})
		if err != nil {
			log.Printf("[IntelConvert] 台账写入失败（载体 %d）: %v", c.PocID, err)
			continue
		}
		if !created {
			continue // 已处置过（非 candidate 状态），不重复动作
		}
		maturity := strings.ToUpper(strings.TrimSpace(c.Maturity))
		switch {
		case disposition == "archive":
			if err := r.IntelConverts().MarkArchived(ctx, c.PocID); err != nil {
				log.Printf("[IntelConvert] 归档标记失败（载体 %d）: %v", c.PocID, err)
				continue
			}
			if maturity == "T4" && cfg.AutoPublishT4 {
				if _, err := EnqueueArchivePublish(ctx, c.PocID, c.VPID); err != nil {
					log.Printf("[IntelConvert] 归档发布入队失败（载体 %d）: %v", c.PocID, err)
				}
			}
		case maturity == "T3" || maturity == "T4":
			if err := importConvertCarrier(ctx, r, c, cfg, originHash); err != nil {
				log.Printf("[IntelConvert] 转模板入库失败（载体 %d）: %v", c.PocID, err)
				continue
			}
		default: // T2 转模板：待审（script 的 AI 草稿在此生成存档，确认时不重烧 token）
			if c.Kind == "script" && cfg.AIEnabled {
				source, err := newestSnapshotScriptText(ctx, r, c.PocID)
				if err != nil {
					log.Printf("[IntelConvert] 脚本材料读取失败（载体 %d）: %v", c.PocID, err)
					continue
				}
				draft, err := aiConvertCarrierContent(ctx, c, source)
				if err != nil {
					// AI 失败/拒转：回退归档分支（已定决策的兜底）。
					log.Printf("[IntelConvert] AI 转换失败（载体 %d），回退归档: %v", c.PocID, err)
					if err := r.IntelConverts().MarkArchived(ctx, c.PocID); err != nil {
						log.Printf("[IntelConvert] 归档标记失败（载体 %d）: %v", c.PocID, err)
					}
					continue
				}
				if err := r.IntelConverts().SetDraft(ctx, c.PocID, string(draft)); err != nil {
					log.Printf("[IntelConvert] 草稿保存失败（载体 %d）: %v", c.PocID, err)
					continue
				}
				acted++
				continue
			}
			if err := r.IntelConverts().MarkPendingReview(ctx, c.PocID); err != nil {
				log.Printf("[IntelConvert] 待审标记失败（载体 %d）: %v", c.PocID, err)
				continue
			}
		}
		acted++
	}
	return scanned, acted, nil
}

// carrierOriginHash 载体内容指纹：最新快照的 sha256；无快照用「载体 id+kind」
// 派生值兜底（保证台账幂等键存在）。
func carrierOriginHash(ctx context.Context, r *repo.Repo, pocID int64) (string, error) {
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return "", err
	}
	if len(snaps) > 0 && strings.TrimSpace(snaps[0].SHA256) != "" {
		return snaps[0].SHA256, nil
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("carrier:%d", pocID)))
	return hex.EncodeToString(sum[:]), nil
}

// importConvertCarrier 把 convert 分支的载体转成 pocs 库模板并入库，
// T4 实体（nuclei 载体）随后自动入发布队列（既有载体发布链）。
func importConvertCarrier(ctx context.Context, r *repo.Repo, c *repo.ConvertCandidateRow, cfg IntelConvertConfig, originHash string) error {
	content, err := convertCarrierContent(ctx, r, c)
	if err != nil {
		return err
	}
	templateID, err := importConvertedTemplate(ctx, r, c, originHash, content)
	if err != nil {
		return err
	}
	maturity := strings.ToUpper(strings.TrimSpace(c.Maturity))
	if maturity == "T4" && cfg.AutoPublishT4 && c.Kind == "nuclei_yaml" {
		if ok, err := EnqueuePublish(ctx, c.PocID, c.VPID); err != nil {
			log.Printf("[IntelConvert] T4 发布入队失败（载体 %d）: %v", c.PocID, err)
		} else if ok {
			log.Printf("[IntelConvert] 载体 %d（%s）T4 自动入发布队列", c.PocID, c.VPID)
		}
	}
	_ = templateID
	return nil
}

// importConvertedTemplate 守卫解析 → template_id 冲突加后缀 → Create 入库 →
// 台账回填。返回最终 template_id。
func importConvertedTemplate(ctx context.Context, r *repo.Repo, c *repo.ConvertCandidateRow, originHash string, content []byte) (string, error) {
	parsed, err := parseTemplate(content, fmt.Sprintf("intel-convert-%d", c.PocID))
	if err != nil {
		return "", err
	}
	templateID := parsed.templateID
	if existing, err := r.Pocs().GetByTemplateID(ctx, templateID); err == nil && existing != nil {
		if existing.Origin == "intel" && existing.IntelID == c.IntelID {
			// 同实体同模板已在库：幂等回填台账即可。
			if err := r.IntelConverts().MarkImported(ctx, c.PocID, templateID); err != nil {
				return "", err
			}
			return templateID, nil
		}
		// 顶掉既有模板不可接受：加载体派生后缀。
		templateID = fmt.Sprintf("%s-c%d", templateID, c.PocID)
		parsed.poc.TemplateID = templateID
	}
	poc := parsed.poc
	poc.Origin = "intel"
	poc.IntelID = c.IntelID
	poc.Source = "intel"
	if strings.TrimSpace(poc.Author) == "" {
		poc.Author = "4zreark-intel"
	}
	if err := r.Pocs().Create(ctx, poc); err != nil {
		return "", err
	}
	if err := r.IntelConverts().MarkImported(ctx, c.PocID, templateID); err != nil {
		return "", err
	}
	log.Printf("[IntelConvert] 载体 %d（%s）已入 POC 库：%s", c.PocID, c.VPID, templateID)
	return templateID, nil
}

// convertCarrierContent 产出 convert 分支的模板 YAML 原文。
func convertCarrierContent(ctx context.Context, r *repo.Repo, c *repo.ConvertCandidateRow) ([]byte, error) {
	switch c.Kind {
	case "nuclei_yaml":
		return newestSnapshotYAML(ctx, r, c.PocID)
	case "http_pair":
		// 报文对源自真实模板的请求与判定，确定性合成即可用（非垃圾）。
		pairs, err := r.IntelHTTPPairs().ListPairs(ctx, c.IntelID)
		if err != nil {
			return nil, err
		}
		if len(pairs) == 0 {
			return nil, fmt.Errorf("实体 %s 无报文对可合成", c.VPID)
		}
		return synthTemplateFromPairs(c.VPID, c.CVE, c.Severity, pairs)
	case "script":
		// 脚本语义只有 AI 读得懂（用户拍板）：LLM 生成模板草稿。
		source, err := newestSnapshotScriptText(ctx, r, c.PocID)
		if err != nil {
			return nil, err
		}
		return aiConvertCarrierContent(ctx, c, source)
	default:
		return nil, fmt.Errorf("载体类型 %q 不支持转模板", c.Kind)
	}
}

// intelConvertSystemPrompt AI 转模板的系统提示（哨兵 GenerateNucleiTemplate
// 同族，输入从修复 diff 换成 PoC 脚本/材料原文）。
const intelConvertSystemPrompt = `你是漏洞复现工程师，任务是把「威胁情报 PoC 材料」（脚本源码、HTTP 报文、公告描述）转化为一个可用于 neutron/nuclei 引擎验证的 POC 模板。

只输出一个合法的 nuclei YAML 模板，不要 markdown 围栏、不要解释。
要求：
1. 顶层 id 以 intel- 开头、小写字母数字连字符；info 含 name/author/severity/classification/tags；
2. http 请求依据材料暴露的漏洞路径与参数构造，目标不确定时用 {{BaseURL}} 占位；
3. matcher 保守：宁可漏报不误报，优先状态码加固定响应特征；材料里的 payload/路径必须忠实使用，不得编造；
4. 材料是脚本时，提炼其利用请求序列（通常 1 个请求即可复现）；材料无法转成远程 HTTP 验证时，明确输出一段以 UNCONVERTABLE: 开头的说明而不是模板；
5. 模板表达的是「该漏洞的利用形态」，用于授权环境验证。`

// aiConvertCarrierContent LLM 生成模板草稿（复用哨兵 GenerateNucleiTemplate
// 的取模型/守卫/记账骨架；用途=intel_convert，模型=流水线判定覆盖层）。
func aiConvertCarrierContent(ctx context.Context, c *repo.ConvertCandidateRow, sourceText string) ([]byte, error) {
	if len(sourceText) > 16000 {
		sourceText = sourceText[:16000] + "\n…（超长截断）"
	}
	live := effectivePipelineLLMConfig(ctx, config.Loaded().LLM)
	if live.MaxTokens < 16384 {
		live.MaxTokens = 16384
	}
	cm, err := llm.NewChatModel(ctx, live)
	if err != nil {
		return nil, fmt.Errorf("构建模型失败: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(live.TimeoutSeconds)*time.Second)
	defer cancel()
	user := fmt.Sprintf("实体: %s (%s)\n严重度: %s\n载体类型: %s\n\nPoC 材料:\n%s",
		c.VPID, c.CVE, c.Severity, c.Kind, sourceText)
	msg, err := cm.Generate(callCtx, []*schema.Message{
		schema.SystemMessage(intelConvertSystemPrompt),
		schema.UserMessage(user),
	})
	if err != nil {
		return nil, fmt.Errorf("模型调用失败: %w", llm.Classify(err))
	}
	// 用量记账（用途=intel_convert；失败不回滚——token 已消耗如实记账）。
	tokensIn, tokensOut := 0, 0
	if msg.ResponseMeta != nil && msg.ResponseMeta.Usage != nil {
		tokensIn, tokensOut = msg.ResponseMeta.Usage.PromptTokens, msg.ResponseMeta.Usage.CompletionTokens
	}
	recordLLMUsage(ctx, LLMUsagePurposeIntelConvert, live, tokensIn, tokensOut, "", "")

	content := strings.TrimSpace(msg.Content)
	log.Printf("[IntelConvert] AI 生成回包: 载体=%d content_len=%d head=%q",
		c.PocID, len(content), truncateForLog(content, 120))
	if strings.HasPrefix(content, "UNCONVERTABLE:") {
		return nil, fmt.Errorf("%s", content)
	}
	content = stripCodeFence(content)
	if _, err := parseTemplate([]byte(content), fmt.Sprintf("intel-ai-convert-%d", c.PocID)); err != nil {
		return nil, fmt.Errorf("AI 输出不是合法 nuclei 模板: %w", err)
	}
	// AI 产物标识（硬规则 5：AI 产出必带标识）；不得自称 verified——能否打
	// 由验证链说了算。
	out := []byte(content)
	if !strings.Contains(content, "ai-generated") {
		s2 := string(out)
		if strings.Contains(s2, "tags:") {
			s2 = strings.Replace(s2, "tags:", "tags: ai-generated,", 1)
		} else {
			s2 = strings.Replace(s2, "info:", "info:\n  tags: ai-generated", 1)
		}
		out = []byte(s2)
	}
	return out, nil
}

// newestSnapshotScriptText 读最新快照里的脚本/文本材料（AI 转换的输入）。
func newestSnapshotScriptText(ctx context.Context, r *repo.Repo, pocID int64) (string, error) {
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return "", err
	}
	if len(snaps) == 0 {
		return "", fmt.Errorf("载体 %d 没有归档快照", pocID)
	}
	root, err := filepath.Abs(intelArchiveDir)
	if err != nil {
		return "", err
	}
	dir, err := ResolveSnapshotPath(snaps[0].StoragePath, root)
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if archiveFileExts[strings.ToLower(filepath.Ext(e.Name()))] {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("快照 %s 里没有文本材料", snaps[0].StoragePath)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "===== %s =====\n%s\n", name, string(data))
		if b.Len() > 16000 {
			break
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("快照 %s 里没有可读材料", snaps[0].StoragePath)
	}
	return b.String(), nil
}

// newestSnapshotYAML 读最新归档快照里第一份 .yaml 模板原文（字母序）。
func newestSnapshotYAML(ctx context.Context, r *repo.Repo, pocID int64) ([]byte, error) {
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, fmt.Errorf("载体 %d 没有归档快照", pocID)
	}
	root, err := filepath.Abs(intelArchiveDir)
	if err != nil {
		return nil, err
	}
	dir, err := ResolveSnapshotPath(snaps[0].StoragePath, root)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("快照 %s 里没有 .yaml 模板", snaps[0].StoragePath)
	}
	sort.Strings(names)
	return os.ReadFile(filepath.Join(dir, names[0]))
}

// ---------------------------------------------------------------------------
// http_pair → nuclei YAML 合成（确定性翻译，单测锁定）
// ---------------------------------------------------------------------------

// pairMatcher 合成模板的 matcher 块。
type pairMatcher struct {
	Type      string   `yaml:"type"`
	Part      string   `yaml:"part,omitempty"`
	Status    []int    `yaml:"status,omitempty"`
	Words     []string `yaml:"words,omitempty"`
	Regex     []string `yaml:"regex,omitempty"`
	DSL       []string `yaml:"dsl,omitempty"`
	Condition string   `yaml:"condition,omitempty"`
}

// 连接词拆分（kernel describeMatcher：status 用符号、word/regex 用大写词）。
var (
	convertAndRe = regexp.MustCompile(`\s+(?:&&|AND)\s+`)
	convertOrRe  = regexp.MustCompile(`\s+(?:\|\||OR)\s+`)
)

// matchRulesToMatchers 把报文对的文本规则（kernel describeMatcher 产物）确定性
// 翻译回 nuclei matcher 列表：
//   - "status_code == 200 || 401"      → status 逐条（nuclei 默认 OR，语义不变）
//   - "body contains \"a\" AND body …" → word（condition: and）
//   - "body ~ \"regex\""               → regex
//   - 其余（dsl/expression 透传原文）    → dsl
//
// interactsh 类规则丢弃（neutron 编译期本就剔除该块）。
func matchRulesToMatchers(rules []string) []pairMatcher {
	out := []pairMatcher{}
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		// kernel 逐规则选定连接词：status 用符号（||/&&）、word/regex 用大写
		// 词（OR/AND），一条内不同质。AND 组聚成一个 matcher（condition: and），
		// OR 组逐条平铺（nuclei matchers-condition 默认 OR）。
		if convertAndRe.MatchString(rule) {
			m := pairMatcher{Condition: "and"}
			for _, piece := range convertAndRe.Split(rule, -1) {
				mergeMatcherPiece(&m, piece)
			}
			if m.Type != "" {
				out = append(out, m)
			}
			continue
		}
		for _, piece := range convertOrRe.Split(rule, -1) {
			piece = strings.TrimSpace(piece)
			// 裸数字：status 组的续列（`status_code == 200 || 401`），并入上一条。
			if n, err := strconv.Atoi(piece); err == nil {
				if len(out) > 0 && out[len(out)-1].Type == "status" {
					out[len(out)-1].Status = append(out[len(out)-1].Status, n)
				}
				continue
			}
			var m pairMatcher
			mergeMatcherPiece(&m, piece)
			if m.Type != "" {
				out = append(out, m)
			}
		}
	}
	return out
}

// mergeMatcherPiece 把一条原子规则并入 matcher（同型聚合，异型/不可表达项丢弃）。
func mergeMatcherPiece(m *pairMatcher, piece string) {
	piece = strings.TrimSpace(piece)
	// 裸数字：kernel 的 status 规则 `status_code == 200 || 401` 拆分后第二段
	// 只有数字——并入同组 status；无 status 上下文时丢弃。
	if n, err := strconv.Atoi(piece); err == nil {
		if m.Type == "status" {
			m.Status = append(m.Status, n)
		}
		return
	}
	lower := strings.ToLower(piece)
	switch {
	case strings.HasPrefix(lower, "status_code =="):
		v := strings.TrimSpace(strings.TrimPrefix(lower, "status_code =="))
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			m.Type = "status"
			m.Status = append(m.Status, n)
		}
	case strings.Contains(piece, " contains "):
		idx := strings.Index(piece, " contains ")
		part := strings.ToLower(strings.TrimSpace(piece[:idx]))
		raw, err := strconv.Unquote(strings.TrimSpace(piece[idx+len(" contains "):]))
		if err != nil {
			return
		}
		if part == "interactsh" || (m.Type != "" && m.Type != "word") {
			return
		}
		m.Type = "word"
		m.Part = part
		m.Words = append(m.Words, raw)
	case strings.Contains(piece, " ~ "):
		idx := strings.Index(piece, " ~ ")
		part := strings.ToLower(strings.TrimSpace(piece[:idx]))
		raw, err := strconv.Unquote(strings.TrimSpace(piece[idx+3:]))
		if err != nil {
			return
		}
		if part == "interactsh" || (m.Type != "" && m.Type != "regex") {
			return
		}
		m.Type = "regex"
		m.Part = part
		m.Regex = append(m.Regex, raw)
	default:
		// dsl/expression 透传原文
		if m.Type != "" && m.Type != "dsl" {
			return
		}
		m.Type = "dsl"
		m.DSL = append(m.DSL, piece)
	}
}

// synthTemplateFromPairs 由报文对合成 nuclei 模板（多对 → 多 http 请求块）。
// 无可翻译规则的报文对跳过 matcher（模板仍要过 parseTemplate 守卫才可用）。
func synthTemplateFromPairs(vpid, cve, severity string, pairs []*repo.IntelHTTPPairRow) ([]byte, error) {
	if len(pairs) == 0 {
		return nil, fmt.Errorf("没有报文对")
	}
	id := "intel-" + strings.ToLower(strings.TrimPrefix(vpid, "VP-")) + "-pairs"
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev == "" {
		sev = "medium"
	}
	var b strings.Builder
	b.WriteString("id: " + id + "\n")
	b.WriteString("info:\n")
	fmt.Fprintf(&b, "  name: %s\n", yamlScalar(vpid+" 情报报文推演模板"))
	b.WriteString("  author: 4zreark-intel\n")
	fmt.Fprintf(&b, "  severity: %s\n", sev)
	b.WriteString("  description: |\n")
	b.WriteString("    由威胁情报 " + vpid + " 的 HTTP 报文推演生成（静态推演，未真实发包）。\n")
	b.WriteString("  tags: intel-derived\n")
	if cve != "" {
		b.WriteString("  classification:\n")
		fmt.Fprintf(&b, "    cve-id:\n      - %s\n", cve)
	}
	b.WriteString("http:\n")
	for _, p := range pairs {
		b.WriteString("  - raw:\n")
		for _, line := range strings.Split(strings.TrimRight(p.RawRequest, "\n"), "\n") {
			fmt.Fprintf(&b, "      - %s\n", yamlScalar(line))
		}
		matchers := matchRulesToMatchers(p.MatchRules)
		if len(matchers) == 0 {
			continue
		}
		b.WriteString("    matchers:\n")
		for _, m := range matchers {
			chunk, err := yaml.Marshal(m)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(strings.TrimRight(string(chunk), "\n"), "\n") {
				b.WriteString("      " + line + "\n")
			}
		}
	}
	return []byte(b.String()), nil
}

// yamlScalar 输出一个可安全内联的 YAML 标量（Marshal 负责引号转义）。
func yamlScalar(v string) string {
	chunk, err := yaml.Marshal(v)
	if err != nil {
		return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
	}
	return strings.TrimRight(string(chunk), "\n")
}

// ConvertImportPending 把待审（T2）行的转换产物入库（工坊「确认入库」动作）。
func ConvertImportPending(ctx context.Context, ids []int64) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	ok := 0
	for _, id := range ids {
		row, err := r.IntelConverts().Get(ctx, id)
		if err != nil || row.Status != repo.ConvertStatusPendingReview {
			continue
		}
		c := &repo.ConvertCandidateRow{
			PocID: row.PocID, IntelID: row.IntelID, Kind: row.SourceKind,
			VPID: row.VPID, CVE: row.CVE, Severity: row.Severity, Maturity: row.MaturityAtConvert,
		}
		content := []byte(row.DraftContent)
		if strings.TrimSpace(row.DraftContent) == "" {
			// 机械路径（收编/合成）是确定性的：确认时再生成，无 token 消耗。
			var err error
			content, err = convertCarrierContent(ctx, r, c)
			if err != nil {
				_, _ = r.IntelConverts().SetStatus(ctx, []int64{id}, repo.ConvertStatusFailed, "", err.Error())
				continue
			}
		}
		if _, err := importConvertedTemplate(ctx, r, c, row.OriginHash, content); err != nil {
			_, _ = r.IntelConverts().SetStatus(ctx, []int64{id}, repo.ConvertStatusFailed, "", err.Error())
			continue
		}
		ok++
	}
	return ok, nil
}

// ConvertSkip 手工跳过指定行（跳过不是结论，只是不再自动处置；工坊动作）。
func ConvertSkip(ctx context.Context, ids []int64, reason string) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	n, err := r.IntelConverts().SetStatus(ctx, ids, repo.ConvertStatusSkipped, "", reason)
	return int(n), err
}

var _ = models.VulnSeverity("critical") // Severity 形态见 parseTemplate（info.severity 直透）

// ConvertEnqueueArchivePublish 把归档行的产物发布入队（工坊「归档发布」动作）。
func ConvertEnqueueArchivePublish(ctx context.Context, ids []int64) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	ok := 0
	for _, id := range ids {
		row, err := r.IntelConverts().Get(ctx, id)
		if err != nil || row.Status != repo.ConvertStatusArchived {
			continue
		}
		enq, err := EnqueueArchivePublish(ctx, row.PocID, row.VPID)
		if err != nil {
			log.Printf("[IntelConvert] 归档发布入队失败（行 %d）: %v", id, err)
			continue
		}
		if enq {
			_, _ = r.IntelConverts().SetStatus(ctx, []int64{id}, repo.ConvertStatusPublished, "", "")
			ok++
		}
	}
	return ok, nil
}
