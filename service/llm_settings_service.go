package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// 模型接入配置（app_settings: llm.config）。
//
// 此前 LLM 只能靠启动时的环境变量（ZRE_LLM_*）配置：改一次要重启，界面上也没有入口，
// 判定/对话要么用桩模型、要么靠人记住导出变量。这里把配置落到 app_settings，
// 密钥走 secretbox 加密（与 GitHub token 同一套），运行时按需读取、保存后立即生效。
//
// 全局配置之上还有两层扩展：
//   - 按用途覆盖（purposes）：对话 / 情报研判 / 流水线判定可各自整段覆盖模型与密钥，
//     EffectiveLLMConfigFor 在全局口径之上逐字段压覆盖层；
//   - 工具调用能力探测（supports_tools）：设置页「测试」按钮 ping 之后做一次工具探针，
//     结论落库；不支持工具调用的网关驱动不了工具循环，对话据此退回纯文本。
const llmSettingsKey = "llm.config"

// 缓存窗口：判定是批量任务，逐条查库没必要；保存时显式失效。
const llmSettingsTTL = 10 * time.Second

// 模型用途：全局配置是默认值，按用途可整段覆盖。覆盖层字段为空或 follow_global=true
// 时逐字段下落全局；深审 ≥8192 / 模板生成 ≥16384 的输出下限由各调用方在覆盖之后
// 自行套用（sentinel_deep / sentinel_finding），这里不做二次放大。
const (
	LLMPurposeChat          = "chat"           // 对话（内置助手与旧纯文本路径）
	LLMPurposeIntelReport   = "intel_report"   // 情报研判
	LLMPurposePipeline      = "pipeline"       // 流水线判定（哨兵判定/深审/发现/靶场/采集 gate 等）
	LLMPurposeSentinelAudit = "sentinel_audit" // 仓级 AI 审计（计划/Sink/链路/质疑者，可独立换模型）
)

// llmPurposeKeys 是用途的固定顺序，视图展示与入参校验都用它；
// 库里出现别的键视为脏数据（保存入口已拒绝）。
var llmPurposeKeys = []string{LLMPurposeChat, LLMPurposeIntelReport, LLMPurposePipeline, LLMPurposeSentinelAudit}

func llmValidPurpose(p string) bool {
	for _, k := range llmPurposeKeys {
		if k == p {
			return true
		}
	}
	return false
}

// appSettingsStore 是 app_settings 读写的窄接口（与 repo.SettingsRepo 同形）。
// 独立定义是为了在 repo.Default() 为 nil 的 CLI/测试场景也能装配假实现，
// 不必为测试触碰全局仓储。
type appSettingsStore interface {
	Get(ctx context.Context, key string, out any) (bool, error)
	Set(ctx context.Context, key string, value any) error
}

// llmSettingsStoreOf 返回设置存取入口；数据层未就绪时返回 nil。
var llmSettingsStoreOf = func() appSettingsStore {
	if r := repo.Default(); r != nil {
		return r.Settings()
	}
	return nil
}

// llmPurposeOverride 是单个用途的覆盖配置（api_key 为密文）。
type llmPurposeOverride struct {
	FollowGlobal   bool    `json:"follow_global"`
	BaseURL        string  `json:"base_url"`
	Model          string  `json:"model"`
	APIKey         string  `json:"api_key"`
	Temperature    float64 `json:"temperature"`
	MaxTokens      int     `json:"max_tokens"`
	TimeoutSeconds int     `json:"timeout_seconds"`
}

// llmSettingsRecord 是落库形态（JSON），密钥为密文。
type llmSettingsRecord struct {
	BaseURL        string            `json:"base_url"`
	Model          string            `json:"model"`
	APIKey         string            `json:"api_key"`
	Temperature    float64           `json:"temperature"`
	MaxTokens      int               `json:"max_tokens"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	ExtraHeaders   map[string]string `json:"extra_headers,omitempty"`
	UpdatedAt      time.Time         `json:"updated_at"`
	UpdatedBy      string            `json:"updated_by"`
	// Purposes 按用途覆盖；键必须是 llmPurposeKeys 之一（保存入口校验）。
	Purposes map[string]*llmPurposeOverride `json:"purposes,omitempty"`
	// SupportsTools 工具调用能力探测结论：nil=未探测，探测时间随值落库。
	SupportsTools          *bool      `json:"supports_tools,omitempty"`
	SupportsToolsCheckedAt *time.Time `json:"supports_tools_checked_at,omitempty"`
}

// LLMPurposeView 是单个用途覆盖的展示形态（密钥不出库，只回掩码）。
type LLMPurposeView struct {
	Purpose          string  `json:"purpose"`
	FollowGlobal     bool    `json:"follow_global"`
	BaseURL          string  `json:"base_url"`
	Model            string  `json:"model"`
	APIKeyConfigured bool    `json:"api_key_configured"`
	APIKeyMasked     string  `json:"api_key_masked"`
	Temperature      float64 `json:"temperature"`
	MaxTokens        int     `json:"max_tokens"`
	TimeoutSeconds   int     `json:"timeout_seconds"`
}

// LLMSettingsView 是给前端的视图：密钥不出库，只回「是否已配置 + 掩码」。
type LLMSettingsView struct {
	BaseURL          string            `json:"base_url"`
	Model            string            `json:"model"`
	APIKeyConfigured bool              `json:"api_key_configured"`
	APIKeyMasked     string            `json:"api_key_masked"`
	Temperature      float64           `json:"temperature"`
	MaxTokens        int               `json:"max_tokens"`
	TimeoutSeconds   int               `json:"timeout_seconds"`
	ExtraHeaders     map[string]string `json:"extra_headers,omitempty"`
	// SupportsTools: true=支持工具调用（对话可走工具循环）；false=不支持（纯文本降级）；
	// nil=尚未探测（对话路径会就地轻量补测）。
	SupportsTools *bool            `json:"supports_tools"`
	Purposes      []LLMPurposeView `json:"purposes"`
	// Source: db（界面配置）| env（环境变量）| none（都没配，判定走桩模型）
	Source    string     `json:"source"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
}

// LLMSettingsInput 是保存入参。APIKey 为空表示「保持原密钥不变」，
// ClearKey=true 才清空（避免误把空输入当成清空）。
type LLMSettingsInput struct {
	BaseURL        string            `json:"base_url"`
	Model          string            `json:"model"`
	APIKey         string            `json:"api_key"`
	ClearKey       bool              `json:"clear_key"`
	Temperature    float64           `json:"temperature"`
	MaxTokens      int               `json:"max_tokens"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	ExtraHeaders   map[string]string `json:"extra_headers,omitempty"`
	// Purposes: nil=保留既有用途覆盖不动；非 nil=整体替换（逐用途密钥三态同全局）。
	Purposes map[string]LLMPurposeInput `json:"purposes,omitempty"`
}

// LLMPurposeInput 是单个用途覆盖的保存入参；密钥三态与全局一致。
type LLMPurposeInput struct {
	FollowGlobal   bool    `json:"follow_global"`
	BaseURL        string  `json:"base_url"`
	Model          string  `json:"model"`
	APIKey         string  `json:"api_key"`
	ClearKey       bool    `json:"clear_key"`
	Temperature    float64 `json:"temperature"`
	MaxTokens      int     `json:"max_tokens"`
	TimeoutSeconds int     `json:"timeout_seconds"`
}

var (
	llmSettingsMu     sync.Mutex
	llmSettingsCache  *llmSettingsRecord
	llmSettingsCached time.Time
	llmSettingsLoaded bool
)

// InvalidateLLMSettings 让下一次读取重新查库（保存后调用）。
func InvalidateLLMSettings() {
	llmSettingsMu.Lock()
	llmSettingsLoaded = false
	llmSettingsCache = nil
	llmSettingsMu.Unlock()
}

// loadLLMRecord 读配置，短 TTL 缓存；未配置返回 (nil,false,nil)。
func loadLLMRecord(ctx context.Context) (*llmSettingsRecord, bool, error) {
	llmSettingsMu.Lock()
	if llmSettingsLoaded && time.Since(llmSettingsCached) < llmSettingsTTL {
		rec := llmSettingsCache
		llmSettingsMu.Unlock()
		return rec, rec != nil, nil
	}
	llmSettingsMu.Unlock()

	// CLI/测试场景可能没有初始化数据层：此时直接回退启动配置，不能 panic。
	store := llmSettingsStoreOf()
	if store == nil {
		return nil, false, nil
	}
	rec := &llmSettingsRecord{}
	found, err := store.Get(ctx, llmSettingsKey, rec)
	if err != nil {
		return nil, false, err
	}

	llmSettingsMu.Lock()
	llmSettingsCached = time.Now()
	if found {
		llmSettingsCache = rec
	} else {
		llmSettingsCache = nil
	}
	llmSettingsLoaded = true
	llmSettingsMu.Unlock()

	if !found {
		return nil, false, nil
	}
	return rec, true, nil
}

// purposeViews 把记录里的用途覆盖翻成展示视图（固定顺序；密钥只回掩码）。
func purposeViews(rec *llmSettingsRecord) ([]LLMPurposeView, error) {
	if len(rec.Purposes) == 0 {
		return []LLMPurposeView{}, nil
	}
	views := make([]LLMPurposeView, 0, len(rec.Purposes))
	for _, name := range llmPurposeKeys {
		ov := rec.Purposes[name]
		if ov == nil {
			continue
		}
		v := LLMPurposeView{
			Purpose:        name,
			FollowGlobal:   ov.FollowGlobal,
			BaseURL:        ov.BaseURL,
			Model:          ov.Model,
			Temperature:    ov.Temperature,
			MaxTokens:      ov.MaxTokens,
			TimeoutSeconds: ov.TimeoutSeconds,
		}
		key, derr := secretbox.DecryptText(ov.APIKey)
		if derr != nil {
			return nil, fmt.Errorf("解密用途 %s 的模型密钥失败: %w", name, derr)
		}
		v.APIKeyConfigured = strings.TrimSpace(key) != ""
		v.APIKeyMasked = maskSecret(key)
		views = append(views, v)
	}
	return views, nil
}

// GetLLMSettings 返回当前生效配置的视图（DB 优先，其次环境变量）。
func GetLLMSettings(ctx context.Context) (*LLMSettingsView, error) {
	rec, found, err := loadLLMRecord(ctx)
	if err != nil {
		return nil, err
	}

	if found {
		key, derr := secretbox.DecryptText(rec.APIKey)
		if derr != nil {
			return nil, fmt.Errorf("解密模型密钥失败: %w", derr)
		}
		purposes, perr := purposeViews(rec)
		if perr != nil {
			return nil, perr
		}
		view := &LLMSettingsView{
			BaseURL:          rec.BaseURL,
			Model:            rec.Model,
			APIKeyConfigured: strings.TrimSpace(key) != "",
			APIKeyMasked:     maskSecret(key),
			Temperature:      rec.Temperature,
			MaxTokens:        rec.MaxTokens,
			TimeoutSeconds:   rec.TimeoutSeconds,
			ExtraHeaders:     rec.ExtraHeaders,
			SupportsTools:    rec.SupportsTools,
			Purposes:         purposes,
			Source:           "db",
		}
		if !rec.UpdatedAt.IsZero() {
			t := rec.UpdatedAt
			view.UpdatedAt = &t
		}
		view.UpdatedBy = rec.UpdatedBy
		return view, nil
	}

	// 退到环境变量：只读展示，改它去改环境变量。用途覆盖与能力探测都随库记录
	// 走，env 配置下自然为空/未探测。
	cfg := config.LLMConfig{}
	if loaded := config.Loaded(); loaded != nil {
		cfg = loaded.LLM
	}
	cfg.Normalize()
	key := strings.TrimSpace(cfg.EffectiveAPIKey())
	source := "none"
	if key != "" {
		source = "env"
	}
	return &LLMSettingsView{
		BaseURL:          cfg.BaseURL,
		Model:            cfg.Model,
		APIKeyConfigured: key != "",
		APIKeyMasked:     maskSecret(key),
		Temperature:      cfg.Temperature,
		MaxTokens:        cfg.MaxTokens,
		TimeoutSeconds:   cfg.TimeoutSeconds,
		ExtraHeaders:     cfg.ExtraHeaders,
		Purposes:         []LLMPurposeView{},
		Source:           source,
	}, nil
}

// SaveLLMSettings 保存配置；api_key 加密后落库，保存即生效（下一次读取命中新值）。
func SaveLLMSettings(ctx context.Context, in LLMSettingsInput, operator string) (*LLMSettingsView, error) {
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	in.Model = strings.TrimSpace(in.Model)
	if in.BaseURL == "" {
		return nil, errors.New("Base URL 不能为空（如 https://api.openai.com/v1）")
	}
	if in.Model == "" {
		return nil, errors.New("模型名不能为空（如 gpt-4o-mini / deepseek-chat）")
	}
	if !strings.HasPrefix(in.BaseURL, "http://") && !strings.HasPrefix(in.BaseURL, "https://") {
		return nil, errors.New("Base URL 需要以 http:// 或 https:// 开头")
	}

	old, found, err := loadLLMRecord(ctx)
	if err != nil {
		return nil, err
	}
	rec := &llmSettingsRecord{
		BaseURL:        in.BaseURL,
		Model:          in.Model,
		Temperature:    in.Temperature,
		MaxTokens:      in.MaxTokens,
		TimeoutSeconds: in.TimeoutSeconds,
		UpdatedAt:      time.Now(),
		UpdatedBy:      operator,
	}
	if in.ExtraHeaders != nil {
		rec.ExtraHeaders = in.ExtraHeaders
	} else if found {
		rec.ExtraHeaders = old.ExtraHeaders
	}
	// 密钥三态：显式清空 / 传了新值 → 重新加密 / 留空 → 沿用旧密文。
	switch {
	case in.ClearKey:
		rec.APIKey = ""
	case strings.TrimSpace(in.APIKey) != "":
		enc, eerr := secretbox.EncryptText(strings.TrimSpace(in.APIKey))
		if eerr != nil {
			return nil, fmt.Errorf("加密模型密钥失败: %w", eerr)
		}
		rec.APIKey = enc
	case found:
		rec.APIKey = old.APIKey
	}

	// 用途覆盖：入参 nil=保留原样；非 nil=整体替换，逐用途密钥沿用同一套三态，
	// 不认识的用途键直接拒绝（避免前端拼错键名悄悄存进一条永不生效的覆盖）。
	if in.Purposes == nil {
		if found && old.Purposes != nil {
			rec.Purposes = old.Purposes
		}
	} else {
		purposes := make(map[string]*llmPurposeOverride, len(in.Purposes))
		for name, pin := range in.Purposes {
			if !llmValidPurpose(name) {
				return nil, fmt.Errorf("不支持的模型用途: %s", name)
			}
			ov := &llmPurposeOverride{
				FollowGlobal:   pin.FollowGlobal,
				BaseURL:        strings.TrimRight(strings.TrimSpace(pin.BaseURL), "/"),
				Model:          strings.TrimSpace(pin.Model),
				Temperature:    pin.Temperature,
				MaxTokens:      pin.MaxTokens,
				TimeoutSeconds: pin.TimeoutSeconds,
			}
			switch {
			case pin.ClearKey:
				ov.APIKey = ""
			case strings.TrimSpace(pin.APIKey) != "":
				enc, eerr := secretbox.EncryptText(strings.TrimSpace(pin.APIKey))
				if eerr != nil {
					return nil, fmt.Errorf("加密用途 %s 的模型密钥失败: %w", name, eerr)
				}
				ov.APIKey = enc
			case found && old.Purposes != nil && old.Purposes[name] != nil:
				ov.APIKey = old.Purposes[name].APIKey
			}
			purposes[name] = ov
		}
		rec.Purposes = purposes
	}

	store := llmSettingsStoreOf()
	if store == nil {
		return nil, errors.New("数据层未初始化，无法保存模型配置")
	}
	if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
		return nil, err
	}
	InvalidateLLMSettings()
	return GetLLMSettings(ctx)
}

// EffectiveLLMConfig 返回当前应使用的模型配置：DB 配置优先，缺项退回启动配置。
func EffectiveLLMConfig(ctx context.Context, fallback config.LLMConfig) config.LLMConfig {
	rec, found, err := loadLLMRecord(ctx)
	if err != nil || !found {
		return fallback
	}
	key, derr := secretbox.DecryptText(rec.APIKey)
	if derr != nil || strings.TrimSpace(key) == "" {
		return fallback
	}

	out := fallback
	if rec.BaseURL != "" {
		out.BaseURL = rec.BaseURL
	}
	if rec.Model != "" {
		out.Model = rec.Model
	}
	out.APIKey = strings.TrimSpace(key)
	// 清掉 env 名，否则 EffectiveAPIKey 还会去读环境变量覆盖掉界面配置。
	out.APIKeyEnv = ""
	if rec.Temperature > 0 {
		out.Temperature = rec.Temperature
	}
	if rec.MaxTokens > 0 {
		out.MaxTokens = rec.MaxTokens
	}
	if rec.TimeoutSeconds > 0 {
		out.TimeoutSeconds = rec.TimeoutSeconds
	}
	if rec.ExtraHeaders != nil {
		out.ExtraHeaders = rec.ExtraHeaders
	}
	out.Normalize()
	return out
}

// EffectiveLLMConfigFor 返回指定用途应使用的模型配置：先按 EffectiveLLMConfig
// 解析全局口径，再把用途覆盖层逐字段压上去（follow_global=true 或字段为空即下落）。
// purpose 为空、解析失败或记录里没有该用途时与 EffectiveLLMConfig 完全一致，
// 既有调用方可以直接换签名平滑迁移；用途密钥解密失败时保留全局密钥——
// 覆盖层只增强、不弄丢可用配置。
func EffectiveLLMConfigFor(ctx context.Context, fallback config.LLMConfig, purpose string) config.LLMConfig {
	out := EffectiveLLMConfig(ctx, fallback)
	if purpose == "" {
		return out
	}
	rec, found, err := loadLLMRecord(ctx)
	if err != nil || !found {
		return out
	}
	ov := rec.Purposes[purpose]
	if ov == nil || ov.FollowGlobal {
		return out
	}
	if v := strings.TrimRight(strings.TrimSpace(ov.BaseURL), "/"); v != "" {
		out.BaseURL = v
	}
	if v := strings.TrimSpace(ov.Model); v != "" {
		out.Model = v
	}
	if key, derr := secretbox.DecryptText(ov.APIKey); derr == nil && strings.TrimSpace(key) != "" {
		out.APIKey = strings.TrimSpace(key)
		out.APIKeyEnv = ""
	}
	if ov.Temperature > 0 {
		out.Temperature = ov.Temperature
	}
	if ov.MaxTokens > 0 {
		out.MaxTokens = ov.MaxTokens
	}
	if ov.TimeoutSeconds > 0 {
		out.TimeoutSeconds = ov.TimeoutSeconds
	}
	out.Normalize()
	return out
}

// effectivePipelineLLMConfig 是流水线判定链（哨兵判定 / 深审 / 发现 / 靶场 / 采集 gate /
// PoC L2 审计）的活配置解析缝，形状与 EffectiveLLMConfig 一致，可直接赋给各服务的
// effective 接缝；等价 EffectiveLLMConfigFor(ctx, fallback, LLMPurposePipeline)。
// 深审 ≥8192 / 模板生成 ≥16384 的输出下限由调用方在覆盖之后自行套用，这里不放大。
func effectivePipelineLLMConfig(ctx context.Context, fallback config.LLMConfig) config.LLMConfig {
	return EffectiveLLMConfigFor(ctx, fallback, LLMPurposePipeline)
}

// effectiveIntelReportLLMConfig 是情报研判链（AI 研判报告）的活配置解析缝，
// 同上；等价 EffectiveLLMConfigFor(ctx, fallback, LLMPurposeIntelReport)。
func effectiveIntelReportLLMConfig(ctx context.Context, fallback config.LLMConfig) config.LLMConfig {
	return EffectiveLLMConfigFor(ctx, fallback, LLMPurposeIntelReport)
}

// effectiveSentinelAuditLLMConfig 是仓级 AI 审计链（计划/Sink/链路/质疑者）的
// 活配置解析缝；sentinel_audit 用途覆盖层缺省时逐字段下落全局配置。
// 会话级 model 字段非空时再压一层（AuditSession.Model 覆盖解析在审计服务里做）。
func effectiveSentinelAuditLLMConfig(ctx context.Context, fallback config.LLMConfig) config.LLMConfig {
	return EffectiveLLMConfigFor(ctx, fallback, LLMPurposeSentinelAudit)
}

// probeTool 是工具能力探测的最小探针：只声明 schema 供模型调用，本身不被执行。
type probeTool struct{}

func (probeTool) Info(_ context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name:        "probe_ready",
		Desc:        "连通性探针工具：收到指令后立即调用本工具，无需任何参数",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{}),
	}, nil
}

func (probeTool) InvokableRun(_ context.Context, _ string, _ ...tool.Option) (string, error) {
	return "ok", nil
}

// probeToolSupport 在连通 ping 之后做第二次 Generate：绑一个最小探针工具并要求调用。
// 响应带 ToolCalls ⇒ 该端点能驱动工具循环；4xx / 报错 / 不报错但无 ToolCalls ⇒ false
// ——这类网关无法驱动工具循环，对话退回纯文本正合适。探测恒有结论（bool），
// 连通失败走 TestLLMSettings 的 error 路径，不会到这里。
func probeToolSupport(ctx context.Context, cm model.BaseChatModel, timeout time.Duration) bool {
	if cm == nil {
		return false
	}
	info, err := probeTool{}.Info(ctx)
	if err != nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg, err := cm.Generate(pctx, []*schema.Message{
		schema.SystemMessage("你是连通性探针。请立即调用 probe_ready 工具，不要输出文字。"),
		schema.UserMessage("开始探测"),
	}, model.WithTools([]*schema.ToolInfo{info}))
	if err != nil {
		return false
	}
	return msg != nil && len(msg.ToolCalls) > 0
}

// persistProbeResult 把工具能力探测结论写回设置记录（带探测时间）。
// 无库记录（env 配置）或写失败只打日志——探测结果已在本次响应里生效，
// 不因落库问题阻断设置页；写入成功后失效缓存让对话路径立刻读到结论。
func persistProbeResult(ctx context.Context, supported bool) {
	store := llmSettingsStoreOf()
	if store == nil {
		return
	}
	rec := &llmSettingsRecord{}
	found, err := store.Get(ctx, llmSettingsKey, rec)
	if err != nil || !found {
		if err != nil {
			log.Printf("[llm_settings] 读取设置记录失败，跳过能力探测落库: %v", err)
		}
		return
	}
	rec.SupportsTools = &supported
	now := time.Now()
	rec.SupportsToolsCheckedAt = &now
	if err := store.Set(ctx, llmSettingsKey, rec); err != nil {
		log.Printf("[llm_settings] 能力探测结论落库失败: %v", err)
		return
	}
	InvalidateLLMSettings()
}

// LLMTestOutcome 是连通性＋工具能力探测的结果。
type LLMTestOutcome struct {
	// Reply 是连通 ping 的模型原话前 200 字，作为「真的连通了」的证据。
	Reply string `json:"reply"`
	// SupportsTools 工具调用能力探测结论：true=可驱动工具循环；false=仅纯文本。
	SupportsTools bool `json:"supports_tools"`
}

// TestLLMSettings 用给定参数（未填密钥时用库里已存的）发两次最小请求：
// 先 ping 验证连通（返回模型原话作为证据），再绑最小探针工具验证能否驱动
// 工具调用。探测用非 JSON 模式（NewChatModel）；结论写进设置记录并回给调用方。
func TestLLMSettings(ctx context.Context, in LLMSettingsInput) (*LLMTestOutcome, error) {
	cfg := config.LLMConfig{}
	if loaded := config.Loaded(); loaded != nil {
		cfg = loaded.LLM
	}
	if in.BaseURL != "" {
		cfg.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	}
	if in.Model != "" {
		cfg.Model = strings.TrimSpace(in.Model)
	}
	if strings.TrimSpace(in.APIKey) != "" {
		cfg.APIKey = strings.TrimSpace(in.APIKey)
		cfg.APIKeyEnv = ""
	} else if effective := EffectiveLLMConfig(ctx, cfg); strings.TrimSpace(effective.APIKey) != "" {
		cfg = effective
	}
	if in.TimeoutSeconds > 0 {
		cfg.TimeoutSeconds = in.TimeoutSeconds
	} else if cfg.TimeoutSeconds <= 0 || cfg.TimeoutSeconds > 30 {
		cfg.TimeoutSeconds = 30
	}
	if in.MaxTokens > 0 && in.MaxTokens < 64 {
		cfg.MaxTokens = in.MaxTokens
	} else {
		cfg.MaxTokens = 64
	}
	cfg.Normalize()
	if strings.TrimSpace(cfg.EffectiveAPIKey()) == "" {
		return nil, errors.New("未配置 API Key")
	}

	// 探测关掉应用层重试：工具调用的响应 content 为空，retryModel 会把它
	// 当「模型返回空内容」重试吞掉，探测就永远看不到 ToolCalls
	// （internal/llm retryModel.Generate 的空内容判定）。
	cfg.MaxRetries = -1
	cm, err := llm.NewChatModel(ctx, cfg)
	if err != nil {
		if errors.Is(err, llm.ErrNoKey) {
			return nil, errors.New("未配置 API Key")
		}
		return nil, fmt.Errorf("构建模型失败: %w", err)
	}

	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg, err := cm.Generate(callCtx, []*schema.Message{
		schema.SystemMessage("你是连通性探针，只回复两个字：可用"),
		schema.UserMessage("ping"),
	})
	if err != nil {
		return nil, llm.Classify(err)
	}
	text := strings.TrimSpace(msg.Content)
	if len(text) > 200 {
		text = text[:200]
	}

	out := &LLMTestOutcome{Reply: text}
	out.SupportsTools = probeToolSupport(ctx, cm, timeout)
	persistProbeResult(ctx, out.SupportsTools)
	return out, nil
}

// LLMPurposeUsage 是单个用途的模型用量聚合（设置页用量卡 / GET /api/llm/usage）。
type LLMPurposeUsage struct {
	Purpose          string  `json:"purpose"`
	Calls            int64   `json:"calls"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

// LLMUsageReport 是时间窗内按用途聚合的模型用量。
// Items 的键就是库里的 purpose 原值——本层不做白名单过滤，存量 poc_audit_l2
// 等历史键必须原样透出，否则历史账目会在用量卡上凭空消失。
type LLMUsageReport struct {
	Since time.Time         `json:"since"`
	Items []LLMPurposeUsage `json:"items"`
	Total LLMPurposeUsage   `json:"total"`
}

// llmUsageRows 是用量聚合查询接缝：默认连库（repo.LLMUsage().SummaryByPurpose）；
// 测试注入假数据验证本层透传语义。
var llmUsageRows = func(ctx context.Context, since time.Time) ([]repo.PurposeSummary, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.LLMUsage().SummaryByPurpose(ctx, since)
}

// GetLLMUsageReport 汇总最近 days 天（1–365，默认 30）按用途的模型用量，
// 供 GET /api/llm/usage 与设置页用量卡。
func GetLLMUsageReport(ctx context.Context, days int) (*LLMUsageReport, error) {
	if days <= 0 {
		days = 30
	}
	if days > 365 {
		days = 365
	}
	since := time.Now().AddDate(0, 0, -days)
	rows, err := llmUsageRows(ctx, since)
	if err != nil {
		return nil, err
	}
	report := &LLMUsageReport{Since: since, Items: []LLMPurposeUsage{}}
	report.Total.Purpose = "all"
	for _, row := range rows {
		item := LLMPurposeUsage{
			Purpose:          row.Purpose,
			Calls:            row.Calls,
			PromptTokens:     row.PromptTokens,
			CompletionTokens: row.CompletionTokens,
			TotalTokens:      row.PromptTokens + row.CompletionTokens,
			CostUSD:          row.CostUSD,
		}
		report.Items = append(report.Items, item)
		report.Total.Calls += item.Calls
		report.Total.PromptTokens += item.PromptTokens
		report.Total.CompletionTokens += item.CompletionTokens
		report.Total.TotalTokens += item.TotalTokens
		report.Total.CostUSD += item.CostUSD
	}
	return report, nil
}

// maskSecret 只留头尾，长度不足以掩码时整体打码。
func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}
