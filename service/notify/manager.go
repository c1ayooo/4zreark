package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// 全局通知管理器实例
var (
	globalManager     *NotifyManager
	globalManagerOnce sync.Once
)

// GetGlobalManager 获取全局通知管理器实例
func GetGlobalManager() *NotifyManager {
	globalManagerOnce.Do(func() {
		globalManager = NewNotifyManager()
		globalManager.loadConfigs()
		globalManager.loadEnvFeishuConfig()
		globalManager.loadDisabledSources()
		globalManager.Start()
		log.Println("[Notify] Global notify manager initialized")
	})
	return globalManager
}

// NotifyManager 通知管理器
type NotifyManager struct {
	// dispatch 是渠道配置与通知器的配对列表；按级路由要用配置里的 MinLevel，
	// 只留 Notifier 就查不到门槛了。
	dispatch []channelDispatch
	configs  []NotifyConfig
	mu       sync.RWMutex

	// disabledSources 是「通知对象」开关：key 为事件源（或资产变更子键），
	// 命中即完全静默（不进渠道、不进站内铃铛）。与 configs 共用 mu。
	disabledSources map[string]bool

	// 通知队列
	queue  chan *NotifyMessage
	stopCh chan struct{}

	// 通知历史
	history    []*NotifyHistory
	historyMu  sync.RWMutex
	maxHistory int
}

// channelDispatch 一条渠道：配置（含 MinLevel）+ 就绪的通知器。
type channelDispatch struct {
	cfg      NotifyConfig
	notifier Notifier
}

// NotifyHistory 通知历史记录
type NotifyHistory struct {
	ID        string         `json:"id"`
	Message   *NotifyMessage `json:"message"`
	Type      NotifyType     `json:"type"`
	Status    string         `json:"status"` // success, failed
	Error     string         `json:"error,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// NewNotifyManager 创建通知管理器
func NewNotifyManager() *NotifyManager {
	return &NotifyManager{
		dispatch:        make([]channelDispatch, 0),
		configs:         make([]NotifyConfig, 0),
		disabledSources: make(map[string]bool),
		queue:           make(chan *NotifyMessage, 1000),
		stopCh:          make(chan struct{}),
		history:         make([]*NotifyHistory, 0),
		maxHistory:      1000,
	}
}

// settingsKey 是「通知对象」开关在 app_settings 里的持久化键。
const disabledSourcesSettingsKey = "notify.disabled_sources"

// loadDisabledSources 从 app_settings 恢复被关闭的通知对象。repo 未初始化时跳过。
func (m *NotifyManager) loadDisabledSources() {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var keys []string
	if ok, err := r.Settings().Get(ctx, disabledSourcesSettingsKey, &keys); err != nil {
		log.Printf("[Notify] 加载通知对象开关失败: %v", err)
		return
	} else if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		m.disabledSources[k] = true
	}
	if len(keys) > 0 {
		log.Printf("[Notify] 已关闭的通知对象: %s", strings.Join(keys, ", "))
	}
}

// SetSourceEnabled 打开/关闭一个通知对象（目录 key 或资产变更子键），并持久化。
func (m *NotifyManager) SetSourceEnabled(key string, enabled bool) {
	m.mu.Lock()
	if enabled {
		delete(m.disabledSources, key)
	} else {
		m.disabledSources[key] = true
	}
	keys := make([]string, 0, len(m.disabledSources))
	for k := range m.disabledSources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	m.mu.Unlock()

	if r := repo.Default(); r != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.Settings().Set(ctx, disabledSourcesSettingsKey, keys); err != nil {
			log.Printf("[Notify] 通知对象开关持久化失败: %v", err)
		}
	}
}

// ListSources 返回目录及各对象当前开关状态。
func (m *NotifyManager) ListSources() []NotifySourceItem {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NotifySourceItem, 0, len(SourceCatalog))
	for _, s := range SourceCatalog {
		item := s
		item.Enabled = !m.disabledSources[s.Key]
		item.Children = make([]NotifySourceItem, 0, len(s.Children))
		for _, c := range s.Children {
			c.Enabled = !m.disabledSources[c.Key]
			item.Children = append(item.Children, c)
		}
		out = append(out, item)
	}
	return out
}

// sourceSuppressed 判断一条消息是否被「通知对象」开关拦下：
// 资产变更先看子键（extra.change_type 归一），子键没关再看父键。
func (m *NotifyManager) sourceSuppressed(msg *NotifyMessage) bool {
	if msg == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.disabledSources[msg.Source] {
		return true
	}
	if msg.Source == "asset_monitor" {
		if ct, _ := msg.Extra["change_type"].(string); ct != "" {
			return m.disabledSources[AssetChangeTypeKey(ct)]
		}
	}
	return false
}

// Start 启动通知管理器
func (m *NotifyManager) Start() {
	go m.processQueue()
}

// Stop 停止通知管理器
func (m *NotifyManager) Stop() {
	close(m.stopCh)
}

// loadConfigs 从 PostgreSQL 恢复渠道配置。repo 未初始化（worker 节点）时跳过。
func (m *NotifyManager) loadConfigs() {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	recs, err := r.Notify().ListConfigs(ctx)
	if err != nil {
		log.Printf("[Notify] 加载通知配置失败（表可能未创建）: %v", err)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rec := range recs {
		var c NotifyConfig
		if err := json.Unmarshal(rec.Config, &c); err != nil {
			log.Printf("[Notify] 配置 %s/%s 解析失败: %v", rec.Name, rec.Type, err)
			continue
		}
		c.Name = rec.Name
		c.Type = NotifyType(rec.Type)
		c.Enabled = rec.Enabled
		c.UserID = rec.UserID // 空 = 系统级；非空 = 个人渠道（契约 §C.10）
		// 审计 M13：双读——enc:v1: 前缀解密，存量明文原样返回（迁移共存期）。
		for _, f := range []struct {
			get func() string
			set func(string)
		}{
			{func() string { return c.DingTalkSecret }, func(v string) { c.DingTalkSecret = v }},
			{func() string { return c.FeishuSecret }, func(v string) { c.FeishuSecret = v }},
			{func() string { return c.FeishuAppSecret }, func(v string) { c.FeishuAppSecret = v }},
			{func() string { return c.SMTPPassword }, func(v string) { c.SMTPPassword = v }},
		} {
			if plain, derr := secretbox.DecryptText(f.get()); derr != nil {
				log.Printf("[Notify] 配置 %s/%s 密钥字段解密失败: %v", rec.Name, rec.Type, derr)
			} else {
				f.set(plain)
			}
		}
		m.configs = append(m.configs, c)
	}
	m.rebuildNotifiers()
	log.Printf("[Notify] 已加载 %d 个通知配置", len(recs))
}

// loadEnvFeishuConfig 支持用环境变量提供飞书企业应用凭据，避免把 secret 写进配置文件。
// 环境变量优先于同名渠道：库里已有同一个 app_id 时不再重复添加。
func (m *NotifyManager) loadEnvFeishuConfig() {
	appID := os.Getenv("ZRE_FEISHU_APP_ID")
	appSecret := os.Getenv("ZRE_FEISHU_APP_SECRET")
	receiveID := os.Getenv("ZRE_FEISHU_RECEIVE_ID")
	if appID == "" || appSecret == "" || receiveID == "" {
		return
	}
	receiveIDType := os.Getenv("ZRE_FEISHU_RECEIVE_ID_TYPE")
	if receiveIDType == "" {
		receiveIDType = "open_id"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.configs {
		if c.Type == NotifyTypeFeishu && c.FeishuAppID == appID {
			return
		}
	}
	m.configs = append(m.configs, NotifyConfig{
		Name:                "飞书企业应用",
		Type:                NotifyTypeFeishu,
		Enabled:             true,
		FeishuAppID:         appID,
		FeishuAppSecret:     appSecret,
		FeishuReceiveIDType: receiveIDType,
		FeishuReceiveID:     receiveID,
	})
	m.rebuildNotifiers()
	log.Println("[Notify] 已从环境变量加载飞书企业应用配置")
}

// persistConfig 把渠道配置写回 PostgreSQL；失败只记日志，不影响当前进程内发送。
func (m *NotifyManager) persistConfig(c NotifyConfig) {
	r := repo.Default()
	if r == nil {
		return
	}
	// 审计 M13：密钥字段信封加密后再落 JSON（secretbox；密钥 ZRE_SECRET_KEY）。
	enc := c
	if v, e := secretbox.EncryptText(enc.DingTalkSecret); e == nil {
		enc.DingTalkSecret = v
	} else {
		log.Printf("[Notify] 钉钉 secret 加密失败（保存为空，避免明文落库）: %v", e)
		enc.DingTalkSecret = ""
	}
	if v, e := secretbox.EncryptText(enc.FeishuSecret); e == nil {
		enc.FeishuSecret = v
	} else {
		log.Printf("[Notify] 飞书 secret 加密失败: %v", e)
		enc.FeishuSecret = ""
	}
	if v, e := secretbox.EncryptText(enc.FeishuAppSecret); e == nil {
		enc.FeishuAppSecret = v
	} else {
		log.Printf("[Notify] 飞书 AppSecret 加密失败: %v", e)
		enc.FeishuAppSecret = ""
	}
	if v, e := secretbox.EncryptText(enc.SMTPPassword); e == nil {
		enc.SMTPPassword = v
	} else {
		log.Printf("[Notify] SMTP 口令加密失败: %v", e)
		enc.SMTPPassword = ""
	}
	raw, err := json.Marshal(enc)
	if err != nil {
		log.Printf("[Notify] 配置序列化失败: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Notify().UpsertConfig(ctx, &repo.NotifyConfigRecord{
		Name:    c.Name,
		Type:    string(c.Type),
		Enabled: c.Enabled,
		UserID:  c.UserID, // 空 = 系统级（契约 §C.10 user 隔离）
		Config:  raw,
	}); err != nil {
		log.Printf("[Notify] 配置 %s/%s 持久化失败: %v", c.Name, c.Type, err)
	}
}

func (m *NotifyManager) deleteConfigRecord(name string, t NotifyType) {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Notify().DeleteConfig(ctx, name, string(t), ""); err != nil {
		log.Printf("[Notify] 配置 %s/%s 删除失败: %v", name, t, err)
	}
}

// mergeMaskedSecrets 保住前端回传的脱敏字段：GET 返回的是 abcd****wxyz，
// 直接保存会把真实密钥覆盖成星号。
func mergeMaskedSecrets(in, existing NotifyConfig) NotifyConfig {
	keep := func(v, old string) string {
		if strings.Contains(v, "****") {
			return old
		}
		return v
	}
	in.DingTalkSecret = keep(in.DingTalkSecret, existing.DingTalkSecret)
	in.FeishuSecret = keep(in.FeishuSecret, existing.FeishuSecret)
	in.FeishuAppSecret = keep(in.FeishuAppSecret, existing.FeishuAppSecret)
	in.SMTPPassword = keep(in.SMTPPassword, existing.SMTPPassword)
	// Telegram bot token 同为脱敏回显字段：改渠道级别/触发测试时前端回传的是
	// 星号串，不保住旧值会把真实 token 覆盖掉、渠道直接打挂。
	in.TelegramBotToken = keep(in.TelegramBotToken, existing.TelegramBotToken)
	return in
}

// MergeConfigSecrets 供测试接口使用：用已保存的真实密钥补齐脱敏字段。
func (m *NotifyManager) MergeConfigSecrets(config NotifyConfig) NotifyConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.configs {
		if c.Name == config.Name && c.Type == config.Type {
			return mergeMaskedSecrets(config, c)
		}
	}
	return config
}

// AddConfig 添加或更新通知配置（按 name + type 唯一）。
func (m *NotifyManager) AddConfig(config NotifyConfig) {
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == config.Name && c.Type == config.Type {
			config = mergeMaskedSecrets(config, c)
			m.configs[i] = config
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.persistConfig(config)
			return
		}
	}
	m.configs = append(m.configs, config)
	m.rebuildNotifiers()
	m.mu.Unlock()
	m.persistConfig(config)
}

// RemoveConfig 移除通知配置
func (m *NotifyManager) RemoveConfig(name string, t NotifyType) {
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == name && c.Type == t {
			m.configs = append(m.configs[:i], m.configs[i+1:]...)
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.deleteConfigRecord(name, t)
			return
		}
	}
	m.mu.Unlock()
}

// GetConfigs 获取所有配置
func (m *NotifyManager) GetConfigs() []NotifyConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()

	configs := make([]NotifyConfig, len(m.configs))
	copy(configs, m.configs)
	return configs
}

// EnableConfig 启用配置
func (m *NotifyManager) EnableConfig(name string, t NotifyType, enabled bool) {
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == name && c.Type == t {
			m.configs[i].Enabled = enabled
			updated := m.configs[i]
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.persistConfig(updated)
			return
		}
	}
	m.mu.Unlock()
}

// --- user 域变体（契约 §C.10）：身份是 (name, type, user_id) 三元组， -------
// --- 个人渠道与系统级渠道互不可见；系统级路径走上面的既有函数（行为不变）。---

// AddConfigScoped 添加/更新一个指定归属的渠道配置（userID 空 = 系统级）。
// 同名同类型但归属不同的渠道互不覆盖（migration_notify_user_scope.sql 唯一键语义）。
func (m *NotifyManager) AddConfigScoped(config NotifyConfig, userID string) {
	config.UserID = userID
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == config.Name && c.Type == config.Type && c.UserID == userID {
			config = mergeMaskedSecrets(config, c)
			m.configs[i] = config
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.persistConfig(config)
			return
		}
	}
	m.configs = append(m.configs, config)
	m.rebuildNotifiers()
	m.mu.Unlock()
	m.persistConfig(config)
}

// RemoveConfigScoped 删除指定归属的渠道；不存在只记日志。
func (m *NotifyManager) RemoveConfigScoped(name string, t NotifyType, userID string) {
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == name && c.Type == t && c.UserID == userID {
			m.configs = append(m.configs[:i], m.configs[i+1:]...)
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.deleteConfigScoped(name, t, userID)
			return
		}
	}
	m.mu.Unlock()
}

// EnableConfigScoped 启停指定归属的渠道。
func (m *NotifyManager) EnableConfigScoped(name string, t NotifyType, userID string, enabled bool) {
	m.mu.Lock()
	for i, c := range m.configs {
		if c.Name == name && c.Type == t && c.UserID == userID {
			m.configs[i].Enabled = enabled
			updated := m.configs[i]
			m.rebuildNotifiers()
			m.mu.Unlock()
			m.persistConfig(updated)
			return
		}
	}
	m.mu.Unlock()
}

// GetConfigsForUser 返回（系统级 + 指定用户）视角的全部配置（未掩码，内部使用；
// 给前端的出口是 UserConfigs，密钥已掩码）。
func (m *NotifyManager) GetConfigsForUser(userID string) []NotifyConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NotifyConfig, 0, len(m.configs))
	for _, c := range m.configs {
		if c.UserID == "" || c.UserID == userID {
			out = append(out, c)
		}
	}
	return out
}

// MergeConfigSecretsScoped 与 MergeConfigSecrets 同义，但按（name, type, user）三元组匹配。
func (m *NotifyManager) MergeConfigSecretsScoped(config NotifyConfig, userID string) NotifyConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.configs {
		if c.Name == config.Name && c.Type == config.Type && c.UserID == userID {
			return mergeMaskedSecrets(config, c)
		}
	}
	return config
}

// deleteConfigScoped 删除指定归属的持久化渠道记录。
func (m *NotifyManager) deleteConfigScoped(name string, t NotifyType, userID string) {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Notify().DeleteConfig(ctx, name, string(t), userID); err != nil {
		log.Printf("[Notify] 配置 %s/%s 删除失败: %v", name, t, err)
	}
}

// rebuildNotifiers 重建渠道分发表
func (m *NotifyManager) rebuildNotifiers() {
	m.dispatch = make([]channelDispatch, 0, len(m.configs))

	for _, config := range m.configs {
		if !config.Enabled {
			continue
		}

		notifier := m.createNotifier(config)
		if notifier != nil {
			m.dispatch = append(m.dispatch, channelDispatch{cfg: config, notifier: notifier})
		}
	}
}

// createNotifier 根据配置创建通知器
func (m *NotifyManager) createNotifier(config NotifyConfig) Notifier {
	switch config.Type {
	case NotifyTypeDingTalk:
		if config.DingTalkWebhook != "" {
			return NewDingTalkNotifier(config.DingTalkWebhook, config.DingTalkSecret)
		}
	case NotifyTypeFeishu:
		if config.FeishuAppID != "" && config.FeishuAppSecret != "" && config.FeishuReceiveID != "" {
			return NewFeishuAppNotifier(
				config.FeishuAppID,
				config.FeishuAppSecret,
				config.FeishuReceiveIDType,
				config.FeishuReceiveID,
			)
		}
		if config.FeishuWebhook != "" {
			return NewFeishuNotifier(config.FeishuWebhook, config.FeishuSecret)
		}
	case NotifyTypeWechat:
		if config.WechatWebhook != "" {
			return NewWechatNotifier(config.WechatWebhook)
		}
	case NotifyTypeEmail:
		if config.SMTPHost != "" && len(config.EmailTo) > 0 {
			return NewEmailNotifier(
				config.SMTPHost,
				config.SMTPPort,
				config.SMTPUser,
				config.SMTPPassword,
				config.SMTPFrom,
				config.EmailTo,
			)
		}
	case NotifyTypeWebhook:
		if config.WebhookURL != "" {
			return NewWebhookNotifier(config.WebhookURL, config.WebhookMethod, config.WebhookHeaders)
		}
	case NotifyTypeTelegram:
		if config.TelegramBotToken != "" && config.TelegramChatID != "" {
			return NewTelegramNotifier(config.TelegramBotToken, config.TelegramChatID)
		}
	}
	return nil
}

// Send 发送通知（同步）。先过「通知对象」开关（关闭即完全静默），
// 再按渠道 MinLevel 过滤：级别够不着门槛的渠道直接跳过。
func (m *NotifyManager) Send(ctx context.Context, msg *NotifyMessage) error {
	if msg == nil {
		return nil
	}
	if !NotifyLevelAllowed(msg.Level) {
		return nil
	}
	if m.sourceSuppressed(msg) {
		return nil
	}
	m.mu.RLock()
	dispatch := m.dispatch
	m.mu.RUnlock()

	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}
	// 脱敏后再发给任何通道，历史记录也保存脱敏后的内容。
	masked := *msg
	if msg.Extra != nil {
		masked.Extra = make(map[string]interface{}, len(msg.Extra))
		for k, v := range msg.Extra {
			masked.Extra[k] = v
		}
	}
	MaskMessage(&masked)
	msg = &masked

	// 站内通知先落库：即使一个外部渠道都没配，页面铃铛也能收到。
	m.saveNotification(msg)

	var lastErr error
	for _, d := range dispatch {
		if !ChannelLevelAllowed(msg.Level, d.cfg.MinLevel) {
			continue
		}
		if err := d.notifier.Send(ctx, msg); err != nil {
			lastErr = err
			perr := MaskSensitive(err.Error())
			log.Printf("[Notify] Failed to send via %s: %s", d.notifier.Type(), perr)
			m.addHistory(msg, d.notifier.Type(), "failed", perr)
		} else {
			m.addHistory(msg, d.notifier.Type(), "success", "")
		}
	}

	return lastErr
}

// SendAsync 发送通知（异步）
func (m *NotifyManager) SendAsync(msg *NotifyMessage) {
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}

	select {
	case m.queue <- msg:
	default:
		log.Printf("[Notify] Queue full, dropping message: %s", msg.Title)
	}
}

// processQueue 处理消息队列
func (m *NotifyManager) processQueue() {
	for {
		select {
		case <-m.stopCh:
			return
		case msg := <-m.queue:
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			m.Send(ctx, msg)
			cancel()
		}
	}
}

// saveNotification 把消息写入站内通知表。独立超时，调用方取消不影响落库。
func (m *NotifyManager) saveNotification(msg *NotifyMessage) {
	r := repo.Default()
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := r.Notify().AddNotification(ctx,
		string(msg.Level), msg.Title, msg.Content, msg.Source, msg.Extra); err != nil {
		log.Printf("[Notify] 站内通知落库失败: %v", err)
	}
}

// addHistory 添加历史记录
func (m *NotifyManager) addHistory(msg *NotifyMessage, t NotifyType, status, errMsg string) {
	m.historyMu.Lock()
	defer m.historyMu.Unlock()

	history := &NotifyHistory{
		ID:        generateID(),
		Message:   msg,
		Type:      t,
		Status:    status,
		Error:     errMsg,
		Timestamp: time.Now(),
	}

	m.history = append(m.history, history)

	// 限制历史记录数量
	if len(m.history) > m.maxHistory {
		m.history = m.history[len(m.history)-m.maxHistory:]
	}
}

// GetHistory 获取历史记录
func (m *NotifyManager) GetHistory(limit int) []*NotifyHistory {
	m.historyMu.RLock()
	defer m.historyMu.RUnlock()

	if limit <= 0 || limit > len(m.history) {
		limit = len(m.history)
	}

	// 返回最新的记录
	start := len(m.history) - limit
	if start < 0 {
		start = 0
	}

	result := make([]*NotifyHistory, limit)
	copy(result, m.history[start:])

	// 反转顺序，最新的在前
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}

	return result
}

// TestNotifier 测试通知器
func (m *NotifyManager) TestNotifier(config NotifyConfig) error {
	notifier := m.createNotifier(config)
	if notifier == nil {
		return fmt.Errorf("通知配置不完整：请检查渠道类型与必填字段")
	}

	msg := &NotifyMessage{
		Level:     NotifyLevelInfo,
		Title:     "测试通知",
		Content:   "这是一条来自 4zreark 的测试通知消息。\n\n如果您收到此消息，说明通知配置正确。",
		Source:    "system",
		Timestamp: time.Now(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return notifier.Send(ctx, msg)
}

// NotifyVulnerability 发送漏洞通知。severity（nuclei 5 档）1:1 传给通知级别，
// 渠道 MinLevel 门槛可精确到「medium 及以上」。
func (m *NotifyManager) NotifyVulnerability(vulnName, target, severity, details string) {
	level := NotifyLevelInfo
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		level = NotifyLevelCritical
	case "high":
		level = NotifyLevelHigh
	case "medium":
		level = NotifyLevelMedium
	case "low":
		level = NotifyLevelLow
	}

	msg := &NotifyMessage{
		Level:     level,
		Title:     "发现漏洞: " + vulnName,
		Content:   fmt.Sprintf("**目标**: %s\n**严重程度**: %s\n\n%s", target, severity, details),
		Source:    "vuln_scanner",
		Timestamp: time.Now(),
		Extra: map[string]interface{}{
			"vuln_name": vulnName,
			"target":    target,
			"severity":  severity,
		},
	}

	m.SendAsync(msg)
}

// NotifyTaskComplete 发送任务完成通知
func (m *NotifyManager) NotifyTaskComplete(taskName string, taskID string, success bool, summary string, stats map[string]interface{}) {
	level := NotifyLevelInfo
	title := "✅ 扫描完成: " + taskName
	if !success {
		level = NotifyLevelWarning
		title = "❌ 扫描失败: " + taskName
	}

	msg := &NotifyMessage{
		Level:     level,
		Title:     title,
		Content:   summary,
		Source:    "task_manager",
		Timestamp: time.Now(),
		Extra: map[string]interface{}{
			"task_name": taskName,
			"task_id":   taskID,
			"success":   success,
			"stats":     stats,
		},
	}

	m.SendAsync(msg)
}

// NotifyAssetChange 发送资产变更通知
// NotifyAssetChange 资产变更通知。changeType 用中文短句（进通知标题），
// extra 会随站内通知落库（前端 notificationLink 优先读 extra.link 做跳转）。
func (m *NotifyManager) NotifyAssetChange(changeType, assetInfo string, extra map[string]interface{}) {
	m.NotifyAssetChangeWithLevel(NotifyLevelInfo, changeType, assetInfo, extra)
}

// NotifyAssetChangeWithLevel 带级别的资产变更通知。分级路由按 level 与渠道 MinLevel 匹配。
// changeType 同时写入 extra.change_type，「通知对象」开关靠它区分子类型。
func (m *NotifyManager) NotifyAssetChangeWithLevel(level NotifyLevel, changeType, assetInfo string, extra map[string]interface{}) {
	if extra == nil {
		extra = map[string]interface{}{}
	} else {
		merged := make(map[string]interface{}, len(extra)+1)
		for k, v := range extra {
			merged[k] = v
		}
		extra = merged
	}
	extra["change_type"] = changeType

	msg := &NotifyMessage{
		Level:     level,
		Title:     "资产变更: " + changeType,
		Content:   assetInfo,
		Source:    "asset_monitor",
		Extra:     extra,
		Timestamp: time.Now(),
	}

	m.SendAsync(msg)
}

// generateID 生成简单ID
func generateID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}
