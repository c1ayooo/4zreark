package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/c1ayooo/4zreark/internal/httpprobe"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// SiteWatchService 是资产监控的「站点内容慢速巡检」层：
//
//   - 队列：全局限速令牌桶（默认 4 次/分钟）+ 每日预算 + 随机抖动，
//     按 content_checked_at 最旧优先逐站发一次 GET（跟随跳转 + 站点 UA 的
//     「可见页面」姿态，DoRequestVisible）；
//   - 判定：归一化（剥标签 + 打平 4 位以上数字 + 压空白）后两级 hash——
//     raw 变而 text 同视为动态噪声静默放过；text 变还要过大文本的
//     token Jaccard 相似度关（<0.85 才算真变更）→ asset_events + 通知 + 慢爬；
//   - 慢爬：不走重流水线，创建纯爬虫轻任务（无端口扫描/指纹，2 rps、
//     深度 2、30 页上限），全局同时至多 1 个、同站 24h 冷却——
//     「慢速且漫长，不能影响人家网站」。
type SiteWatchService struct {
	notify *notify.NotifyManager

	crawlMu sync.Mutex

	stopOnce sync.Once
	stopCh   chan struct{}
}

var (
	siteWatchOnce sync.Once
	siteWatchSvc  *SiteWatchService
)

func GetSiteWatchService() *SiteWatchService {
	siteWatchOnce.Do(func() {
		siteWatchSvc = &SiteWatchService{
			notify: notify.GetGlobalManager(),
			stopCh: make(chan struct{}),
		}
	})
	return siteWatchSvc
}

// Start 启动巡检循环：启动延迟 7 分钟（错开 discovery 的 5 分钟），
// 每轮取一批（默认 5 个），批间随机歇 45-75s。实测吞吐 ≈ 每分钟 4-6 站。
func (s *SiteWatchService) Start() {
	go func() {
		select {
		case <-time.After(7 * time.Minute):
		case <-s.stopCh:
			return
		}
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			batch, err := s.RunBatch(ctx)
			cancel()
			if err != nil {
				log.Printf("[SiteWatch] 巡检批次失败: %v", err)
			} else if batch.Checked > 0 {
				log.Printf("[SiteWatch] 批次完成: 检查 %d, 变更 %d, 慢爬下发 %d",
					batch.Checked, batch.Changed, batch.Crawls)
			}
			pause := time.Duration(45+rand.Intn(30)) * time.Second
			select {
			case <-s.stopCh:
				return
			case <-time.After(pause):
			}
		}
	}()
}

func (s *SiteWatchService) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}

// WatchBatchSummary 一批巡检的回执。
type WatchBatchSummary struct {
	Checked int `json:"checked"`
	Changed int `json:"changed"`
	Crawls  int `json:"crawls"`
	Skipped int `json:"skipped"`
}

// RunBatch 执行一批巡检。
func (s *SiteWatchService) RunBatch(ctx context.Context) (*WatchBatchSummary, error) {
	assets := repo.NewAssetRepo()
	sites, err := assets.SelectWatchSites(ctx, watchIntervalHours(), watchBatchSize())
	if err != nil {
		return nil, err
	}
	summary := &WatchBatchSummary{}
	for _, w := range sites {
		select {
		case <-ctx.Done():
			return summary, ctx.Err()
		default:
		}
		changed, crawl, err := s.CheckOne(ctx, w)
		if err != nil {
			log.Printf("[SiteWatch] %s:%d 巡检失败: %v", w.Host, w.Port, err)
			summary.Skipped++
			continue
		}
		summary.Checked++
		if changed {
			summary.Changed++
		}
		if crawl {
			summary.Crawls++
		}
		// 站与站之间 1-3s 抖动：全局压力再降一档
		select {
		case <-ctx.Done():
			return summary, ctx.Err()
		case <-time.After(time.Duration(1000+rand.Intn(2000)) * time.Millisecond):
		}
	}
	return summary, nil
}

// CheckOne 巡检单个站点：一次 GET → 归一化 + 两级 hash → 判定 → 记账/通知/慢爬。
func (s *SiteWatchService) CheckOne(ctx context.Context, w repo.WatchSite) (changed, crawled bool, err error) {
	port := w.Port
	if port == 0 {
		if w.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	url := fmt.Sprintf("%s://%s", w.Scheme, net_JoinHostPort(w.Host, port))

	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// 走「可见页面」姿态：跟随跳转 + 站点 UA 会话（P3.1）——WAF 对 Go 默认
	// UA / 不接跳转的拦截会让活站整轮失败刷误报
	snap, err := httpprobe.DoRequestVisible(pctx, httpprobe.Request{
		URL:            url,
		TimeoutSeconds: 15,
	})
	if err != nil {
		// 站点可能已失联：不记 hash（存活状态归 autoverify 退避阶梯管），
		// 但要推进巡检时间戳——否则最旧优先会把队头永远让给失败站点
		_ = repo.NewAssetRepo().TouchSiteWatchChecked(ctx, w.SiteID)
		return false, false, fmt.Errorf("请求失败: %w", err)
	}

	rawHash := sha256Hex(snap.RespBody)
	// 归一化（P3.2）：剥标签后把 4 位以上连续数字打成 #（时间戳/日期/计数器），
	// 再压空白——纯渲染噪声不再让 text hash 抖动
	newText := normalizeWatchText(snap.RespBody)
	textHash := sha256Hex(newText)
	newSample := truncateWatchSample(newText)

	assets := repo.NewAssetRepo()
	firstSeen := w.ContentHash == "" && w.TextHash == ""
	oldSample, sampleOK := loadWatchTextSample(ctx, w.SiteID)
	// 存量行只有 hash 没有样本（样本列后补）：本轮只补记新口径的 hash+样本
	// 不判变更，站点自愈一轮，避免升级瞬间全量误报
	legacyRow := !firstSeen && w.TextHash != "" && sampleOK && oldSample == ""
	isChange := !firstSeen && !legacyRow && watchContentChanged(w.TextHash, textHash, oldSample, newSample)
	if err := assets.UpdateSiteContentHash(ctx, w.SiteID, repo.ContentHashUpdate{
		RawHash: rawHash, TextHash: textHash, Changed: isChange,
	}); err != nil {
		return false, false, err
	}
	if err := saveWatchTextSample(ctx, w.SiteID, newSample); err != nil {
		log.Printf("[SiteWatch] %s 文本样本落库失败: %v", w.Host, err)
	}
	// 页面监控快照历史（首次 / legacy 基准 / 未变 / 变更 四条路径都尝试落一条）：
	// 必须在下面的早退之前执行；按 (site_id, 正文 hash) 去重 + 每站保留上限裁旧，
	// 失败只记日志，不影响巡检判定与通知。
	saveWatchSnapshot(ctx, w, url, snap, rawHash, textHash, newSample, isChange)
	if firstSeen || !isChange {
		return false, false, nil
	}

	// 真变更：事件 + 通知 + 慢爬（单飞 + 同站冷却）
	log.Printf("[SiteWatch] 内容变更: %s (%s:%d)", url, w.Host, w.Port)
	_ = repo.NewAssetRepo().InsertEvent(ctx, w.ProjectID, w.SiteID, nil, "content_change",
		"页面内容变更",
		map[string]any{"text_hash": w.TextHash},
		map[string]any{"text_hash": textHash, "url": url})
	NotifyAssetChangeCooled(w.ProjectID, "content_change", w.Host, notify.NotifyLevelInfo,
		"站点页面内容变更", fmt.Sprintf(
			"站点 %s（%s:%d）页面内容发生变化，已排队慢速爬虫复核。前往资产详情查看。",
			w.Host, w.Scheme, port),
		map[string]interface{}{"link": fmt.Sprintf("/assets/%d", w.SiteID)})

	crawled = s.maybeStartSlowCrawl(ctx, w, url)
	return true, crawled, nil
}

// EnsureSiteWatchSchema 幂等补齐巡检文本样本列（runtime ALTER，githubleak
// store 同款风格）：存量库可能没跑对应迁移文件，启动时兜底；巡检读样本
// 撞上缺列时也会懒建重试。
func EnsureSiteWatchSchema(ctx context.Context) error {
	r := repo.Default()
	if r == nil {
		return fmt.Errorf("数据层未初始化")
	}
	_, err := r.Pool().Exec(ctx,
		`alter table sites add column if not exists content_text_sample text not null default ''`)
	return err
}

// maybeStartSlowCrawl 变更站点下发慢爬任务：全局单飞 + 同站 24h 冷却。
// 数据清洗守卫：站点实测 404/410 时不下发——对死页慢爬只是浪费请求，
// 等它恢复可达后巡检自然会再次触发。
func (s *SiteWatchService) maybeStartSlowCrawl(ctx context.Context, w repo.WatchSite, url string) bool {
	s.crawlMu.Lock()
	defer s.crawlMu.Unlock()

	assets := repo.NewAssetRepo()
	if status, err := assets.SiteHTTPStatus(ctx, w.SiteID); err == nil && repo.SiteDeadByStatus(status) {
		log.Printf("[SiteWatch] %s 实测 http %d，死站不下发慢爬", w.Host, status)
		return false
	}
	if running, err := assets.HasRunningWatchCrawl(ctx); err == nil && running {
		log.Printf("[SiteWatch] 已有慢爬任务在跑，%s 排队下轮", url)
		return false
	}
	if last, err := assets.LastWatchCrawlForSite(ctx, w.ProjectID, w.Scheme, w.Host); err == nil &&
		last != nil && time.Since(*last) < 24*time.Hour {
		log.Printf("[SiteWatch] %s 距上次慢爬不足 24h，跳过", url)
		return false
	}

	maxPages := 30
	depth := 2

	task := &models.Task{
		Name:       fmt.Sprintf("[站点巡检] %s 内容变更复核 %s", w.Host, time.Now().Format("0102-1504")),
		ProjectID:  w.ProjectID,
		Type:       models.TaskTypeCrawler,
		Targets:    []string{url},
		TargetType: "url",
		Status:     models.TaskStatusPending,
		Config: models.TaskConfig{
			// 纯爬虫轻任务：case 默认路径不改 PortScan/Fingerprint 之外，
			// 通过 WatchCrawl 标记让 executor 走最轻配置
			WatchCrawl:    true,
			RatePerSec:    2,
			TargetDelayMs: 1000,
			MaxDepth:      depth,
			MaxPages:      maxPages,
		},
	}
	if err := NewTaskService().CreateTask(task); err != nil {
		log.Printf("[SiteWatch] 慢爬任务创建失败 %s: %v", url, err)
		return false
	}
	log.Printf("[SiteWatch] 慢爬任务已下发: %s (task=%s, 2rps/depth2/%d页)", url, task.ID.Hex(), maxPages)
	return true
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

// watchIntervalHours / watchBatchSize 巡检节奏参数（ZRE_SITEWATCH_* 环境变量可调）。
func watchIntervalHours() int {
	if n, err := strconv.Atoi(os.Getenv("ZRE_SITEWATCH_INTERVAL_HOURS")); err == nil && n >= 1 {
		return n
	}
	return 24
}

func watchBatchSize() int {
	if n, err := strconv.Atoi(os.Getenv("ZRE_SITEWATCH_BATCH")); err == nil && n >= 1 && n <= 50 {
		return n
	}
	return 5
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var (
	scriptRe  = regexp.MustCompile(`(?is)<script[^>]*>[\s\S]*?</script>`)
	styleRe   = regexp.MustCompile(`(?is)<style[^>]*>[\s\S]*?</style>`)
	commentRe = regexp.MustCompile(`(?is)<!--[\s\S]*?-->`)
	tagRe     = regexp.MustCompile(`(?s)<[^>]+>`)
	spaceRe   = regexp.MustCompile(`\s+`)
)

// extractVisibleText 剥离 script/style/注释/标签，留可见文本（与页面监控口径一致）。
func extractVisibleText(html string) string {
	html = scriptRe.ReplaceAllString(html, " ")
	html = styleRe.ReplaceAllString(html, " ")
	html = commentRe.ReplaceAllString(html, " ")
	html = tagRe.ReplaceAllString(html, " ")
	return spaceRe.ReplaceAllString(html, " ")
}

// digitsRe 时间/日期/计数器样式数字串：4 位以上连续数字打平，页面上的
// 时钟、访问量、验证码尾号不再参与变更判定。
var digitsRe = regexp.MustCompile(`\d{4,}`)

// normalizeWatchText 巡检文本归一化：剥标签 → 打平长数字串 → 压空白。
// text hash 与跨轮 Jaccard 对比都基于这里的输出（P3.2）。
func normalizeWatchText(html string) string {
	text := extractVisibleText(html)
	text = digitsRe.ReplaceAllString(text, "#")
	return spaceRe.ReplaceAllString(text, " ")
}

// watchTextSampleLimit 跨轮对比用的归一化文本样本只存前 4KB。
const watchTextSampleLimit = 4096

// truncateWatchSample 按 rune 边界截断到样本上限，避免切出半个 UTF-8 字符。
func truncateWatchSample(s string) string {
	if len(s) <= watchTextSampleLimit {
		return s
	}
	cut := watchTextSampleLimit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// watchChangeJaccard 大文本的变更判定线：token 集合 Jaccard 相似度低于此值
// 才算真变更（误报修复 P3.3）。
const watchChangeJaccard = 0.85

// watchSmallTextTokens 小文本线：token 数低于此值时 Jaccard 粒度太粗
// （个别词的增删就能大幅挪动相似度，真变更会被相似度放行），维持 hash
// 严格比较。
const watchSmallTextTokens = 200

// watchContentChanged 判定本次巡检是否内容变更（纯函数，便于单测）：
//   - 旧 hash 为空（从未记过 text）不算变更；
//   - 任一侧是小文本（<200 token）或没存样本 → 维持 hash 严格比较；
//   - 大文本 → token 集合 Jaccard 相似度 < 0.85 才算变更，容忍页面上的
//     小幅编辑与残余动态内容。
func watchContentChanged(oldHash, newHash, oldSample, newSample string) bool {
	if oldHash == "" || oldHash == newHash {
		return false
	}
	oldTokens := textTokens(oldSample)
	newTokens := textTokens(newSample)
	if len(oldTokens) < watchSmallTextTokens || len(newTokens) < watchSmallTextTokens {
		return true
	}
	return jaccardSimilarity(oldTokens, newTokens) < watchChangeJaccard
}

// textTokens 归一化文本切 token 集合：连续 ASCII 字母/数字按词成 token，
// 非 ASCII 字符（中日韩等无空格文字）逐字成 token——整段中文若合成一个
// token，Jaccard 粒度会粗到完全失真。
func textTokens(s string) map[string]bool {
	out := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out[cur.String()] = true
			cur.Reset()
		}
	}
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
			continue
		}
		flush()
		if r >= 0x80 {
			out[string(r)] = true
		}
	}
	flush()
	return out
}

// jaccardSimilarity 两个 token 集合的 Jaccard 相似度；双空集合视为完全相同。
func jaccardSimilarity(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	inter := 0
	for t := range a {
		if b[t] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

// loadWatchTextSample 读上次巡检存的归一化文本样本。ok=false 表示读不到
// （缺列 / 查询失败），调用方退回 hash 比较路径。
func loadWatchTextSample(ctx context.Context, siteID int64) (string, bool) {
	r := repo.Default()
	if r == nil {
		return "", false
	}
	var sample string
	err := r.Pool().QueryRow(ctx,
		`select coalesce(content_text_sample, '') from sites where id = $1`, siteID).Scan(&sample)
	if err == nil {
		return sample, true
	}
	// 42P01 = 列还不存在（迁移没跑全）：懒建一次再试；其余错误按读不到处理
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		return "", false
	}
	if eerr := EnsureSiteWatchSchema(ctx); eerr != nil {
		log.Printf("[SiteWatch] 文本样本列懒建失败: %v", eerr)
		return "", false
	}
	if rerr := r.Pool().QueryRow(ctx,
		`select coalesce(content_text_sample, '') from sites where id = $1`, siteID).Scan(&sample); rerr != nil {
		return "", false
	}
	return sample, true
}

// saveWatchTextSample 落本次归一化文本样本（前 4KB）；失败只记日志，
// 不影响主流程记账。
func saveWatchTextSample(ctx context.Context, siteID int64, sample string) error {
	r := repo.Default()
	if r == nil {
		return fmt.Errorf("数据层未初始化")
	}
	_, err := r.Pool().Exec(ctx,
		`update sites set content_text_sample = $2 where id = $1`, siteID, sample)
	return err
}

// net_JoinHostPort 兼容 IPv6（host 可能是 v6 地址）。
func net_JoinHostPort(host string, port int) string {
	if len(host) > 0 && host[0] != '[' && countColons(host) > 1 {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func countColons(s string) int {
	n := 0
	for _, r := range s {
		if r == ':' {
			n++
		}
	}
	return n
}
