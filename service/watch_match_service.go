package service

// 关注命中引擎（intel-module 契约 §C.8 匹配半边，AGENTS §3.3「命中我方资产」两级）：
//
//   ① 词库级：用户生效词库（中英/拼音别名等价组）对新近情报的
//      title/summary/描述/受影响产品做匹配 → watch_hits(match_type='word')；
//   ② 资产级：复用 intel_asset_match 的 CVE×指纹命中，把命中的站点写成
//      watch_hits(match_type='asset')（user_id 为空＝系统级、全体可见）；
//   ③ 命中回写紧迫度（urgency +10 命中我方资产）并触发订阅投递评估（§C.10）。
//
// 短词边界防误报（契约 §C.8「≥2 字符且非纯数字」）：ASCII 词匹配要求出现位置
// 左右边界不是字母/数字/下划线，杜绝「oa」命中「fofa」「u8」命中「u8cloud」
// 这类子串误报；CJK 词按子串匹配（中文无词边界）。
//
// 「中英/拼音双向扩展」由种子与词库数据承载：同一分组的 zh/en/pinyin/alias
// 词条是等价组，命中任一词即命中该分组（不依赖运行期拼音转换库，
// 硬规则 13：引入拼音分词依赖的收益配不上维护成本，词条表已是权威映射）。

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// 匹配扫描参数：单用户一轮重算翻的页数与每页大小（页大小与 repo clampPage 上限一致）。
const (
	watchMatchPageSize  = 200
	watchMatchMaxPages  = 25 // 上限 5000 条情报，覆盖 9 个源数个月的增量
	watchHaystackRunes  = 20000
	watchMatchWordsMax  = 64 // 单词条长度上限（与订阅关键词一致）
	watchDeliveryPerHit = 8  // 单轮单用户最多触发的投递评估条数（防风暴）
)

// watchMatchThrottleKey / watchMatchThrottleSetting 是手动重算的节流键
// （契约 §C.12：intel.match.throttle_seconds，默认 60s）。
const (
	watchMatchThrottleSetting = "intel.match.throttle_seconds"
	watchMatchThrottleDefault = 60
	watchMatchThrottlePrefix  = "intel.match.lastrun."
)

// WatchMatchResult 一轮匹配的统计。
type WatchMatchResult struct {
	Scanned    int `json:"scanned"`      // 扫过的情报条数
	WordIntel  int `json:"word_intels"`  // 词库命中的情报条数
	WordHits   int `json:"word_hits"`    // 新写入的词库级命中行数
	AssetIntel int `json:"asset_intels"` // 本轮资产级引擎命中的情报条数
	Users      int `json:"users,omitempty"`
}

// WatchMatchService 命中引擎（两级）。
type WatchMatchService struct {
	mu    sync.Mutex
	asset *IntelAssetMatchService
}

func NewWatchMatchService() *WatchMatchService {
	return &WatchMatchService{asset: NewIntelAssetMatchService()}
}

func (s *WatchMatchService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errRepoUnavailable
	}
	return r, nil
}

// RunForUser 全量重算单用户命中（契约 §C.8）：
// 词库级重算（先清旧命中再落新命中）＋ 资产级引擎（台账防重）＋ 紧迫度回写 ＋ 投递评估。
func (s *WatchMatchService) RunForUser(ctx context.Context, userID string) (*WatchMatchResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, err := s.store()
	if err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, fmt.Errorf("关注匹配 user_id 为空")
	}

	index, err := r.UserWatch().EnabledWordIndex(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效词库失败: %w", err)
	}
	rows := s.recentIntel(ctx, r)
	res := &WatchMatchResult{Scanned: len(rows)}

	// 全量重算语义：先清掉该用户旧词库命中（契约 §B.8 DeleteByUserAndType）。
	if len(index) > 0 {
		if err := r.WatchHits().DeleteByUserAndType(ctx, userID, "word"); err != nil {
			return nil, fmt.Errorf("清理旧命中失败: %w", err)
		}
	}

	// ① 词库级匹配。
	summaries := make(map[int64][]string, len(rows))
	hitRows := make([]*repo.IntelRow, 0, 4)
	for _, row := range rows {
		if row == nil {
			continue
		}
		hay := watchIntelHaystack(row)
		hits := matchWatchIndex(hay, index)
		if len(hits) == 0 {
			continue
		}
		res.WordIntel++
		sum := make([]string, 0, len(hits))
		for _, h := range hits {
			created, err := r.WatchHits().RecordHit(ctx, repo.WatchHitInsert{
				UserID: userID, IntelID: row.ID, MatchType: "word",
				Slug: h.Slug, Word: h.Word,
				Evidence: "关注词命中: " + h.Name + " / " + h.Word,
			})
			if err != nil {
				log.Printf("[WatchMatch] 写入词库命中失败 (user=%s intel=%d): %v", userID, row.ID, err)
				continue
			}
			if created {
				res.WordHits++
			}
			sum = append(sum, h.Name+" ("+h.Word+")")
		}
		if len(sum) > 0 {
			summaries[row.ID] = sum
			hitRows = append(hitRows, row)
		}
	}

	// ② 资产级命中：系统级（全体可见），台账防重，见 intel_asset_match.go。
	assetCount, _, err := s.asset.MatchRecent(ctx, intelMatchDefaultDays, false)
	if err != nil {
		log.Printf("[WatchMatch] 资产级匹配失败（词库级结果不受影响）: %v", err)
	} else {
		res.AssetIntel = assetCount
	}

	// ③ 紧迫度回写（MineHit=true → +10）与投递评估。
	s.recomputeUrgency(ctx, r, hitRows)
	s.deliverHits(ctx, r, userID, hitRows, summaries)
	return res, nil
}

// RunAll 全量用户重算（新情报落库后由 watch_match 队列触发；调用方包 GoSafe）。
// 返回处理的用户数；单用户失败只记日志不中断。
func (s *WatchMatchService) RunAll(ctx context.Context, limit int) (int, error) {
	r, err := s.store()
	if err != nil {
		return 0, err
	}
	if limit <= 0 {
		limit = 500
	}
	processed := 0
	for page := 1; processed < limit && page <= 10; page++ {
		users, _, err := r.Users().List(ctx, page, 100, "")
		if err != nil {
			return processed, fmt.Errorf("枚举用户失败: %w", err)
		}
		if len(users) == 0 {
			break
		}
		for _, u := range users {
			if processed >= limit {
				break
			}
			if u == nil || u.Status != 1 {
				continue
			}
			mctx, cancel := context.WithTimeout(context.Background(), dbTimeout*6)
			_, err := s.RunForUser(mctx, u.ID.String())
			cancel()
			if err != nil {
				log.Printf("[WatchMatch] 用户 %s 重算失败: %v", u.Username, err)
				continue
			}
			processed++
		}
		if len(users) < 100 {
			break
		}
	}
	return processed, nil
}

// RunMatchThrottled 手动重算入口（服务端节流，契约 §C.12 intel.match.throttle_seconds）。
func (s *WatchMatchService) RunMatchThrottled(ctx context.Context, userID string) (*WatchMatchResult, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取匹配节流配置失败: %w", err)
	}
	throttle := watchMatchThrottleDefault
	if v := kv[watchMatchThrottleSetting]; v != "" {
		if n := parseIntSafe(v); n > 0 {
			throttle = n
		}
	}
	lastrunKey := watchMatchThrottlePrefix + userID
	if v := kv[lastrunKey]; v != "" {
		if ts := parseIntSafe(v); ts > 0 {
			if elapsed := int(time.Since(time.Unix(int64(ts), 0)).Seconds()); elapsed < throttle {
				return nil, fmt.Errorf("重算过于频繁，请 %d 秒后再试", throttle-elapsed)
			}
		}
	}
	res, err := s.RunForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if serr := r.Intels().SetSetting(ctx, lastrunKey, fmt.Sprintf("%d", time.Now().Unix())); serr != nil {
		log.Printf("[WatchMatch] 记录重算时间失败（不影响结果）: %v", serr)
	}
	return res, nil
}

// ListHits 我的命中列表（match_type 可筛；词库级与站点级统一返回）。
func (s *WatchMatchService) ListHits(ctx context.Context, userID string, f repo.WatchHitFilter) ([]*repo.WatchHitRow, int64, error) {
	r, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := r.WatchHits().ListByUser(ctx, userID, f)
	if err != nil {
		return nil, 0, fmt.Errorf("读取命中列表失败: %w", err)
	}
	return rows, total, nil
}

// --- 匹配核心（纯函数，可离线测） ---

// watchWordHit 一次词库级命中：命中分组与命中的词条。
type watchWordHit struct {
	Slug string
	Name string
	Word string
}

// watchWordOK 词条准入门槛（契约 §C.8：≥2 字符且非纯数字，上限 64）。
func watchWordOK(word string) bool {
	w := strings.TrimSpace(word)
	if w == "" || len(w) > watchMatchWordsMax || utf8.RuneCountInString(w) < 2 {
		return false
	}
	for _, r := range w {
		if !unicode.IsDigit(r) {
			return true
		}
	}
	return false // 纯数字（含全角数字）：任何标题里的端口号都会误报
}

// watchHasCJK 判断是否含中文字符。
func watchHasCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// isWatchWordyChar 边界判定里的「词内字符」：ASCII 字母、数字、下划线。
// 出现在 ASCII 词左右两侧的这类字符意味着命中的是更长 token 的子串；
// CJK 等非 ASCII 字符不算词内字符——中文文本里 ASCII 片段天然是独立 token
// （「蓝凌ekp」应能被词「ekp」命中，混排文本没有空格分词）。
func isWatchWordyChar(r rune) bool {
	return r == '_' || (r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)))
}

// watchMatchWord 单词匹配：
//   - CJK 词：小写化后子串匹配（中文没有词边界）；
//   - ASCII 词：子串出现位置的左右边界不能是字母/数字/下划线，
//     防「oa」命中「fofa」「nc」命中「nccloud」「go」命中「golang」这类短词误报。
func watchMatchWord(haystackLower, word string) bool {
	needle := strings.ToLower(strings.TrimSpace(word))
	if !watchWordOK(needle) {
		return false
	}
	if watchHasCJK(needle) {
		return strings.Contains(haystackLower, needle)
	}
	for i := 0; i <= len(haystackLower)-len(needle); {
		j := strings.Index(haystackLower[i:], needle)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(needle)
		if watchASCIIBoundary(haystackLower, start, end) {
			return true
		}
		i = start + 1
	}
	return false
}

// watchASCIIBoundary 用 rune 解码检查出现位置左右边界（haystack 含多字节中文，
// 直接按字节取邻字符会把 CJK 前导字节误判成字母）。
func watchASCIIBoundary(h string, start, end int) bool {
	if start > 0 {
		if c, _ := utf8.DecodeLastRuneInString(h[:start]); isWatchWordyChar(c) {
			return false
		}
	}
	if end < len(h) {
		if c, _ := utf8.DecodeRuneInString(h[end:]); isWatchWordyChar(c) {
			return false
		}
	}
	return true
}

// watchIntelHaystack 拼装参与词库匹配的情报文本（title/摘要/描述/受影响产品/标签），
// 小写化并截断（描述可能很长，截断按 rune 防止切断多字节字符）。
func watchIntelHaystack(row *repo.IntelRow) string {
	var b strings.Builder
	b.WriteString(row.Title)
	b.WriteByte('\n')
	b.WriteString(row.SummaryZh)
	b.WriteByte('\n')
	b.WriteString(row.Description)
	b.WriteByte('\n')
	for _, a := range row.Affected {
		b.WriteString(a)
		b.WriteByte('\n')
	}
	for _, t := range row.Tags {
		b.WriteString(t)
		b.WriteByte('\n')
	}
	s := b.String()
	if utf8.RuneCountInString(s) > watchHaystackRunes {
		s = string([]rune(s)[:watchHaystackRunes])
	}
	return strings.ToLower(s)
}

// matchWatchIndex 词库匹配：返回按分组去重的命中（一个分组只记第一个命中的词，
// watch_hits 唯一键是 (user, intel, match_type, slug, site_id)）。
func matchWatchIndex(haystack string, index []repo.WatchWordEntry) []watchWordHit {
	if haystack == "" || len(index) == 0 {
		return nil
	}
	out := make([]watchWordHit, 0, len(index))
	for _, entry := range index {
		for _, w := range entry.Words {
			if watchMatchWord(haystack, w) {
				out = append(out, watchWordHit{Slug: entry.Slug, Name: entry.Name, Word: w})
				break
			}
		}
	}
	return out
}

// watchUrgencyScore 紧迫度指数（AGENTS §4.6 公式）：
// round(min(100, 30×KEV + 25×EPSS百分位 + 20×(CVSS/10) + 成熟度加分 + 10×命中我方资产))。
//
// 与契约 §C.1 的 ComputeUrgency（S1 的 intel_merge.go）同一公式：
// S1 未就绪时本函数先兜底；S1 落地后集成期把调用切到 ComputeUrgency 并删掉本函数。
func watchUrgencyScore(row *repo.IntelRow, mineHit bool) int {
	if row == nil {
		return 0
	}
	score := 0.0
	if row.Kev {
		score += 30
	}
	if row.EpssPercentile > 0 {
		score += 25 * row.EpssPercentile
	}
	if row.CVSSScore > 0 {
		score += 20 * (row.CVSSScore / 10)
	}
	switch strings.ToUpper(strings.TrimSpace(row.Maturity)) {
	case "T4":
		score += 25
	case "T3":
		score += 15
	case "T2":
		score += 8
	case "T1":
		score += 3
	}
	if mineHit {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	return int(score + 0.5)
}

// recomputeUrgency 命中我方资产后回写紧迫度（只写 urgency 单列，不动其余字段），
// 并同步内存值供随后的投递评估取用。
func (s *WatchMatchService) recomputeUrgency(ctx context.Context, r *repo.Repo, rows []*repo.IntelRow) {
	for _, row := range rows {
		score := watchUrgencyScore(row, true)
		if score == row.Urgency {
			continue
		}
		if err := r.Intels().SetEntityCore(ctx, row.ID, repo.IntelEntityCore{ID: row.ID, Urgency: score}); err != nil {
			log.Printf("[WatchMatch] 回写紧迫度失败 (intel=%d): %v", row.ID, err)
			continue
		}
		row.Urgency = score
	}
}

// deliverHits 把本轮命中的情报交给订阅投递（契约 §C.10）。
// 上限 watchDeliveryPerHit 条防风暴。投递评估走 notify_deliver 队列并按情报
// 去重：DeliverIntel 本身就是对全部启用规则做一次评估，RunAll 按用户各调一遍
// 只会让同一条情报被重复评估；队列未装配（worker / 单测）且通知管理器已初始化
// 时退回同步投递。
func (s *WatchMatchService) deliverHits(ctx context.Context, r *repo.Repo, userID string, rows []*repo.IntelRow, summaries map[int64][]string) {
	if DefaultIntelQueue() != nil {
		for i, row := range rows {
			if i >= watchDeliveryPerHit {
				log.Printf("[WatchMatch] 本轮命中 %d 条，投递评估截断到 %d 条", len(rows), watchDeliveryPerHit)
				break
			}
			if err := EnqueueNotifyDeliver(ctx, row.ID); err != nil {
				log.Printf("[WatchMatch] 投递评估入队失败 (intel=%d): %v", row.ID, err)
			}
		}
		return
	}
	m := notify.GetGlobalManager()
	if m == nil {
		return
	}
	for i, row := range rows {
		if i >= watchDeliveryPerHit {
			log.Printf("[WatchMatch] 本轮命中 %d 条，投递评估截断到 %d 条", len(rows), watchDeliveryPerHit)
			break
		}
		vpID := row.VPID
		if vpID == "" {
			vpID = row.UniqueKey
		}
		hit := notify.IntelHit{
			IntelID:  row.ID,
			VPID:     vpID,
			Title:    row.Title,
			Severity: row.Severity,
			Maturity: row.Maturity,
			Urgency:  row.Urgency,
			Hits:     summaries[row.ID],
			URL:      "/intel/" + vpID,
		}
		dctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
		report, err := m.DeliverIntel(dctx, hit)
		cancel()
		if err != nil {
			log.Printf("[WatchMatch] 订阅投递评估失败 (intel=%d user=%s): %v", row.ID, userID, err)
			continue
		}
		if report != nil && (report.Sent > 0 || report.Failed > 0) {
			log.Printf("[WatchMatch] 情报 %s 投递完成：sent=%d failed=%d dedup=%d quota=%d",
				vpID, report.Sent, report.Failed, report.SkippedDedup, report.SkippedQuota)
		}
	}
}

// recentIntel 拉参与匹配的情报（最新 watchMatchMaxPages 页 × 200 条）。
func (s *WatchMatchService) recentIntel(ctx context.Context, r *repo.Repo) []*repo.IntelRow {
	out := make([]*repo.IntelRow, 0, watchMatchPageSize)
	for page := 1; page <= watchMatchMaxPages; page++ {
		rows, _, err := r.Intels().List(ctx, repo.IntelFilter{Page: page, PageSize: watchMatchPageSize, EntitiesOnly: true})
		if err != nil {
			log.Printf("[WatchMatch] 读取情报第 %d 页失败: %v", page, err)
			break
		}
		out = append(out, rows...)
		if len(rows) < watchMatchPageSize {
			break
		}
	}
	return out
}

// parseIntSafe 宽松正整数解析（节流秒数 / 时间戳）。
func parseIntSafe(v string) int {
	v = strings.TrimSpace(v)
	n := 0
	if v == "" {
		return 0
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			return 0
		}
	}
	return n
}
