package service

// 关注命中引擎（intel-module 契约 §C.8 匹配半边，AGENTS §3.3「命中我方资产」两级）：
//
//	① 词库级  用户生效词库（中英/拼音别名等价组）对情报的 title / 摘要 / 描述 /
//	           受影响产品 / 标签做匹配 → watch_hits(match_type='word')，按用户私有；
//	② 资产级  情报受影响组件 × 站点指纹产品，见 intel_asset_match.go；命中是
//	           系统级的（user_id 为空＝全体可见）；
//	③ 命中回写紧迫度（urgency 公式里的「命中我方资产」+10，由 repo.RecomputeUrgency
//	           按统一公式现算）并触发订阅投递评估（§C.10）。
//
// 词库级是「增量 + 按需全量」（2026-12-25 重建；此前每轮只扫最新 5000 条情报，
// 45 万实体里不到 2%，且每轮删了重写）：
//
//	增量  每轮按 (updated_at, id) 水线只扫「新增或内容变过」的实体，命中持久化；
//	全量  生效词库变了（模式 / 启停 / 词条）、或该用户第一次运行时，从头扫一遍
//	      实体表。先在内存里算出完整集合，再一条事务换入，算的过程失败不会动旧命中。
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

const (
	watchMatchPageSize     = 1000             // 全量扫描每页行数
	watchMatchIncrementMax = 20000            // 单轮增量上限；超过说明积压（如批量富化），续排下一轮
	watchMatchClockSkew    = 30 * time.Second // 水线回退量：盖住应用与数据库的时钟差和同毫秒写入
	watchHaystackRunes     = 20000
	watchMatchWordsMax     = 64 // 单词条长度上限（与订阅关键词一致）
	watchDeliveryPerHit    = 8  // 单轮单用户最多触发的投递评估条数（防风暴）

	// 手动重算的节流键（契约 §C.12：intel.match.throttle_seconds，默认 60s）。
	watchMatchThrottleSetting = "intel.match.throttle_seconds"
	watchMatchThrottleDefault = 60
	watchMatchThrottlePrefix  = "intel.match.lastrun."
	// 词库级引擎的每用户状态，存 vuln_intel_settings：
	//   intel.match.cursor.<uid>  增量水线（"RFC3339Nano|id"，复用 repo.MergeCursor）；
	//   intel.match.full.<uid>    全量重算请求标志，"1" = 下一轮从头扫。
	watchMatchCursorPrefix = "intel.match.cursor."
	watchMatchFullPrefix   = "intel.match.full."
)

// WatchMatchResult 一轮词库级匹配的统计。
type WatchMatchResult struct {
	Scanned   int  `json:"scanned"`     // 扫过的情报条数
	WordIntel int  `json:"word_intels"` // 词库命中的情报条数
	WordHits  int  `json:"word_hits"`   // 本轮写入的词库级命中行数
	NewIntel  int  `json:"new_intels"`  // 本轮新出现命中的情报条数（触发投递评估）
	Full      bool `json:"full"`        // 本轮是全量重算
	Empty     bool `json:"empty"`       // 生效词库为空（命中已清零）
	Again     bool `json:"again"`       // 增量没扫完，需要立刻再来一轮
}

// WatchMatchAllResult 一轮全量用户重算的统计。
type WatchMatchAllResult struct {
	Users int               `json:"users"`
	Asset *AssetMatchResult `json:"asset"`
	Again bool              `json:"again"`
}

// watchMatchDeps 是词库级引擎的仓储接缝：生产由 *repo.Repo 适配，单测注入假实现。
type watchMatchDeps struct {
	words      func(ctx context.Context, userID string) ([]repo.WatchWordEntry, error)
	settings   func(ctx context.Context) (map[string]string, error)
	putSetting func(ctx context.Context, key, value string) error
	oldHitIDs  func(ctx context.Context, userID string) ([]int64, error)
	since      func(ctx context.Context, since time.Time, sinceID int64, limit int) ([]repo.IntelMatchText, error)
	after      func(ctx context.Context, afterID int64, limit int) ([]repo.IntelMatchText, error)
	replace    func(ctx context.Context, userID string, hits []repo.WatchHitInsert) error
	replaceOne func(ctx context.Context, userID string, intelID int64, hits []repo.WatchHitInsert) (int, error)
	rows       func(ctx context.Context, ids []int64) ([]*repo.IntelRow, error)
	urgency    func(ctx context.Context, ids []int64) error
	now        func() time.Time
}

// WatchMatchService 命中引擎（两级）。
type WatchMatchService struct {
	asset *IntelAssetMatchService
	deps  watchMatchDeps
}

// watchMatchRunMu 串行化词库级重算：全量要翻完整个实体表，同用户两轮并发
// 只会互相覆盖水线。
var watchMatchRunMu sync.Mutex

func NewWatchMatchService() *WatchMatchService {
	return &WatchMatchService{asset: NewIntelAssetMatchService(), deps: productionWatchMatchDeps()}
}

func productionWatchMatchDeps() watchMatchDeps {
	// repo 在启动期才初始化，接缝里每次取，不在构造时绑定。
	store := func() (*repo.Repo, error) {
		r := repo.Default()
		if r == nil {
			return nil, errRepoUnavailable
		}
		return r, nil
	}
	return watchMatchDeps{
		words: func(ctx context.Context, userID string) ([]repo.WatchWordEntry, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.UserWatch().EnabledWordIndex(ctx, userID)
		},
		settings: func(ctx context.Context) (map[string]string, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.Intels().GetSettings(ctx)
		},
		putSetting: func(ctx context.Context, key, value string) error {
			r, err := store()
			if err != nil {
				return err
			}
			return r.Intels().SetSetting(ctx, key, value)
		},
		oldHitIDs: func(ctx context.Context, userID string) ([]int64, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.IntelMatch().UserWordHitIntelIDs(ctx, userID)
		},
		since: func(ctx context.Context, since time.Time, sinceID int64, limit int) ([]repo.IntelMatchText, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.IntelMatch().ListMatchTextSince(ctx, since, sinceID, limit)
		},
		after: func(ctx context.Context, afterID int64, limit int) ([]repo.IntelMatchText, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.IntelMatch().ListMatchTextAfter(ctx, afterID, limit)
		},
		replace: func(ctx context.Context, userID string, hits []repo.WatchHitInsert) error {
			r, err := store()
			if err != nil {
				return err
			}
			return r.IntelMatch().ReplaceUserWordHits(ctx, userID, hits)
		},
		replaceOne: func(ctx context.Context, userID string, intelID int64, hits []repo.WatchHitInsert) (int, error) {
			r, err := store()
			if err != nil {
				return 0, err
			}
			return r.IntelMatch().ReplaceUserWordHitsForIntel(ctx, userID, intelID, hits)
		},
		rows: func(ctx context.Context, ids []int64) ([]*repo.IntelRow, error) {
			r, err := store()
			if err != nil {
				return nil, err
			}
			return r.IntelMatch().ListByIDs(ctx, ids)
		},
		urgency: func(ctx context.Context, ids []int64) error {
			r, err := store()
			if err != nil {
				return err
			}
			return r.IntelMatch().RecomputeUrgency(ctx, ids)
		},
		now: time.Now,
	}
}

func (s *WatchMatchService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errRepoUnavailable
	}
	return r, nil
}

// RunForUser 重算单用户的词库级命中（增量；带全量标志或没有水线时全量）。
// 资产级与用户无关，由 RunAll / MatchAssets 负责，这里不跑。
func (s *WatchMatchService) RunForUser(ctx context.Context, userID string) (*WatchMatchResult, error) {
	if userID == "" {
		return nil, fmt.Errorf("关注匹配 user_id 为空")
	}
	watchMatchRunMu.Lock()
	defer watchMatchRunMu.Unlock()
	res, err := s.runForUser(ctx, userID)
	if err != nil {
		return res, err
	}
	// 上次运行时间＝最近一次跑完的时间，配置变更触发的重算也要刷新它——只记手动
	// 请求的话，状态卡会停在前一次手点的时刻。手动重算的节流以它为准：刚算完就不必
	// 再排队。失败的运行不记，节流窗口不会被一次失败占住。
	if perr := s.deps.putSetting(ctx, watchMatchThrottlePrefix+userID, fmt.Sprintf("%d", s.deps.now().Unix())); perr != nil {
		log.Printf("[WatchMatch] 记录运行时间失败（不影响结果）: %v", perr)
	}
	return res, nil
}

func (s *WatchMatchService) runForUser(ctx context.Context, userID string) (*WatchMatchResult, error) {
	d := s.deps
	index, err := d.words(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效词库失败: %w", err)
	}
	kv, err := d.settings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取匹配状态失败: %w", err)
	}
	cursorKey, fullKey := watchMatchCursorPrefix+userID, watchMatchFullPrefix+userID
	cursor := repo.ParseMergeCursor(kv[cursorKey])
	full := kv[fullKey] == "1" || cursor == nil
	// 全量扫描期间被改动的行，updated_at 一定晚于 start，由下一轮增量兜住。
	start := d.now().Add(-watchMatchClockSkew)
	res := &WatchMatchResult{}
	if len(index) == 0 {
		// 生效词库为空：命中必须清零。此前只在词库非空时才清——切到「仅用我的」
		// 又没建自定义分组后，旧命中永远赖在「命中我方」里。
		// 清之前先记下旧命中的情报：它们的「命中我方」加分要跟着撤（全量路径靠
		// matched ∪ dropped 重算，这里不走那条路，得自己管）。读失败不致命——命中
		// 照清，只是紧迫度停在旧值。
		dropped, derr := d.oldHitIDs(ctx, userID)
		if derr != nil {
			log.Printf("[WatchMatch] 读取旧命中失败（这些实体的紧迫度不会回写）: %v", derr)
		}
		if err := d.replace(ctx, userID, nil); err != nil {
			return nil, fmt.Errorf("清理命中失败: %w", err)
		}
		if err := d.putSetting(ctx, fullKey, ""); err != nil {
			log.Printf("[WatchMatch] 清除全量标志失败（不影响结果）: %v", err)
		}
		if err := s.advance(ctx, cursorKey, start, 0); err != nil {
			log.Printf("[WatchMatch] 推进水线失败: %v", err)
		}
		s.recomputeUrgency(ctx, dropped)
		res.Empty = true
		return res, nil
	}

	if full {
		res.Full = true
		// 先清标志：扫描期间再来的全量请求（词库又改了）不会被本轮吞掉。
		if err := d.putSetting(ctx, fullKey, ""); err != nil {
			log.Printf("[WatchMatch] 清除全量标志失败（不影响结果）: %v", err)
		}
		if err := s.runFull(ctx, userID, index, start, cursorKey, res); err != nil {
			// 命中是「先算后换入」，失败时库里的旧集合原样保留；把标志放回去，
			// 下一轮从头重来。
			if perr := d.putSetting(ctx, fullKey, "1"); perr != nil {
				log.Printf("[WatchMatch] 回滚全量标志失败: %v（用户 %s 的命中可能停在旧集合）", perr, userID)
			}
			return res, err
		}
		return res, nil
	}
	if err := s.runIncremental(ctx, userID, index, cursor, cursorKey, res); err != nil {
		return res, err
	}
	return res, nil
}

// runFull 全量重算：按 id 翻完整个实体表，内存里算出完整集合后一条事务换入。
func (s *WatchMatchService) runFull(ctx context.Context, userID string, index []repo.WatchWordEntry,
	start time.Time, cursorKey string, res *WatchMatchResult) error {
	d := s.deps
	// 旧命中集合只用来区分「新命中」（触发投递评估）；读失败不致命，
	// DeliverIntel 自己按情报去重。
	old := map[int64]bool{}
	if oldIDs, err := d.oldHitIDs(ctx, userID); err != nil {
		log.Printf("[WatchMatch] 读取旧命中失败（投递面可能重复评估）: %v", err)
	} else {
		for _, id := range oldIDs {
			old[id] = true
		}
	}
	needle := newWatchNeedle(index)
	var (
		hits      []repo.WatchHitInsert
		matched   = map[int64]bool{}
		summaries = map[int64][]string{}
	)
	after := int64(0)
	for {
		rows, err := d.after(ctx, after, watchMatchPageSize)
		if err != nil {
			return fmt.Errorf("读取情报失败: %w", err)
		}
		for i := range rows {
			row := &rows[i]
			res.Scanned++
			found := needle.match(watchTextHaystack(row.Title, row.SummaryZh, row.Description, row.Affected, row.Tags))
			if len(found) == 0 {
				continue
			}
			res.WordIntel++
			matched[row.ID] = true
			hits = append(hits, watchWordHits(userID, row.ID, found)...)
			if !old[row.ID] {
				res.NewIntel++
				summaries[row.ID] = watchWordSummary(found)
			}
		}
		if len(rows) < watchMatchPageSize {
			break
		}
		after = rows[len(rows)-1].ID
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if err := d.replace(ctx, userID, hits); err != nil {
		return fmt.Errorf("换入命中失败: %w", err)
	}
	res.WordHits = len(hits)
	// 紧迫度：新命中的加上「命中我方」加分，不再命中的旧实体把加分去掉。
	ids := make([]int64, 0, len(matched)+len(old))
	for id := range matched {
		ids = append(ids, id)
	}
	for id := range old {
		if !matched[id] {
			ids = append(ids, id)
		}
	}
	s.recomputeUrgency(ctx, ids)
	if err := s.advance(ctx, cursorKey, start, 0); err != nil {
		return err
	}
	s.deliverNew(ctx, res, summaries)
	return nil
}

// runIncremental 增量重算：扫水线之后的实体（新增或内容变过），逐条换入命中。
// 「现在没命中、以前也没命中」的行直接跳过——信号同步（KEV / EPSS 到位）会
// 一次性碰几十万行的 updated_at，逐行开事务换入一个空集合纯属浪费。
func (s *WatchMatchService) runIncremental(ctx context.Context, userID string, index []repo.WatchWordEntry,
	cursor *repo.MergeCursor, cursorKey string, res *WatchMatchResult) error {
	d := s.deps
	rows, err := d.since(ctx, cursor.SyncedAt, cursor.ID, watchMatchIncrementMax)
	if err != nil {
		return fmt.Errorf("读取情报失败: %w", err)
	}
	old := map[int64]bool{}
	oldIDs, err := d.oldHitIDs(ctx, userID)
	if err != nil {
		return fmt.Errorf("读取旧命中失败: %w", err)
	}
	for _, id := range oldIDs {
		old[id] = true
	}
	needle := newWatchNeedle(index)
	var changed, fresh []int64
	summaries := map[int64][]string{}
	for i := range rows {
		row := &rows[i]
		res.Scanned++
		found := needle.match(watchTextHaystack(row.Title, row.SummaryZh, row.Description, row.Affected, row.Tags))
		if len(found) == 0 && !old[row.ID] {
			continue
		}
		created, err := d.replaceOne(ctx, userID, row.ID, watchWordHits(userID, row.ID, found))
		if err != nil {
			return fmt.Errorf("换入命中失败: %w", err)
		}
		changed = append(changed, row.ID)
		if len(found) == 0 {
			continue
		}
		res.WordIntel++
		if created > 0 {
			// 这条情报之前没有命中（或命中集合变大了）→ 新命中。
			res.WordHits += created
			fresh = append(fresh, row.ID)
			summaries[row.ID] = watchWordSummary(found)
		}
	}
	s.recomputeUrgency(ctx, changed)
	if len(rows) > 0 {
		// 回退一个时钟余量：与最后一行同毫秒写入、或应用时钟略快于库时钟的行
		// 下一轮再看一眼，代价只是多扫几行。
		last := rows[len(rows)-1]
		if err := s.advance(ctx, cursorKey, last.UpdatedAt.Add(-watchMatchClockSkew), 0); err != nil {
			return err
		}
	}
	res.NewIntel = len(fresh)
	if len(rows) >= watchMatchIncrementMax {
		res.Again = true
	}
	s.deliverNew(ctx, res, summaries)
	return nil
}

func watchWordHits(userID string, intelID int64, found []watchWordHit) []repo.WatchHitInsert {
	out := make([]repo.WatchHitInsert, 0, len(found))
	for _, h := range found {
		out = append(out, repo.WatchHitInsert{
			UserID: userID, IntelID: intelID, MatchType: "word",
			Slug: h.Slug, Word: h.Word,
			Evidence: "关注词命中: " + h.Name + " / " + h.Word,
		})
	}
	return out
}

func watchWordSummary(found []watchWordHit) []string {
	sum := make([]string, 0, len(found))
	for _, h := range found {
		sum = append(sum, h.Name+" ("+h.Word+")")
	}
	return sum
}

func (s *WatchMatchService) advance(ctx context.Context, cursorKey string, at time.Time, id int64) error {
	if err := s.deps.putSetting(ctx, cursorKey, (repo.MergeCursor{SyncedAt: at, ID: id}).String()); err != nil {
		return fmt.Errorf("推进匹配水线失败: %w", err)
	}
	return nil
}

func (s *WatchMatchService) recomputeUrgency(ctx context.Context, ids []int64) {
	if len(ids) == 0 {
		return
	}
	if err := s.deps.urgency(ctx, ids); err != nil {
		// 命中已经换入，只是紧迫度里的「命中我方」加分停在旧值；这些实体下次命中
		// 变化时才会再算。
		log.Printf("[WatchMatch] 回写紧迫度失败（%d 条情报的「命中我方」加分停在旧值）: %v", len(ids), err)
	}
}

// deliverNew 把本轮「新命中」的情报交给订阅投递。只对新命中投递——增量重算
// 会反复扫到同一条情报，按全部命中投递等于每轮重发。
func (s *WatchMatchService) deliverNew(ctx context.Context, res *WatchMatchResult, summaries map[int64][]string) {
	if res.NewIntel == 0 {
		return
	}
	ids := make([]int64, 0, len(summaries))
	for id := range summaries {
		ids = append(ids, id)
	}
	rows, err := s.deps.rows(ctx, ids)
	if err != nil {
		log.Printf("[WatchMatch] 读取命中情报失败（投递评估跳过）: %v", err)
		return
	}
	s.deliverHits(ctx, rows, summaries)
}

// RunAll 全量用户重算 ＋ 一轮资产级关联（新情报落库后由 watch_match 队列触发）。
// 单用户失败只记日志不中断。
func (s *WatchMatchService) RunAll(ctx context.Context, limit int) (*WatchMatchAllResult, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 500
	}
	out := &WatchMatchAllResult{}
	// 资产级是系统级的，一轮算一次；失败不影响词库级。
	asset, matches, err := s.asset.MatchAssets(ctx)
	if err != nil {
		log.Printf("[WatchMatch] 资产级关联失败（词库级结果不受影响）: %v", err)
	} else {
		out.Asset = asset
		if asset.Created > 0 {
			log.Printf("[WatchMatch] 资产级：新增 %d 条命中（情报 %d / 站点 %d）", asset.Created, asset.Matched, asset.Sites)
			NotifyMatches(matches)
		}
	}
	processed := 0
	for page := 1; processed < limit && page <= 10; page++ {
		users, _, err := r.Users().List(ctx, page, 100, "")
		if err != nil {
			return out, fmt.Errorf("枚举用户失败: %w", err)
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
			res, err := s.RunForUser(ctx, u.ID.String())
			if err != nil {
				log.Printf("[WatchMatch] 用户 %s 重算失败: %v", u.Username, err)
				continue
			}
			if res != nil && res.Again {
				out.Again = true
			}
			processed++
		}
		if len(users) < 100 {
			break
		}
	}
	out.Users = processed
	return out, nil
}

// Invalidate 标记某用户的生效词库变了并排队重算（关注清单的模式 / 启停 /
// 词条变更后由处理器调用）。命中不会立刻变——全量要翻完实体表，交给队列。
func (s *WatchMatchService) Invalidate(ctx context.Context, userID string) error {
	if userID == "" {
		return fmt.Errorf("关注匹配 user_id 为空")
	}
	d := s.deps
	if err := d.putSetting(ctx, watchMatchFullPrefix+userID, "1"); err != nil {
		return fmt.Errorf("登记重算请求失败: %w", err)
	}
	if err := EnqueueWatchMatch(ctx, userID); err != nil {
		return fmt.Errorf("关注匹配入队失败: %w", err)
	}
	return nil
}

// RequestRecompute 手动重算入口：排队全量重算，返回是否被节流（契约 §C.12
// intel.match.throttle_seconds）与剩余秒数。重算是异步的——全量要扫完实体表，
// 不能挂在 HTTP 请求上等结果。
func (s *WatchMatchService) RequestRecompute(ctx context.Context, userID string) (queued bool, retryAfter int, err error) {
	d := s.deps
	kv, err := d.settings(ctx)
	if err != nil {
		return false, 0, fmt.Errorf("读取匹配节流配置失败: %w", err)
	}
	throttle := watchMatchThrottleDefault
	if v := kv[watchMatchThrottleSetting]; v != "" {
		if n := parseIntSafe(v); n > 0 {
			throttle = n
		}
	}
	lastrunKey := watchMatchThrottlePrefix + userID
	if ts := parseIntSafe(kv[lastrunKey]); ts > 0 {
		if elapsed := int(d.now().Sub(time.Unix(int64(ts), 0)).Seconds()); elapsed < throttle {
			return false, throttle - elapsed, nil
		}
	}
	if err := s.Invalidate(ctx, userID); err != nil {
		return false, 0, err
	}
	// 先记请求时刻，占住节流窗口；作业跑完后 RunForUser 会把它刷成完成时刻。
	if err := d.putSetting(ctx, lastrunKey, fmt.Sprintf("%d", d.now().Unix())); err != nil {
		log.Printf("[WatchMatch] 记录重算时间失败（不影响结果）: %v", err)
	}
	return true, 0, nil
}

// WatchMatchStatus 是「命中我方」状态卡：两个来源各自就绪到什么程度。
type WatchMatchStatus struct {
	Mode                 string `json:"mode"`
	EffectiveGroups      int    `json:"effective_groups"`
	EffectiveWords       int    `json:"effective_words"`
	WordHits             int64  `json:"word_hits"`
	AssetHits            int64  `json:"asset_hits"`
	SitesWithFingerprint int64  `json:"sites_with_fingerprint"`
	FingerprintProducts  int64  `json:"fingerprint_products"`
	Notable              int64  `json:"notable_intels"`
	// 最近一次匹配跑完的时刻；手动重算请求之后、作业完成之前是请求时刻。
	LastRunAt       *time.Time `json:"last_run_at"`
	ThrottleSeconds int        `json:"throttle_seconds"`
}

// Status 读状态卡数据。
func (s *WatchMatchService) Status(ctx context.Context, userID string) (*WatchMatchStatus, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, fmt.Errorf("关注匹配 user_id 为空")
	}
	settings, err := r.UserWatch().GetSettings(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效模式失败: %w", err)
	}
	index, err := r.UserWatch().EnabledWordIndex(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取生效词库失败: %w", err)
	}
	out := &WatchMatchStatus{Mode: settings.Mode, ThrottleSeconds: watchMatchThrottleDefault}
	for _, e := range index {
		if len(e.Words) > 0 {
			out.EffectiveGroups++
			out.EffectiveWords += len(e.Words)
		}
	}
	out.WordHits, out.AssetHits, out.SitesWithFingerprint, out.FingerprintProducts, out.Notable, err =
		r.IntelMatch().MatchStatusCounts(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("读取命中统计失败: %w", err)
	}
	kv, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取匹配状态失败: %w", err)
	}
	if v := kv[watchMatchThrottleSetting]; v != "" {
		if n := parseIntSafe(v); n > 0 {
			out.ThrottleSeconds = n
		}
	}
	if ts := parseIntSafe(kv[watchMatchThrottlePrefix+userID]); ts > 0 {
		t := time.Unix(int64(ts), 0)
		out.LastRunAt = &t
	}
	return out, nil
}

// WatchHitView 是一条命中记录连同反查出来的情报 / 站点字段（命中记录页直接展示）。
type WatchHitView struct {
	repo.WatchHitRow
	VPID        string
	Title       string
	CVE         string
	Severity    string
	Maturity    string
	Urgency     int
	Host        string
	ProjectName string
}

// ListHits 我的命中列表（match_type 可筛；词库级与站点级统一返回），并批量反查
// 情报标题 / 编号与站点 host / 项目名——命中行本身只存 intel_id / site_id。
func (s *WatchMatchService) ListHits(ctx context.Context, userID string, f repo.WatchHitFilter) ([]*WatchHitView, int64, error) {
	r, err := s.store()
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := r.WatchHits().ListByUser(ctx, userID, f)
	if err != nil {
		return nil, 0, fmt.Errorf("读取命中列表失败: %w", err)
	}
	out := make([]*WatchHitView, 0, len(rows))
	intelIDs := make([]int64, 0, len(rows))
	siteIDs := make([]int64, 0, len(rows))
	for _, h := range rows {
		out = append(out, &WatchHitView{WatchHitRow: *h})
		intelIDs = append(intelIDs, h.IntelID)
		if h.SiteID > 0 {
			siteIDs = append(siteIDs, h.SiteID)
		}
	}
	intels, err := r.IntelMatch().ListByIDs(ctx, intelIDs)
	if err != nil {
		return nil, 0, fmt.Errorf("反查情报失败: %w", err)
	}
	byID := make(map[int64]*repo.IntelRow, len(intels))
	for _, it := range intels {
		byID[it.ID] = it
	}
	sites, err := r.IntelMatch().SiteBriefs(ctx, siteIDs)
	if err != nil {
		return nil, 0, fmt.Errorf("反查站点失败: %w", err)
	}
	for _, v := range out {
		if it := byID[v.IntelID]; it != nil {
			v.VPID, v.Title, v.CVE, v.Severity, v.Maturity, v.Urgency =
				it.VPID, it.Title, it.CVE, it.Severity, it.Maturity, it.Urgency
		}
		if b, ok := sites[v.SiteID]; ok {
			v.Host, v.ProjectName = b.Host, b.ProjectName
		}
	}
	return out, total, nil
}

// deliverHits 把新命中的情报交给订阅投递（契约 §C.10）。
// 上限 watchDeliveryPerHit 条防风暴。投递评估走 notify_deliver 队列并按情报
// 去重：DeliverIntel 本身就是对全部启用规则做一次评估，RunAll 按用户各调一遍
// 只会让同一条情报被重复评估；队列未装配（worker / 单测）且通知管理器已初始化
// 时退回同步投递。
func (s *WatchMatchService) deliverHits(ctx context.Context, rows []*repo.IntelRow, summaries map[int64][]string) {
	if DefaultIntelQueue() != nil {
		for i, row := range rows {
			if i >= watchDeliveryPerHit {
				log.Printf("[WatchMatch] 本轮新命中 %d 条，投递评估截断到 %d 条", len(rows), watchDeliveryPerHit)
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
			log.Printf("[WatchMatch] 本轮新命中 %d 条，投递评估截断到 %d 条", len(rows), watchDeliveryPerHit)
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
			log.Printf("[WatchMatch] 订阅投递评估失败 (intel=%d): %v", row.ID, err)
			continue
		}
		if report != nil && (report.Sent > 0 || report.Failed > 0) {
			log.Printf("[WatchMatch] 情报 %s 投递完成：sent=%d failed=%d dedup=%d quota=%d",
				vpID, report.Sent, report.Failed, report.SkippedDedup, report.SkippedQuota)
		}
	}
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

// watchTextHaystack 拼装参与词库匹配的情报文本（title/摘要/描述/受影响产品/标签），
// 小写化并截断（描述可能很长，截断按 rune 防止切断多字节字符）。
func watchTextHaystack(title, summaryZh, description string, affected, tags []string) string {
	var b strings.Builder
	b.WriteString(title)
	b.WriteByte('\n')
	b.WriteString(summaryZh)
	b.WriteByte('\n')
	b.WriteString(description)
	b.WriteByte('\n')
	for _, a := range affected {
		b.WriteString(a)
		b.WriteByte('\n')
	}
	for _, t := range tags {
		b.WriteString(t)
		b.WriteByte('\n')
	}
	s := b.String()
	if utf8.RuneCountInString(s) > watchHaystackRunes {
		s = string([]rune(s)[:watchHaystackRunes])
	}
	return strings.ToLower(s)
}

// watchIntelHaystack 是 watchTextHaystack 对完整实体行的适配（详情页等已有
// IntelRow 的调用方用）。
func watchIntelHaystack(row *repo.IntelRow) string {
	if row == nil {
		return ""
	}
	return watchTextHaystack(row.Title, row.SummaryZh, row.Description, row.Affected, row.Tags)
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

// watchNeedle 是一份生效词库的匹配器：每个词先算一个「用到哪些字节」的位掩码，
// 正文里缺任何一个字节就跳过这个词，剩下的才走带边界判定的精确匹配。
// 全量重算要拿一份词库扫完整个实体表，逐词 Index 的代价是「行数 × 词数」；
// 掩码预筛把它压到「行数 × 常数」，几千个词条的自定义清单也扫得动。
type watchNeedle struct {
	index []repo.WatchWordEntry
	words []needleWord
}

type needleWord struct {
	entry int
	word  string
	mask  [4]uint64
}

func byteMask(mask *[4]uint64, b byte) {
	mask[b>>6] |= 1 << (b & 63)
}

func wordMask(w string) (m [4]uint64) {
	for i := 0; i < len(w); i++ {
		byteMask(&m, w[i])
	}
	return m
}

// watchMaskOf 统计一段小写正文里出现过的字节。
func watchMaskOf(s string) (m [4]uint64) {
	for i := 0; i < len(s); i++ {
		byteMask(&m, s[i])
	}
	return m
}

// maskCovers 判断 needle 用到的字节是否都出现在 hay 里。
func maskCovers(hay, needle *[4]uint64) bool {
	return hay[0]&needle[0] == needle[0] && hay[1]&needle[1] == needle[1] &&
		hay[2]&needle[2] == needle[2] && hay[3]&needle[3] == needle[3]
}

func newWatchNeedle(index []repo.WatchWordEntry) *watchNeedle {
	n := &watchNeedle{index: index}
	for i, entry := range index {
		for _, w := range entry.Words {
			w = strings.ToLower(strings.TrimSpace(w))
			if !watchWordOK(w) {
				continue
			}
			n.words = append(n.words, needleWord{entry: i, word: w, mask: wordMask(w)})
		}
	}
	return n
}

// match 返回按分组去重的命中（一个分组只记第一个命中的词，watch_hits 唯一键是
// (user, intel, match_type, slug, site_id)）。结果与 matchWatchIndex 完全一致。
func (n *watchNeedle) match(haystackLower string) []watchWordHit {
	if n == nil || len(n.words) == 0 || haystackLower == "" {
		return nil
	}
	hay := watchMaskOf(haystackLower)
	seen := make(map[int]bool, 4)
	out := make([]watchWordHit, 0, 4)
	for _, w := range n.words {
		// 分组已命中过（按词库里的词序，第一个命中的词胜出）。
		if seen[w.entry] {
			continue
		}
		if !maskCovers(&hay, &w.mask) || !watchMatchWord(haystackLower, w.word) {
			continue
		}
		seen[w.entry] = true
		e := n.index[w.entry]
		out = append(out, watchWordHit{Slug: e.Slug, Name: e.Name, Word: w.word})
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
		if n > 1<<40 {
			return 0 // 上限盖得住 Unix 秒级时间戳；再长只能是脏数据
		}
	}
	return n
}
