package service

// 站点页面监控「快照历史 + 正文回看 + Diff」的服务层。
//
//   - 写入：CheckOne 每次成功巡检（首次 / legacy / 未变 / 变更）都在早退前调用
//     saveWatchSnapshot，把原始 HTML（截断）与归一化正文样本落一条快照；失败
//     只记日志不影响巡检判定。按正文 hash 去重，落库后按每站上限裁掉最旧。
//   - 读取：ListSnapshots（摘要，不含大字段）/ GetSnapshot（完整）/ DeleteSnapshot。
//   - Diff：DiffSnapshots 解析 from/to（省略规则见函数注释），用 text_sample 做
//     行级 LCS diff（纯函数在 site_snapshot_diff.go）。
//   - 权限：站点存在性由 SiteProjectID 校验（404 映射在 handler）；项目可见性
//     沿用现有站点详情口径（asset:read 即可见全站，admin/operator 不额外收窄）。
//
// 可调参数（环境变量）：
//   - ZRE_SITEWATCH_SNAPSHOT_LIMIT：每站最多保留快照条数，默认 50，上限 1000；
//   - ZRE_SITEWATCH_SNAPSHOT_HTML_BYTES：原始 HTML 落库截断字节数，默认 2MB
//     （2<<20），范围 64KB–8MB。

import (
	"context"
	"errors"
	"fmt"
	stdhtml "html"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/internal/httpprobe"
	"github.com/c1ayooo/4zreark/repo"
)

const (
	// watchSnapshotDefaultHTMLBytes 原始 HTML 落库上限（默认 2MB）：低配服务器上
	// 防止单站快照把磁盘 / 内存打爆；超出部分不落库（text_sample / hash 仍按完整
	// 响应计算）。
	watchSnapshotDefaultHTMLBytes = 2 << 20
	watchSnapshotMinHTMLBytes     = 64 << 10
	watchSnapshotMaxHTMLBytes     = 8 << 20
	// watchSnapshotTitleMaxRunes 快照标题最大 rune 数（防御性截断）。
	watchSnapshotTitleMaxRunes = 512
)

// ErrSnapshotInsufficient 快照条数不足，无法给出默认的「最近两条」比较。
var ErrSnapshotInsufficient = errors.New("快照不足，无法比较：至少需要两条快照")

// SiteSnapshotService 站点页面快照服务。
type SiteSnapshotService struct{}

// NewSiteSnapshotService 构造站点页面快照服务（无状态，可随手创建）。
func NewSiteSnapshotService() *SiteSnapshotService { return &SiteSnapshotService{} }

// EnsureSiteSnapshotSchema 运行期幂等建表 / 建索引（未跑迁移的老库也能工作）。
// 启动装配：失败只记 WARN（与 EnsureSiteWatchSchema 同口径，不阻断启动）。
func EnsureSiteSnapshotSchema(ctx context.Context) error {
	r := repo.Default()
	if r == nil {
		return fmt.Errorf("数据层未初始化")
	}
	return r.EnsureSiteSnapshotsSchema(ctx)
}

// watchSnapshotLimit 每站快照保留上限：ZRE_SITEWATCH_SNAPSHOT_LIMIT 可调，
// 非法 / 缺省用默认 50，超上限截到 1000。
func watchSnapshotLimit() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ZRE_SITEWATCH_SNAPSHOT_LIMIT"))); err == nil {
		return repo.NormalizeSnapshotKeep(n)
	}
	return repo.DefaultSnapshotKeep
}

// watchSnapshotHTMLBytes 原始 HTML 落库截断字节数：ZRE_SITEWATCH_SNAPSHOT_HTML_BYTES
// 可调，非法 / 缺省用 2MB，范围 64KB–8MB。
func watchSnapshotHTMLBytes() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ZRE_SITEWATCH_SNAPSHOT_HTML_BYTES")))
	if err != nil || n <= 0 {
		return watchSnapshotDefaultHTMLBytes
	}
	if n < watchSnapshotMinHTMLBytes {
		return watchSnapshotMinHTMLBytes
	}
	if n > watchSnapshotMaxHTMLBytes {
		return watchSnapshotMaxHTMLBytes
	}
	return n
}

// truncateSnapshotHTML 把原始 HTML 截到 limit 字节以内：
//   - 先把非法 UTF-8 字节替换为 U+FFFD（PostgreSQL text 列不接受非法 UTF-8，
//     直接落库会整条失败）；
//   - 再按 rune 边界截断，避免切出半个字符。
//
// limit<=0 表示不截断。
func truncateSnapshotHTML(raw string, limit int) string {
	raw = strings.ToValidUTF8(raw, "\uFFFD")
	if limit <= 0 || len(raw) <= limit {
		return raw
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut]
}

var snapshotTitleRe = regexp.MustCompile(`(?is)<title[^>]*>([\s\S]*?)</title>`)

// extractSnapshotTitle 从 HTML 的 <title> 提取标题：反转义 HTML 实体、压平空白、
// 按 rune 截断；没有 <title> 返回空串（调用方回退站点已有标题）。
func extractSnapshotTitle(rawHTML string) string {
	m := snapshotTitleRe.FindStringSubmatch(rawHTML)
	if len(m) < 2 {
		return ""
	}
	title := stdhtml.UnescapeString(m[1])
	title = strings.ToValidUTF8(title, "\uFFFD")
	title = spaceRe.ReplaceAllString(title, " ")
	title = strings.TrimSpace(title)
	return truncateSnapshotRunes(title, watchSnapshotTitleMaxRunes)
}

// truncateSnapshotRunes 按 rune 数截断字符串（max<=0 不截断）。
func truncateSnapshotRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	count := 0
	for pos := range s {
		if count == max {
			return s[:pos]
		}
		count++
	}
	return s
}

// saveWatchSnapshot 把本次巡检结果落一条快照（去重 + 裁旧）。只记日志、不返回
// 错误——快照是巡检的旁路记录，任何失败都不能影响内容变更判定 / 通知 / 慢爬。
func saveWatchSnapshot(ctx context.Context, w repo.WatchSite, pageURL string, snap *httpprobe.Result,
	rawHash, textHash, sample string, changed bool) {
	r := repo.Default()
	if r == nil {
		log.Printf("[SiteWatch] %s 快照保存失败: 数据层未初始化", w.Host)
		return
	}
	if snap == nil {
		return
	}
	finalURL := strings.TrimSpace(snap.FinalURL)
	if finalURL == "" {
		finalURL = pageURL
	}
	title := extractSnapshotTitle(snap.RespBody)
	if title == "" {
		title = truncateSnapshotRunes(strings.TrimSpace(w.Title), watchSnapshotTitleMaxRunes)
	}
	repoSnapshots := r.SitePageSnapshots()
	id, inserted, err := repoSnapshots.InsertSnapshot(ctx, &repo.SitePageSnapshot{
		SiteID:      w.SiteID,
		ProjectID:   w.ProjectID,
		URL:         finalURL,
		ContentHash: rawHash,
		TextHash:    textHash,
		HTTPStatus:  snap.StatusCode,
		Title:       title,
		RawHTML:     truncateSnapshotHTML(snap.RespBody, watchSnapshotHTMLBytes()),
		// 归一化正文样本可能带响应里的非法 UTF-8 字节，落库前按 text 列要求清洗。
		TextSample: strings.ToValidUTF8(sample, "\uFFFD"),
		Changed:    changed,
		CreatedAt:  time.Now(),
	})
	if err != nil {
		log.Printf("[SiteWatch] %s 快照保存失败: %v", w.Host, err)
		return
	}
	if !inserted && id > 0 {
		// 同站点同正文版本已存在：不再裁剪（没有新增行，裁剪没有意义）。
		return
	}
	if _, terr := repoSnapshots.TrimSnapshots(ctx, w.SiteID, watchSnapshotLimit()); terr != nil {
		log.Printf("[SiteWatch] %s 快照清理失败: %v", w.Host, terr)
	}
}

func siteSnapshotRepo() (repo.SitePageSnapshotRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	return r.SitePageSnapshots(), nil
}

// ensureSiteSnapshotSite 校验站点存在（不存在返回 repo.ErrNotFound）。
func ensureSiteSnapshotSite(ctx context.Context, siteID int64) error {
	if repo.Default() == nil {
		return fmt.Errorf("数据层未初始化")
	}
	_, err := repo.NewAssetRepo().SiteProjectID(ctx, siteID)
	return err
}

// ListSnapshots 站点快照摘要列表（不含 raw_html / text_sample），按抓取时间倒序；
// limit / offset 由仓储归一（默认 limit 20、上限 100）。
func (s *SiteSnapshotService) ListSnapshots(ctx context.Context, siteID int64, limit, offset int) ([]*repo.SitePageSnapshotSummary, int64, error) {
	rp, err := siteSnapshotRepo()
	if err != nil {
		return nil, 0, err
	}
	if err := ensureSiteSnapshotSite(ctx, siteID); err != nil {
		return nil, 0, err
	}
	return rp.ListSnapshots(ctx, siteID, limit, offset)
}

// GetSnapshot 取站点下的一条完整快照（含 raw_html / text_sample）。
func (s *SiteSnapshotService) GetSnapshot(ctx context.Context, siteID, snapshotID int64) (*repo.SitePageSnapshot, error) {
	rp, err := siteSnapshotRepo()
	if err != nil {
		return nil, err
	}
	if err := ensureSiteSnapshotSite(ctx, siteID); err != nil {
		return nil, err
	}
	return rp.GetSnapshot(ctx, siteID, snapshotID)
}

// DeleteSnapshot 删除站点下的一条快照。
func (s *SiteSnapshotService) DeleteSnapshot(ctx context.Context, siteID, snapshotID int64) error {
	rp, err := siteSnapshotRepo()
	if err != nil {
		return err
	}
	if err := ensureSiteSnapshotSite(ctx, siteID); err != nil {
		return err
	}
	return rp.DeleteSnapshot(ctx, siteID, snapshotID)
}

// SnapshotDiffRef diff 结果里 from / to 对应的快照元信息（不带大字段）。
type SnapshotDiffRef struct {
	ID          int64     `json:"id"`
	URL         string    `json:"url"`
	ContentHash string    `json:"content_hash"`
	TextHash    string    `json:"text_hash"`
	Title       string    `json:"title"`
	Changed     bool      `json:"changed"`
	CreatedAt   time.Time `json:"created_at"`
}

// SnapshotDiffResult GET /api/sites/:id/snapshots/diff 的 data 结构。
type SnapshotDiffResult struct {
	FromID    int64              `json:"from_id"`
	ToID      int64              `json:"to_id"`
	From      *SnapshotDiffRef   `json:"from"`
	To        *SnapshotDiffRef   `json:"to"`
	Lines     []SnapshotDiffLine `json:"lines"`
	Truncated bool               `json:"truncated"`
	Stats     SnapshotDiffStats  `json:"stats"`
}

func snapshotDiffRef(s *repo.SitePageSnapshot) *SnapshotDiffRef {
	if s == nil {
		return nil
	}
	return &SnapshotDiffRef{
		ID:          s.ID,
		URL:         s.URL,
		ContentHash: s.ContentHash,
		TextHash:    s.TextHash,
		Title:       s.Title,
		Changed:     s.Changed,
		CreatedAt:   s.CreatedAt,
	}
}

// DiffSnapshots 比较站点下两条快照的归一化正文（text_sample）。
//
// from / to 省略规则（传 0 视为省略）：
//   - 两者都省略：from = 次新快照、to = 最新快照；不足两条返回 ErrSnapshotInsufficient；
//   - 只给 from：to = 最新快照（from 就是最新时得到一份全等的空 diff）；
//   - 只给 to：from = 最新快照。
//
// 指定了不存在的快照（或不属于该站点）返回 repo.ErrNotFound。
func (s *SiteSnapshotService) DiffSnapshots(ctx context.Context, siteID, fromID, toID int64) (*SnapshotDiffResult, error) {
	rp, err := siteSnapshotRepo()
	if err != nil {
		return nil, err
	}
	if err := ensureSiteSnapshotSite(ctx, siteID); err != nil {
		return nil, err
	}
	if fromID < 0 || toID < 0 {
		return nil, fmt.Errorf("非法快照 ID")
	}
	if fromID == 0 || toID == 0 {
		latest, _, lerr := rp.ListSnapshots(ctx, siteID, 2, 0)
		if lerr != nil {
			return nil, lerr
		}
		if fromID == 0 && toID == 0 {
			if len(latest) < 2 {
				return nil, ErrSnapshotInsufficient
			}
			fromID, toID = latest[1].ID, latest[0].ID
		} else {
			if len(latest) == 0 {
				return nil, ErrSnapshotInsufficient
			}
			if fromID == 0 {
				fromID = latest[0].ID
			}
			if toID == 0 {
				toID = latest[0].ID
			}
		}
	}
	fromSnap, err := rp.GetSnapshot(ctx, siteID, fromID)
	if err != nil {
		return nil, err
	}
	toSnap, err := rp.GetSnapshot(ctx, siteID, toID)
	if err != nil {
		return nil, err
	}
	lines, stats, truncated := DiffSnapshotText(fromSnap.TextSample, toSnap.TextSample)
	if lines == nil {
		lines = []SnapshotDiffLine{}
	}
	return &SnapshotDiffResult{
		FromID:    fromSnap.ID,
		ToID:      toSnap.ID,
		From:      snapshotDiffRef(fromSnap),
		To:        snapshotDiffRef(toSnap),
		Lines:     lines,
		Truncated: truncated,
		Stats:     stats,
	}, nil
}
