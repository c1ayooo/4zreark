package service

// 站点截图编排：手动触发（POST /api/sites/:id/screenshot）与流水线钩子
// （service/pipeline/screenshot_hook.go）共用同一能力包 internal/screenshot
// 与同一开关。开关存 app_settings 键 assets.screenshot.enabled，默认关
// （章程 §2.4：会主动触达目标的能力默认 off，管理员显式开启），且同时约束
// 两条路径：流水线钩子构造时读开关决定是否装配，手动截图在 CaptureSite
// 前置校验（ErrScreenshotDisabled）——管理员关闸必须两条路都关死。
//
// 与流水线钩子的分工：这里拿得到站点 id（读引用 → 截图 → 回写）；
// 钩子在任务流里只有 host（资产按 (project, host) 归并），回写走
// SetScreenshotByHost。两者写的是同一列、落的是同一目录。

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/screenshot"
	"github.com/c1ayooo/4zreark/repo"
)

// ErrScreenshotDisabled 截图总开关关闭时的手动截图错误（handler 映射参数错误，
// 文案指路设置页；与 AI 研判「开关不开时手动触发返回明确中文错误」同一纪律）。
var ErrScreenshotDisabled = errors.New("站点截图未开启：到设置 → 扫描安全开启后再试（该开关同时约束手动截图与任务流水线截图）")

// ScreenshotEnabled 读截图开关（app_settings assets.screenshot.enabled）。
// 默认 false；DB 不可用按关处理——worker 侧本来就没有库，钩子因此天然零开销。
func ScreenshotEnabled(ctx context.Context) bool {
	r := repo.Default()
	if r == nil {
		return false
	}
	var on bool
	found, err := r.Settings().Get(ctx, screenshot.SettingKeyEnabled, &on)
	if err != nil || !found {
		return false
	}
	return on
}

// SetScreenshotEnabled 写截图开关。返回修改后的生效值。
func SetScreenshotEnabled(ctx context.Context, on bool) (bool, error) {
	r := repo.Default()
	if r == nil {
		return false, errRepoUnavailable
	}
	if err := r.Settings().Set(ctx, screenshot.SettingKeyEnabled, on); err != nil {
		return false, err
	}
	log.Printf("[screenshot] 截图开关已置为 %v", on)
	return on, nil
}

// ScreenshotOutcome 手动截图的响应体。
type ScreenshotOutcome struct {
	SiteID     int64  `json:"site_id"`
	SHA256     string `json:"sha256"`
	Size       int    `json:"size_bytes"`
	URL        string `json:"url"`
	CapturedAt string `json:"captured_at"`
}

// ScreenshotService 站点截图业务编排。
type ScreenshotService struct{}

func NewScreenshotService() *ScreenshotService { return &ScreenshotService{} }

// CaptureSite 截一张站点图并回写 sites.screenshot_sha256。同步执行：
// 单张上限 30s（internal/screenshot 内部控制），手动触发是低频操作，
// 同步返回 sha 让前端立即可预览，不值得为此挂队列。
// 开关前置校验：总开关关闭（默认态）时拒绝，不让 operator 经手动入口
// 绕过管理员关闸（截图是主动触达目标的能力，硬规则 4）。
func (s *ScreenshotService) CaptureSite(ctx context.Context, siteID int64) (*ScreenshotOutcome, error) {
	if !ScreenshotEnabled(ctx) {
		return nil, ErrScreenshotDisabled
	}
	r := repo.Default()
	if r == nil {
		return nil, errRepoUnavailable
	}
	ref, err := repo.NewAssetRepo().GetSiteRef(ctx, siteID)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	target := siteTargetURL(ref)
	res, err := screenshot.Capture(ctx, target)
	if err != nil {
		return nil, err
	}
	if err := repo.NewAssetRepo().SetScreenshot(ctx, siteID, res.SHA256); err != nil {
		// 截图已落盘，仅引用回写失败：报错但把 sha 带回去，前端可自行引用。
		return &ScreenshotOutcome{SiteID: siteID, SHA256: res.SHA256, Size: res.Size, URL: target}, err
	}
	return &ScreenshotOutcome{
		SiteID:     siteID,
		SHA256:     res.SHA256,
		Size:       res.Size,
		URL:        target,
		CapturedAt: time.Now().Format(time.RFC3339),
	}, nil
}

// siteTargetURL 站点的可截图入口：url 列优先（权威主入口），空则按
// protocol/host/port 拼。默认端口省略保持整洁；IPv6 裸地址补方括号。
func siteTargetURL(ref *repo.SiteRef) string {
	if u := strings.TrimSpace(ref.URL); u != "" {
		return u
	}
	host := ref.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	defaultPort := 80
	if ref.Protocol == "https" {
		defaultPort = 443
	}
	if ref.Port == defaultPort || ref.Port <= 0 {
		return ref.Protocol + "://" + host + "/"
	}
	return ref.Protocol + "://" + host + ":" + strconv.Itoa(ref.Port) + "/"
}
