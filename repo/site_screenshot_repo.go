package repo

// 站点截图的站点侧存取：sites.screenshot_sha256 只存内容寻址引用，
// PNG 实体按 sha256 落 data/screenshots/（internal/screenshot 管）。
// 三个动作：按 id 取站点引用（手动截图前校验目标、拿 URL）、按 id 回写、
// 按 (project, host) 回写（流水线钩子路径——资产按 (project, host) 归并，
// 钩子拿不到站点 id，host 定位与 assets_repo.siteKey 同一口径）。

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// SiteRef 截图所需的最小站点视图。
type SiteRef struct {
	ID            int64  `json:"id"`
	ProjectID     int64  `json:"project_id"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"`
	URL           string `json:"url"`
	Title         string `json:"title"`
	ScreenshotSHA string `json:"screenshot_sha256"`
	HasScreenshot bool   `json:"-"`
}

// GetSiteRef 按 id 读站点引用；不存在返回 ErrNotFound。
func (a *AssetRepo) GetSiteRef(ctx context.Context, siteID int64) (*SiteRef, error) {
	if a == nil || a.r == nil {
		return nil, errUninitialized()
	}
	var ref SiteRef
	err := a.r.pool.QueryRow(ctx, `
select id, project_id, host, port, protocol, coalesce(url, value), coalesce(title, ''),
       coalesce(screenshot_sha256, '')
  from sites where id = $1`, siteID).Scan(
		&ref.ID, &ref.ProjectID, &ref.Host, &ref.Port, &ref.Protocol,
		&ref.URL, &ref.Title, &ref.ScreenshotSHA)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ref.HasScreenshot = ref.ScreenshotSHA != ""
	return &ref, nil
}

// SetScreenshot 把站点截图引用回写站点行。
func (a *AssetRepo) SetScreenshot(ctx context.Context, siteID int64, sha string) error {
	if a == nil || a.r == nil {
		return errUninitialized()
	}
	tag, err := a.r.pool.Exec(ctx,
		`update sites set screenshot_sha256 = $2 where id = $1`, siteID, sha)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetScreenshotByHost 按 (project, host) 回写截图引用，返回命中的站点数
// （0 = 该主机还没有落进资产域，截图文件已保存、引用下次再挂）。
func (a *AssetRepo) SetScreenshotByHost(ctx context.Context, projectID int64, host, sha string) (int64, error) {
	if a == nil || a.r == nil {
		return 0, errUninitialized()
	}
	tag, err := a.r.pool.Exec(ctx,
		`update sites set screenshot_sha256 = $3 where project_id = $1 and host = $2`,
		projectID, host, sha)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
