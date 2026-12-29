package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// AssetService 是资产治理域的读侧与导入入口。
// handler 不再直接碰 repo：分层规矩和 users/tasks 保持一致，越界的 SQL 只能出现在 repo 包里。
type AssetService struct{}

func NewAssetService() *AssetService { return &AssetService{} }

func (s *AssetService) repo() (*repo.AssetRepo, error) {
	if repo.Default() == nil {
		return nil, errors.New("数据层未初始化")
	}
	return repo.NewAssetRepo(), nil
}

// Overview 是首页统计：原始记录与归并站点分开计，口径见 v2 §2.3。
func (s *AssetService) Overview(ctx context.Context) (*repo.Overview, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	return a.Overview(ctx)
}

func (s *AssetService) ListProjects(ctx context.Context) ([]*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	return a.ListProjects(ctx)
}

func (s *AssetService) GetProject(ctx context.Context, id int64) (*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	return a.GetProject(ctx, id)
}

// GetProjectByName 按名称精确查项目；查不到返回 repo.ErrNotFound。
// 供企业向导等编排方做同名幂等检查（projects.name 无唯一索引，见 repo 侧注释）。
func (s *AssetService) GetProjectByName(ctx context.Context, name string) (*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	return a.FindProjectByName(ctx, name)
}

var projectCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// normalizeProjectInput 把表单输入收口成可落库的值。code 只在新建时校验。
func normalizeProjectInput(in repo.ProjectInput, creating bool) (repo.ProjectInput, error) {
	in.Code = strings.TrimSpace(in.Code)
	in.Name = strings.TrimSpace(in.Name)
	in.Region = strings.TrimSpace(in.Region)
	in.Description = strings.TrimSpace(in.Description)
	in.HomepageURL = strings.TrimSpace(in.HomepageURL)
	in.Color = strings.TrimSpace(in.Color)

	if creating && !projectCodePattern.MatchString(in.Code) {
		return in, errors.New("资产组编码只能包含字母、数字、下划线和短横线，长度 1..64")
	}
	if in.Name == "" || len([]rune(in.Name)) > 120 {
		return in, errors.New("资产组名称必填，长度不超过 120")
	}
	if in.Region == "" {
		in.Region = "domestic"
	}
	if len([]rune(in.Region)) > 32 {
		return in, errors.New("地区长度不超过 32")
	}
	if len([]rune(in.Description)) > 4000 {
		return in, errors.New("资产组说明不超过 4000 字")
	}
	if in.HomepageURL != "" {
		u, err := url.Parse(in.HomepageURL)
		// 审计 M16：主页会渲染成可点击链接，只放行 http/https，
		// 拒绝 javascript:// 之类能通过「有 scheme 有 host」检查的可执行协议。
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return in, errors.New("主页地址需要是完整的 http/https URL")
		}
	}
	if in.CycleDays == 0 {
		in.CycleDays = 30
	}
	if in.CycleDays < 1 || in.CycleDays > 3650 {
		return in, errors.New("采集周期需在 1..3650 天")
	}
	return in, nil
}

func (s *AssetService) CreateProject(ctx context.Context, in repo.ProjectInput) (*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	in, err = normalizeProjectInput(in, true)
	if err != nil {
		return nil, err
	}
	return a.CreateProject(ctx, in)
}

func (s *AssetService) UpdateProject(ctx context.Context, id int64, in repo.ProjectInput) (*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	in, err = normalizeProjectInput(in, false)
	if err != nil {
		return nil, err
	}
	return a.UpdateProject(ctx, id, in)
}

func (s *AssetService) SetProjectPaused(ctx context.Context, id int64, paused bool, reason string) (*repo.Project, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if paused && reason == "" {
		reason = "手动暂停"
	}
	if !paused {
		reason = ""
	}
	return a.SetProjectPaused(ctx, id, paused, reason)
}

// GetAssetDetail 是资产详情：站点 + 入口 + 验证历史 + 指纹命中 + 原始记录 + 事件 + 关系证据。
func (s *AssetService) GetAssetDetail(ctx context.Context, id int64) (*repo.AssetDetail, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	if id <= 0 {
		return nil, repo.ErrNotFound
	}
	return a.GetAssetDetail(ctx, id)
}

func (s *AssetService) ListSiteRecords(ctx context.Context, siteID int64, cursor string, limit int, interfaceOnly, crawlerOnly bool) ([]*repo.AssetRecord, string, bool, error) {
	a, err := s.repo()
	if err != nil {
		return nil, "", false, err
	}
	return a.ListSiteRecords(ctx, siteID, cursor, limit, interfaceOnly, crawlerOnly)
}

// ListAssets 是资产列表：四档范围（ScopeTier，见 repo.AssetQuery）× view × kind × catalog
// 三层正交维度 + DSL 查询串。
// DSL 语法错误会带上出错位置返回；结构化参数非法则静默回落缺省（v4 §11.4 的容错边界）。
// 权限分层：all 档（全库）的角色收口在 api/assets_handler.go（仅 admin/operator）；
// group 档（按集团）的可见性收口在这里——复用集团层既有判定（ProjectGroups().Get）：
// workspace_id 空值回退零 oid（遗留单租户默认工作区，与 project_group_service 同口径），
// 集团不存在或跨工作区统一 ErrGroupNotFound → handler 404（同形不泄露存在性）。
func (s *AssetService) ListAssets(ctx context.Context, q repo.AssetQuery) (*repo.AssetPage, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	// 只有精确 "group" 才落 group 档（其余取值 normalizeScopeTier 都回落 project，
	// 无需校验）；缺 GroupID 是调用方构造错误，直接报参，不让仓储按空集吞掉。
	if q.ScopeTier == "group" {
		if q.GroupID <= 0 {
			return nil, fmt.Errorf("%w：按集团筛选需要 group_id", ErrGroupInput)
		}
		ws, err := normalizeWorkspace(q.GroupWorkspaceID)
		if err != nil {
			return nil, err
		}
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据层未初始化")
		}
		if _, err := r.ProjectGroups().Get(ctx, ws, q.GroupID); err != nil {
			if errors.Is(err, repo.ErrNotFound) {
				// 跨工作区与不存在同形 404，与集团层同口径（project_group_service.Get）
				return nil, ErrGroupNotFound
			}
			return nil, fmt.Errorf("查询集团失败: %w", err)
		}
	}
	switch {
	case q.PageSize < 1:
		q.PageSize = 20
	case q.PageSize > 500:
		// 硬上限 500：请求 1000 返回 500 条，而不是回落到 20
		q.PageSize = 500
	}
	return a.ListAssets(ctx, q)
}

// GetAssetProfile 资产画像：以站点 host 为中心聚合 11 维计数与每维前 N 条
// （段集合与状态口径见 UI-DESIGN §6.11，数据源映射见 repo/asset_profile_repo.go 文件头）。
func (s *AssetService) GetAssetProfile(ctx context.Context, siteID int64, limit int) (*repo.AssetProfile, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	if siteID <= 0 {
		return nil, repo.ErrNotFound
	}
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	return a.GetAssetProfile(ctx, siteID, limit)
}

// ListFingerprintScores 是指纹评分列表：按项目取资产，用指纹命中算分并筛选。
// 分数是读时计算的（不落库），所以排序与分页都在 repo 内完成。
func (s *AssetService) ListFingerprintScores(ctx context.Context, q repo.FpScoreQuery) (*repo.FpScorePage, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	switch {
	case q.PageSize < 1:
		q.PageSize = 20
	case q.PageSize > 200:
		q.PageSize = 200
	}
	if q.Page < 1 {
		q.Page = 1
	}
	if q.MinScore < 0 {
		q.MinScore = 0
	}
	if q.MaxScore < 0 {
		q.MaxScore = 0
	}
	return a.ListFpScores(ctx, q)
}

// ListTaskSites 是任务详情「本任务资产」页签的数据源：
// 按 raw_records.task_id 找出该任务贡献过证据的站点。
func (s *AssetService) ListTaskSites(ctx context.Context, taskID string, page, pageSize int, q string) ([]repo.TaskSite, int64, error) {
	a, err := s.repo()
	if err != nil {
		return nil, 0, err
	}
	return a.ListTaskSites(ctx, taskID, page, pageSize, q)
}

// CheckQuery 只编译不查库，供前端语法框实时反馈。
func (s *AssetService) CheckQuery(q string) (string, error) {
	expr, _, err := repo.BuildAssetWhere(q)
	if err != nil {
		return "", err
	}
	return expr, nil
}

// Ingest 是治理域的唯一写入口：扫描结果、CSV、API 导入都走这里，
// 内部仍是 ImportRecords（原始记录 + 归并站点 + 入口 + 事件，一个事务）。
func (s *AssetService) Ingest(ctx context.Context, projectID int64, source string, records []repo.RawRecord) (*repo.ImportResult, error) {
	return s.ImportRecords(ctx, projectID, source, records)
}

// ImportRecords 批量导入原始记录并归并。上限 5000 条，超过请分片调用。
func (s *AssetService) ImportRecords(ctx context.Context, projectID int64, source string, records []repo.RawRecord) (*repo.ImportResult, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	if projectID <= 0 {
		return nil, errors.New("project_id 必填")
	}
	if len(records) == 0 || len(records) > 5000 {
		return nil, fmt.Errorf("records 数量需在 1..5000，收到 %d", len(records))
	}
	if source == "" {
		source = "api"
	}
	// 泛解析一票否决（2026-12-29）：这里是所有站点的唯一生成点（任务结果 / 候选
	// 转正 / 回灌都汇到 ImportRecords），在这里拦一次，泛解析根域的子域就不可能
	// 变成站点。美团项目实测单根可灌 1.1 万条无主站点。判定按根域缓存；解析
	// 失败放行（fail-open），DNS 抖动不能卡死正常采集。
	kept := make([]repo.RawRecord, 0, len(records))
	skipped := 0
	for _, rec := range records {
		if rec.Host != "" && IsWildcardRoot(ctx, rec.Host) {
			skipped++
			continue
		}
		kept = append(kept, rec)
	}
	if skipped > 0 {
		log.Printf("[Wildcard] 泛解析一票否决：丢弃 %d 条记录（project=%d, source=%s）", skipped, projectID, source)
	}
	records = kept
	if len(records) == 0 {
		return &repo.ImportResult{}, nil
	}
	result, err := a.ImportRecords(ctx, projectID, source, records)
	if err != nil {
		return nil, err
	}
	if source == "scan" {
		if _, seedErr := PromoteSubdomainSeeds(ctx, projectID, records); seedErr != nil {
			// 自动入种子是附属动作，不回滚已导入的资产；错误显式留日志。
			log.Printf("[AutoSeed] 子域自动入种子部分失败（project=%d）: %v", projectID, seedErr)
		}
	}
	return result, nil
}

// UpdateSiteGovernance 星标/标签/备注治理操作。备注限长 2000 字符，
// 标签清洗（去空白/去重/限长）在 repo 层做。
func (s *AssetService) UpdateSiteGovernance(ctx context.Context, siteID int64, in repo.SiteGovernanceInput) error {
	if in.Note != nil && len(strings.TrimSpace(*in.Note)) > 2000 {
		return fmt.Errorf("备注长度不能超过 2000 字符")
	}
	a, err := s.repo()
	if err != nil {
		return err
	}
	return a.UpdateSiteGovernance(ctx, siteID, in)
}

// VerifySite 是人工判定（不发网络请求）。真实探测走 VerifyService.ProbeSite。
func (s *AssetService) VerifySite(ctx context.Context, siteID int64, reachable bool, code int, reason string) error {
	a, err := s.repo()
	if err != nil {
		return err
	}
	return a.VerifySite(ctx, siteID, reachable, code, reason)
}

// ErrAssetProtected 标记「资产处于人工保护期内，拒绝删除」。
// handler 用 errors.Is 把它映射成带到期时间的 4xx 文案。
var ErrAssetProtected = errors.New("资产处于人工保护期内")

// DeleteAsset 永久删除单个资产（不受 lost 状态限制，用于排除非归属资产）。
// 级联清单与失联删除（DeleteLostSite）一致：verifications / asset_events /
// 指纹命中 / 入口由外键级联清理，raw_records.site_id 置空保留证据链。
// 保护期内拒绝且文案带到期时间；审计日志失败只告警不回滚（对齐 project_ops_service 的口径：
// actor/ip 由 handler 显式传参，UserAgent 写静态标识）。
func (s *AssetService) DeleteAsset(ctx context.Context, siteID int64, actor, ip string) error {
	a, err := s.repo()
	if err != nil {
		return err
	}
	info, err := a.GetSiteForDelete(ctx, siteID)
	if err != nil {
		return err
	}
	if info.ProtectedUntil != nil && info.ProtectedUntil.After(time.Now()) {
		return fmt.Errorf("%w：该资产保护期至 %s，请先解除保护",
			ErrAssetProtected, info.ProtectedUntil.Format("2006-01-02 15:04:05"))
	}
	if err := a.DeleteSite(ctx, siteID); err != nil {
		return err
	}
	if actor == "" {
		actor = "system"
	}
	if err := repo.Default().LogOperation(ctx, repo.OperationLogInput{
		Username:  actor,
		Action:    "asset_delete",
		Module:    "asset_governance",
		Target:    info.Host,
		Detail:    fmt.Sprintf("永久删除资产 %s（site_id=%d）", info.Host, info.ID),
		IP:        ip,
		UserAgent: "governance/asset-delete",
	}); err != nil {
		log.Printf("[Asset] 站点 %d 已删除，但审计日志写入失败: %v", siteID, err)
	}
	return nil
}

func (s *AssetService) RecentEvents(ctx context.Context, limit int) ([]map[string]any, error) {
	return s.RecentEventsByProject(ctx, 0, limit)
}

// RecentEventsByProject 是事件时间线的项目收口版本；projectID=0 表示全部项目。
func (s *AssetService) RecentEventsByProject(ctx context.Context, projectID int64, limit int) ([]map[string]any, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	s.maybePruneEvents(ctx, a)
	return a.RecentEventsByProject(ctx, projectID, limit)
}

var (
	eventPruneMu   sync.Mutex
	lastEventPrune time.Time
)

// maybePruneEvents 事件保留策略（最多 1 万条 / 7 天），每小时最多跑一次。
// 挂在事件读取路径上是刻意的：没有事件被查看时也不需要清理。
func (s *AssetService) maybePruneEvents(ctx context.Context, a *repo.AssetRepo) {
	eventPruneMu.Lock()
	defer eventPruneMu.Unlock()
	if !lastEventPrune.IsZero() && time.Since(lastEventPrune) < time.Hour {
		return
	}
	lastEventPrune = time.Now()
	n, err := a.PruneEvents(ctx, 10000, 7)
	if err != nil {
		log.Printf("[AssetService] 清理资产事件失败: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[AssetService] 清理资产事件 %d 条（保留 10000 条 / 7 天）", n)
	}
}

// IconClusters 按图标聚类（T4 第二步）。
func (s *AssetService) IconClusters(ctx context.Context, projectID int64, q string, page, pageSize int) ([]*repo.IconCluster, int64, error) {
	r := repo.Default()
	if r == nil {
		return nil, 0, errors.New("数据层未初始化")
	}
	// 聚类只按 host ILIKE 过滤，吃不下 DSL；把 text="…" 还原成检索词、app="…"
	// 单独传给聚类 SQL，全局搜索或指纹筛选跳过来后切到聚类视图不出空列表。
	text := repo.ExtractSearchTerm(q)
	app := repo.ExtractAppTerm(q)
	return r.Clusters().IconClusters(ctx, projectID, text, app, page, pageSize)
}

// TechClusters 按技术栈聚类（T4 第二步）。
func (s *AssetService) TechClusters(ctx context.Context, projectID int64, q string, page, pageSize int) ([]*repo.TechCluster, int64, error) {
	r := repo.Default()
	if r == nil {
		return nil, 0, errors.New("数据层未初始化")
	}
	text := repo.ExtractSearchTerm(q)
	app := repo.ExtractAppTerm(q)
	return r.Clusters().TechClusters(ctx, projectID, text, app, page, pageSize)
}

// AppOptions 「按指纹筛选」下拉候选：指纹规则命中与技术栈名并集。
func (s *AssetService) AppOptions(ctx context.Context, q string, limit int) ([]*repo.AppOption, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.Clusters().AppOptions(ctx, q, limit)
}

// IconBytes 读一张图标的原始字节（给 /api/asset-icons/:sha256 用）。
func (s *AssetService) IconBytes(ctx context.Context, sha256 string) ([]byte, string, error) {
	r := repo.Default()
	if r == nil {
		return nil, "", errors.New("数据层未初始化")
	}
	icon, err := r.Clusters().GetIcon(ctx, sha256)
	if err != nil {
		return nil, "", err
	}
	return icon.Data, icon.ContentType, nil
}

// AssetGraph 资产星图：一次取回项目 → 根域名 → 子域名 → IP → 服务 → 端点。
// 与列表接口的区别是不分页，但有站点上限（repo 层控制并在响应里标记 truncated）。
func (s *AssetService) AssetGraph(ctx context.Context, q repo.AssetQuery) (*repo.AssetGraphData, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	return a.BuildAssetGraph(ctx, q)
}

// AssetGraphSummary 返回星图首屏摘要：项目/根域名 + 各层计数，不含全量节点。
func (s *AssetService) AssetGraphSummary(ctx context.Context, q repo.AssetQuery) (*repo.AssetGraphData, error) {
	g, err := s.AssetGraph(ctx, q)
	if err != nil {
		return nil, err
	}
	return repo.SummarizeAssetGraph(g), nil
}

// CrawledEndpoint 是爬虫产出的一条 URL。
type CrawledEndpoint struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code"`
}

// SaveCrawledRoutes 把爬虫结果按 host 归到站点，写入 site_routes。
// 匹配不到站点的 URL 直接跳过——路由必须挂在资产上，不凭空建站点。
// projectID > 0 时站点查找限定在该项目：同一 host（如 127.0.0.1）会同时
// 存在于多个项目，全局找会把路由错挂到别的项目（实测踩过）。
func (s *AssetService) SaveCrawledRoutes(source string, urls []CrawledEndpoint, projectID int64) (int, int, error) {
	a, err := s.repo()
	if err != nil {
		return 0, 0, err
	}

	// 按 host 分组
	type group struct {
		host   string
		routes []repo.RouteInput
	}
	byHost := map[string]*group{}
	// 爬虫发现的认证入口 URL（login/sso/oauth 等），host 在拿到 projectID 后打标
	authPortalHosts := map[string]bool{}
	for _, u := range urls {
		raw := u.URL
		path, ok := repo.ParseRouteURL(raw, u.Method)
		if !ok {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := parsed.Hostname()
		if host == "" {
			continue
		}
		if !authPortalHosts[host] && repo.IsAuthPortalURL(raw) {
			authPortalHosts[host] = true
		}
		g := byHost[host]
		if g == nil {
			g = &group{host: host}
			byHost[host] = g
		}
		g.routes = append(g.routes, repo.RouteInput{
			Method:     u.Method,
			Path:       path,
			StatusCode: u.StatusCode,
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sites, routes := 0, 0
	authByProject := map[int64][]string{}
	for _, g := range byHost {
		// 死站守卫：http_status 实测 404/410 的站点，爬虫产物整体是垃圾，
		// 一条都不入库也不反向删它的历史路由（站点可能只是暂时下线）。
		siteID, foundProject, siteStatus, err := a.SiteIDByHostWithStatus(ctx, g.host, projectID)
		if err != nil {
			continue // 没有对应站点：跳过
		}
		if repo.SiteDeadByStatus(siteStatus) {
			log.Printf("[AssetService] 跳过死站 %s（http %d）的 %d 条爬虫结果", g.host, siteStatus, len(g.routes))
			continue
		}
		if authPortalHosts[g.host] {
			authByProject[foundProject] = append(authByProject[foundProject], g.host)
		}
		n, err := a.UpsertSiteRoutes(ctx, siteID, foundProject, source, g.routes)
		if err != nil {
			return sites, routes, err
		}
		sites++
		routes += n
	}
	// 认证入口标记：站点 tech 追加 Auth-Portal，资产页可按「重点资产」筛选
	for projectID, hosts := range authByProject {
		if n, err := a.MarkAuthPortals(ctx, projectID, hosts); err != nil {
			log.Printf("[AssetService] 标记认证入口失败 project=%d: %v", projectID, err)
		} else if n > 0 {
			log.Printf("[AssetService] 已标记 %d 个认证入口站点（project=%d）", n, projectID)
		}
	}
	return sites, routes, nil
}

// ListSiteRoutes 某站点已采集的路由。limit 由 repo 夹到 1..1000。
func (s *AssetService) ListSiteRoutes(siteID int64, limit int) ([]*repo.SiteRoute, error) {
	a, err := s.repo()
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbCtx()
	defer cancel()
	return a.ListSiteRoutes(ctx, siteID, limit)
}
