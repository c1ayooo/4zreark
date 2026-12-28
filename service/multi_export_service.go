package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/c1ayooo/4zreark/repo"
)

// MultiExportService 多工作表 XLSX 导出（契约 §6 P2，UI-DESIGN §6.10「导出」）：
//
//	GET /api/exports/tasks/:id.xlsx —— 任务全维度工作簿（与任务详情页签同源同参）；
//	GET /api/exports/assets.xlsx   —— 按资产列表筛选（四档范围 × q 等）分维度工作簿。
//
// 复用既有基建：数据层口径复用 ListAssets / ListTaskSites（与 CSV 导出同一套），
// 单元格口径对齐 report/xlsx.go（超长截 500 字符）；公式注入防护按 UI-DESIGN §9.4，
// 与 api.sanitizeCSVCell / 前端 lib/csv.ts 同一条规则（三处同款，双保险约定沿用）。
//
// 行上限与遍历：单工作表 5 万行截断（契约 §6 P2）；每个维度按页从库里搬运
// （每页 500 行），任何维度都不整表载入。被截断的工作表名经响应头
// X-Export-Truncated-Sheets 通报（逗号分隔，无截断时不下发该头）。
// 空表跳过：没有任何数据行的工作表不创建。
type MultiExportService struct {
	assets *AssetService
	repo   *repo.MultiExportRepo
}

func NewMultiExportService() *MultiExportService {
	return &MultiExportService{
		assets: NewAssetService(),
		repo:   repo.NewMultiExportRepo(),
	}
}

const (
	// multiExportRowCap 单工作表行上限（契约 §6 P2：单表 5 万行截断）。
	multiExportRowCap = 50000
	// multiExportPage 分页遍历页大小：不一次载全，逐页从库里搬。
	multiExportPage = 500
	// multiExportCellCap 单元格字符上限，与 report/xlsx.go 的 xlsxCellCap 同口径。
	multiExportCellCap = 500
	// xlsxContentType 是 .xlsx 的标准 MIME。
	xlsxContentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)

// MultiExportResult 是一次工作簿构建的产物：字节流、被截断的工作表名、
// 实际写入的工作表名（空表已跳过）。
type MultiExportResult struct {
	Data      []byte
	Truncated []string
	Sheets    []string
}

// exportSheet 是一个工作表的中间形态：行已格式化成字符串。
type exportSheet struct {
	name      string
	header    []string
	rows      [][]string
	truncated bool
}

// exportPageRows 分页遍历一个维度：pageSize 是每个维度的搬运页大小，fetch 返回
// 该页行与总数。拿满 multiExportRowCap 即停，恰好拿满不算截断（后面没有落下的行）。
func exportPageRows[T any](pageSize int, fetch func(page int) ([]T, int64, error)) ([]T, bool, error) {
	var out []T
	for page := 1; ; page++ {
		batch, total, err := fetch(page)
		if err != nil {
			return nil, false, err
		}
		for _, row := range batch {
			if len(out) >= multiExportRowCap {
				break
			}
			out = append(out, row)
		}
		if len(out) >= multiExportRowCap {
			return out, total > int64(len(out)), nil
		}
		if len(batch) == 0 || int64(page)*int64(pageSize) >= total {
			return out, false, nil
		}
	}
}

// exportCell 单元格消毒 + 截断：公式注入防护按 UI-DESIGN §9.4（以 = + - @ 或制表符
// 开头前置单引号，与 api.sanitizeCSVCell / 前端 lib/csv.ts 同一条规则）；超长截到
// 500 字符（与 report/xlsx.go 同口径），避免撑爆 Excel 单元格。
func exportCell(v string) string {
	if len(v) > 0 && (v[0] == '=' || v[0] == '+' || v[0] == '-' || v[0] == '@' || v[0] == '\t') {
		v = "'" + v
	}
	if len(v) <= multiExportCellCap {
		return v
	}
	r := []rune(v)
	if len(r) <= multiExportCellCap {
		return v
	}
	return string(r[:multiExportCellCap]) + "…"
}

func exportTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

func exportTimePtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return exportTime(*t)
}

// buildMultiSheetXlsx 组工作簿：概览（范围与截断通报）＋ 各数据表。
// 返回 XLSX 字节流与被截断的工作表名（供响应头下发）。
func buildMultiSheetXlsx(meta [][2]string, sheets []exportSheet) (*MultiExportResult, error) {
	f := excelize.NewFile()
	defer func() { _ = f.Close() }()

	_ = f.SetSheetName(f.GetSheetName(0), "概览")
	for i, kv := range meta {
		_ = f.SetCellValue("概览", fmt.Sprintf("A%d", i+1), kv[0])
		_ = f.SetCellValue("概览", fmt.Sprintf("B%d", i+1), kv[1])
	}
	_ = f.SetColWidth("概览", "A", "A", 22)
	_ = f.SetColWidth("概览", "B", "B", 72)

	res := &MultiExportResult{}
	for _, sh := range sheets {
		// 空表跳过：没有数据行的维度不创建工作表。
		if len(sh.rows) == 0 {
			continue
		}
		if _, err := f.NewSheet(sh.name); err != nil {
			return nil, fmt.Errorf("创建工作表 %s 失败: %w", sh.name, err)
		}
		for c, h := range sh.header {
			cell, _ := excelize.CoordinatesToCellName(c+1, 1)
			_ = f.SetCellValue(sh.name, cell, h)
		}
		for r, row := range sh.rows {
			for c, v := range row {
				cell, _ := excelize.CoordinatesToCellName(c+1, r+2)
				_ = f.SetCellValue(sh.name, cell, exportCell(v))
			}
		}
		for i := range sh.header {
			col, _ := excelize.ColumnNumberToName(i + 1)
			_ = f.SetColWidth(sh.name, col, col, 18)
		}
		res.Sheets = append(res.Sheets, sh.name)
		if sh.truncated {
			res.Truncated = append(res.Truncated, sh.name)
		}
	}

	buf, err := f.WriteToBuffer()
	if err != nil {
		return nil, fmt.Errorf("生成 XLSX 失败: %w", err)
	}
	res.Data = buf.Bytes()
	return res, nil
}

// ---------------------------------------------------------------- 任务工作簿

// BuildTaskWorkbook 生成任务全维度工作簿。维度与数据源见
// repo/multi_export_repo.go 文件头——全部与任务详情页签同源；站点维度即
// 「本次任务资产」读模型（ListTaskSites 两条关联口径），空表跳过。
func (s *MultiExportService) BuildTaskWorkbook(ctx context.Context, taskID string) (*MultiExportResult, error) {
	var sheets []exportSheet

	// 站点：「本次任务资产」读模型，pageSize 上限 200（ListTaskSites 硬上限）。
	sites, st, err := exportPageRows(200, func(page int) ([]repo.TaskSite, int64, error) {
		return s.assets.ListTaskSites(ctx, taskID, page, 200, "")
	})
	if err != nil {
		return nil, fmt.Errorf("导出站点维度失败: %w", err)
	}
	siteRows := make([][]string, 0, len(sites))
	for _, it := range sites {
		siteRows = append(siteRows, []string{
			fmt.Sprint(it.ID), it.Host, it.Protocol, fmt.Sprint(it.Port), it.Title,
			it.State, strings.Join(it.Tech, "|"), fmt.Sprint(it.Endpoints),
			fmt.Sprint(it.TaskHits), exportTime(it.LastSeen),
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "站点",
		header:    []string{"ID", "主机", "协议", "端口", "标题", "状态", "技术栈", "入口数", "任务命中", "最近观测"},
		rows:      siteRows,
		truncated: st,
	})

	subs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportSubdomainRow, int64, error) {
		return s.repo.ExportTaskSubdomains(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出子域维度失败: %w", err)
	}
	subRows := make([][]string, 0, len(subs))
	for _, it := range subs {
		subRows = append(subRows, []string{
			it.Subdomain, it.Domain, it.IPs, it.CDN, it.Title, it.StatusCode,
			aliveLabel(it.Alive), it.WebServer, exportTime(it.CreatedAt),
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "子域",
		header:    []string{"子域", "主域", "IP", "CDN", "标题", "状态码", "存活", "Web 服务器", "发现时间"},
		rows:      subRows,
		truncated: st,
	})

	ips, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportIPRow, int64, error) {
		return s.repo.ExportTaskIPs(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出 IP 维度失败: %w", err)
	}
	ipRows := make([][]string, 0, len(ips))
	for _, it := range ips {
		ipRows = append(ipRows, []string{it.IP, fmt.Sprint(it.Hits), exportTime(it.LastSeen)})
	}
	sheets = append(sheets, exportSheet{
		name:      "IP",
		header:    []string{"IP", "结果数", "最近观测"},
		rows:      ipRows,
		truncated: st,
	})

	svcs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportServiceRow, int64, error) {
		return s.repo.ExportTaskServices(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出服务维度失败: %w", err)
	}
	svcRows := make([][]string, 0, len(svcs))
	for _, it := range svcs {
		svcRows = append(svcRows, []string{
			it.Host, it.IP, it.Port, it.URL, it.Title, it.Service, it.Server,
			it.Version, it.Banner, it.StatusCode, it.Tech, exportTime(it.CreatedAt),
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "服务",
		header:    []string{"主机", "IP", "端口", "URL", "标题", "服务", "Server", "版本", "Banner", "状态码", "技术栈", "发现时间"},
		rows:      svcRows,
		truncated: st,
	})

	certs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportCertRow, int64, error) {
		return s.repo.ExportTaskCerts(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出证书维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "证书",
		header:    []string{"主机", "证书组织", "证书到期", "最近观测"},
		rows:      certRows(certs),
		truncated: st,
	})

	leaks, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportLeakRow, int64, error) {
		return s.repo.ExportTaskLeaks(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出文件泄露维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "文件泄露",
		header:    []string{"目标", "URL", "文件", "类型", "严重度", "状态码", "长度", "来源", "发现时间"},
		rows:      leakRows(leaks),
		truncated: st,
	})

	wihs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportWIHRow, int64, error) {
		return s.repo.ExportTaskWIH(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出 WIH 维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "WIH",
		header:    []string{"URL", "方法", "状态码", "Content-Type", "Server", "已验证", "发现时间"},
		rows:      wihRows(wihs),
		truncated: st,
	})

	vulns, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportVulnRow, int64, error) {
		return s.repo.ExportTaskVulns(ctx, taskID, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出漏洞维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "漏洞",
		header:    []string{"名称", "严重度", "状态", "目标", "类型", "模板", "发现时间"},
		rows:      vulnRows(vulns),
		truncated: st,
	})

	meta := [][2]string{
		{"导出类型", "任务全维度"},
		{"任务 ID", taskID},
		{"生成时间", exportTime(time.Now())},
		{"单表行上限", fmt.Sprintf("%d 行，超出部分不导出", multiExportRowCap)},
		{"空表说明", "无数据的工作表已跳过"},
	}
	if len(sheetsWithRows(sheets)) == 0 {
		meta = append(meta, [2]string{"数据", "该任务暂无任何维度数据"})
	}
	return buildMultiSheetXlsx(meta, sheets)
}

// ---------------------------------------------------------------- 资产工作簿

// BuildAssetsWorkbook 生成按资产列表筛选的工作簿。筛选与列表同参
// （project_id / scope_tier / group_id / q / catalog / view / starred / tag / sort），
// 站点、子域、IP 三维直接复用 ListAssets 的三种粒度读模型（含 DSL 与四档范围），
// 其余维度经 repo.ExportScope 同口径映射（见 repo/multi_export_repo.go）。
func (s *MultiExportService) BuildAssetsWorkbook(ctx context.Context, q repo.AssetQuery) (*MultiExportResult, error) {
	// group 档的集团校验与 AssetService.ListAssets 同一处口径（project_group_service.Get）：
	// 集团不存在或跨工作区统一 ErrGroupNotFound（handler 映射 404，同形不泄露存在性），
	// 不让后续维度按空集悄悄出一份空表。
	if normalizeExportScopeTier(q.ScopeTier) == "group" {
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
				return nil, ErrGroupNotFound
			}
			return nil, fmt.Errorf("查询集团失败: %w", err)
		}
	}

	var sheets []exportSheet

	// 站点 / 子域 / IP：三种粒度读模型，与列表接口逐页同参。
	siteRows, st, err := exportPageRows(multiExportPage, func(page int) ([]*repo.Site, int64, error) {
		res, err := s.assets.ListAssets(ctx, listQuery(q, "site", page))
		if err != nil {
			return nil, 0, err
		}
		items, _ := res.Items.([]*repo.Site)
		return items, res.Total, nil
	})
	if err != nil {
		return nil, translateAssetListErr(err)
	}
	sRows := make([][]string, 0, len(siteRows))
	for _, it := range siteRows {
		mainURL := it.URL
		if mainURL == "" {
			mainURL = it.Value
		}
		sRows = append(sRows, []string{
			fmt.Sprint(it.ID), it.Host, it.IP, it.Protocol, fmt.Sprint(it.Port),
			mainURL, it.Title, fmt.Sprint(it.HTTPStatus), it.State,
			fmt.Sprint(it.RiskScore), strings.Join(it.Tags, "|"), strings.Join(it.Tech, "|"),
			exportTimePtr(it.CertNotAfter), exportTime(it.FirstSeen), exportTime(it.LastSeen),
			it.ProjectName,
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "站点",
		header:    []string{"ID", "主机", "IP", "协议", "端口", "URL", "标题", "状态码", "状态", "风险分", "标签", "技术栈", "证书到期", "首见", "最近观测", "资产组"},
		rows:      sRows,
		truncated: st,
	})

	domains, st, err := exportPageRows(multiExportPage, func(page int) ([]*repo.DomainRow, int64, error) {
		res, err := s.assets.ListAssets(ctx, listQuery(q, "domain", page))
		if err != nil {
			return nil, 0, err
		}
		items, _ := res.Items.([]*repo.DomainRow)
		return items, res.Total, nil
	})
	if err != nil {
		return nil, translateAssetListErr(err)
	}
	dRows := make([][]string, 0, len(domains))
	for _, it := range domains {
		dRows = append(dRows, []string{
			it.Host, fmt.Sprint(it.SiteCount), fmt.Sprint(it.ReachableCnt),
			riskCell(it.RiskScore, it.Priority), exportTime(it.LastSeen), it.ProjectName,
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "子域",
		header:    []string{"域名", "站点数", "可达", "风险分", "最近观测", "资产组"},
		rows:      dRows,
		truncated: st,
	})

	ipList, st, err := exportPageRows(multiExportPage, func(page int) ([]*repo.IPRow, int64, error) {
		res, err := s.assets.ListAssets(ctx, listQuery(q, "ip", page))
		if err != nil {
			return nil, 0, err
		}
		items, _ := res.Items.([]*repo.IPRow)
		return items, res.Total, nil
	})
	if err != nil {
		return nil, translateAssetListErr(err)
	}
	iRows := make([][]string, 0, len(ipList))
	for _, it := range ipList {
		iRows = append(iRows, []string{
			it.IP, fmt.Sprint(it.SiteCount), fmt.Sprint(it.DomainCount),
			riskCell(it.RiskScore, it.Priority), exportTime(it.LastSeen),
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "IP",
		header:    []string{"IP", "站点数", "域名数", "风险分", "最近观测"},
		rows:      iRows,
		truncated: st,
	})

	// 以下四个维度走 repo.ExportScope：四档范围在导出侧的映射，
	// q 退化为 host/url ILIKE（DSL 只在 ListAssets 的三维生效）。
	scope := exportScopeOf(q)

	eps, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportEndpointRow, int64, error) {
		return s.repo.ExportProjectEndpoints(ctx, scope, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出服务维度失败: %w", err)
	}
	eRows := make([][]string, 0, len(eps))
	for _, it := range eps {
		eRows = append(eRows, []string{
			it.Host, it.Scheme, fmt.Sprint(it.Port), fmt.Sprint(it.StatusCode), exportTime(it.LastSeen),
		})
	}
	sheets = append(sheets, exportSheet{
		name:      "服务",
		header:    []string{"主机", "协议", "端口", "状态码", "最近观测"},
		rows:      eRows,
		truncated: st,
	})

	certs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportCertRow, int64, error) {
		return s.repo.ExportProjectCerts(ctx, scope, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出证书维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "证书",
		header:    []string{"主机", "证书组织", "证书到期", "最近观测"},
		rows:      certRows(certs),
		truncated: st,
	})

	leaks, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportLeakRow, int64, error) {
		return s.repo.ExportProjectLeaks(ctx, scope, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出文件泄露维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "文件泄露",
		header:    []string{"目标", "URL", "文件", "类型", "严重度", "状态码", "长度", "来源", "发现时间"},
		rows:      leakRows(leaks),
		truncated: st,
	})

	wihs, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportWIHRow, int64, error) {
		return s.repo.ExportProjectWIH(ctx, scope, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出 WIH 维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "WIH",
		header:    []string{"URL", "方法", "状态码", "Content-Type", "Server", "已验证", "发现时间"},
		rows:      wihRows(wihs),
		truncated: st,
	})

	vulns, st, err := exportPageRows(multiExportPage, func(page int) ([]repo.ExportVulnRow, int64, error) {
		return s.repo.ExportProjectVulns(ctx, scope, page, multiExportPage)
	})
	if err != nil {
		return nil, fmt.Errorf("导出漏洞维度失败: %w", err)
	}
	sheets = append(sheets, exportSheet{
		name:      "漏洞",
		header:    []string{"名称", "严重度", "状态", "目标", "类型", "模板", "发现时间"},
		rows:      vulnRows(vulns),
		truncated: st,
	})

	meta := [][2]string{
		{"导出类型", "资产全维度"},
		{"范围档位", scopeLabel(q.ScopeTier)},
		{"生成时间", exportTime(time.Now())},
		{"单表行上限", fmt.Sprintf("%d 行，超出部分不导出", multiExportRowCap)},
		{"空表说明", "无数据的工作表已跳过"},
	}
	if q.Q != "" {
		meta = append(meta, [2]string{"查询串(q)", q.Q})
	}
	if len(sheetsWithRows(sheets)) == 0 {
		meta = append(meta, [2]string{"数据", "当前筛选范围内没有任何维度数据"})
	}
	return buildMultiSheetXlsx(meta, sheets)
}

// ---------------------------------------------------------------- 组装辅助

// listQuery 把导出请求的筛选套上粒度与页参数：粒度固定 site_group=false（平铺行，
// 与 /api/assets/export 同一形态），页大小用遍历页大小。
func listQuery(q repo.AssetQuery, kind string, page int) repo.AssetQuery {
	q.Kind = kind
	q.SiteGroup = false
	q.Page = page
	q.PageSize = multiExportPage
	q.UseCursor = false
	q.Cursor = ""
	// 行内最近记录与导出无关，省掉每页一次的分组查询。
	q.WithRecentRecords = false
	q.RecentRecordsLimit = 0
	return q
}

// normalizeExportScopeTier 与 repo.normalizeScopeTier 同一收口规则
// （非法值回落 project 默认档）。
func normalizeExportScopeTier(t string) string {
	switch t {
	case "all", "group", "managed":
		return t
	}
	return "project"
}

// exportScopeOf 把列表筛选映射成导出范围条件。group 档带 GroupTier 标记：
// GroupID<=0 时仓储按空集处理（HTTP 层已 400，这里给直连调用方兜底）。
func exportScopeOf(q repo.AssetQuery) repo.ExportScope {
	tier := normalizeExportScopeTier(q.ScopeTier)
	return repo.ExportScope{
		ProjectID: q.ProjectID,
		GroupID:   q.GroupID,
		GroupTier: tier == "group",
		Managed:   tier == "managed",
		All:       tier == "all",
		Q:         q.Q,
	}
}

func scopeLabel(t string) string {
	switch normalizeExportScopeTier(t) {
	case "all":
		return "全库（all）"
	case "group":
		return "集团（group）"
	case "managed":
		return "纳管（managed）"
	}
	return "指定资产组（project）"
}

// translateAssetListErr 把列表侧错误翻成导出语义（DSL 语法错误原样上抛给 handler 映射 400）。
func translateAssetListErr(err error) error {
	if errors.Is(err, repo.ErrDSLSyntax) {
		return err
	}
	return fmt.Errorf("导出资产维度失败: %w", err)
}

func aliveLabel(v string) string {
	switch v {
	case "true":
		return "是"
	case "false":
		return "否"
	}
	return v
}

func riskCell(score int, priority string) string {
	if score <= 0 && priority == "" {
		return ""
	}
	if priority == "" {
		return fmt.Sprint(score)
	}
	return fmt.Sprintf("%d（%s）", score, priority)
}

func certRows(certs []repo.ExportCertRow) [][]string {
	rows := make([][]string, 0, len(certs))
	for _, it := range certs {
		rows = append(rows, []string{it.Host, it.CertOrg, exportTimePtr(it.CertNotAfter), exportTime(it.LastSeen)})
	}
	return rows
}

func leakRows(leaks []repo.ExportLeakRow) [][]string {
	rows := make([][]string, 0, len(leaks))
	for _, it := range leaks {
		rows = append(rows, []string{
			it.Target, it.URL, it.Name, it.Kind, sevCN(it.Severity),
			it.StatusCode, it.Length, it.Source, exportTime(it.CreatedAt),
		})
	}
	return rows
}

func wihRows(wihs []repo.ExportWIHRow) [][]string {
	rows := make([][]string, 0, len(wihs))
	for _, it := range wihs {
		rows = append(rows, []string{
			it.URL, it.Method, it.StatusCode, it.ContentType, it.Server,
			aliveLabel(it.Verified), exportTime(it.CreatedAt),
		})
	}
	return rows
}

func vulnRows(vulns []repo.ExportVulnRow) [][]string {
	rows := make([][]string, 0, len(vulns))
	for _, it := range vulns {
		rows = append(rows, []string{
			it.Name, sevCN(it.Severity), it.Status, it.Target, it.Type,
			it.TemplateID, exportTime(it.CreatedAt),
		})
	}
	return rows
}

func sheetsWithRows(sheets []exportSheet) []exportSheet {
	out := make([]exportSheet, 0, len(sheets))
	for _, sh := range sheets {
		if len(sh.rows) > 0 {
			out = append(out, sh)
		}
	}
	return out
}
