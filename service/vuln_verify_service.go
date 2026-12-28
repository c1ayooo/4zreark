package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/c1ayooo/4zreark/internal/datadir"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/extractor"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/vulnverify"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// VulnVerifyService 指纹命中后的自动 nuclei 最小验证。
//
// 默认关闭：自动验证会真实发请求，必须在配置里显式打开
// （auto_verify.enabled=true）。scope fail-closed，只允许项目种子覆盖的目标。
type VulnVerifyService struct {
	svc *vulnverify.Service
}

var (
	vulnVerifyOnce sync.Once
	vulnVerifySvc  *VulnVerifyService
)

func GetVulnVerifyService() *VulnVerifyService {
	vulnVerifyOnce.Do(func() {
		vulnVerifySvc = &VulnVerifyService{}
		vulnVerifySvc.init()
	})
	return vulnVerifySvc
}

func NewVulnVerifyService() *VulnVerifyService { return GetVulnVerifyService() }

func (s *VulnVerifyService) init() {
	r := repo.Default()
	if r == nil {
		return
	}
	// 模板物化根：data/bin/nuclei/poc-cache（沿用收编后的 bin 树路径，避免
	// 迁移存量）。执行载体是进程内引擎（pocengine），本目录是引擎加载的物化产物。
	cacheDir := filepath.Join(datadir.BinRoot(), "nuclei", "poc-cache")
	_ = os.MkdirAll(cacheDir, 0o750)

	cfgFn := func() vulnverify.Config {
		cfg := config.Loaded()
		if cfg == nil {
			return vulnverify.Config{}
		}
		return vulnverify.Config{
			Configured:  true,
			Enabled:     cfg.FingerprintVerify.Enabled,
			RecheckDays: cfg.FingerprintVerify.RecheckDays,
			Concurrency: cfg.FingerprintVerify.Concurrency,
			RateLimit:   cfg.FingerprintVerify.RateLimit,
			// 用并集（KV 设置 ∪ config 兜底），设置页运行时增删对自动验证立即生效。
			DenyTemplateIDs: ResolveNucleiDenyTemplateIDs(context.Background()),
		}
	}
	s.svc = vulnverify.New(vulnverify.Options{
		Store: newPGVulnVerifyStore(),
		Cfg:   cfgFn,
		// 模板目录由调用方传入（物化产物），不再依赖 nuclei 运行时。
		TemplatesRoot: func() string { return cacheDir },
		Severities:    func() []string { return []string{"critical", "high", "medium"} },
		ScopeCheck:    checkProjectScope,
		Recall:        recallTemplates(cacheDir),
		RecordHit:     recordAutoVerifyHit,
		// 扫描域（P4）显式接入：自动验证的引擎流量按 scan 域出口策略走代理池
		// （直连｜指定节点｜轮转）。出口按「本次任务的目标」解析（scanExitProxy）：
		// 内网段字面 IP / 自定义 NO_PROXY 命中即直连，不经外部代理节点出网。策略
		// 未配置时返回空串 = 直连，与存量行为（ProxyURLFunc 缺省 nil → 直连）一致。
		ProxyURLFunc: scanExitProxy,
	})
}

// scanExitProxy 自动验证引擎的出站代理：按任务目标取 scan 域出口（节点出口含解密
// 凭据，只进引擎，不落日志）。目标命中旁路（内网段 / 自定义 NO_PROXY）、域未配置或
// 显式 direct 时都返回空串 = 直连。入参是 vulnverify.Task.Target（URL 或 host[:port]）。
func scanExitProxy(target string) string {
	return outbound.ExitURLForHost(outbound.DomainScan, targetHost(target))
}

// targetHost 从验证目标里取 host 供旁路判定；解析不出时原样返回（bypassHost 对非 IP、
// 未登记后缀的 host 一律不旁路，等价于按目标整体判一次）。
func targetHost(target string) string {
	t := strings.TrimSpace(target)
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return t
}

// Start 启动 worker。未启用时也会启动（入队侧还是会拦），但不会真的执行。
func (s *VulnVerifyService) Start(ctx context.Context) {
	if s == nil || s.svc == nil {
		return
	}
	s.svc.Start(ctx)
}

func (s *VulnVerifyService) Stop() {
	if s != nil && s.svc != nil {
		s.svc.Stop()
	}
}

// Enqueue 投递一次自动验证；未启用/出 scope 时由服务内部跳过。
func (s *VulnVerifyService) Enqueue(projectID, target, product string) {
	if s == nil || s.svc == nil {
		return
	}
	s.svc.Enqueue(vulnverify.Task{ProjectID: projectID, Target: target, Product: product})
}

// checkProjectScope 用项目种子作为授权边界；查不到种子时拒绝（fail-closed）。
func checkProjectScope(ctx context.Context, projectID, target string) error {
	id, err := parseInt64(projectID)
	if err != nil || id <= 0 {
		return fmt.Errorf("资产组 ID 无效: %s", projectID)
	}
	return checkTargetScope(ctx, id, target)
}

// recallTemplates 按产品名从 POC 库召回模板，物化成 nuclei 可执行的文件。
// 只回 http/ 模板；severity 由 vulnverify 侧再复核一遍。
func recallTemplates(cacheDir string) func(ctx context.Context, projectID, product string) ([]vulnverify.TemplateRef, error) {
	return func(ctx context.Context, projectID, product string) ([]vulnverify.TemplateRef, error) {
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据库未就绪")
		}
		product = strings.TrimSpace(product)
		if product == "" {
			return nil, nil
		}
		enabled := true
		list, _, err := r.Pocs().List(ctx, repo.POCFilter{
			Type: "nuclei", Enabled: &enabled, Keyword: product, Page: 1, PageSize: 20,
		})
		if err != nil {
			return nil, err
		}
		out := make([]vulnverify.TemplateRef, 0, len(list))
		for _, p := range list {
			if p == nil || strings.TrimSpace(p.Content) == "" {
				continue
			}
			if !strings.Contains(strings.ToLower(p.Content), "http:") {
				continue // 只允许 http 类模板
			}
			rel := filepath.ToSlash(filepath.Join("http", safeTemplateFilename(p.TemplateID)+".yaml"))
			dst := filepath.Join(cacheDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				continue
			}
			if err := os.WriteFile(dst, []byte(p.Content), 0o600); err != nil {
				log.Printf("[VulnVerify] 物化模板 %s 失败: %v", p.TemplateID, err)
				continue
			}
			out = append(out, vulnverify.TemplateRef{
				ID: p.TemplateID, Path: rel, Severity: string(p.Severity),
				Description: p.Description,
			})
		}
		return out, nil
	}
}

// recordAutoVerifyHit 把命中写入 4zreark 的漏洞库。完全重复（exact 指纹）时
// 复用已有漏洞 ID，不重复建行。
func recordAutoVerifyHit(ctx context.Context, hit vulnverify.HitResult) (string, error) {
	vuln := &models.Vulnerability{
		Name:       hit.VulnTitle,
		Severity:   models.VulnSeverity(normalizeSeverity(hit.Severity)),
		Type:       hit.Product,
		TemplateID: hit.TemplateID,
		Target:     firstNonEmptyStr(hit.MatchedAt, hit.Target),
		Method:     "GET",
		Evidence:   hit.MatchedAt,
		// 审计 H4：原始报文面向所有登录用户可读，落库前对凭据模式统一脱敏
		//（Authorization/Cookie/口令参数），研判需要明文的场景走后续的秘密
		// 读取授权（产品决策项）。
		Request:  maskRawTraffic(hit.Request),
		Response: maskRawTraffic(hit.Response),
		Scanner:  "nuclei-auto",
		Tags:     []string{"auto-verify", hit.Product},
	}
	if hit.TemplateDescription != "" {
		vuln.Description = hit.TemplateDescription
	}
	// 命中报文 -> 结构化提取（备份/git/phpinfo/SFTP 配置）。
	// 只解析已有报文，不额外下载；失败不影响漏洞落库。
	if ex := extractor.ForTemplate(hit.TemplateID); ex != nil {
		if f, ferr := ex.Extract(ctx, &extractor.Ctx{
			Target: hit.Target, MatchURL: hit.MatchedAt, TemplateID: hit.TemplateID,
			Severity: hit.Severity, Request: hit.Request, Response: hit.Response,
			CurlCommand: hit.CurlCommand, Extracted: hit.ExtractedResults,
		}); ferr == nil && f != nil {
			// 审计 H4：描述面向所有登录用户可读，提取出的凭据（SFTP 密码、
			// git config 口令）必须先掩码；路径/标题类信息保留研判价值。
			vuln.Description += fmt.Sprintf("\n\n[自动提取] %s/%s: %s", f.Category, f.Kind, maskExtractedData(f.Kind, f.Data))
		}
	}
	// 机器复现证据（AGENTS §4.6 T4「实战验真」）：模板在授权项目内的资产上真实
	// 命中，是可追溯的验证流水线证据——回写到情报载体（verified）并把实体晋级到
	// T4。异步跑、失败只记日志：证据回写不该拖慢或影响漏洞落库。
	MarkCarrierVerifiedAsync(hit.TemplateID)

	vulnSvc := NewVulnService()
	if dups, err := vulnSvc.FindDuplicates(ctx, vuln); err == nil {
		for _, d := range dups {
			if d.Kind == "exact" {
				return d.VulnID, nil
			}
		}
	}
	if err := vulnSvc.CreateVulnerability(vuln); err != nil {
		return "", err
	}
	return vuln.ID.Hex(), nil
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "info"
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func safeTemplateFilename(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "template"
	}
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func parseInt64(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

// pgVulnVerifyStore 是 vulnverify.JobStore 的 PG 实现。
//
// 不捕获 Repo 引用、每次调用解析 repo.Default()：本服务是 sync.Once 进程级
// 单例，生产环境默认仓储启动时打开、停机才关闭，逐调用解析与捕获行为完全
// 一致；但测试进程里带库用例每个都会 repo.Open 顶掉默认仓储并在 cleanup 关池
// （test/intel_test.go 的 openTestRepo）——若在 init() 时捕获池，第一个起完整
// 路由的用例（router.SetupRouter 组装 VulnVerifyHandler 即构造本单例）会把
// 单例永久绑死在一个随后被关闭的池上，其后所有用例的入账全部报 closed pool。
type pgVulnVerifyStore struct{}

func newPGVulnVerifyStore() vulnverify.JobStore { return &pgVulnVerifyStore{} }

func (s *pgVulnVerifyStore) EnqueueJob(ctx context.Context, task vulnverify.Task, recheckDays int) (bool, error) {
	r := repo.Default()
	if s == nil || r == nil {
		return true, nil
	}
	var exists bool
	err := r.Pool().QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM vulnverify_jobs
		WHERE target=$1 AND product=$2 AND (
			status IN ('queued','running')
			OR (status IN ('hit','miss') AND finished_at > now() - make_interval(days => $3))
		))`, task.Target, task.Product, recheckDays).Scan(&exists)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	_, err = r.Pool().Exec(ctx, `INSERT INTO vulnverify_jobs(id, project_id, target, product, status)
		VALUES($1, $2, $3, $4, 'queued')`,
		"vv_"+oid.NewObjectID().Hex(), task.ProjectID, task.Target, task.Product)
	if err != nil {
		// 并发同目标撞部分唯一索引：视为已排队
		return false, nil
	}
	return true, nil
}

func (s *pgVulnVerifyStore) FinishJob(task vulnverify.Task, status, vulnID, errMsg string, templateIDs []string) error {
	r := repo.Default()
	if s == nil || r == nil {
		return nil
	}
	if templateIDs == nil {
		templateIDs = []string{}
	}
	idsJSON, _ := json.Marshal(templateIDs)
	if len(errMsg) > 2000 {
		errMsg = errMsg[:2000]
	}
	_, err := r.Pool().Exec(context.Background(), `UPDATE vulnverify_jobs
		SET status=$3, result_vuln_id=$4, error=$5, template_ids=$6::jsonb, finished_at=now()
		WHERE target=$1 AND product=$2 AND status IN ('queued','running')`,
		task.Target, task.Product, status, vulnID, errMsg, string(idsJSON))
	if err != nil {
		return fmt.Errorf("更新验证任务台账失败: %w", err)
	}
	return nil
}

// VerifyStats 自动验证近 N 天执行统计。
type VerifyStats struct {
	WindowDays int              `json:"window_days"`
	Finished   int64            `json:"finished"`
	Hits       int64            `json:"hits"`
	Misses     int64            `json:"misses"`
	Failures   int64            `json:"failures"`
	Skipped    int64            `json:"skipped"`
	ByStatus   map[string]int64 `json:"by_status"`
}

// Stats 聚合 vulnverify_jobs 台账。
func (s *VulnVerifyService) Stats(ctx context.Context, days int) (*VerifyStats, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	if days <= 0 {
		days = 30
	}
	rows, err := r.Pool().Query(ctx, `SELECT status, COUNT(*) FROM vulnverify_jobs
		WHERE finished_at IS NOT NULL AND finished_at > now() - make_interval(days => $1)
		GROUP BY status`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &VerifyStats{WindowDays: days, ByStatus: map[string]int64{}}
	for rows.Next() {
		var status string
		var n int64
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		out.ByStatus[status] = n
		out.Finished += n
		switch {
		case status == "hit":
			out.Hits = n
		case status == "miss":
			out.Misses = n
		case status == "failed":
			out.Failures = n
		case strings.HasPrefix(status, "skipped"):
			out.Skipped += n
		}
	}
	return out, rows.Err()
}

// maskExtractedData 对自动验证提取出的结构化数据按类别脱敏（审计 H4）：
// sftp JSON 的 password 与 git config 的口令行缩成首末 2 字符锚点；
// 备份文件路径、phpinfo 标题等非凭据信息原样保留。
func maskExtractedData(kind, data string) string {
	maskValue := func(v string) string {
		r := []rune(v)
		if len(r) <= 4 {
			return strings.Repeat("*", len(r))
		}
		return string(r[:2]) + "…" + string(r[len(r)-2:])
	}
	switch kind {
	case "sftp":
		trimmed := strings.TrimSpace(data)
		if strings.HasPrefix(trimmed, "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
				for _, key := range []string{"password", "private_key"} {
					if v, ok := m[key].(string); ok && v != "" {
						m[key] = maskValue(v)
					}
				}
				if out, jerr := json.Marshal(m); jerr == nil {
					return string(out)
				}
			}
		}
		return maskValue(trimmed)
	case "git_config":
		lines := strings.Split(data, "\n")
		for i, line := range lines {
			lower := strings.ToLower(line)
			for _, field := range []string{"password", "passwd", "pwd", "token", "secret"} {
				if idx := strings.Index(lower, field+" = "); idx >= 0 {
					val := strings.TrimSpace(line[idx+len(field)+3:])
					lines[i] = line[:idx+len(field)+3] + maskValue(val)
					break
				}
			}
		}
		return strings.Join(lines, "\n")
	default:
		return data
	}
}

// rawTrafficSecretPatterns 是原始报文里常见的凭据携带模式（审计 H4）：
// 认证头、Cookie、口令参数——值统一替换为 [REDACTED]，模式名保留可读。
var rawTrafficSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)[^\r\n" ]+`),
	regexp.MustCompile(`(?i)(set-cookie:\s*[^=\r\n]+=\s*)[^\r\n;]+`),
	regexp.MustCompile(`(?i)(cookie:\s*[^=\r\n]+=\s*)[^\r\n;]+`),
	regexp.MustCompile(`(?i)(password|passwd|pwd|pass|token|api[_-]?key|access[_-]?key|secret)(=|: ?|": ?")([^"\r\n& ]{1,})`),
}

// maskRawTraffic 对原始请求/响应报文做凭据模式掩码。多次应用幂等：
// 已是 [REDACTED] 的值不再命中（模式里排除方括号段）。
func maskRawTraffic(raw string) string {
	if raw == "" {
		return ""
	}
	for _, re := range rawTrafficSecretPatterns {
		raw = re.ReplaceAllString(raw, "${1}[REDACTED]")
	}
	return raw
}
