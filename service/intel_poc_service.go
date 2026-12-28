package service

// 情报载体（PoC）管道——intel-module 契约 §C.4 的归档与 HTTP 报文推演、
// §C.3 的 L1 静态审计在 PoC 管道代理文件里的落地（文件所有权见契约 §F
// 的 2026-12-24 越界登记行）。
//
// 管道五步，全部只做静态解析，绝不执行载体内容（硬规则 3「PoC 是不可信数据」）：
//  1. 归集候选：vuln_intel.github_poc（githubpoc 富化结果，EnrichIntel 写回）
//     ＋ 4zrecon 内核 vuln_pocs（kernel.IntelStore 读，NVD/exploit-db 聚合），
//     按 external_key 去重；
//  2. 下载：GitHub tarball ＋ HEAD commit 解析，走 outbound.HTTPClient("intel")
//    （模块代理 ＋ safehttp 目标校验，硬规则 2「出站流量走受控通道」）；
//     tar 条目拒绝非常规类型、绝对路径与 `..`；
//  3. 隔离区：ghintel.Sanitize 去控制字符/零宽字符 → ghintel/quarantine
//     按 SHA-256 内容寻址落盘（证据不可覆盖）；
//  4. L1 静态审计：ghintel.Inspect（safe/suspicious/dangerous 三档）＋ 本文件
//     补充的 nuclei/脚本规则（凭据窃取、破坏性命令、外联回传、混淆、零宽
//     字符带行号定位），结果追加 vuln_intel_poc_audits 并回写 audit_state；
//  5. 推演与晋级：nuclei YAML 静态推演 HTTP 报文（变量、原始请求、匹配
//     表达式、等效 cURL；规则推演不发包，契约 §0.2-4）落 vuln_intel_http_pairs；
//     按证据把实体成熟度晋级 T1/T2（repo.SetEvidenceMaturity，T3/T4 仍归验证链路）。
//
// 依赖来源说明：ghintel / ghintel/quarantine 是 4zrecon 内核包（go.mod 依赖，
// AGPL-3.0，见 NOTICE）。契约 §C.3 起草时 L1 规则计划放 internal/pocaudit，
// PoC 管道代理按交接指示未建独立包，规则随本文件放 service/，因此本文件直接
// import 这两个内核包（kernel 包「唯一 import 4zrecon」的注释先于 §C.3/§C.6
// 起草，与本条不一致处以契约与交接指示为准）。

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/recon/triage"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zrecon/ghintel"
	"github.com/c1ayooo/4zrecon/ghintel/quarantine"
	"gopkg.in/yaml.v3"
)

// 载体与归档的规模上限：防整仓库抓取（契约 §C.4「上限 max 份」）与
// 隔离区超限（ghintel/quarantine 单文件上限 4 MiB）。
const (
	intelArchiveMaxFiles      = 30
	intelArchiveMaxFileBytes  = quarantine.MaxEntryBytes
	intelArchiveMaxTotalBytes = 8 << 20
	intelArchiveMaxPerRun     = 5
	intelPocPageSize          = 500
	intelHTTPDownloadTimeout  = 60 * time.Second
	intelArchiveDir           = "data/intel/archives"
	intelQuarantineDir        = "data/intel/quarantine"
	intelL1MaxSnippetRunes    = 160
	intelL1MaxHitsPerFile     = 20
	intelL1MaxScanBytes       = 512 << 10
)

// IntelPocService 是载体管道的编排入口（构造走 NewIntelPocService，仓储
// 经 repo.Default() 取，与 intel_service.go 的 store() 模式一致）。
type IntelPocService struct{}

func NewIntelPocService() *IntelPocService { return &IntelPocService{} }

func (s *IntelPocService) store() (*repo.Repo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	return r, nil
}

// ---------------------------------------------------------------- 候选归集

// intelPocCandidate 是一条待落载体索引的候选（githubpoc 富化结果或内核
// vuln_pocs 记录归一后的形态）。
type intelPocCandidate struct {
	Kind         string // nuclei_yaml/script/http_pair/advisory（repo 白名单）
	Purpose      string // attack/verify
	Origin       string // github/exploit-db/...
	ExternalKey  string // 去重主键：github=`owner/repo`，其余=来源:URL
	Title        string
	RepoFullName string
	RepoPath     string
	URL          string
	Stars        int
	Verdict      string
	TriageScore  int
	Lang         string
}

// intelIndexedPoc 是已落载体索引的候选及其行 id。
type intelIndexedPoc struct {
	pocID int64
	cand  intelPocCandidate
}

var intelPocKinds = map[string]bool{"nuclei_yaml": true, "script": true, "http_pair": true, "advisory": true}

// CollectCandidates 归集一条实体的全部载体候选：githubpoc 富化结果（分诊
// 已过滤恶意与噪音仓库）＋ 内核 vuln_pocs 按 CVE 聚合的记录。
func (s *IntelPocService) CollectCandidates(ctx context.Context, row *repo.IntelRow) []intelPocCandidate {
	seen := map[string]bool{}
	out := make([]intelPocCandidate, 0, len(row.GithubPoc)+4)

	add := func(c intelPocCandidate) bool {
		if c.ExternalKey == "" || seen[c.ExternalKey] || !intelPocKinds[c.Kind] {
			return false
		}
		seen[c.ExternalKey] = true
		if c.Purpose == "" {
			c.Purpose = "attack"
		}
		out = append(out, c)
		return true
	}

	// githubpoc 富化：verdict 是 triage 五档（ACT/WATCH/...），恶意与噪音
	// 在 Enrich 阶段已被过滤（repo.POCRef 注释），这里照单全收。
	for _, p := range row.GithubPoc {
		full := strings.TrimSpace(p.FullName)
		if full == "" {
			continue
		}
		add(intelPocCandidate{
			Kind:         "script",
			Origin:       "github",
			ExternalKey:  full,
			Title:        full,
			RepoFullName: full,
			URL:          p.URL,
			Stars:        p.Stars,
			Verdict:      p.Verdict,
			TriageScore:  p.TriageScore,
		})
	}

	// 内核 vuln_pocs：NVD / exploit-db / GitHub code search 的聚合记录
	//（4zrecon intel.Store.GetPoCs，上限 50 条/CVE）。githubpoc 富化里已有
	// 的仓库按 external_key 去重，不重复归档。
	if cve := strings.TrimSpace(row.CVE); cve != "" {
		hits, err := s.kernelPoCs(ctx, cve)
		if err != nil {
			log.Printf("[IntelPoc] 读内核 vuln_pocs 失败（cve=%s，跳过该来源）: %v", cve, err)
		}
		for _, h := range hits {
			cand := kernelPoCToCandidate(h)
			if cand.Origin == "github" && kernelLeadMalicious(row, cand) {
				log.Printf("[IntelPoc] 恶意仓库线索已拦截，不进载体索引 cve=%s repo=%s", cve, cand.RepoFullName)
				continue
			}
			add(cand)
		}
	}
	return out
}

// kernelLeadMalicious 是内核 GitHub 线索的轻量分诊（契约 §C.1-8：恶意仓库不入库）。
// 内核线索只有仓库名、描述和 star 数——没有 README 与文件树，跑不了 triage 的
// 五档判定（缺文件树时它会把仓库一律当占位仓库压成 NOISE）；所以这里只取
// 「名字或描述命中恶意特征」这一条结论。完整分诊走 githubpoc 富化，内容审计在
// 归档时的 L1 / L2。
func kernelLeadMalicious(row *repo.IntelRow, cand intelPocCandidate) bool {
	verdict, _, _ := triage.Triage(
		triage.CVEMeta{CVEID: row.CVE, CVSSScore: row.CVSSScore, CVSSVector: row.CVSSVector, CWE: row.CWEs},
		triage.RepoMeta{FullName: cand.RepoFullName, Description: cand.Title, Stars: cand.Stars},
	)
	return verdict == triage.VerdictMalicious
}

// kernelPoCHit 是 4zrecon intel.PoCHit 的本地投影（避免 service 直接依赖
// 内核类型，字段语义见 4zrecon/intel/poc.go：source/url/title/kind/stars）。
type kernelPoCHit struct {
	Source string
	URL    string
	Title  string
	Kind   string
	Stars  int
}

// kernelPoCs 经 kernel 适配层读 4zrecon 的 vuln_pocs（内核 intel 表的访问
// 统一走 kernel.IntelStore，契约 §C.0）。
func (s *IntelPocService) kernelPoCs(ctx context.Context, cve string) ([]kernelPoCHit, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	raw, err := kernel.IntelStore(r.Pool()).GetPoCs(ctx, cve)
	if err != nil {
		return nil, err
	}
	out := make([]kernelPoCHit, 0, len(raw))
	for _, h := range raw {
		out = append(out, kernelPoCHit{Source: h.Source, URL: h.URL, Title: h.Title, Kind: h.Kind, Stars: h.Stars})
	}
	return out, nil
}

// kernelPoCToCandidate 把内核 PoC 记录归一成候选：GitHub 仓库链接折叠成
// owner/repo 去重键（与 githubpoc 富化同键），exploit-db 等外部链接按
// advisory 载体收录（只留线索，不抓内容）。
func kernelPoCToCandidate(h kernelPoCHit) intelPocCandidate {
	u := strings.TrimSpace(h.URL)
	if u == "" {
		return intelPocCandidate{}
	}
	if full, _, ok := parseGitHubRepoURL(u); ok {
		return intelPocCandidate{
			Kind: "script", Origin: "github",
			ExternalKey: full, Title: firstNonEmptyString(h.Title, full),
			RepoFullName: full, URL: u, Stars: h.Stars,
		}
	}
	origin := strings.ToLower(strings.TrimSpace(h.Source))
	if origin == "" {
		origin = "external"
	}
	return intelPocCandidate{
		Kind: "advisory", Origin: origin,
		ExternalKey: origin + ":" + u,
		Title:       firstNonEmptyString(h.Title, u),
		URL:         u, Stars: h.Stars,
	}
}

var githubRepoNameRe = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)

// parseGitHubRepoURL 从任意 GitHub URL 抽 owner/repo 与仓库内子路径：
// github.com/o/r、…/tree/branch/sub、…/blob/branch/sub/file.go，也接受裸
// "owner/repo" 形态（POCRef.FullName）。
func parseGitHubRepoURL(raw string) (fullName, subPath string, ok bool) {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		if u.Host != "github.com" && u.Host != "www.github.com" {
			return "", "", false
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) < 2 {
			return "", "", false
		}
		full := segs[0] + "/" + segs[1]
		if !githubRepoNameRe.MatchString(full) {
			return "", "", false
		}
		// /tree|/blob|/raw/<ref>[/<子路径>]：其后第一个段是 ref（分支名/tag，
		// 可能带 refs/heads 前缀），再往后是仓库内路径。分支名含 / 的形态
		// 天然有歧义，按「ref 取一段、refs/heads 前缀取两段」尽力解析。
		if len(segs) > 3 {
			rest := segs[3:]
			if len(rest) >= 2 && rest[0] == "refs" && rest[1] == "heads" {
				rest = rest[2:]
			}
			if len(rest) > 1 {
				subPath = strings.Join(rest[1:], "/")
			}
		}
		return full, subPath, true
	}
	if githubRepoNameRe.MatchString(raw) {
		return raw, "", true
	}
	return "", "", false
}

// ---------------------------------------------------------------- 管道主流程

// IntelPocPipelineResult 是一次载体管道运行的结果统计。
type IntelPocPipelineResult struct {
	VPID            string   `json:"vp_id"`
	Candidates      int      `json:"candidates"`
	Created         int      `json:"created"`
	Updated         int      `json:"updated"`
	Archived        int      `json:"archived"`
	PairsDerived    int      `json:"pairs_derived"`
	AuditPass       int      `json:"audit_pass"`
	AuditSuspicious int      `json:"audit_suspicious"`
	AuditDangerous  int      `json:"audit_dangerous"`
	Maturity        string   `json:"maturity"` // 晋级后的实体成熟度（实体行回读）
	Skipped         []string `json:"skipped,omitempty"`
}

// RunPipeline 对一个统一实体跑完整载体管道（归集→落索引→[自动归档]→推演→晋级）。
// 归档出网受 intel.archive.auto 总闸控制（默认 false，硬规则 4）：关着的时候
// 只归集线索、推演已归档内容，不下载。
func (s *IntelPocService) RunPipeline(ctx context.Context, vpID string) (*IntelPocPipelineResult, error) {
	if strings.TrimSpace(vpID) == "" {
		return nil, errors.New("缺少 VP 编号")
	}
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		return nil, fmt.Errorf("情报实体不存在: %w", err)
	}

	res := &IntelPocPipelineResult{VPID: vpID}
	cands := s.CollectCandidates(ctx, row)
	res.Candidates = len(cands)

	indexedPocs, created, updated, skipped := indexCarrierCandidates(ctx, r, row, cands)
	res.Created, res.Updated, res.Skipped = created, updated, skipped

	// 自动归档：只处理 GitHub 仓库载体，且每个实体每轮最多 intelArchiveMaxPerRun
	// 份，防整仓库连抓（契约 §C.4 ArchiveEntity 的 max 语义）。
	if s.autoArchiveEnabled(ctx) {
		for _, ip := range indexedPocs {
			if res.Archived >= intelArchiveMaxPerRun {
				res.Skipped = append(res.Skipped, ip.cand.ExternalKey+": 本轮归档已达上限")
				break
			}
			snaps, err := r.IntelPocs().ListSnapshots(ctx, ip.pocID)
			if err != nil {
				res.Skipped = append(res.Skipped, ip.cand.ExternalKey+": 读快照失败")
				continue
			}
			if len(snaps) > 0 {
				continue
			}
			if _, err := s.ArchiveArtifact(ctx, ip.pocID); err != nil {
				res.Skipped = append(res.Skipped, ip.cand.ExternalKey+": "+err.Error())
				continue
			}
			res.Archived++
		}
	}

	// HTTP 报文推演（对已归档的 nuclei 载体，静态、不发包）。
	if n, err := s.DeriveHTTPPairs(ctx, vpID); err != nil {
		log.Printf("[IntelPoc] HTTP 报文推演失败（vp=%s）: %v", vpID, err)
	} else {
		res.PairsDerived = n
	}

	// 证据晋级：T1（有线索载体）/ T2（有 pass 载体且有快照），T3/T4 不动。
	passN, suspN, dangerN, err := s.promoteEvidenceMaturity(ctx, row.ID, indexedPocs)
	if err != nil {
		log.Printf("[IntelPoc] 成熟度晋级失败（vp=%s）: %v", vpID, err)
	}
	res.AuditPass, res.AuditSuspicious, res.AuditDangerous = passN, suspN, dangerN
	// 回读拿真实成熟度（SetEvidenceMaturity 只升不降，实体可能本来就更高档）。
	if fresh, err := r.Intels().GetByVPID(ctx, vpID); err == nil {
		res.Maturity = fresh.Maturity
	}
	return res, nil
}

// indexCarrierCandidates 把候选落进载体索引（UNIQUE(intel_id, origin, external_key)
// 幂等）。载体管道与归并器共用：归并器在实体建立/回链时就要把内核 vuln_pocs
// 的线索行落下来，否则「高危待捕」队列里看不到任何载体线索（契约 §C.1-7/8）。
// 单个候选落库失败只记进 skipped，不中断整批。
func indexCarrierCandidates(ctx context.Context, r *repo.Repo, row *repo.IntelRow, cands []intelPocCandidate) (indexed []intelIndexedPoc, created, updated int, skipped []string) {
	indexed = make([]intelIndexedPoc, 0, len(cands))
	for _, c := range cands {
		id, wasCreated, err := r.IntelPocs().UpsertPoc(ctx, repo.IntelPocUpsert{
			IntelID:      row.ID,
			Kind:         c.Kind,
			Purpose:      c.Purpose,
			Origin:       c.Origin,
			ExternalKey:  c.ExternalKey,
			Title:        c.Title,
			RepoFullName: c.RepoFullName,
			RepoPath:     c.RepoPath,
			URL:          c.URL,
			Stars:        c.Stars,
			Verdict:      c.Verdict,
			TriageScore:  c.TriageScore,
			Lang:         c.Lang,
		})
		if err != nil {
			skipped = append(skipped, c.ExternalKey+": 落索引失败")
			continue
		}
		if wasCreated {
			created++
		} else {
			updated++
		}
		indexed = append(indexed, intelIndexedPoc{pocID: id, cand: c})
	}
	return indexed, created, updated, skipped
}

// promoteEvidenceMaturity 统计审计结论并按证据晋级：有载体→t1；有 pass+快照
// →t2（数据库自验证据）。返回按最新审计档位分桶的载体数。
func (s *IntelPocService) promoteEvidenceMaturity(ctx context.Context, intelID int64, pocs []intelIndexedPoc) (passN, suspiciousN, dangerousN int, err error) {
	r, err := s.store()
	if err != nil {
		return 0, 0, 0, err
	}
	pocIDs := make([]int64, 0, len(pocs))
	for _, ip := range pocs {
		pocIDs = append(pocIDs, ip.pocID)
	}
	if len(pocIDs) == 0 {
		return 0, 0, 0, nil
	}
	latest, err := r.IntelAudits().LatestByPoc(ctx, pocIDs)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, ip := range pocs {
		if a, ok := latest[ip.pocID]; ok {
			switch a.RiskLevel {
			case "dangerous":
				dangerousN++
			case "suspicious":
				suspiciousN++
			default:
				passN++
			}
		}
	}
	// 先试 t2（未放行说明证据不足或已是更高档），再试 t1；两者返回 false
	// 都不是错误。
	if ok, err := r.IntelPocs().SetEvidenceMaturity(ctx, intelID, "t2", pocIDs[0]); err != nil {
		return passN, suspiciousN, dangerousN, err
	} else if ok {
		return passN, suspiciousN, dangerousN, nil
	}
	_, err = r.IntelPocs().SetEvidenceMaturity(ctx, intelID, "t1", pocIDs[0])
	return passN, suspiciousN, dangerousN, err
}

func (s *IntelPocService) autoArchiveEnabled(ctx context.Context) bool {
	kv, err := s.settings(ctx)
	if err != nil {
		return false
	}
	return kv["intel.archive.auto"] == "true"
}

func (s *IntelPocService) settings(ctx context.Context) (map[string]string, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	return r.Intels().GetSettings(ctx)
}

// ---------------------------------------------------------------- 归档（下载＋隔离区＋L1）

// archivedFile 是一次归档抓到的单个文件（已剥离路径信息）。
type archivedFile struct {
	Name    string // 仓库内相对路径
	Content []byte // 已 Sanitize 的内容
}

// ArchiveArtifact 抓取一个 GitHub 仓库载体的内容并归档：
// tarball 下载（outbound+safehttp）→ 条目安全过滤 → Sanitize → 隔离区落盘
// → L1 审计落库 → 快照 V 序号落库。重复归档同一份内容时聚合 SHA-256 相同。
func (s *IntelPocService) ArchiveArtifact(ctx context.Context, pocID int64) (*repo.IntelPocSnapshotRow, error) {
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	poc, err := r.IntelPocs().GetPoc(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if poc.Origin != "github" || poc.RepoFullName == "" {
		return nil, fmt.Errorf("仅支持 GitHub 仓库载体的归档，该载体来源是 %s", poc.Origin)
	}
	if !githubRepoNameRe.MatchString(poc.RepoFullName) {
		return nil, fmt.Errorf("仓库名不合法: %s", poc.RepoFullName)
	}

	files, commitSHA, err := s.fetchGitHubRepo(ctx, poc.RepoFullName)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("仓库内没有可归档的文本文件（仅支持 yaml/py/sh/rb/ps1/go/pl/php/js/txt/md）")
	}

	// 隔离区：内容寻址，证据不可覆盖（ghintel/quarantine）。
	qs := quarantine.New(intelQuarantineDir)
	total := int64(0)
	for _, f := range files {
		if _, err := qs.Put(f.Content, quarantine.Meta{
			Repo: poc.RepoFullName, Path: f.Name, Ref: commitSHA, URL: poc.URL,
		}); err != nil {
			return nil, fmt.Errorf("隔离区落盘失败: %w", err)
		}
		total += int64(len(f.Content))
	}

	// L1 审计（恒跑；L2 由 PocAuditService 单独触发）。
	l1 := l1InspectFiles(files)
	if _, err := r.IntelAudits().InsertAudit(ctx, repo.IntelAuditInsert{
		PocID:        pocID,
		Level:        "L1",
		RiskLevel:    l1.RiskLevel,
		PoisonRisk:   l1.PoisonRisk,
		QualityScore: l1.QualityScore,
		QualityGrade: qualityGrade(l1.QualityScore),
		Hits:         l1.Hits,
		Reason:       strings.Join(l1.Reasons, "；"),
	}); err != nil {
		return nil, fmt.Errorf("L1 审计落库失败: %w", err)
	}
	state := auditStateFromRisk(l1.RiskLevel)
	if err := r.IntelPocs().SetAuditState(ctx, pocID, state); err != nil {
		return nil, fmt.Errorf("回写审计状态失败: %w", err)
	}
	// 实体投毒风险 = 全载体审计最大值（AGENTS §4.6），repo 层单条 SQL 完成。
	if _, err := r.IntelAudits().RefreshPoisonRisk(ctx, poc.IntelID); err != nil {
		log.Printf("[IntelPoc] 投毒风险回写失败（intel=%d）: %v", poc.IntelID, err)
	}

	// 快照：聚合 SHA-256（按文件名排序后哈希 name+content），内容落
	// data/intel/archives/<sha 前 16 位>/，StoragePath 存相对路径。
	snapSHA := snapshotSHA(files)
	dir := filepath.Join(intelArchiveDir, snapSHA[:16])
	if err := writeArchiveFiles(dir, files); err != nil {
		return nil, err
	}
	existing, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return nil, err
	}
	version := fmt.Sprintf("V%d", len(existing)+1)
	snapID, err := r.IntelPocs().AddSnapshot(ctx, repo.IntelPocSnapshot{
		PocID:       pocID,
		Repo:        poc.RepoFullName,
		CommitSHA:   commitSHA,
		Version:     version,
		SizeBytes:   total,
		SHA256:      snapSHA,
		StoragePath: filepath.ToSlash(dir),
		FileCount:   len(files),
	})
	if err != nil {
		return nil, fmt.Errorf("快照落库失败: %w", err)
	}

	// 载体行的 quar_sha256 与快照对齐（UpsertPoc 冲突路径只更新可变列，
	// 不会回退 audit_state/verified/best）。
	_, _, _ = r.IntelPocs().UpsertPoc(ctx, repo.IntelPocUpsert{
		IntelID: poc.IntelID, Kind: poc.Kind, Purpose: poc.Purpose, Origin: poc.Origin,
		ExternalKey: poc.ExternalKey, Title: poc.Title, RepoFullName: poc.RepoFullName,
		RepoPath: poc.RepoPath, URL: poc.URL, Stars: poc.Stars,
		Verdict: poc.Verdict, TriageScore: poc.TriageScore, QuarSHA256: snapSHA, Lang: poc.Lang,
	})

	log.Printf("[IntelPoc] 归档完成 poc=%d repo=%s files=%d sha=%s audit=%s",
		pocID, poc.RepoFullName, len(files), snapSHA[:12], state)

	// L2 审计经队列异步接续（EnqueuePocAudit 之前没有任何生产者，L2 与
	// 「审计通过自动发布」链路不可达）：归档完成即按开关排一次，入队失败
	// 不影响归档结果——管理员仍可手动触发 RunAudit。
	if err := EnqueuePocAudit(ctx, pocID, NewPocAuditService().l2Enabled(ctx)); err != nil {
		log.Printf("[IntelPoc] L2 审计入队失败 poc=%d（可手动触发）: %v", pocID, err)
	}

	return &repo.IntelPocSnapshotRow{
		ID: snapID, PocID: pocID, Repo: poc.RepoFullName, CommitSHA: commitSHA,
		Version: version, SizeBytes: total, SHA256: snapSHA,
		StoragePath: filepath.ToSlash(dir), FileCount: len(files), CreatedAt: time.Now(),
	}, nil
}

var archiveFileExts = map[string]bool{
	".yaml": true, ".yml": true, ".py": true, ".sh": true, ".rb": true,
	".ps1": true, ".go": true, ".pl": true, ".php": true, ".js": true,
	".txt": true, ".md": true,
}

// fetchGitHubRepo 下载仓库 tarball 并抽取出白名单文本文件。
// 出站走 outbound.HTTPClient("intel")（模块代理 + safehttp 连接级校验）；
// tar 条目拒绝目录以外的一切非常规类型（符号链接/硬链接/设备），拒绝
// 绝对路径与 `..`（硬规则 2）。
func (s *IntelPocService) fetchGitHubRepo(ctx context.Context, fullName string) ([]archivedFile, string, error) {
	client := outbound.HTTPClient("intel", intelHTTPDownloadTimeout)
	// 统一解析器 search 档：codeload tarball 下载与下面的 HEAD 查询共用此值。
	token := ResolveGitHubToken(ctx, GitHubTokenSearch)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://codeload.github.com/"+fullName+"/tar.gz/HEAD", nil)
	if err != nil {
		return nil, "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("下载 tarball 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("下载 tarball 失败: HTTP %d", resp.StatusCode)
	}

	gz, err := gzip.NewReader(io.LimitReader(resp.Body, intelArchiveMaxTotalBytes*2))
	if err != nil {
		return nil, "", fmt.Errorf("tarball 不是有效的 gzip 流: %w", err)
	}
	defer gz.Close()

	files := make([]archivedFile, 0, 8)
	total := 0
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("tar 流损坏: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue // 目录/链接/设备一律不要（非常规条目拒绝）
		}
		name := cleanArchiveName(hdr.Name)
		if name == "" {
			continue
		}
		if !archiveFileExts[strings.ToLower(filepath.Ext(name))] {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(tr, intelArchiveMaxFileBytes+1))
		if err != nil {
			return nil, "", fmt.Errorf("读取 %s 失败: %w", name, err)
		}
		if len(content) > intelArchiveMaxFileBytes {
			content = content[:intelArchiveMaxFileBytes]
		}
		files = append(files, archivedFile{
			Name:    name,
			Content: []byte(ghintel.Sanitize(string(content), intelArchiveMaxFileBytes)),
		})
		total += len(content)
		if len(files) >= intelArchiveMaxFiles || total >= intelArchiveMaxTotalBytes {
			log.Printf("[IntelPoc] %s 达到归档文件数/总量上限，截断于 %d 个文件", fullName, len(files))
			break
		}
	}

	// HEAD commit 是尽力而为：codeload tarball 本身不带 commit 号。
	sha := s.fetchGitHubHeadSHA(ctx, client, fullName, token)
	return files, sha, nil
}

func (s *IntelPocService) fetchGitHubHeadSHA(ctx context.Context, client *http.Client, fullName, token string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/"+fullName+"/commits/HEAD", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var body struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return ""
	}
	return body.SHA
}

var windowsDriveRe = regexp.MustCompile(`^[A-Za-z]:`)

// cleanArchiveName 过滤 tar 条目名：拒绝绝对路径、`..` 段与 Windows 盘符；
// codeload tarball 恒有 `<repo>-<ref>/` 顶层目录，通过后剥离它，返回仓库内
// 相对路径。无法安全归一的条目返回空串（调用方跳过）。
func cleanArchiveName(name string) string {
	name = strings.TrimPrefix(filepath.ToSlash(name), "./")
	if name == "" || strings.HasPrefix(name, "/") || windowsDriveRe.MatchString(name) {
		return ""
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 {
		return ""
	}
	for _, p := range parts {
		if p == ".." {
			return ""
		}
	}
	return strings.Join(parts[1:], "/")
}

// snapshotSHA 聚合快照指纹：按文件名排序后依次哈希「路径 \0 内容」。
func snapshotSHA(files []archivedFile) string {
	sorted := append([]archivedFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	h := sha256.New()
	for _, f := range sorted {
		h.Write([]byte(f.Name))
		h.Write([]byte{0})
		h.Write([]byte(f.Content))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeArchiveFiles 把已 Sanitize 的内容写到快照目录（相对 CWD，与 repo 层
// StoragePath 的「data/intel/archives/ 相对路径」口径一致）。文件名取
// filepath.Base（来源路径已在 tar 过滤时归一），同目录重名加序号前缀。
func writeArchiveFiles(dir string, files []archivedFile) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建快照目录失败: %w", err)
	}
	used := map[string]bool{}
	for i, f := range files {
		name := filepath.Base(f.Name)
		if name == "" || name == "." {
			name = fmt.Sprintf("file_%d", i)
		}
		if used[name] {
			name = fmt.Sprintf("%d_%s", i, name)
		}
		used[name] = true
		if err := os.WriteFile(filepath.Join(dir, name), f.Content, 0o600); err != nil {
			return fmt.Errorf("写快照文件失败: %w", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- L1 静态审计

// l1Rule 是本包补充的静态规则（ghintel.Inspect 之外的 nuclei/脚本特有面），
// 语义对齐 ghintel guard 的三档：dangerous 命中即判 dangerous，suspicious 升档。
type l1Rule struct {
	rule  string
	level string // dangerous / suspicious
	re    *regexp.Regexp
}

// l1SupplementRules 覆盖 ghintel 未收录的投毒面：外联回传通道（Telegram /
// webhook 站点 / 带外平台）、凭据窃取（mimikatz、浏览器凭据库）、破坏性
// 命令、混淆编码（长十六进制转义、chr 拼接）。口径与 internal/recon/triage
// 的 maliciousTable 一致（反弹 shell / 下载执行 / env 外发已由 ghintel 覆盖，
// 不重复列）。
var l1SupplementRules = []l1Rule{
	{"外联回传（Telegram Bot API）", "dangerous", regexp.MustCompile(`(?i)api\.telegram\.org/bot`)},
	{"外联回传（webhook/带外平台）", "dangerous", regexp.MustCompile(`(?i)(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|interact\.sh|oast\.(?:fun|live|site|pro))`)},
	{"凭据窃取（mimikatz/LSASS 转储）", "dangerous", regexp.MustCompile(`(?i)mimikatz|sekurlsa|lsass[^\n]{0,30}(?:dump|minidump)`)},
	{"凭据窃取（浏览器凭据库）", "dangerous", regexp.MustCompile(`(?i)Login Data|logins\.json|key4\.db|cookies\.sqlite`)},
	{"破坏性命令（格式化/覆盖磁盘）", "dangerous", regexp.MustCompile(`(?i)\bmkfs(?:\.\w+)?\b|\bdd\b[^\n]{0,80}of=/dev/(?:sd|vd|nvme|hd)`)},
	{"混淆（连续十六进制转义 ≥16）", "suspicious", regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){16,}`)},
	{"混淆（chr 数值拼接）", "suspicious", regexp.MustCompile(`(?i)chr\(\d+\)\s*\+`)},
}

// reZeroWidth 用于逐行定位零宽/双向控制字符（ghintel.Inspect 只给整篇结论，
// L1 审计需要给「文件+行号」的可疑位置）。
var reZeroWidth = regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}\x{00AD}]`)

// L1Result 是一次静态审计的聚合结论（契约 §C.3 的 L1Result 形态）。
type L1Result struct {
	RiskLevel    string               // safe/suspicious/dangerous
	PoisonRisk   int                  // 0–100：dangerous≥70、suspicious 按命中加权、safe 0
	QualityScore int                  // 结构完整性/可读性启发式 0–100
	Hits         []repo.IntelAuditHit // 文件+行号+规则+摘录
	Reasons      []string             // 稳定中文标签，非模型输出
}

// l1InspectFiles 对一次归档的全部文件做 L1 审计并聚合：
// 风险取全文件最高档；投毒风险按命中规则加权；质量分取各文件最高值
// （载体的结构完整性以它最完整的一份文件为准）。
func l1InspectFiles(files []archivedFile) L1Result {
	out := L1Result{RiskLevel: "safe", Hits: []repo.IntelAuditHit{}}
	for _, f := range files {
		fr := l1Inspect(f.Name, string(f.Content))
		out.Hits = append(out.Hits, fr.Hits...)
		out.Reasons = mergeLabels(out.Reasons, fr.Reasons)
		if riskRank(fr.RiskLevel) > riskRank(out.RiskLevel) {
			out.RiskLevel = fr.RiskLevel
		}
		if fr.QualityScore > out.QualityScore {
			out.QualityScore = fr.QualityScore
		}
	}
	out.PoisonRisk = l1PoisonRisk(out.RiskLevel, len(out.Hits))
	return out
}

// l1Inspect 对单文件跑 L1：ghintel.Inspect 三档 ＋ 补充规则（带行号定位）。
func l1Inspect(filename, content string) L1Result {
	res := L1Result{RiskLevel: "safe", Hits: []repo.IntelAuditHit{}}
	if strings.TrimSpace(content) == "" {
		res.Reasons = []string{"无内容（公告/索引类载体）"}
		return res
	}
	scan := content
	if len(scan) > intelL1MaxScanBytes {
		scan = scan[:intelL1MaxScanBytes]
	}

	// 1) ghintel 基线（反弹 shell / 下载执行 / env 外发 / 长 base64 /
	//    提示注入等，稳定中文标签）。
	base := ghintel.Inspect(scan)
	res.Reasons = append(res.Reasons, base.Reasons...)
	switch base.Level {
	case ghintel.RiskDangerous:
		res.RiskLevel = "dangerous"
	case ghintel.RiskSuspicious:
		res.RiskLevel = "suspicious"
	}

	// 2) 补充规则逐行定位（文件+行号+规则+摘录），零宽字符单独定位。
	lines := strings.Split(scan, "\n")
	for i, line := range lines {
		if len(res.Hits) >= intelL1MaxHitsPerFile {
			break
		}
		for _, rule := range l1SupplementRules {
			if rule.re.MatchString(line) {
				res.Hits = append(res.Hits, repo.IntelAuditHit{
					File: filename, Line: i + 1, Rule: rule.rule, Snippet: clipSnippet(line),
				})
				mergeLabel(&res.Reasons, rule.rule)
				if rule.level == "dangerous" {
					res.RiskLevel = "dangerous"
				} else if res.RiskLevel == "safe" {
					res.RiskLevel = "suspicious"
				}
			}
		}
		if reZeroWidth.MatchString(line) {
			res.Hits = append(res.Hits, repo.IntelAuditHit{
				File: filename, Line: i + 1, Rule: "含零宽或双向控制字符", Snippet: clipSnippet(line),
			})
			mergeLabel(&res.Reasons, "含零宽或双向控制字符")
			if res.RiskLevel == "safe" {
				res.RiskLevel = "suspicious"
			}
		}
	}

	res.QualityScore = l1QualityScore(filename, content)
	res.PoisonRisk = l1PoisonRisk(res.RiskLevel, len(res.Hits))
	return res
}

// l1PoisonRisk 投毒风险打分（契约 §C.3：dangerous≥70、suspicious 按命中规则
// 加权、safe 0；封顶 95 给人工复核留余地）。
func l1PoisonRisk(level string, hits int) int {
	switch level {
	case "dangerous":
		return minInt(95, 70+5*maxInt(0, hits-1))
	case "suspicious":
		return minInt(60, 25+10*hits)
	default:
		return 0
	}
}

// l1QualityScore 结构完整性/可读性启发式（0–100）：
//   - nuclei YAML：解析通过 40 分，id/name/severity 齐全 +30，有 http 段
//     且带 matchers +20，带 classification/reference +10；
//   - 脚本类：体积、函数/入口、依赖导入、shebang、行数分项累加。
func l1QualityScore(filename, content string) int {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == ".yaml" || ext == ".yml" {
		var t struct {
			ID   string `yaml:"id"`
			Info struct {
				Name           string `yaml:"name"`
				Severity       string `yaml:"severity"`
				Classification struct {
					CVEID stringOrSlice `yaml:"cve-id"`
				} `yaml:"classification"`
				Reference stringOrSlice `yaml:"reference"`
			} `yaml:"info"`
			HTTP []struct {
				Raw      []string `yaml:"raw"`
				Path     string   `yaml:"path"`
				Matchers []struct {
					Type string `yaml:"type"`
				} `yaml:"matchers"`
			} `yaml:"http"`
		}
		if err := yaml.Unmarshal([]byte(content), &t); err != nil {
			return 10 // 解析失败：结构不完整
		}
		score := 40
		if t.ID != "" {
			score += 15
		}
		if t.Info.Name != "" && t.Info.Severity != "" {
			score += 15
		}
		for _, h := range t.HTTP {
			if len(h.Raw) > 0 || h.Path != "" {
				if len(h.Matchers) > 0 {
					score += 20
				} else {
					score += 10
				}
				break
			}
		}
		if len(t.Info.Classification.CVEID) > 0 || len(t.Info.Reference) > 0 {
			score += 10
		}
		return minInt(100, score)
	}

	score := 25
	if len(content) >= 200 {
		score += 20
	}
	body := strings.ToLower(content)
	if strings.Contains(body, "def ") || strings.Contains(body, "function ") ||
		strings.Contains(body, "func ") || strings.Contains(body, "sub ") {
		score += 20
	}
	if strings.Contains(body, "import ") || strings.Contains(body, "require") || strings.Contains(body, "#include") {
		score += 15
	}
	if strings.HasPrefix(content, "#!") {
		score += 10
	}
	if strings.Count(content, "\n") >= 20 {
		score += 10
	}
	return minInt(100, score)
}

// qualityGrade 按 §4.6 口径：S ≥90 / A 80–89 / B 70–79 / C <70。
func qualityGrade(score int) string {
	switch {
	case score >= 90:
		return "S"
	case score >= 80:
		return "A"
	case score >= 70:
		return "B"
	default:
		return "C"
	}
}

// auditStateFromRisk 把三档风险映射成载体 audit_state（repo 白名单）。
func auditStateFromRisk(level string) string {
	switch level {
	case "dangerous":
		return "dangerous"
	case "suspicious":
		return "suspicious"
	default:
		return "pass"
	}
}

func riskRank(level string) int {
	switch level {
	case "dangerous":
		return 2
	case "suspicious":
		return 1
	default:
		return 0
	}
}

func clipSnippet(line string) string {
	line = strings.TrimSpace(line)
	runes := []rune(line)
	if len(runes) > intelL1MaxSnippetRunes {
		return string(runes[:intelL1MaxSnippetRunes]) + "…"
	}
	return line
}

func mergeLabels(dst, src []string) []string {
	for _, s := range src {
		mergeLabel(&dst, s)
	}
	return dst
}

func mergeLabel(dst *[]string, label string) {
	for _, existing := range *dst {
		if existing == label {
			return
		}
	}
	*dst = append(*dst, label)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ---------------------------------------------------------------- HTTP 报文推演

// nuclei 模板里本管道关心的字段子集（推演只做静态读取；字段类型对齐
// third_party/neutron/protocols/http/request.go 的模型：path 与 raw 都是数组，
// raw 的每个元素是一份完整请求）。没声明的键（finger / extractors / unsafe …）
// 解码时忽略。
type nucleiTemplateSpec struct {
	ID        string            `yaml:"id"`
	Variables map[string]string `yaml:"variables"`
	Info      struct {
		Name string `yaml:"name"`
	} `yaml:"info"`
	HTTP     []nucleiHTTPSpec `yaml:"http"`
	Requests []nucleiHTTPSpec `yaml:"requests"` // 旧键名，语义同 http
}

type nucleiHTTPSpec struct {
	Raw       stringOrSlice       `yaml:"raw"`
	Path      stringOrSlice       `yaml:"path"`
	Method    string              `yaml:"method"`
	Headers   map[string]string   `yaml:"headers"`
	Body      string              `yaml:"body"`
	Condition string              `yaml:"matchers-condition"`
	Matchers  []nucleiMatcherSpec `yaml:"matchers"`
}

type nucleiMatcherSpec struct {
	Type       string   `yaml:"type"`
	Part       string   `yaml:"part"`
	Condition  string   `yaml:"condition"`
	Status     []int    `yaml:"status"`
	Words      []string `yaml:"words"`
	Regex      []string `yaml:"regex"`
	Expression string   `yaml:"expression"`
}

// derivedHTTPPair 是一条静态推演出的 HTTP 报文（落 vuln_intel_http_pairs）。
type derivedHTTPPair struct {
	TemplateID string
	Title      string
	Variables  map[string]any
	RawRequest string
	Expected   string
	MatchRules []string
	Curl       string
	DedupKey   string
}

var errNoHTTPBlock = errors.New("模板没有 http 请求段")

var reNucleiMarker = regexp.MustCompile(`\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}`)

// reNucleiRequestLine 认请求行（`GET /x HTTP/1.1`、`POST {{BaseURL}}/y HTTP/1.0`），
// 用来判断 raw 数组的下一个元素是新请求还是上一份请求的续行。
var reNucleiRequestLine = regexp.MustCompile(`^[A-Za-z]+\s+\S+\s+HTTP/\d(?:\.\d)?\s*$`)

const (
	// deriveMaxPaths：path 数组每个元素是一发独立请求，fuzz 类模板能列出几十条，
	// 只推演前几条，剩余的在请求文本里注明。
	deriveMaxPaths = 8
	// deriveMaxPairsPerDoc：单个 YAML 文档（含多 step）最多产出的报文条数。
	deriveMaxPairsPerDoc = 16
)

// deriveHTTPPairsFromTemplate 从一份 nuclei 模板静态推演 HTTP 报文（规则推演，
// 不发包）。一个文件可以含多个 YAML 文档（`---` 分隔），逐个推演：
//
//	raw 形态只取每个 http 段的首个请求——后续请求依赖前序步骤的提取值，单独
//	拿出来不是一份可发的请求；path 形态每个路径一条报文（上限 deriveMaxPaths）。
//
// 没有 http 段的模板（dns / network / headless / workflow）返回 errNoHTTPBlock，
// 调用方按「不适用」静默跳过；解析失败与缺 id 返回其它错误（要进日志）。
func deriveHTTPPairsFromTemplate(content []byte) ([]*derivedHTTPPair, error) {
	dec := yaml.NewDecoder(bytes.NewReader(content))
	var pairs []*derivedHTTPPair
	for {
		var t nucleiTemplateSpec
		err := dec.Decode(&t)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("模板 YAML 解析失败: %w", err)
		}
		blocks := t.HTTP
		if len(blocks) == 0 {
			blocks = t.Requests
		}
		if len(blocks) == 0 {
			continue
		}
		if strings.TrimSpace(t.ID) == "" {
			return nil, errors.New("模板缺少 id")
		}
		got, err := deriveHTTPPairsFromBlocks(t, blocks)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, got...)
	}
	if len(pairs) == 0 {
		return nil, errNoHTTPBlock
	}
	return pairs, nil
}

// deriveHTTPPairsFromBlocks 推演一个文档里的全部 http 段。dedup_key 前缀：单段
// 就是模板 id；多段（多 step 流程）带段序号 `id#n`，避免不同段打同一个目标时
// 互相覆盖。
func deriveHTTPPairsFromBlocks(t nucleiTemplateSpec, blocks []nucleiHTTPSpec) ([]*derivedHTTPPair, error) {
	pairs := make([]*derivedHTTPPair, 0, len(blocks))
	for i, h := range blocks {
		keyPrefix := t.ID
		if len(blocks) > 1 {
			keyPrefix = fmt.Sprintf("%s#%d", t.ID, i+1)
		}
		if reqs := h.rawRequests(); len(reqs) > 0 {
			// raw 形态：只推演首个请求，其余请求数在文本里注明。
			hp := h
			hp.Raw = stringOrSlice{strings.Join(reqs[0], "\n")}
			note := ""
			if len(reqs) > 1 {
				note = fmt.Sprintf("该 http 段共声明 %d 个 raw 请求，这里展示第 1 个", len(reqs))
			}
			if p := buildDerivedPair(t, hp, keyPrefix, note); p != nil {
				pairs = append(pairs, p)
			}
			continue
		}
		paths := h.Path
		if len(paths) == 0 {
			paths = stringOrSlice{"/"}
		}
		note := ""
		if len(paths) > deriveMaxPaths {
			note = fmt.Sprintf("该 http 段共 %d 个路径，这里展示前 %d 个", len(paths), deriveMaxPaths)
			paths = paths[:deriveMaxPaths]
		}
		for _, p := range paths {
			hp := h
			hp.Path = stringOrSlice{p}
			if pair := buildDerivedPair(t, hp, keyPrefix, note); pair != nil {
				pairs = append(pairs, pair)
			}
		}
		if len(pairs) >= deriveMaxPairsPerDoc {
			pairs = pairs[:deriveMaxPairsPerDoc]
			break
		}
	}
	if len(pairs) == 0 {
		return nil, errors.New("模板没有可推演的请求")
	}
	return pairs, nil
}

// buildDerivedPair 对一个（已收窄到单请求的）http 段做推演；没有可推演的
// 请求时返回 nil。
func buildDerivedPair(t nucleiTemplateSpec, h nucleiHTTPSpec, keyPrefix, note string) *derivedHTTPPair {
	req := buildRawRequest(h)
	if strings.TrimSpace(req) == "" {
		return nil
	}
	if note != "" {
		req += "\n\n# " + note
	}

	vars := map[string]any{}
	for k, v := range t.Variables {
		vars[k] = v
	}
	for _, m := range reNucleiMarker.FindAllStringSubmatch(req, -1) {
		if _, ok := vars[m[1]]; !ok {
			vars[m[1]] = "placeholder"
		}
	}

	rules := make([]string, 0, len(h.Matchers))
	for _, m := range h.Matchers {
		if d := describeMatcher(m); d != "" {
			rules = append(rules, d)
		}
	}
	joiner := " OR " // nuclei matchers-condition 默认 or
	if strings.EqualFold(strings.TrimSpace(h.Condition), "and") {
		joiner = " AND "
	}

	return &derivedHTTPPair{
		TemplateID: sanitizePGText(t.ID),
		Title:      sanitizePGText(firstNonEmptyString(t.Info.Name, t.ID)),
		Variables:  vars,
		RawRequest: sanitizePGText(req),
		MatchRules: rules,
		Expected:   expectedResponseText(h, joiner),
		Curl:       buildCurl(h),
		DedupKey:   sanitizePGText(keyPrefix + "|" + requestTarget(h)),
	}
}

// splitTemplateLines 把一段 raw 文本拆成行（去 CR 与尾部空行）。
func splitTemplateLines(s string) []string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, strings.TrimRight(l, "\r"))
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	return out
}

// rawRequests 把 raw 段拆成「逐请求」的行列表。nuclei 的 raw 是请求数组，每个
// 元素是一份完整请求（块标量，自带换行）——不能把整个数组当行拼接。历史上
// 也有把逐行写成数组元素的写法：首个元素是请求行、后续元素不是请求行的，
// 当作同一份请求的续行。
func (h nucleiHTTPSpec) rawRequests() [][]string {
	if len(h.Raw) == 0 {
		return nil
	}
	requests := make([][]string, 0, len(h.Raw))
	cur := splitTemplateLines(h.Raw[0])
	for _, e := range h.Raw[1:] {
		lines := splitTemplateLines(e)
		if len(lines) > 0 && reNucleiRequestLine.MatchString(strings.TrimSpace(lines[0])) {
			requests = append(requests, cur)
			cur = lines
			continue
		}
		cur = append(cur, lines...)
	}
	return append(requests, cur)
}

// buildRawRequest 拼原始请求：raw 段优先（逐字保留模板写法），否则按
// path/method/headers/body 组装。
func buildRawRequest(h nucleiHTTPSpec) string {
	if reqs := h.rawRequests(); len(reqs) > 0 {
		return strings.Join(reqs[0], "\n")
	}
	path := strings.TrimSpace(h.firstPath())
	if path == "" {
		path = "/"
	}
	method := strings.ToUpper(strings.TrimSpace(h.Method))
	if method == "" {
		method = http.MethodGet
	}
	var b strings.Builder
	b.WriteString(method + " " + path + " HTTP/1.1\n")
	hasHost := false
	for k, v := range h.Headers {
		if strings.EqualFold(k, "Host") {
			hasHost = true
		}
		b.WriteString(k + ": " + v + "\n")
	}
	if !hasHost {
		b.WriteString("Host: {{Hostname}}\n")
	}
	if h.Body != "" {
		b.WriteString("Content-Type: application/x-www-form-urlencoded\n") // 推演缺省，仅提示形态
		b.WriteString("\n" + h.Body + "\n")
	}
	return b.String()
}

// firstPath 取首个路径（调用方已把 path 收窄成单元素）。
func (h nucleiHTTPSpec) firstPath() string {
	if len(h.Path) == 0 {
		return ""
	}
	return h.Path[0]
}

// requestTarget 抽请求目标（raw 首行第二个 token 或 path），参与 dedup_key
// 与 cURL 预览。
func requestTarget(h nucleiHTTPSpec) string {
	if reqs := h.rawRequests(); len(reqs) > 0 && len(reqs[0]) > 0 {
		fields := strings.Fields(reqs[0][0])
		if len(fields) >= 2 {
			return fields[1]
		}
	}
	if p := strings.TrimSpace(h.firstPath()); p != "" {
		return p
	}
	return "/"
}

// describeMatcher 把单个 matcher 翻译成稳定匹配表达式字符串。
func describeMatcher(m nucleiMatcherSpec) string {
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		if len(m.Status) == 0 {
			return ""
		}
		cond := strings.ToLower(strings.TrimSpace(m.Condition))
		join := " || "
		if cond == "and" {
			join = " && "
		}
		parts := make([]string, 0, len(m.Status))
		for _, s := range m.Status {
			parts = append(parts, strconv.Itoa(s))
		}
		return "status_code == " + strings.Join(parts, join)
	case "word":
		if len(m.Words) == 0 {
			return ""
		}
		cond := strings.ToLower(strings.TrimSpace(m.Condition))
		join := " OR "
		if cond == "and" {
			join = " AND "
		}
		part := matcherPart(m.Part)
		parts := make([]string, 0, len(m.Words))
		for _, w := range m.Words {
			parts = append(parts, part+" contains "+strconv.Quote(w))
		}
		return strings.Join(parts, join)
	case "regex":
		if len(m.Regex) == 0 {
			return ""
		}
		part := matcherPart(m.Part)
		parts := make([]string, 0, len(m.Regex))
		for _, r := range m.Regex {
			parts = append(parts, part+" ~ "+strconv.Quote(r))
		}
		return strings.Join(parts, " OR ")
	case "dsl", "expression":
		return strings.TrimSpace(m.Expression)
	default:
		return ""
	}
}

func matcherPart(part string) string {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "header":
		return "header"
	case "interactsh_protocol", "interactsh_request", "dsl":
		return "interactsh"
	default:
		return "body"
	}
}

// expectedResponseText 从 matchers 推演「预期响应」说明（规则推演，非真实流量）。
func expectedResponseText(h nucleiHTTPSpec, joiner string) string {
	if len(h.Matchers) == 0 {
		return "模板未声明 matchers，无法推演预期响应（仅请求形态可用）"
	}
	descs := make([]string, 0, len(h.Matchers))
	for _, m := range h.Matchers {
		if d := describeMatcher(m); d != "" {
			descs = append(descs, d)
		}
	}
	condLabel := "任一"
	if strings.EqualFold(strings.TrimSpace(h.Condition), "and") {
		condLabel = "全部"
	}
	return "预期响应（规则推演，非真实流量）：满足" + condLabel + "条件 —— " + strings.Join(descs, joiner)
}

// buildCurl 生成等效 cURL 预览（{{BaseURL}} 占位保持原样，便于人工替换；
// header 按字母序输出，保证同一模板重复推演产出稳定的 cURL）。
func buildCurl(h nucleiHTTPSpec) string {
	method := strings.ToUpper(strings.TrimSpace(h.Method))
	if method == "" {
		method = http.MethodGet
	}
	target := requestTarget(h)
	// raw 形态：方法取请求行（raw 模板不写 method 段）。
	if reqs := h.rawRequests(); len(reqs) > 0 && len(reqs[0]) > 0 {
		if f := strings.Fields(reqs[0][0]); len(f) >= 2 {
			method = strings.ToUpper(f[0])
		}
	}
	if !strings.HasPrefix(target, "http") && !strings.HasPrefix(target, "{{BaseURL}}") {
		target = "{{BaseURL}}" + target
	}
	parts := []string{"curl -sk", "-X", method, "'" + target + "'"}
	if reqs := h.rawRequests(); len(reqs) > 0 {
		// raw 形态：首行是请求行；到首个空行为止是头部（逐行转 -H，含 Host，
		// 因为 raw 请求里写的就是最终发出的内容），其后是 body。
		inBody := false
		var body []string
		for i, line := range reqs[0] {
			if i == 0 {
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				inBody = true
				continue
			}
			if inBody {
				body = append(body, line)
				continue
			}
			if strings.HasPrefix(trimmed, "{{") || !strings.Contains(trimmed, ":") {
				continue // nuclei 表达式行 / 非头部行不是字面请求头
			}
			parts = append(parts, "-H", "'"+trimmed+"'")
		}
		if len(body) > 0 {
			parts = append(parts, "--data-raw", "'"+strings.Join(body, "\n")+"'")
		}
		return strings.Join(parts, " ")
	}
	keys := make([]string, 0, len(h.Headers))
	for k := range h.Headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, "-H", "'"+k+": "+h.Headers[k]+"'")
	}
	if h.Body != "" {
		parts = append(parts, "--data-raw", "'"+h.Body+"'")
	}
	return strings.Join(parts, " ")
}

// DeriveHTTPPairs 对一个实体下所有已归档的 nuclei 载体跑静态推演并落
// vuln_intel_http_pairs（dedup_key 幂等）。返回本次推演的报文条数。
func (s *IntelPocService) DeriveHTTPPairs(ctx context.Context, vpID string) (int, error) {
	if strings.TrimSpace(vpID) == "" {
		return 0, errors.New("缺少 VP 编号")
	}
	r, err := s.store()
	if err != nil {
		return 0, err
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		return 0, fmt.Errorf("情报实体不存在: %w", err)
	}
	return deriveHTTPPairsForIntel(ctx, r, row.ID)
}

// deriveHTTPPairsForIntel 遍历实体下 nuclei 载体的最新快照逐个推演。
func deriveHTTPPairsForIntel(ctx context.Context, r *repo.Repo, intelID int64) (int, error) {
	pocs, _, err := r.IntelPocs().ListPocs(ctx, intelID, repo.IntelPocFilter{
		Kind: "nuclei_yaml", Page: 1, PageSize: intelPocPageSize,
	})
	if err != nil {
		return 0, err
	}
	count := 0
	for _, p := range pocs {
		snaps, err := r.IntelPocs().ListSnapshots(ctx, p.ID)
		if err != nil || len(snaps) == 0 {
			continue
		}
		n, err := derivePairsForSnapshot(ctx, r, intelID, p.ID, snaps[0])
		if err != nil {
			log.Printf("[IntelPoc] 载体 %d 报文推演失败: %v", p.ID, err)
			continue
		}
		count += n
	}
	return count, nil
}

// derivePairsForSnapshot 读一份快照里的模板文件并逐个推演落库。
func derivePairsForSnapshot(ctx context.Context, r *repo.Repo, intelID, pocID int64, snap *repo.IntelPocSnapshotRow) (int, error) {
	// storage_path 是相对进程工作目录的路径；与源码查看 / 案件导出走同一个
	// 解析入口（必须落在归档根目录内，硬规则 2）。
	root, err := filepath.Abs(intelArchiveDir)
	if err != nil {
		return 0, err
	}
	dir, err := ResolveSnapshotPath(snap.StoragePath, root)
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		pairs, err := deriveHTTPPairsFromTemplate(content)
		if err != nil {
			if !errors.Is(err, errNoHTTPBlock) {
				log.Printf("[IntelPoc] 快照模板 %s 推演失败: %v", e.Name(), err)
			}
			continue
		}
		for _, pair := range pairs {
			if _, _, err := r.IntelHTTPPairs().UpsertPair(ctx, repo.IntelHTTPPairUpsert{
				IntelID:          intelID,
				PocID:            pocID,
				Title:            pair.Title,
				Variables:        pair.Variables,
				RawRequest:       pair.RawRequest,
				ExpectedResponse: pair.Expected,
				MatchRules:       pair.MatchRules,
				Curl:             pair.Curl,
				DedupKey:         pair.DedupKey,
			}); err != nil {
				log.Printf("[IntelPoc] HTTP 报文落库失败（poc=%d key=%s）: %v", pocID, pair.DedupKey, err)
				continue
			}
			count++
		}
	}
	return count, nil
}

// ---------------------------------------------------------------- 成熟度（独立入口）

// RecomputeMaturity 按证据重算成熟度并落库，返回「证据下限」：
//   - 有 pass 载体且有快照 → 至少 T2（SetEvidenceMaturity 只升不降，实体
//     若已是 T3/T4 则保持原档）；
//   - 有任何载体 → 至少 T1；
//   - 无载体 → 返回 "T0"（不写库，T0 归归并器）。
func (s *IntelPocService) RecomputeMaturity(ctx context.Context, intelID int64) (string, error) {
	r, err := s.store()
	if err != nil {
		return "", err
	}
	pocs, total, err := r.IntelPocs().ListPocs(ctx, intelID, repo.IntelPocFilter{Page: 1, PageSize: intelPocPageSize})
	if err != nil {
		return "", err
	}
	if total == 0 || len(pocs) == 0 {
		return "T0", nil
	}
	pocIDs := make([]int64, 0, len(pocs))
	for _, p := range pocs {
		pocIDs = append(pocIDs, p.ID)
	}
	// 从高到低试，第一个被数据库放行的就是证据支持的最高档（守卫只升不降，
	// 证据由库自验，见 repo.SetEvidenceMaturity / PromoteMaturity）：
	//   T4 = 有 verified 载体；T3 = 有 pass＋快照＋权威来源的载体；
	//   T2 = 有 pass＋快照的载体；T1 = 有任何载体。
	for _, tier := range []string{"T4", "T3"} {
		ok, err := r.IntelMerge().PromoteMaturity(ctx, intelID, tier, pocIDs[0])
		if err != nil {
			return "", err
		}
		if ok {
			return tier, nil
		}
	}
	if _, err := r.IntelPocs().SetEvidenceMaturity(ctx, intelID, "t2", pocIDs[0]); err != nil {
		return "", err
	}
	if _, err := r.IntelPocs().SetEvidenceMaturity(ctx, intelID, "t1", pocIDs[0]); err != nil {
		return "", err
	}
	// 回读为准：实体可能本来就在更高档（只升不降的晋级全部未放行）。
	if row, err := r.IntelMerge().GetIntelByID(ctx, intelID); err == nil && row.Maturity != "" {
		return row.Maturity, nil
	}
	return "T1", nil
}

// IntelArchiveResult 是一次批量归档的统计（契约 §C.4 ArchiveEntity）。
type IntelArchiveResult struct {
	VPID     string   `json:"vp_id"`
	Archived int      `json:"archived"` // 本次新归档的载体数
	Already  int      `json:"already"`  // 之前已归档、本次跳过的载体数
	Skipped  int      `json:"skipped"`  // 失败或不支持归档的载体数
	Maturity string   `json:"maturity"` // 归档后的实体成熟度
	Details  []string `json:"details,omitempty"`
}

const intelArchiveEntityMax = 50

// ArchiveEntity 批量归档一个实体的载体（真实出网抓取，管理员显式触发）：
// 只处理还没有快照的 GitHub 仓库载体，上限 max（≤50）防整仓库连抓。
// 归档完对已归档的 nuclei 模板推演 HTTP 报文，并按证据重算成熟度。
func (s *IntelPocService) ArchiveEntity(ctx context.Context, vpID string, max int) (*IntelArchiveResult, error) {
	vpID = strings.TrimSpace(vpID)
	if vpID == "" {
		return nil, errors.New("缺少 VP 编号")
	}
	if max <= 0 {
		max = intelArchiveMaxPerRun
	}
	if max > intelArchiveEntityMax {
		max = intelArchiveEntityMax
	}
	r, err := s.store()
	if err != nil {
		return nil, err
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		return nil, fmt.Errorf("情报实体不存在: %w", err)
	}
	res := &IntelArchiveResult{VPID: vpID}
	pocs, _, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{
		Page: 1, PageSize: intelPocPageSize,
	})
	if err != nil {
		return nil, err
	}
	for _, p := range pocs {
		if res.Archived >= max {
			break
		}
		// 只归档 GitHub 仓库载体（ArchiveArtifact 的能力边界）；本地已有内容的
		// 载体（模板库 / 哨兵）接入时就带了快照，纯线索类（advisory）不抓内容。
		if p.Origin != "github" || p.RepoFullName == "" {
			continue
		}
		snaps, err := r.IntelPocs().ListSnapshots(ctx, p.ID)
		if err != nil {
			res.Skipped++
			res.Details = append(res.Details, p.ExternalKey+": 读快照失败")
			continue
		}
		if len(snaps) > 0 {
			res.Already++
			continue
		}
		if _, err := s.ArchiveArtifact(ctx, p.ID); err != nil {
			res.Skipped++
			res.Details = append(res.Details, p.ExternalKey+": "+err.Error())
			continue
		}
		res.Archived++
	}
	if res.Archived > 0 {
		if _, err := s.DeriveHTTPPairs(ctx, vpID); err != nil {
			log.Printf("[IntelPoc] HTTP 报文推演失败（vp=%s）: %v", vpID, err)
		}
	}
	if m, err := s.RecomputeMaturity(ctx, row.ID); err != nil {
		log.Printf("[IntelPoc] 成熟度重算失败（vp=%s）: %v", vpID, err)
	} else {
		res.Maturity = m
	}
	return res, nil
}
