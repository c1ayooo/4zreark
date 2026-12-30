package service

// 本地已有内容的 nuclei 模板接入情报载体管道（AGENTS §3.3「采集来的 PoC 进情报」）。
//
// 两个入口，内容都已经在本地、不需要出网抓取——这是与 GitHub 仓库载体
// （ArchiveArtifact 走 tarball 下载）的根本区别：
//   - AdoptSentinelArtifact：代码审计哨兵 verified 的 nuclei 产物（靶场 / 差分
//     复现已通过，带机器证据）；
//   - IndexPocLibrary：PoC 库（pocs 表）里带 CVE 的 nuclei 模板——模板仓同步进来的
//     自家精选库与手工导入。
//
// 接入步骤对两个入口一致：实体（按 CVE 归并，没有 CVE 的发给 VP 编号）→ 载体行
// → 隔离区 ＋ 归档快照（内容寻址）→ L1 静态审计 → 证据化成熟度晋级 → 发布入队。
// 这里只做静态解析与审计，不执行任何模板（硬规则 3）；发布受 poc_publish.enabled
// 总闸控制，入队不等于发布，worker 会再过一遍闸门（硬规则 4）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/vulnmonitor/grab"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zrecon/ghintel"
	"github.com/c1ayooo/4zrecon/ghintel/quarantine"
)

// 载体来源标识（repo.IntelPocUpsert.Origin 的取值，T3 权威来源判定依赖其中的
// template_repo / exploit-db / vendor）。
const (
	carrierOriginSentinel     = "sentinel"
	carrierOriginTemplateRepo = "template_repo"
	carrierOriginPocLib       = "poclib"
)

// AdoptResult 是一次接入的结论。
type AdoptResult struct {
	PocID         int64  `json:"poc_id"`
	VPID          string `json:"vp_id"`
	Maturity      string `json:"maturity"`
	AuditState    string `json:"audit_state"`
	Created       bool   `json:"created"`  // 本次新建了载体行（否则是既有载体）
	Changed       bool   `json:"changed"`  // 本次内容有变化（重做了快照与 L1）
	Verified      bool   `json:"verified"` // 本次打上了验真标记
	PublishQueued bool   `json:"publish_queued"`
}

// SentinelArtifactInput 是哨兵产物接入的输入（service.PublishArtifact 在写入
// PoC 库成功后调用，字段取自产物与解析出的模板）。
type SentinelArtifactInput struct {
	ArtifactID int64
	FindingID  int64
	TemplateID string
	Content    string
	Title      string
	Severity   string
	CVEs       []string
	Repo       string // 被审计的仓库 owner/repo
	VerifiedAt time.Time
}

// AdoptSentinelArtifact 把哨兵 verified 的 nuclei 产物接入载体管道。verified
// 意味着靶场 / 差分复现已通过，是机器证据：载体打 verified 标记，实体按证据
// 晋级到 T4（T4 只能由验证链路写入，AGENTS §4.6）。
func AdoptSentinelArtifact(ctx context.Context, in SentinelArtifactInput) (*AdoptResult, error) {
	content := strings.TrimSpace(in.Content)
	if in.ArtifactID <= 0 || content == "" {
		return nil, errors.New("哨兵产物为空，无法接入")
	}
	templateID := strings.TrimSpace(in.TemplateID)
	if templateID == "" {
		return nil, errors.New("哨兵产物缺模板 id")
	}
	return adoptLocalTemplate(ctx, localTemplateInput{
		Origin:      carrierOriginSentinel,
		ExternalKey: fmt.Sprintf("artifact:%d", in.ArtifactID),
		Title:       firstNonEmptyString(strings.TrimSpace(in.Title), templateID),
		TemplateID:  templateID,
		Content:     content,
		Repo:        in.Repo,
		URL:         "/sentinel/audit/artifacts",
		CVEs:        in.CVEs,
		Severity:    in.Severity,
		Source:      "sentinel",
		SourceName:  "代码审计哨兵",
		// 哨兵模板表达漏洞的历史形态，用于授权环境的回归验证。
		Purpose:    "verify",
		Verified:   true,
		VerifiedAt: in.VerifiedAt,
	})
}

// IndexPocLibrary 把 PoC 库里带 CVE 的 nuclei 模板挂到情报实体的载体索引上，
// 返回本轮新建的载体数。按 updated_at 增量，limit 限一轮的规模；单个模板失败
// 只记日志不中断。enabled=false 的模板不索引（库里的停用是有意的）。
func IndexPocLibrary(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = 200
	}
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据库未就绪")
	}
	enabled := true
	pocs, _, err := r.Pocs().List(ctx, repo.POCFilter{Type: "nuclei", Enabled: &enabled, Page: 1, PageSize: limit})
	if err != nil {
		return 0, err
	}
	created := 0
	for _, p := range pocs {
		if len(p.CVEID) == 0 || strings.TrimSpace(p.Content) == "" {
			continue
		}
		if ctx.Err() != nil {
			return created, ctx.Err()
		}
		// 模板仓同步进来的模板：ScanPOCDirectory 落库 source='directory'（精选
		// 库），ScanNucleiMirror 落库 source='mirror'（官方 nuclei 镜像，2026-12-30
		// 起只导 critical/high 带 CVE）——两者都是 T3 的「权威来源」载体；手工 /
		// 哨兵 / 情报来的保持各自来源。
		origin := carrierOriginPocLib
		if p.Source == "directory" || p.Source == "mirror" {
			origin = carrierOriginTemplateRepo
		}
		res, err := adoptLocalTemplate(ctx, localTemplateInput{
			Origin:      origin,
			ExternalKey: "template:" + p.TemplateID,
			Title:       firstNonEmptyString(p.Name, p.TemplateID),
			TemplateID:  p.TemplateID,
			Content:     p.Content,
			URL:         firstNonEmptyString(firstNonEmptyIn(p.References), ""),
			CVEs:        p.CVEID,
			Severity:    string(p.Severity),
			Description: p.Description,
			Source:      "poclib",
			SourceName:  "PoC 库",
			Purpose:     "attack",
		})
		if err != nil {
			log.Printf("[IntelAdopt] PoC 库模板接入失败 %s: %v", p.TemplateID, err)
			continue
		}
		if res.Created {
			created++
		}
	}
	return created, nil
}

// MarkCarrierVerified 在漏洞验证流水线命中后回写证据：按模板 id 找到对应载体
// 打 verified 标记，并把实体晋级到 T4。模板没有 CVE（没有挂到实体上）时无事可做。
// 返回是否有载体被标记。失败只影响成熟度，不影响验证结果本身的落库。
func MarkCarrierVerified(ctx context.Context, templateID string, at time.Time) (bool, error) {
	templateID = strings.TrimSpace(templateID)
	if templateID == "" {
		return false, nil
	}
	r := repo.Default()
	if r == nil {
		return false, errors.New("数据库未就绪")
	}
	poc, err := r.Pocs().GetByTemplateID(ctx, templateID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if len(poc.CVEID) == 0 {
		return false, nil
	}
	if at.IsZero() {
		at = time.Now()
	}
	// 先保证载体已挂到实体上（验证流水线可能先于索引跑），再打标记。
	res, err := adoptLocalTemplate(ctx, localTemplateInput{
		Origin:      carrierOriginTemplateRepo,
		ExternalKey: "template:" + templateID,
		Title:       firstNonEmptyString(poc.Name, templateID),
		TemplateID:  templateID,
		Content:     poc.Content,
		URL:         firstNonEmptyString(firstNonEmptyIn(poc.References), ""),
		CVEs:        poc.CVEID,
		Severity:    string(poc.Severity),
		Description: poc.Description,
		Source:      "poclib",
		SourceName:  "PoC 库",
		Verified:    true,
		VerifiedAt:  at,
	})
	if err != nil {
		return false, err
	}
	return res.Verified, nil
}

// MarkCarrierVerifiedAsync 是 MarkCarrierVerified 的后台入口（验证流水线在
// 命中落库的路径上调用，不占请求或作业的预算，也不用调用方的 ctx）。
func MarkCarrierVerifiedAsync(templateID string) {
	if strings.TrimSpace(templateID) == "" {
		return
	}
	GoSafe("intel-mark-verified", func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		marked, err := MarkCarrierVerified(ctx, templateID, time.Now())
		if err != nil {
			log.Printf("[IntelAdopt] 验真证据回写失败 template=%s: %v", templateID, err)
			return
		}
		if marked {
			log.Printf("[IntelAdopt] 模板 %s 在授权资产上验证命中，载体已标记验真", templateID)
		}
	})
}

// localTemplateInput 是一份本地模板接入载体管道的输入。
type localTemplateInput struct {
	Origin      string // sentinel / template_repo / poclib
	ExternalKey string // 去重键：artifact:<id> / template:<templateID>
	Title       string
	TemplateID  string
	Content     string
	Repo        string // 快照的 repo 字段（哨兵 = 被审计仓库；模板库留空）
	URL         string
	CVEs        []string
	Severity    string
	Description string
	Source      string
	SourceName  string
	Purpose     string // attack / verify
	Verified    bool
	VerifiedAt  time.Time
}

func firstNonEmptyIn(ss []string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// adoptLocalTemplate 是两个入口共用的接入流程，幂等：同一份内容重复接入不会
// 产生新载体或新快照（载体按 external_key、快照按内容 SHA-256 去重）。
func adoptLocalTemplate(ctx context.Context, in localTemplateInput) (*AdoptResult, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	if strings.TrimSpace(in.ExternalKey) == "" || strings.TrimSpace(in.Content) == "" || strings.TrimSpace(in.TemplateID) == "" {
		return nil, errors.New("模板载体输入不完整")
	}
	if in.Purpose == "" {
		in.Purpose = "attack"
	}

	// ① 实体：有 CVE 走归并（同一 CVE 只有一个统一实体）；没有 CVE 的发给 VP 编号。
	row, err := ensureCarrierEntity(ctx, r, in)
	if err != nil {
		return nil, err
	}

	// ② 载体行。同一 external_key 已有载体行时复用它的 origin：UNIQUE
	// (intel_id, origin, external_key) 下换一个 origin 会另起一行——手工导入
	// (poclib) 的模板被验证命中时会在 template_repo 行上重复出现，verified
	// 也只打到 reinforce 行上，载体列表与审计结论随之分裂。
	if existingOrigin, ok, oerr := r.IntelPocs().FindOriginByExternalKey(ctx, row.ID, in.ExternalKey); oerr != nil {
		return nil, oerr
	} else if ok && existingOrigin != "" && existingOrigin != in.Origin {
		in.Origin = existingOrigin
	}
	content := []byte(ghintel.Sanitize(in.Content, intelArchiveMaxFileBytes))
	files := []archivedFile{{Name: in.TemplateID + ".yaml", Content: content}}
	snapSHA := snapshotSHA(files)
	pocID, created, err := r.IntelPocs().UpsertPoc(ctx, repo.IntelPocUpsert{
		IntelID:      row.ID,
		Kind:         "nuclei_yaml",
		Purpose:      in.Purpose,
		Origin:       in.Origin,
		ExternalKey:  in.ExternalKey,
		Title:        firstNonEmptyString(strings.TrimSpace(in.Title), in.TemplateID),
		RepoFullName: in.Repo,
		URL:          in.URL,
		QuarSHA256:   snapSHA,
		Lang:         "yaml",
	})
	if err != nil {
		return nil, fmt.Errorf("载体落索引失败: %w", err)
	}

	// ③ 快照 ＋ ④ L1：只在内容有变化时重做。PoC 库每轮都会整批过一遍，
	// 内容没变就不追加快照和审计行——版本历史与审计流水只记真实变化。
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return nil, err
	}
	changed := true
	for _, s := range snaps {
		if s.SHA256 == snapSHA {
			changed = false
			break
		}
	}
	state := ""
	if changed {
		if err := writeLocalSnapshot(ctx, r, pocID, in, files, snapSHA, len(snaps)); err != nil {
			return nil, err
		}
		// L1 静态审计（内容变了就重跑；L2 由 PocAuditService 单独触发）。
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
		state = auditStateFromRisk(l1.RiskLevel)
		if err := r.IntelPocs().SetAuditState(ctx, pocID, state); err != nil {
			return nil, fmt.Errorf("回写审计状态失败: %w", err)
		}
		if _, err := r.IntelAudits().RefreshPoisonRisk(ctx, row.ID); err != nil {
			log.Printf("[IntelAdopt] 投毒风险回写失败（intel=%d）: %v", row.ID, err)
		}
	} else {
		// 内容没变：沿用载体上已有的审计结论。
		if p, err := r.IntelPocs().GetPoc(ctx, pocID); err == nil {
			state = p.AuditState
		}
	}

	// ⑤ 验真证据：verified 只在这里（接入带机器证据的载体）与验证流水线回写。
	verified := false
	if in.Verified {
		at := in.VerifiedAt
		if at.IsZero() {
			at = time.Now()
		}
		if err := r.IntelPocs().MarkVerified(ctx, pocID, at); err != nil {
			return nil, fmt.Errorf("回写验真标记失败: %w", err)
		}
		verified = true
	}

	// ⑥ 成熟度按证据晋级（只升不降）。
	maturity, err := NewIntelPocService().RecomputeMaturity(ctx, row.ID)
	if err != nil {
		log.Printf("[IntelAdopt] 成熟度晋级失败（vp=%s）: %v", row.VPID, err)
		maturity = row.Maturity
	}

	// ⑦ 发布入队：L1 通过且证据到 T2 及以上才排进 poc_publish；是否真的推送
	// 由 worker 再按 poc_publish.enabled 判定。
	res := &AdoptResult{
		PocID: pocID, VPID: row.VPID, Maturity: maturity, AuditState: state,
		Created: created, Changed: changed, Verified: verified,
	}
	if state == "pass" && maturityRank(maturity) >= maturityRank("T2") {
		queued, err := EnqueuePublish(ctx, pocID, row.VPID)
		if err != nil {
			log.Printf("[IntelAdopt] 发布入队失败（poc=%d）: %v", pocID, err)
		}
		res.PublishQueued = queued
	}
	log.Printf("[IntelAdopt] 模板接入完成 origin=%s key=%s poc=%d vp=%s audit=%s maturity=%s",
		in.Origin, in.ExternalKey, pocID, row.VPID, state, maturity)
	return res, nil
}

// ensureCarrierEntity 给载体找（或建）宿主实体：有 CVE 走归并器；没有 CVE
// （哨兵在自有代码里发现的 0-day 常常如此）按 local:<external_key> 建一个只有
// VP 编号的实体，重复接入复用同一个。
func ensureCarrierEntity(ctx context.Context, r *repo.Repo, in localTemplateInput) (*repo.IntelRow, error) {
	seed := EntitySeed{
		Title:       in.Title,
		Description: in.Description,
		Severity:    in.Severity,
		Source:      in.Source,
		SourceName:  in.SourceName,
		SourceURL:   in.URL,
	}
	if cve := firstNonEmptyIn(in.CVEs); cve != "" {
		row, err := NewIntelMergeService().EnsureCVEEntity(ctx, cve, seed)
		if err != nil {
			return nil, err
		}
		// 多 CVE 模板：其余编号作为别名挂在同一实体上，详情页「多编号」可见。
		if len(in.CVEs) > 1 {
			aliases := make([]repo.IntelAlias, 0, len(in.CVEs))
			for _, c := range in.CVEs {
				if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
					aliases = append(aliases, repo.IntelAlias{IDType: "cve", IDValue: c, Source: in.Origin})
				}
			}
			if err := r.IntelAliases().ReplaceAliases(ctx, row.ID, aliases); err != nil {
				return nil, err
			}
		}
		return row, nil
	}
	key := "local:" + in.ExternalKey
	row, err := r.Intels().GetByUniqueKey(ctx, key)
	if errors.Is(err, repo.ErrNotFound) {
		if _, err := r.Intels().UpsertIntel(ctx, repo.IntelUpsert{
			UniqueKey:  key,
			Title:      firstNonEmptyString(strings.TrimSpace(in.Title), in.TemplateID),
			Desc:       in.Description,
			Severity:   MapSeverityZh(grab.SeverityLevel(in.Severity)),
			Source:     firstNonEmptyString(in.Source, in.Origin),
			SourceName: firstNonEmptyString(in.SourceName, in.Origin),
			SourceURL:  in.URL,
			Tags:       []string{"no-cve"},
		}); err != nil {
			return nil, err
		}
		row, err = r.Intels().GetByUniqueKey(ctx, key)
	}
	if err != nil {
		return nil, err
	}
	if row.VPID == "" {
		merge := NewIntelMergeService()
		kv, err := r.Intels().GetSettings(ctx)
		if err != nil {
			return nil, err
		}
		if row, err = merge.applyCore(ctx, r, kv, row, repo.IntelEntityCore{ID: row.ID}); err != nil {
			return nil, err
		}
	}
	return row, nil
}

// writeLocalSnapshot 把模板内容落进隔离区与归档目录，并记一行版本。
func writeLocalSnapshot(ctx context.Context, r *repo.Repo, pocID int64, in localTemplateInput, files []archivedFile, snapSHA string, existing int) error {
	// 隔离区按内容寻址，同 SHA 但元数据不同的条目会被拒绝。同一份模板内容可能
	// 从多个来源接入（哨兵产物、PoC 库、模板仓），所以元数据只由内容派生——
	// 来源信息记在载体行与快照行上，隔离区只负责「这份字节串确实存在过」。
	qs := quarantine.New(intelQuarantineDir)
	var total int64
	for _, f := range files {
		if _, err := qs.Put(f.Content, quarantine.Meta{
			Repo: "intel-local", Path: snapSHA[:16], Ref: snapSHA[:12],
		}); err != nil {
			return fmt.Errorf("隔离区落盘失败: %w", err)
		}
		total += int64(len(f.Content))
	}
	dir := filepath.Join(intelArchiveDir, snapSHA[:16])
	if err := writeArchiveFiles(dir, files); err != nil {
		return err
	}
	if _, err := r.IntelPocs().AddSnapshot(ctx, repo.IntelPocSnapshot{
		PocID:       pocID,
		Repo:        in.Repo,
		CommitSHA:   contentSHA256(in.Content),
		Version:     fmt.Sprintf("V%d", existing+1),
		SizeBytes:   total,
		SHA256:      snapSHA,
		StoragePath: filepath.ToSlash(dir),
		FileCount:   len(files),
	}); err != nil {
		return fmt.Errorf("快照落库失败: %w", err)
	}
	return nil
}

func contentSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
