package service

// 离线案件导出（intel-module 契约 §C.5，AGENTS §3.2-05）：把一个情报实体的全部
// 研判材料打成 zip，供交接、归档或离线复核。
//
// 包内布局：
//
//	report.md              实体摘要 ＋（如有）AI 研判报告，AI 产出带醒目标识
//	entity.json / aliases.json
//	artifacts/<poc>-<文件名>  已归档载体的快照源码（只收文本，路径做穿越校验）
//	http_pairs/            HTTP 报文推演（原始请求 / 预期响应 / 匹配表达式 / cURL）
//	audits.json            L1 / L2 审计结论
//	exposure_queries.json  排查语句
//	DISCLAIMER.txt
//
// 不含任何凭据：材料全部来自库内已脱敏的内容（快照入库前已过 Sanitize，
// 审计行不带模型密钥），导出过程不读环境变量、不读配置。zip 在服务端内存里
// 生成，单个实体材料有限（载体快照有归档上限），不做流式。

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// 案件包的规模上限：防异常数据把内存打满（归档单载体 ≤30 文件、≤8MiB）。
const (
	intelCaseMaxFiles     = 400
	intelCaseMaxFileBytes = 2 << 20 // 单文件 2 MiB
	intelCaseMaxTotal     = 64 << 20
)

type IntelCaseService struct{}

func NewIntelCaseService() *IntelCaseService { return &IntelCaseService{} }

const intelCaseDisclaimer = `免责说明 / DISCLAIMER

本案件包由 4zreark 自动导出，仅用于已授权范围内的漏洞研判、复现与处置参考。

1. 包内 PoC / 模板 / 脚本均来自公开渠道或平台采集，属于不可信数据。平台只做过
   静态解析与审计，未在本平台执行；任何复现行为必须在获得明确授权的隔离环境中进行。
2. 标注「AI 生成」的内容由大模型产出，已经过证据逐字校验，但仍可能存在错误，
   不得作为唯一决策依据。
3. 成熟度（T0–T4）与审计结论是导出时刻的证据快照，后续可能变化。
4. 请勿将本案件包转发给未授权的第三方。

导出时间：%s
`

// ExportCase 打包单个实体的全部研判材料，返回建议文件名与 zip 字节。
func (s *IntelCaseService) ExportCase(ctx context.Context, vpID string) (string, []byte, error) {
	vpID = strings.TrimSpace(vpID)
	if vpID == "" {
		return "", nil, errors.New("缺少 VP 编号")
	}
	r := repo.Default()
	if r == nil {
		return "", nil, errors.New("数据库未就绪")
	}
	row, err := r.Intels().GetByVPID(ctx, vpID)
	if err != nil {
		return "", nil, fmt.Errorf("情报实体不存在（%s）: %w", vpID, err)
	}
	aliases, err := r.IntelAliases().ListByIntelID(ctx, row.ID)
	if err != nil {
		return "", nil, err
	}
	pocs, _, err := r.IntelPocs().ListPocs(ctx, row.ID, repo.IntelPocFilter{Page: 1, PageSize: intelPocPageSize})
	if err != nil {
		return "", nil, err
	}
	pairs, err := r.IntelHTTPPairs().ListPairs(ctx, row.ID)
	if err != nil {
		return "", nil, err
	}
	queries, err := r.IntelExposures().ListQueries(ctx, row.ID, false)
	if err != nil {
		return "", nil, err
	}
	analysis, _ := r.IntelAnalyses().GetAnalysis(ctx, row.ID) // 没研判过不是错误

	// ---- 审计结论（按载体归集）与快照文件。
	type auditOut struct {
		PocID   int64                `json:"poc_id"`
		Origin  string               `json:"origin"`
		Title   string               `json:"title"`
		Level   string               `json:"level"`
		Risk    string               `json:"risk_level"`
		Poison  int                  `json:"poison_risk"`
		Quality int                  `json:"quality_score"`
		Grade   string               `json:"quality_grade"`
		Reason  string               `json:"reason"`
		At      time.Time            `json:"created_at"`
		Hits    []repo.IntelAuditHit `json:"hits"`
	}
	audits := []auditOut{}
	snapFiles := []caseFile{}
	for _, p := range pocs {
		list, err := r.IntelAudits().ListByPoc(ctx, p.ID)
		if err != nil {
			return "", nil, err
		}
		for _, a := range list {
			audits = append(audits, auditOut{
				PocID: p.ID, Origin: p.Origin, Title: p.Title, Level: a.Level, Risk: a.RiskLevel,
				Poison: a.PoisonRisk, Quality: a.QualityScore, Grade: a.QualityGrade,
				Reason: a.Reason, At: a.CreatedAt, Hits: a.Hits,
			})
		}
		snaps, err := r.IntelPocs().ListSnapshots(ctx, p.ID)
		if err != nil {
			return "", nil, err
		}
		if len(snaps) == 0 {
			continue
		}
		files, err := readSnapshotTextFiles(snaps[0].StoragePath)
		if err != nil {
			// 快照文件缺失（被清理）不应让整包导出失败：记一个说明文件代替。
			files = []caseFile{{name: "MISSING.txt", data: []byte("归档快照文件缺失：" + err.Error() + "\n")}}
		}
		dir := fmt.Sprintf("artifacts/poc-%d-%s", p.ID, safeCaseName(p.Kind))
		for _, f := range files {
			snapFiles = append(snapFiles, caseFile{name: dir + "/" + f.name, data: f.data})
		}
	}

	// ---- 组 zip。
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	total := 0
	add := func(name string, data []byte) error {
		total += len(data)
		if total > intelCaseMaxTotal {
			return fmt.Errorf("案件包超过 %d MiB 上限", intelCaseMaxTotal>>20)
		}
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	addJSON := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return add(name, b)
	}

	if err := add("report.md", []byte(intelCaseReportMD(row, aliases, pocs, analysis))); err != nil {
		return "", nil, err
	}
	if err := addJSON("entity.json", intelCaseEntityJSON(row)); err != nil {
		return "", nil, err
	}
	if err := addJSON("aliases.json", aliases); err != nil {
		return "", nil, err
	}
	if len(snapFiles) > intelCaseMaxFiles {
		return "", nil, fmt.Errorf("载体快照文件数 %d 超过上限 %d", len(snapFiles), intelCaseMaxFiles)
	}
	for _, f := range snapFiles {
		if err := add(f.name, f.data); err != nil {
			return "", nil, err
		}
	}
	for i, p := range pairs {
		txt := fmt.Sprintf("# %s\n\n## 原始请求\n\n%s\n\n## 预期响应\n\n%s\n\n## 匹配表达式\n\n%s\n\n## cURL\n\n%s\n",
			p.Title, p.RawRequest, p.ExpectedResponse, strings.Join(p.MatchRules, "\n"), p.Curl)
		if err := add(fmt.Sprintf("http_pairs/%03d.txt", i+1), []byte(txt)); err != nil {
			return "", nil, err
		}
	}
	if err := addJSON("http_pairs.json", pairs); err != nil {
		return "", nil, err
	}
	if err := addJSON("audits.json", audits); err != nil {
		return "", nil, err
	}
	if err := addJSON("exposure_queries.json", queries); err != nil {
		return "", nil, err
	}
	if err := add("DISCLAIMER.txt", []byte(fmt.Sprintf(intelCaseDisclaimer, time.Now().Format(time.RFC3339)))); err != nil {
		return "", nil, err
	}
	if err := zw.Close(); err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("case-%s.zip", safeCaseName(vpID)), buf.Bytes(), nil
}

// intelCaseReportMD 生成 report.md：实体摘要（可机器核对的事实）在前，AI 研判
// （如有）在后并带标识（UI-DESIGN §9-2：AI 产出必须有醒目标识）。
func intelCaseReportMD(row *repo.IntelRow, aliases []repo.IntelAlias, pocs []*repo.IntelPocRow, a *repo.IntelAnalysisRow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", row.Title)
	fmt.Fprintf(&b, "- **编号**: %s\n", row.VPID)
	if row.CVE != "" {
		fmt.Fprintf(&b, "- **CVE**: %s\n", row.CVE)
	}
	fmt.Fprintf(&b, "- **严重度**: %s\n", row.Severity)
	fmt.Fprintf(&b, "- **成熟度**: %s（紧迫度 %d/100）\n", row.Maturity, row.Urgency)
	if row.Kev {
		if !row.KevDateAdded.IsZero() {
			fmt.Fprintf(&b, "- **在野利用**: 是（CISA KEV 收录 %s）\n", row.KevDateAdded.Format("2006-01-02"))
		} else {
			b.WriteString("- **在野利用**: 是（CISA KEV）\n")
		}
	}
	if row.CVSSScore > 0 {
		fmt.Fprintf(&b, "- **CVSS**: %.1f %s\n", row.CVSSScore, row.CVSSVector)
	}
	if row.EpssSet {
		fmt.Fprintf(&b, "- **EPSS**: %.4f（百分位 %.2f）\n", row.Epss, row.EpssPercentile)
	}
	fmt.Fprintf(&b, "- **投毒风险**: %d/100\n", row.PoisonRisk)
	if row.SummaryZh != "" {
		fmt.Fprintf(&b, "- **摘要**: %s\n", row.SummaryZh)
	}
	fmt.Fprintf(&b, "- **来源**: %s\n", firstNonEmptyString(row.SourceName, row.Source))
	if row.SourceURL != "" {
		fmt.Fprintf(&b, "- **来源链接**: %s\n", row.SourceURL)
	}
	if !row.FirstSeenAt.IsZero() {
		fmt.Fprintf(&b, "- **首次收录**: %s\n", row.FirstSeenAt.Format("2006-01-02"))
	}
	if len(aliases) > 0 {
		parts := make([]string, 0, len(aliases))
		for _, al := range aliases {
			parts = append(parts, al.IDType+":"+al.IDValue)
		}
		fmt.Fprintf(&b, "- **多编号**: %s\n", strings.Join(parts, "、"))
	}
	if row.Description != "" {
		fmt.Fprintf(&b, "\n## 描述\n\n%s\n", row.Description)
	}
	if len(pocs) > 0 {
		b.WriteString("\n## 载体\n\n| 来源 | 类型 | 审计 | 验真 | 标题 |\n| --- | --- | --- | --- | --- |\n")
		for _, p := range pocs {
			verified := "—"
			if p.Verified {
				verified = "✓"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", p.Origin, p.Kind, p.AuditState, verified, p.Title)
		}
	}
	if a != nil && a.ReportMD != "" {
		b.WriteString("\n---\n\n")
		b.WriteString("> ⚠️ **AI 生成内容**：以下研判报告由大模型产出，证据引用已逐字校验，仍可能存在错误。\n\n")
		b.WriteString(a.ReportMD)
		b.WriteString("\n")
	} else {
		b.WriteString("\n---\n\n_该实体尚未做 AI 研判。_\n")
	}
	return b.String()
}

// intelCaseEntityJSON 是实体事实字段的导出形态（不含内部富化原文，保持可读）。
func intelCaseEntityJSON(row *repo.IntelRow) map[string]any {
	out := map[string]any{
		"vp_id": row.VPID, "unique_key": row.UniqueKey, "title": row.Title,
		"severity": row.Severity, "cve": row.CVE, "maturity": row.Maturity, "urgency": row.Urgency,
		"kev": row.Kev, "cvss_score": row.CVSSScore, "cvss_vector": row.CVSSVector,
		"epss_set": row.EpssSet, "epss": row.Epss, "epss_percentile": row.EpssPercentile,
		"poison_risk": row.PoisonRisk, "verify_form": row.VerifyForm,
		"source": row.Source, "source_name": row.SourceName, "source_url": row.SourceURL,
		"description": row.Description, "tags": row.Tags, "references": row.References,
		"created_at": row.CreatedAt, "updated_at": row.UpdatedAt,
	}
	if !row.FirstSeenAt.IsZero() {
		out["first_seen_at"] = row.FirstSeenAt
	}
	if !row.KevDateAdded.IsZero() {
		out["kev_date_added"] = row.KevDateAdded
	}
	return out
}

// readSnapshotTextFiles 读一个快照目录里的全部文本文件（按文件名排序）。
// storage_path 是 data/intel/archives 下的相对路径；解析后必须仍落在归档根目录
// 之内（硬规则 2：拒绝 .. 穿越），单文件超过上限的跳过。
func readSnapshotTextFiles(storagePath string) ([]caseFile, error) {
	root, err := filepath.Abs(intelArchiveDir)
	if err != nil {
		return nil, err
	}
	// storage_path 是相对进程工作目录的路径（写入方 ArchiveArtifact / 本地模板
	// 接入都按这个口径落盘）。它来自库里的快照行，即使被篡改成 ../../etc/passwd
	// 之类的值，解析后也必须仍落在归档根目录内，否则直接拒绝（硬规则 2）。
	base, err := ResolveSnapshotPath(storagePath, root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(base)
	if err != nil {
		return nil, err
	}
	out := []caseFile{}
	if !info.IsDir() {
		data, err := os.ReadFile(base)
		if err != nil {
			return nil, err
		}
		return []caseFile{{name: filepath.Base(base), data: data}}, nil
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		full := filepath.Join(base, name)
		if !strings.HasPrefix(full+string(os.PathSeparator), root+string(os.PathSeparator)) {
			continue
		}
		fi, err := os.Stat(full)
		if err != nil || fi.Size() > intelCaseMaxFileBytes {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		out = append(out, caseFile{name: name, data: data})
	}
	return out, nil
}

// ResolveSnapshotPath 把快照行里的 storage_path 解析成实际路径，并校验它落在
// 归档根目录 root（绝对路径）之内。归档读取方（源码查看、案件导出）统一走这里。
func ResolveSnapshotPath(storagePath, root string) (string, error) {
	p := filepath.FromSlash(strings.TrimSpace(storagePath))
	if p == "" || filepath.IsAbs(p) {
		return "", fmt.Errorf("快照路径不合法: %q", storagePath)
	}
	base, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("解析快照路径失败: %w", err)
	}
	if !strings.HasPrefix(base+string(os.PathSeparator), root+string(os.PathSeparator)) {
		return "", fmt.Errorf("快照路径越出归档根目录: %s", storagePath)
	}
	return base, nil
}

// safeCaseName 把标识符收窄成文件名安全字符（防 zip 条目名注入）。
func safeCaseName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

// caseFile 是案件包里的一个待写入文件。
type caseFile struct {
	name string
	data []byte
}
