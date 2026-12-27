package githubleak

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// service_content.go — 代码阅读器内容（研判工作台「看原文」入口）。
//
// 取数链路复用既有 provider（FetchBlob，core API）：blob_sha 是 git 内容寻址，
// 同一 SHA 永远返回同一份内容，因此读到的必然是当初命中的字节，无「内容漂移」
// 风险；仓库侧被删则 404/410。安全边界：
//   - 响应前整体脱敏：复检出的命中值（含动态规则/解码块）与其余可识别凭据形态
//     （maskOtherSecrets）全部替换为 <redacted:类型>，明文不进响应；
//   - 不缓存、不落库、不写日志——明文只存活在本请求的内存里（与 Backfill 同策略）；
//   - 阅读窗口对齐检测上限（detectAll 单片段 64KB），超窗截断并标记 truncated。
//
// Matched 字段报告「该命中的指纹在窗口内复检成功」：false 多见于规则集更新或
// 命中值位于 64KB 窗口之外，此时内容仍整体脱敏展示，由人工结合 html_url 判断。

// maxContentWindow 阅读窗口上限，对齐 detectAll 的单片段 64KB 检测上限
// （detector.go detectAll：超长片段直接跳过检测）。
const maxContentWindow = 64 << 10

// FindingContent 代码阅读器响应（无任何明文凭据字段）。
type FindingContent struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
	SecretType string `json:"secret_type"`
	HTMLURL    string `json:"html_url"`
	// Content 脱敏后的文件内容：命中值与其余可识别凭据形态均为 <redacted:...>。
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"` // 超出 64KB 检测窗口被截断
	Matched   bool   `json:"matched"`   // 该命中指纹在窗口内复检成功
}

// FindingContent 项目口径：受回溯窗口过滤（窗口外命中视为不存在），与项目页读取一致。
func (s *Service) FindingContent(ctx context.Context, id string) (FindingContent, error) {
	f, err := s.Get(ctx, id)
	if err != nil {
		return FindingContent{}, err
	}
	return s.findingContent(ctx, f)
}

// FindingContentGlobal 全局口径：与全局命中列表同一可见性（GlobalFindings 不做
// 回溯窗口过滤），供独立「敏感信息监控」页的阅读器使用。
func (s *Service) FindingContentGlobal(ctx context.Context, id string) (FindingContent, error) {
	f, err := s.store.Get(ctx, id)
	if err != nil {
		return FindingContent{}, err
	}
	return s.findingContent(ctx, f)
}

func (s *Service) findingContent(ctx context.Context, f Finding) (FindingContent, error) {
	s.mu.Lock()
	provider, detector, configured := s.client, s.detector, s.settings.Configured()
	s.mu.Unlock()
	if !configured || detector == nil {
		return FindingContent{}, ErrUnconfigured
	}
	fetcher, ok := provider.(blobFetcher)
	if !ok {
		return FindingContent{}, errors.New("当前 Provider 不支持原文拉取")
	}
	content, err := fetcher.FetchBlob(ctx, f.Repository, f.BlobSHA)
	if err != nil {
		var httpErr *HTTPStatusError
		if errors.As(err, &httpErr) && (httpErr.StatusCode == 404 || httpErr.StatusCode == 410) {
			return FindingContent{}, errors.New("原文已从 GitHub 删除（仓库或文件已不存在）")
		}
		return FindingContent{}, fmt.Errorf("拉取原文失败: %w", err)
	}
	window, truncated := truncateContentWindow(content)
	masked, matched := maskContentWindow(detector, f, window)
	return FindingContent{
		ID: f.ID, Repository: f.Repository, Path: f.Path, Line: f.Line,
		SecretType: f.SecretType, HTMLURL: f.HTMLURL,
		Content: masked, Truncated: truncated, Matched: matched,
	}, nil
}

// truncateContentWindow 截到检测窗口并保持在 rune 边界（截断后的非法 UTF-8 会让
// detectAll 的 utf8.ValidString 直接跳过片段，导致复检恒失败）。
func truncateContentWindow(content []byte) (string, bool) {
	if len(content) <= maxContentWindow {
		return string(content), false
	}
	cut := maxContentWindow
	for cut > 0 && !utf8.RuneStart(content[cut]) {
		cut--
	}
	return string(content[:cut]), true
}

// maskContentWindow 整体脱敏一个阅读窗口：先按长度降序显式替换复检出的命中原文
// （覆盖动态规则与 base64 解码块——maskOtherSecrets 不认识它们），再用内置强特征
// 与赋值模式兜底扫一遍。返回（脱敏内容, 目标指纹是否复检命中）。
func maskContentWindow(detector secretDetector, f Finding, window string) (string, bool) {
	matched := false
	masked := window
	if d, ok := detector.(*Detector); ok {
		item := SearchItem{Repository: f.Repository, Path: f.Path, BlobSHA: f.BlobSHA,
			HTMLURL: f.HTMLURL, Fragments: []string{window}}
		matches := d.RevealValues(item)
		// 长值优先替换：避免短值的替换边界吞掉长值的一部分，产生残余明文。
		sort.Slice(matches, func(i, j int) bool { return len(matches[i].raw) > len(matches[j].raw) })
		for _, m := range matches {
			if m.raw == "" {
				continue
			}
			if m.fingerprint == f.Fingerprint {
				matched = true
			}
			masked = strings.ReplaceAll(masked, m.raw, "<redacted:"+m.kind+">")
		}
	}
	return maskOtherSecrets(masked), matched
}
