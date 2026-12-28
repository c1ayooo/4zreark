package kernel

// 4zrecon v0.2.0 下沉 API 的接线壳。推演 / 条目名 / URL 解析这三组纯函数自
// 4zreark service/intel_poc_service.go 下沉为内核导出 API（intel.DeriveHTTPPairs、
// source.CleanArchiveName、ghintel.ParseRepoURL，同作者 2026-12-28）；宿主侧
// 通过本包的别名与一行转发调用它们，service 层不新增对 4zrecon 的直接 import
// （AGENTS §5：新代码只在 internal/kernel 调内核）。

import (
	"github.com/c1ayooo/4zrecon/ghintel"
	"github.com/c1ayooo/4zrecon/intel"
	"github.com/c1ayooo/4zrecon/source"
)

// HTTPPair 是一条静态推演出的 HTTP 报文（字段见内核 intel/httppair.go：
// TemplateID / Title / Variables / RawRequest / Expected / MatchRules / Curl /
// DedupKey），宿主据此落 vuln_intel_http_pairs 与展示。
type HTTPPair = intel.HTTPPair

// ErrNoHTTPBlock 表示模板没有 http 请求段（dns / network / headless /
// workflow），调用方按「不适用」静默跳过；别名内核 intel.ErrNoHTTPBlock。
var ErrNoHTTPBlock = intel.ErrNoHTTPBlock

// DeriveHTTPPairs 从一份 nuclei 模板静态推演 HTTP 报文（规则推演，不发包）。
// 转发内核 intel.DeriveHTTPPairs；落库与快照遍历仍在 service/intel_poc_service.go。
func DeriveHTTPPairs(content []byte) ([]*HTTPPair, error) {
	return intel.DeriveHTTPPairs(content)
}

// ParseRepoURL 从任意 GitHub URL 抽 owner/repo 与仓库内子路径（github.com/o/r、
// …/tree/branch/sub、…/blob/branch/sub/file.go，也接受裸 "owner/repo" 形态）。
// 转发内核 ghintel.ParseRepoURL；ok=false 表示不是可识别的 GitHub 仓库地址。
func ParseRepoURL(raw string) (fullName, subPath string, ok bool) {
	return ghintel.ParseRepoURL(raw)
}

// CleanArchiveName 过滤 tar 条目名：拒绝绝对路径、`..` 段与 Windows 盘符；
// codeload tarball 恒有 `<repo>-<ref>/` 顶层目录，通过后剥离它，返回仓库内
// 相对路径。无法安全归一的条目返回空串（调用方跳过）。转发内核
// source.CleanArchiveName，与内核 ExtractTarball 同一套解析口径。
func CleanArchiveName(name string) string {
	return source.CleanArchiveName(name)
}

// RedactAuth 脱敏错误信息里的凭据（token、Basic 认证、URL 用户信息一类），转发
// 内核 intel.RedactAuth（4zrecon v0.2.0 起下沉）。发布类 git 错误写日志前必须
// 过它（AGENTS §2 硬规则 6：凭据不回显）。
func RedactAuth(s string) string {
	return intel.RedactAuth(s)
}
