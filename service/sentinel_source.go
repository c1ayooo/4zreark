package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// CommitSentinel 采集层：bare mirror + fetch + rev-list + show（v0.3 §7.1）。
//
// 安全约束：
//   - 全程 exec.CommandContext 直传参数，不经过 shell；
//   - clone_url 只接受 https 且 host 在白名单内，查询参数与 userinfo 一律剥离
//     （否则 https://token@host 会把凭据写进 mirror 的 config）；
//   - mirror 目录由 repo_id 生成，不拼接用户输入。

// SentinelSource 负责把远程仓库同步成本地 mirror 并解析提交。
type SentinelSource struct {
	store *repo.Sentinel
	cfg   config.SentinelConfig
}

// NewSentinelSource 构造采集服务。
func NewSentinelSource(cfg config.SentinelConfig) *SentinelSource {
	cfg.Normalize()
	return &SentinelSource{store: repo.Default().Sentinel(), cfg: cfg}
}

// SentinelConfigView 是暴露给 API 层的只读配置快照。
type SentinelConfigView struct {
	Enabled            bool     `json:"enabled"`
	CloneHosts         []string `json:"clone_hosts"`
	CollectIntervalMin int      `json:"collect_interval_minutes"`
	JudgeModel         string   `json:"judge_model"`
}

// SentinelConfig 返回当前哨兵配置（未加载配置时给安全默认值）。
func SentinelConfig() SentinelConfigView {
	loaded := config.Loaded()
	if loaded == nil {
		return SentinelConfigView{CloneHosts: []string{"github.com"}}
	}
	cfg := loaded.Sentinel
	cfg.Normalize()
	return SentinelConfigView{
		Enabled:            cfg.Enabled,
		CloneHosts:         cfg.CloneHosts,
		CollectIntervalMin: cfg.CollectIntervalMin,
		JudgeModel:         cfg.JudgeModel,
	}
}

// CollectResult 是一次采集的统计。
type CollectResult struct {
	RunID     int64  `json:"run_id"`
	RepoID    string `json:"repo_id"`
	Found     int    `json:"found"`
	Inserted  int    `json:"inserted"`
	Skipped   int    `json:"skipped"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

// SentinelGitError 表示 git 命令失败（区分「配置问题」与「网络问题」）。
type SentinelGitError struct {
	Args   []string
	Stderr string
	Err    error
}

// reSentinelAuthHeader 匹配 git -c http.extraheader 里的 basic 认证头。
// 认证参数里带着 base64 的 GitHub token，错误字符串会落库（repo.last_error）、
// 进运行事件、推 IM——不脱敏等于把 token 明文送到所有通知渠道。
var reSentinelAuthHeader = regexp.MustCompile(`(?i)AUTHORIZATION[^\s]*\s+basic\s+[A-Za-z0-9+/=]+`)

// redactSentinelAuth 从任何要进日志/错误/通知的字符串里抹掉 basic 认证头
// （与 template_publisher.redactAuth 同一形态，两处共用同一正则语义）。
func redactSentinelAuth(s string) string {
	return reSentinelAuthHeader.ReplaceAllString(s, "AUTHORIZATION: basic [已脱敏]")
}

func (e *SentinelGitError) Error() string {
	msg := redactSentinelAuth(strings.TrimSpace(e.Stderr))
	if len(msg) > 400 {
		msg = msg[:400] + "..."
	}
	return fmt.Sprintf("git %s 失败: %v %s", redactSentinelAuth(strings.Join(e.Args, " ")), e.Err, msg)
}

func (e *SentinelGitError) Unwrap() error { return e.Err }

// ValidateCloneURL 校验并规范化 clone url。
func ValidateCloneURL(raw string, hosts []string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("clone_url 不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("clone_url 非法: %v", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("clone_url 只支持 https://")
	}
	if u.User != nil {
		return "", errors.New("clone_url 不能内嵌用户名/令牌")
	}
	host := strings.ToLower(u.Hostname())
	allowed := false
	for _, h := range hosts {
		if host == strings.ToLower(strings.TrimSpace(h)) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("clone_url 主机 %s 不在白名单 %v 内", host, hosts)
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

// MirrorPath 返回某仓库的 mirror 路径（由 id 生成，不拼接用户输入）。
func (s *SentinelSource) MirrorPath(repoID string) string {
	return filepath.Join(s.cfg.MirrorDir, repoID+".git")
}

// reSentinelRevision 只接受十六进制 SHA（6~64 位）。会话创建、文件树/文件读取
// 等入口的版本参数一律先过这道闸：不接受 rev 语法（^ ~ : .. 等元字符），
// 避免把版本元字符拼进 git 参数后读 到镜像里预期之外的对象。
var reSentinelRevision = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)

func validateRevision(sha string) error {
	if !reSentinelRevision.MatchString(strings.TrimSpace(sha)) {
		return fmt.Errorf("非法提交版本: %q", sha)
	}
	return nil
}

// sentinelBlobLimit 是文件读取的默认字节上限（API/MCP 查看与审计工具共用）。
const sentinelBlobLimit = 256 << 10

// ReadCommitFile 从本地 bare mirror 读某提交下的单个文件内容（高危深审用）。
// 只做本地 git show，不 checkout 工作区、不联网；limit 字节截断防超大文件。
// path 来自已落库 diff 的文件路径，仍拒绝绝对路径与 .. 以防意外。
func (s *SentinelSource) ReadCommitFile(ctx context.Context, repoID, sha, path string, limit int64) (string, error) {
	if err := validateRevision(sha); err != nil {
		return "", err
	}
	return s.readBlob(ctx, repoID, sha, path, limit)
}

// ReadFileAtParent 读 sha 的父提交（sha~1）里的同路径文件，供修复前后对照。
// 父提交不存在（根提交）时由 git 报错原样返回。
func (s *SentinelSource) ReadFileAtParent(ctx context.Context, repoID, sha, path string, limit int64) (string, error) {
	if err := validateRevision(sha); err != nil {
		return "", err
	}
	return s.readBlob(ctx, repoID, sha+"~1", path, limit)
}

// readBlob 是 (revision:path) 的统一读取管道：path 校验 → mirror 校验 → git show。
// revision 必须先经 validateRevision（ReadCommitFile/ReadFileAtParent 各自负责）。
func (s *SentinelSource) readBlob(ctx context.Context, repoID, revision, path string, limit int64) (string, error) {
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return "", fmt.Errorf("非法文件路径: %q", path)
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return "", fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	out, err := runGit(ctx, mirror, "-c", "core.quotepath=false", "show", revision+":"+path)
	if err != nil {
		return "", err
	}
	if limit > 0 && int64(len(out)) > limit {
		out = out[:limit] + "\n…（深审读取截断）"
	}
	return out, nil
}

// SentinelTreeEntry 是文件树里的一个 blob 条目。
type SentinelTreeEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// ListTree 递归列出某提交下的文件（只返回 blob，符号链接/子模块跳过），
// pathPrefix 非空时做前缀过滤。-z + core.quotepath=false 保证特殊/UTF-8 路径
// 原样解析；limit 截断防超大仓库，truncated=true 表示还有更多条目。
func (s *SentinelSource) ListTree(ctx context.Context, repoID, sha, pathPrefix string, limit int) ([]SentinelTreeEntry, bool, error) {
	if err := validateRevision(sha); err != nil {
		return nil, false, err
	}
	if pathPrefix != "" && (strings.HasPrefix(pathPrefix, "/") || strings.Contains(pathPrefix, "..")) {
		return nil, false, fmt.Errorf("非法路径前缀: %q", pathPrefix)
	}
	if limit <= 0 {
		limit = 2000
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return nil, false, fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	args := []string{"-c", "core.quotepath=false", "ls-tree", "-r", "--long", "-z", sha}
	if pathPrefix != "" {
		args = append(args, "--", pathPrefix)
	}
	out, err := runGit(ctx, mirror, args...)
	if err != nil {
		return nil, false, err
	}
	entries := make([]SentinelTreeEntry, 0, 128)
	truncated := false
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		tab := strings.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		// --long 格式：mode type object size TAB path；size 对 blob 恒为数字
		meta := strings.Fields(rec[:tab])
		if len(meta) < 4 || meta[1] != "blob" {
			continue
		}
		size, _ := strconv.ParseInt(meta[3], 10, 64)
		entries = append(entries, SentinelTreeEntry{Path: rec[tab+1:], Size: size})
		if len(entries) >= limit {
			truncated = true
			break
		}
	}
	return entries, truncated, nil
}

// SentinelGrepHit 是字面量检索的一行命中。
type SentinelGrepHit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// GrepAt 在某提交的树里做字面量检索（git grep --fixed-strings，pattern 单参数直传
// 不经 shell、无正则语义）。git grep 退出码 1 表示无命中，按空结果处理而非报错。
func (s *SentinelSource) GrepAt(ctx context.Context, repoID, sha, pattern, pathPrefix string, limit int) ([]SentinelGrepHit, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, errors.New("检索词不能为空")
	}
	if err := validateRevision(sha); err != nil {
		return nil, err
	}
	if pathPrefix != "" && (strings.HasPrefix(pathPrefix, "/") || strings.Contains(pathPrefix, "..")) {
		return nil, fmt.Errorf("非法路径前缀: %q", pathPrefix)
	}
	if limit <= 0 {
		limit = 200
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return nil, fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	args := []string{"-c", "core.quotepath=false", "grep", "-nI", "--fixed-strings", "-e", pattern, sha}
	if pathPrefix != "" {
		args = append(args, "--", pathPrefix)
	}
	out, err := runGit(ctx, mirror, args...)
	if err != nil {
		// 退出码 1 = 没有匹配，属正常空结果
		var gitErr *SentinelGitError
		if errors.As(err, &gitErr) {
			var ee *exec.ExitError
			if errors.As(gitErr.Err, &ee) && ee.ExitCode() == 1 {
				return []SentinelGrepHit{}, nil
			}
		}
		return nil, err
	}
	hits := make([]SentinelGrepHit, 0, 32)
	prefix := sha + ":"
	for _, line := range splitLines(out) {
		rest, ok := strings.CutPrefix(line, prefix) // rest = path:line:text
		if !ok {
			continue
		}
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			continue
		}
		linePart, text, found := strings.Cut(rest[colon+1:], ":")
		if !found {
			continue
		}
		lineNo, err := strconv.Atoi(linePart)
		if err != nil {
			continue
		}
		hits = append(hits, SentinelGrepHit{Path: rest[:colon], Line: lineNo, Text: text})
		if len(hits) >= limit {
			break
		}
	}
	return hits, nil
}

// ChangedFiles 列出 base..sha 之间变更的文件路径（增量审计的受影响面输入）。
func (s *SentinelSource) ChangedFiles(ctx context.Context, repoID, baseSHA, sha string, limit int) ([]string, error) {
	if err := validateRevision(baseSHA); err != nil {
		return nil, err
	}
	if err := validateRevision(sha); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 500
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return nil, fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	out, err := runGit(ctx, mirror, "-c", "core.quotepath=false",
		"diff", "--name-only", baseSHA+".."+sha)
	if err != nil {
		return nil, err
	}
	files := splitLines(out)
	if len(files) > limit {
		files = files[:limit]
	}
	return files, nil
}

// CommitExists 校验 sha 在 mirror 里存在（会话创建与链路落发现前的守卫）。
func (s *SentinelSource) CommitExists(ctx context.Context, repoID, sha string) error {
	if err := validateRevision(sha); err != nil {
		return err
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	_, err := runGit(ctx, mirror, "cat-file", "-e", sha+"^{commit}")
	return err
}

// FileExistsAt 校验 (sha:path) 在 mirror 里存在（sink/链路节点硬校验：
// 模型给的路径必须真能在目标提交读到，防幻觉路径进证据链）。
func (s *SentinelSource) FileExistsAt(ctx context.Context, repoID, sha, path string) error {
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return fmt.Errorf("非法文件路径: %q", path)
	}
	if err := validateRevision(sha); err != nil {
		return err
	}
	mirror := s.MirrorPath(repoID)
	if _, err := os.Stat(mirror); err != nil {
		return fmt.Errorf("mirror 不存在（仓库未采集或已清理）: %w", err)
	}
	_, err := runGit(ctx, mirror, "cat-file", "-e", sha+":"+path)
	return err
}

// EnsureCommitRecord 把 mirror 里的提交补进 commit 表：审计目标可能超出采集范围
// （mirror 有完整历史，commit 表只落采集窗口内的提交），而 finding 需要 commit
// 外键。状态写 skipped/audit_snapshot——不进 CommitSentinel 判定管线。已存在时直接返回。
func (s *SentinelSource) EnsureCommitRecord(ctx context.Context, repoID, sha string) (*repo.GitCommit, error) {
	if err := validateRevision(sha); err != nil {
		return nil, err
	}
	if c, err := s.store.GetCommitBySHA(ctx, repoID, sha); err == nil {
		return c, nil
	}
	mirror := s.MirrorPath(repoID)
	commit, err := s.readCommit(ctx, mirror, repoID, sha)
	if err != nil {
		return nil, err
	}
	commit.Score = ScoreCommit(commit.Subject, ParseDiff(commit.Diff))
	id, _, err := s.store.InsertCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	commit.ID = id
	_ = s.store.MarkCommitStatus(ctx, id, "skipped", "audit_snapshot")
	commit.Status = "skipped"
	commit.SkipReason = "audit_snapshot"
	return commit, nil
}

// Collect 同步单个仓库并落库新提交。
func (s *SentinelSource) Collect(ctx context.Context, repoID string) (*CollectResult, error) {
	started := time.Now()
	r, err := s.store.GetRepo(ctx, repoID)
	if err != nil {
		return nil, err
	}

	// mirror 已就绪（上传仓库在导入时预置、普通仓库早已克隆）时跳过 https 校验：
	// 增量读取全在本地 mirror 上，clone_url 只是首次克隆才需要的远端地址。
	branch := r.EffectiveBranch()
	mirror := s.MirrorPath(r.ID)
	var cloneURL string
	if _, statErr := os.Stat(mirror); statErr != nil {
		cloneURL, err = ValidateCloneURL(r.CloneURL, s.cfg.CloneHosts)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errSentinelConfig, err)
		}
	}

	result := &CollectResult{RepoID: r.ID}
	runID, runErr := s.store.CreateRun(ctx, &repo.SentinelRun{
		RunType: "collect", RepoID: &r.ID, Status: "running",
	})
	if runErr != nil {
		log.Printf("[Sentinel] 创建采集批次失败 repo=%s: %v", r.ID, runErr)
	}
	result.RunID = runID
	now := time.Now()
	_ = s.store.UpdateRun(ctx, runID, map[string]interface{}{"started_at": now})
	s.emit(ctx, runID, "info", "collect_start", "开始采集 "+r.FullName, nil)

	found, inserted, skipped, err := s.syncMirror(ctx, r, cloneURL, mirror, branch, result)
	if err != nil {
		_ = s.store.MarkRepoChecked(ctx, r.ID, "", err.Error())
		s.emit(ctx, runID, "error", "collect_failed", err.Error(), map[string]interface{}{"repo": r.FullName})
		_ = s.store.UpdateRun(ctx, runID, map[string]interface{}{
			"status": "failed", "error": err.Error(), "finished_at": time.Now(),
			"total": found, "processed": found, "failed": 1,
		})
		return result, err
	}

	result.Found = found
	result.Inserted = inserted
	result.Skipped = skipped
	result.ElapsedMS = time.Since(started).Milliseconds()
	_ = s.store.MarkRepoChecked(ctx, r.ID, "", "")
	s.emit(ctx, runID, "info", "collect_done",
		fmt.Sprintf("采集完成：发现 %d 个提交，新增 %d 个", found, inserted), nil)
	_ = s.store.UpdateRun(ctx, runID, map[string]interface{}{
		"status": "completed", "total": found, "processed": found, "finished_at": time.Now(),
	})
	return result, nil
}

// syncMirror 准备 mirror 并逐个提交解析落库。
func (s *SentinelSource) syncMirror(ctx context.Context, r *repo.GitRepo, cloneURL, mirror, branch string, result *CollectResult) (found, inserted, skipped int, err error) {
	if err = os.MkdirAll(s.cfg.MirrorDir, 0o755); err != nil {
		return 0, 0, 0, fmt.Errorf("创建 mirror 目录失败: %w", err)
	}

	// git 认证走统一解析器 git_auth 档（GitHubTokenAuthArgs 内部：检索池 rr 轮转
	// → 仓库访问令牌链兜底），认证走 http.extraheader（token 只在单次命令行，
	// 不落 mirror 的 remote 配置）；全空回退匿名克隆。
	authArgs := GitHubTokenAuthArgs(ctx)

	if _, statErr := os.Stat(mirror); statErr != nil {
		if cloneURL == "" {
			return 0, 0, 0, fmt.Errorf("%w: mirror 不存在且 clone_url 为空（上传仓库的 mirror 被删除）", errSentinelConfig)
		}
		args := append([]string{}, authArgs...)
		args = append(args, "clone", "--bare", "--quiet", cloneURL, mirror)
		if _, gitErr := runGit(ctx, "", args...); gitErr != nil {
			return 0, 0, 0, gitErr
		}
	} else if cloneURL != "" {
		// cloneURL == "" 表示上传仓库的静态快照：mirror 即最终状态，无需 fetch。
		args := append([]string{}, authArgs...)
		args = append(args, "fetch", "--prune", "--quiet", "origin",
			"+refs/heads/*:refs/heads/*")
		if _, gitErr := runGit(ctx, mirror, args...); gitErr != nil {
			return 0, 0, 0, gitErr
		}
	}

	ref := "refs/heads/" + branch
	if _, gitErr := runGit(ctx, mirror, "rev-parse", "--verify", "--quiet", ref); gitErr != nil {
		return 0, 0, 0, fmt.Errorf("%w: 分支 %s 不存在", errSentinelConfig, branch)
	}

	shas, err := s.listShas(ctx, mirror, ref, r.LastCommitSHA)
	if err != nil {
		return 0, 0, 0, err
	}
	found = len(shas)

	// lastPersisted：最后一个确定落库（新插入或去重命中）的提交。解析/写入失败时
	// 它停在失败点之前，基线只推进到已入库的位置，失败的提交下一轮采集会重试；
	// 已入库的会被 InsertCommit 去重跳过，重试不产生副作用。全部失败时不推进，
	// 避免「解析报错 → 基线照推 → 整批提交静默丢失」（git>=2.43 --patch=1 事故的教训）。
	lastPersisted := ""
	for _, sha := range shas {
		commit, perr := s.readCommit(ctx, mirror, r.ID, sha)
		if perr != nil {
			log.Printf("[Sentinel] 解析提交失败 repo=%s sha=%s: %v", r.ID, sha, perr)
			skipped++
			continue
		}
		commit.Score = ScoreCommit(commit.Subject, ParseDiff(commit.Diff))
		id, ok, ierr := s.store.InsertCommit(ctx, commit)
		if ierr != nil {
			log.Printf("[Sentinel] 写入提交失败 repo=%s sha=%s: %v", r.ID, sha, ierr)
			skipped++
			continue
		}
		if !ok {
			skipped++
		} else {
			inserted++
			s.emit(ctx, result.RunID, "info", "commit_new",
				fmt.Sprintf("%s %s", shortSHA(sha), commit.Subject), map[string]interface{}{"commit_id": id})
		}
		lastPersisted = sha
	}

	if lastPersisted != "" {
		_ = s.store.MarkRepoChecked(ctx, r.ID, lastPersisted, "")
	}
	return found, inserted, skipped, nil
}

// listShas 取待处理提交：有 last_sha 时走增量区间，否则只取最近 N 个。
func (s *SentinelSource) listShas(ctx context.Context, mirror, ref, lastSHA string) ([]string, error) {
	limit := strconv.Itoa(s.cfg.MaxCommitsPerRun)
	if lastSHA == "" {
		out, err := runGit(ctx, mirror, "rev-list", "--reverse", "--no-merges",
			"--max-count="+limit, ref)
		if err != nil {
			return nil, err
		}
		return splitLines(out), nil
	}

	// 增量：last..ref；若 last 已被强推丢弃，回退到最近 N 个，避免整仓中断。
	rng := lastSHA + ".." + ref
	out, err := runGit(ctx, mirror, "rev-list", "--reverse", "--no-merges", rng)
	if err != nil {
		out, err = runGit(ctx, mirror, "rev-list", "--reverse", "--no-merges",
			"--max-count="+limit, ref)
		if err != nil {
			return nil, err
		}
	}
	shas := splitLines(out)
	if len(shas) > s.cfg.MaxCommitsPerRun {
		shas = shas[len(shas)-s.cfg.MaxCommitsPerRun:]
	}
	return shas, nil
}

// readCommit 用一条 git show 同时取元信息与 patch。
func (s *SentinelSource) readCommit(ctx context.Context, mirror, repoID, sha string) (*repo.GitCommit, error) {
	format := "%H%x01%an%x01%ae%x01%aI%x01%s%x01%B%x02"
	out, err := runGit(ctx, mirror, "-c", "core.quotepath=false", "show",
		"--format="+format, "-p", "--no-color", "--no-ext-diff", "-U3", sha)
	if err != nil {
		return nil, err
	}

	metaPart := out
	patchPart := ""
	if idx := strings.Index(out, "\x02"); idx >= 0 {
		metaPart = out[:idx]
		patchPart = out[idx+1:]
	}
	fields := strings.Split(metaPart, "\x01")
	if len(fields) < 5 {
		return nil, errors.New("git show 输出格式异常")
	}

	committedAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(fields[3]))
	files := ParseDiff(patchPart)
	c := &repo.GitCommit{
		RepoID:       repoID,
		SHA:          strings.TrimSpace(fields[0]),
		AuthorName:   strings.TrimSpace(fields[1]),
		AuthorEmail:  strings.TrimSpace(fields[2]),
		CommittedAt:  committedAt,
		Subject:      strings.TrimSpace(fields[4]),
		Message:      strings.TrimSpace(fields[5]),
		FilesChanged: len(files),
		Diff:         patchPart,
	}
	for _, f := range files {
		c.Additions += f.Additions
		c.Deletions += f.Deletions
	}
	return c, nil
}

func (s *SentinelSource) emit(ctx context.Context, runID int64, level, kind, message string, payload map[string]interface{}) {
	if runID == 0 {
		return
	}
	ev := &repo.SentinelRunEvent{RunID: runID, Level: level, Kind: kind, Message: message}
	if len(payload) > 0 {
		if raw, err := json.Marshal(payload); err == nil {
			ev.Payload = raw
		}
	}
	if _, err := s.store.AppendRunEvent(ctx, ev); err != nil {
		log.Printf("[Sentinel] 写事件失败 run=%d: %v", runID, err)
	}
	// 采集失败旁路告警（IM + 站内通知）：批次失败只有 run 表状态，不主动发就没人知道。
	if level == "error" && kind == "collect_failed" {
		repoName, _ := payload["repo"].(string)
		notifyCollectFailed(repoName, message)
	}
}

// FileChange 是一个文件的 diff 片段。
type FileChange struct {
	Path      string
	OldPath   string
	Additions int
	Deletions int
	IsNew     bool
	IsDeleted bool
	Hunks     []DiffHunk
}

// DiffHunk 是一个 @@ 块。
type DiffHunk struct {
	Header string
	Lines  []string
}

// ParseDiff 解析 unified diff，供采集落库与 prep 装箱共用。
func ParseDiff(patch string) []FileChange {
	files := make([]FileChange, 0, 8)
	var cur *FileChange
	var hunk *DiffHunk

	flushHunk := func() {
		if cur != nil && hunk != nil {
			cur.Hunks = append(cur.Hunks, *hunk)
			hunk = nil
		}
	}
	flushFile := func() {
		flushHunk()
		if cur != nil {
			files = append(files, *cur)
			cur = nil
		}
	}

	for _, line := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushFile()
			cur = &FileChange{Path: parseDiffGitPath(line)}
		case cur == nil:
			continue
		case strings.HasPrefix(line, "@@"):
			flushHunk()
			hunk = &DiffHunk{Header: line}
		case strings.HasPrefix(line, "new file mode"):
			cur.IsNew = true
		case strings.HasPrefix(line, "deleted file mode"):
			cur.IsDeleted = true
		case strings.HasPrefix(line, "+++ "):
			if p := strings.TrimPrefix(line, "+++ b/"); p != line {
				cur.Path = p
			}
		case strings.HasPrefix(line, "--- "):
			if p := strings.TrimPrefix(line, "--- a/"); p != line {
				cur.OldPath = p
			}
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			cur.Additions++
			if hunk != nil {
				hunk.Lines = append(hunk.Lines, line)
			}
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			cur.Deletions++
			if hunk != nil {
				hunk.Lines = append(hunk.Lines, line)
			}
		default:
			if hunk != nil {
				hunk.Lines = append(hunk.Lines, line)
			}
		}
	}
	flushFile()
	return files
}

func parseDiffGitPath(line string) string {
	// diff --git a/foo/bar.go b/foo/bar.go
	parts := strings.SplitN(strings.TrimPrefix(line, "diff --git "), " b/", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return strings.TrimSpace(line)
}

func splitLines(out string) []string {
	lines := strings.Split(out, "\n")
	result := make([]string, 0, len(lines))
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			result = append(result, l)
		}
	}
	return result
}

func shortSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

// runGit 执行 git 命令（独立参数，不经 shell）。
func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	// git 消毒（与 4zrecon GitSafeEnv 同语义、本地实现，避免多一个直接 import）：
	//   - 禁交互提示 / LFS smudge；
	//   - 不读系统与全局 git config（恶意仓库或宿主配置里的 core.fsmonitor、
	//     credential helper、别名注入都从这里挡住）；
	//   - 不允许用户侧协议套件（protocol.ext 等）。
	// clone_url 已另经 https + 主机白名单校验，这里是纵深一层。
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_PROTOCOL_FROM_USER=0")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", &SentinelGitError{Args: args, Stderr: stderr.String(), Err: err}
	}
	return string(out), nil
}

// errSentinelConfig 用于区分「配置/输入不合法」与「执行失败」。
var errSentinelConfig = errors.New("提交哨兵配置错误")

// IsSentinelConfigError 供 api/mcp 层把配置/输入类错误映射为 400/取消
// （errSentinelConfig 本身不导出，判定走这条窄缝）。
func IsSentinelConfigError(err error) bool {
	return errors.Is(err, errSentinelConfig)
}
