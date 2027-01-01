package service

// 模板仓自动发布（intel-module 契约 §C.6 的 River worker 落地版，文件名按
// 交接指示为 template_publisher.go，契约 §F 变更记录已登记）。
//
// 职责：把「已归档、L1 审计通过、成熟度证据 ≥T2」的 nuclei 载体自动提交到
// 模板仓 c1ayooo/4zrecon-template 的 pocs/<CVE|VP>/ 下。流程：
//  ① 本地持久克隆 data/template-repo（ZRE_TEMPLATE_PUBLISH_DIR 覆盖）；
//     缺失则 clone，存在则 fetch --ff-only 同步，远端分叉先 ff 后 rebase，
//     都不行就跳过并记录（远端绝不留半成品，失败即 reset --hard + clean）
//     ——PoC 载体的这套 git 机制自 4zrecon v0.2.0 起下沉为 intel.Publisher，
//     publishToRepo 只组装参数；指纹发布的追加编辑流仍走本文件的 git 外壳；
//  ② 整仓校验 template.Validate（error 与 Blocking 都阻断，硬规则 9
//    「校验守门不可绕过」；换入侧 kernel.validateTemplateTree 是同一套口径，
//     推送前再拦一次，坏模板进不了共享仓）；
//  ③ git add/commit（消息注明来源漏洞与产物哈希）→ push；
//  ④ 凭据：PublishToken = ZRE_GITHUB_TOKEN → $HOME/.config/4zrecon/github.env
//     的 GH_TOKEN（与 kernel.GithubToken 同源），token 只进 http.extraheader，
//     绝不进 URL、不落盘、不落日志（硬规则 6；git 参数一律不进日志，
//     stderr 输出过 redactAuth 脱敏）。
//
// 开关：settings 键 poc_publish.enabled（交接指定键名；兼容契约的
// intel.publish.enabled），默认 false——功能关闭时 PublishArtifact 只返回
// Skipped，队列 worker 也不消费（硬规则 4「对外推送默认关闭，管理员显式
// 开启」）。并发预算与优雅停机链的挂接归集成修复工（契约 §C.11/F.1），
// 本文件只提供 Start/Stop 与手动触发入口。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zrecon/intel"
	"github.com/c1ayooo/4zrecon/template"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
)

// 发布的配置键与常量。repo/ref 有契约默认值；本地克隆目录与 GitHub 同步
// 布局解耦（kernel.DefaultTemplateRoot 是只读的换入树，发布写的是工作克隆）。
const (
	PocPublishQueueName = "poc_publish"
	PocPublishJobKind   = "poc_publish_artifact"

	// 情报归档发布作业（载体原文 → archive/ 子树，不进扫描链）。
	IntelArchivePublishJobKind = "intel_archive_publish"

	pocPublishEnabledKey  = "poc_publish.enabled"
	pocPublishRepoKey     = "poc_publish.repo"
	pocPublishRefKey      = "poc_publish.ref"
	pocPublishLastKey     = "poc_publish.last_result"
	pocPublishEnabledAlt  = "intel.publish.enabled" // 契约 §C.12 键名，兼容读取
	pocPublishRepoAlt     = "intel.publish.repo"
	pocPublishRefAlt      = "intel.publish.ref"
	pocPublishDefaultRepo = "c1ayooo/4zrecon-template"
	pocPublishDefaultRef  = "main"
	pocPublishJobTimeout  = 20 * time.Minute
)

// IntelPublishResult 是一次发布的结论（契约 §C.6 形态）。
type IntelPublishResult struct {
	Commit     string `json:"commit"`                // 远端新 commit（空=没推成）
	Path       string `json:"path"`                  // 模板仓内路径 pocs/<CVE|VP>/<文件名>
	TemplateID string `json:"template_id,omitempty"` // 载体模板 ID（发布日志展示用）
	Title      string `json:"title,omitempty"`       // 载体标题（发布日志展示用）
	Validated  bool   `json:"validated"`             // template.Validate 通过
	Skipped    string `json:"skipped,omitempty"`     // 非空=跳过原因
}

// pocPublishGitMu 序列化对同一份本地克隆的 git 操作（包级锁：TriggerPublish
// 每次新建服务实例，队列多 worker 也不并发推同一份克隆）。
var pocPublishGitMu sync.Mutex

// IntelPublishService 是模板仓发布的编排入口。零值即生产形态；测试可注入
// tokenFn / validateFn / remoteURL / cloneDir / settingsFn 五个接缝离线跑 git 流程。
type IntelPublishService struct {
	// tokenFn 解析发布凭据；默认 PublishToken（库内加密值 → 环境变量 → github.env，见 publish_config.go）。
	tokenFn func(ctx context.Context) string
	// validateFn 整仓校验；默认 4zrecon template.Validate（error/Blocking 阻断）。
	validateFn func(dir string) error
	// remoteURL 返回远端仓地址；默认 https://github.com/<repo>.git（测试注入本地 bare 仓）。
	remoteURL func(repoFullName string) string
	// cloneDir 本地工作克隆；默认 data/template-repo（环境变量覆盖）。
	cloneDir string
	// settingsFn 读设置表；默认 vuln_intel_settings（测试注入固定键值）。
	settingsFn func(ctx context.Context) (map[string]string, error)
}

func NewIntelPublishService() *IntelPublishService {
	return &IntelPublishService{
		tokenFn:    PublishToken,
		validateFn: defaultPublishValidate,
		remoteURL:  defaultPublishRemoteURL,
		cloneDir:   pocPublishCloneDir(),
		settingsFn: defaultPublishSettings,
	}
}

func pocPublishCloneDir() string {
	if p := strings.TrimSpace(os.Getenv("ZRE_TEMPLATE_PUBLISH_DIR")); p != "" {
		return p
	}
	return filepath.Join("data", "template-repo")
}

// defaultPublishValidate 与 kernel.validateTemplateTree 同口径：4zrecon
// template.Validate，error（目录缺失/解析失败）与 Report.Errors 都阻断。
func defaultPublishValidate(dir string) error {
	rep, err := template.Validate(dir, template.Options{Bindings: true})
	if err != nil {
		return err
	}
	if rep.Blocking() {
		msgs := rep.Errors
		if len(msgs) > 5 {
			msgs = append(msgs[:5], fmt.Sprintf("…共 %d 条", len(rep.Errors)))
		}
		return fmt.Errorf("模板校验发现 %d 个阻断错误: %s", len(rep.Errors), strings.Join(msgs, "; "))
	}
	return nil
}

func defaultPublishRemoteURL(repoFullName string) string {
	return "https://github.com/" + repoFullName + ".git"
}

func defaultPublishSettings(ctx context.Context) (map[string]string, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	return r.Intels().GetSettings(ctx)
}

// PocPublishEnabled 返回模板仓发布总闸（poc_publish.enabled / 兼容
// intel.publish.enabled）当前是否开启。读设置失败按关闭处理——对外推送默认关，
// 自动入队路径据此直接跳过，避免生成毫无信息量的“功能关闭/跳过”发布日志。
func PocPublishEnabled(ctx context.Context) bool {
	if repo.Default() == nil {
		return false
	}
	kv, err := defaultPublishSettings(ctx)
	if err != nil {
		return false
	}
	return kv[pocPublishEnabledKey] == "true" || kv[pocPublishEnabledAlt] == "true"
}

func (s *IntelPublishService) settings(ctx context.Context) (map[string]string, error) {
	if s.settingsFn != nil {
		return s.settingsFn(ctx)
	}
	return defaultPublishSettings(ctx)
}

// PublishToken 与发布配置移到 publish_config.go（2026-12-25 起令牌三级回退：
// 库内加密值 → ZRE_PUBLISH_TOKEN → kernel.GithubToken）。

// publishConfig 是一次发布的生效配置。
type publishConfig struct {
	Enabled bool
	Repo    string
	Ref     string
}

func (s *IntelPublishService) publishConfig(ctx context.Context) (publishConfig, error) {
	kv, err := s.settings(ctx)
	if err != nil {
		return publishConfig{}, err
	}
	cfg := publishConfig{
		Enabled: kv[pocPublishEnabledKey] == "true" || kv[pocPublishEnabledAlt] == "true",
		Repo:    firstNonEmptyString(kv[pocPublishRepoKey], kv[pocPublishRepoAlt], pocPublishDefaultRepo),
		Ref:     firstNonEmptyString(kv[pocPublishRefKey], kv[pocPublishRefAlt], pocPublishDefaultRef),
	}
	return cfg, nil
}

var publishDirKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)

// PublishArtifact 把一个载体发布到模板仓（契约 §C.6 主入口）。闸门按序：
// 功能开关 → nuclei 载体 → L1 审计 pass → T2 证据（有 pass 载体且有快照，
// 与 SetEvidenceMaturity 的 T2 判据同源）→ 已归档快照 → 模板解析 → git 流程。
// 任何一闸不过返回 Skipped（不是错误）；git/校验失败返回错误。
func (s *IntelPublishService) PublishArtifact(ctx context.Context, pocID int64) (*IntelPublishResult, error) {
	return s.PublishArtifactWithContext(ctx, pocID, "")
}

// PublishArtifactWithContext 带 VP 上下文的发布：vpID 非空时用它解析目标
// 目录（pocs/<CVE|VP>/）；为空时退回模板自身的 classification.cve-id。
// 队列 worker 从管道带 vpID 入队；手动触发（UI 在实体详情页）同样有 vpID。
func (s *IntelPublishService) PublishArtifactWithContext(ctx context.Context, pocID int64, vpID string) (*IntelPublishResult, error) {
	res := &IntelPublishResult{}
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		res.Skipped = "功能关闭（" + pocPublishEnabledKey + "=false，硬规则 4：对外推送默认关闭）"
		return s.recordResult(ctx, res), nil
	}

	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	poc, err := r.IntelPocs().GetPoc(ctx, pocID)
	if err != nil {
		return nil, err
	}
	// 模板仓 pocs/ 是 nuclei 模板树，脚本类载体不进（放行会污染 Validate）。
	if poc.Kind != "nuclei_yaml" {
		res.Skipped = "仅 nuclei 模板载体可发布，该载体是 " + poc.Kind
		return s.recordResult(ctx, res), nil
	}
	if poc.AuditState != "pass" {
		res.Skipped = "审计未通过（audit_state=" + poc.AuditState + "），未验证的产物不可发布（硬规则 5）"
		return s.recordResult(ctx, res), nil
	}
	// T2 证据闸门：与 repo.SetEvidenceMaturity 的 DB 判据同源——本实体至少
	// 一份「pass + 有快照」载体（即归并器/管道判 T2 的同一证据）。已 T2+
	// 的实体必满足；反例（审计 pass 却被判了更高档但没有归档证据）按保守
	// 处理直接跳过。
	archived, err := r.IntelPocs().CountArchivedByIntel(ctx, []int64{poc.IntelID})
	if err != nil {
		return nil, err
	}
	if archived[poc.IntelID] < 1 {
		res.Skipped = "T2 证据不足（无已归档且审计通过的载体），maturity<2 不可发布"
		return s.recordResult(ctx, res), nil
	}
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		res.Skipped = "载体没有归档快照"
		return s.recordResult(ctx, res), nil
	}

	// 读快照里第一份模板文件（writeArchiveFiles 只存白名单文本，yaml 按名
	// 排序取第一个 .yaml）。
	content, _, err := readTemplateFromSnapshot(snaps[0].StoragePath)
	if err != nil {
		res.Skipped = err.Error()
		return s.recordResult(ctx, res), nil
	}
	parsed, err := parseTemplate(content, fmt.Sprintf("publish-poc-%d", pocID))
	if err != nil {
		res.Skipped = "模板解析失败: " + err.Error()
		return s.recordResult(ctx, res), nil
	}

	// 目标目录键：CVE 优先（模板 classification 或实体 CVE），缺 CVE 用 VP。
	dirKey := publishDirKey(parsed.poc.CVEID, vpID)
	if dirKey == "" {
		res.Skipped = "无法确定目标目录（模板无 cve-id 且缺 VP 编号）"
		return s.recordResult(ctx, res), nil
	}
	if !publishDirKeyRe.MatchString(dirKey) {
		res.Skipped = "目标目录键不合法: " + dirKey
		return s.recordResult(ctx, res), nil
	}
	target := filepath.ToSlash(filepath.Join("pocs", dirKey, parsed.templateID+".yaml"))

	commit, err := s.publishToRepo(ctx, publishTarget{
		cfg:        cfg,
		dirKey:     dirKey,
		filePath:   target,
		content:    string(content),
		message:    publishCommitMessage(parsed.templateID, dirKey, poc, snaps[0].SHA256),
		templateID: parsed.templateID,
	})
	if err != nil {
		return nil, err
	}
	res.Commit = commit
	res.Path = target
	res.TemplateID = parsed.templateID
	res.Title = poc.Title
	res.Validated = true
	log.Printf("[IntelPublish] 发布完成 poc=%d path=%s commit=%s", pocID, target, shortPublishSHA(commit))
	return s.recordResult(ctx, res), nil
}

// publishDirKey 定目标目录：CVE（模板 classification 或调用方实体的 CVE）
// 优先，缺 CVE 用 VP 编号。
func publishDirKey(cves []string, vpID string) string {
	for _, c := range cves {
		c = strings.TrimSpace(c)
		if c != "" && publishDirKeyRe.MatchString(c) {
			return c
		}
	}
	vpID = strings.TrimSpace(vpID)
	if vpID != "" && publishDirKeyRe.MatchString(vpID) {
		return vpID
	}
	return ""
}

// publishTarget 是一次 git 发布的输入（与 DB 解耦，便于离线测试 git 流程）。
type publishTarget struct {
	cfg        publishConfig
	dirKey     string
	filePath   string // 仓库内路径 pocs/<key>/<id>.yaml
	content    string
	message    string
	templateID string
	// cleanDir 覆盖 Publisher 的整仓清理目录（默认 pocs/<dirKey>；归档分支
	// 用 archive/<key>，写文件路径同理由 filePath 指定）。
	cleanDir string
}

// publishToRepo 执行完整 git 发布（PoC 载体：整文件写入形态）。git 机制自
// 4zrecon v0.2.0 起下沉为 intel.Publisher（自本文件同名流程逐条对齐下沉：
// ensure clone → fetch/--ff-only 同步（分叉先 rebase，不行跳过）→ 写文件 →
// 内容一致跳过 → 整仓校验 → add/commit → push（一次非快进重试）→ 失败即
// reset --hard + clean 恢复，不留半成品），本文件只组装发布参数——闸门链
// （开关/审计/T2 证据/目录键/提交消息）在 PublishArtifactWithContext，token
// 三级回退在 publish_config.go。指纹发布的「读克隆现状→追加规则」编辑流
// Publisher 覆盖不了（内核 API 只收整文件内容），那半套 git 外壳仍在
// fingerprint_publish.go 用的本文件 ensureClone/syncBranch/gitOut 一组。
func (s *IntelPublishService) publishToRepo(ctx context.Context, t publishTarget) (string, error) {
	pocPublishGitMu.Lock()
	defer pocPublishGitMu.Unlock()

	dir := s.cloneDir
	if dir == "" {
		dir = pocPublishCloneDir()
	}
	remote := s.remoteURL
	if remote == nil {
		remote = defaultPublishRemoteURL
	}
	token := ""
	if s.tokenFn != nil {
		token = strings.TrimSpace(s.tokenFn(ctx))
	}
	pub := &intel.Publisher{
		CloneDir:  dir,
		RemoteURL: remote(t.cfg.Repo),
		Ref:       t.cfg.Ref,
		Token:     token,
		// 提交身份沿用宿主版（内核默认是 4zrecon）。
		CommitName:  "4zreark",
		CommitEmail: "4zreark@localhost",
		Validate:    s.validateFn,
	}
	cleanDir := t.cleanDir
	if cleanDir == "" {
		cleanDir = filepath.ToSlash(filepath.Join("pocs", t.dirKey))
	}
	return pub.Publish(ctx, intel.PublishTarget{
		Path:      t.filePath,
		Content:   t.content,
		Message:   t.message,
		CleanPath: cleanDir,
	})
}

// ensureClone 保证本地工作克隆存在且指向目标分支。
func (s *IntelPublishService) ensureClone(ctx context.Context, dir, remoteURL, ref, token string) error {
	if fi, err := os.Stat(filepath.Join(dir, ".git")); err == nil && fi.IsDir() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return fmt.Errorf("创建克隆父目录失败: %w", err)
	}
	// 半成品克隆清理后重来。
	_ = os.RemoveAll(dir)
	_, err := s.gitOut(ctx, "", remoteURL, token, "clone", "--branch", ref, "--single-branch", remoteURL, dir)
	if err != nil {
		return fmt.Errorf("克隆模板仓失败: %w", err)
	}
	log.Printf("[IntelPublish] 已克隆模板仓（ref=%s）", ref)
	return nil
}

// syncBranch fetch --ff-only 同步本地分支；分叉时先试 rebase（本地未推的
// 发布提交重放到远端最新之上），rebase 冲突则放弃并恢复（返回错误，调用方
// 记录跳过）。持久克隆里只应有本服务的发布提交，rebase 冲突极罕见。
func (s *IntelPublishService) syncBranch(ctx context.Context, dir, remoteURL, ref, token string) error {
	if _, err := s.gitOut(ctx, dir, remoteURL, token, "fetch", "origin", ref); err != nil {
		return fmt.Errorf("fetch 失败: %w", err)
	}
	if _, err := s.gitOut(ctx, dir, remoteURL, token, "merge", "--ff-only", "origin/"+ref); err == nil {
		return nil
	}
	// 本地领先（有未推提交）时 --ff-only 会失败：此时先确认本地包含远端
	//（git merge-base --is-ancestor），领先则直接返回（等 push）。
	if _, err := s.gitOut(ctx, dir, remoteURL, token, "merge-base", "--is-ancestor", "origin/"+ref, "HEAD"); err == nil {
		return nil
	}
	if _, err := s.gitOut(ctx, dir, remoteURL, token, "rebase", "origin/"+ref); err != nil {
		_, _ = s.gitOut(ctx, dir, remoteURL, token, "rebase", "--abort")
		return fmt.Errorf("远端分叉且 rebase 失败，跳过本轮发布")
	}
	return nil
}

// restoreWorktree 失败清理：回到 fetch 后的远端状态，删掉本目录的未跟踪
// 文件，保证远端与本地克隆都不留半成品（契约 §C.6 ④）。
func (s *IntelPublishService) restoreWorktree(ctx context.Context, dir, remoteURL, token, origHead, dirKey string) {
	if strings.TrimSpace(origHead) != "" {
		_, _ = s.gitOut(ctx, dir, remoteURL, token, "reset", "--hard", strings.TrimSpace(origHead))
	} else {
		_, _ = s.gitOut(ctx, dir, remoteURL, token, "reset", "--hard")
	}
	_ = s.gitClean(ctx, dir, remoteURL, token, dirKey)
}

// publishCommitMessage 生成提交消息：注明来源漏洞、载体出处与产物哈希
// （交接要求：消息注明来源漏洞与产物哈希；不含任何凭据）。
func publishCommitMessage(templateID, dirKey string, poc *repo.IntelPocRow, snapSHA string) string {
	var b strings.Builder
	b.WriteString("intel(poc): add " + templateID + " (" + dirKey + ")\n")
	b.WriteString("\n来源: 4zreark 情报载体管道（poc_publish）\n")
	if poc != nil {
		b.WriteString("载体: " + poc.Origin + " " + poc.ExternalKey + "\n")
		if poc.URL != "" {
			b.WriteString("出处: " + poc.URL + "\n")
		}
	}
	b.WriteString("载体快照: sha256:" + snapSHA + "\n")
	b.WriteString("漏洞: " + dirKey + "\n")
	b.WriteString("审计: L1 pass（发布由管理员开启 poc_publish.enabled）\n")
	return b.String()
}

// readTemplateFromSnapshot 从快照目录读第一份 .yaml 模板。
func readTemplateFromSnapshot(storagePath string) (content []byte, name string, err error) {
	dir := filepath.FromSlash(storagePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", fmt.Errorf("读快照目录失败: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".yaml" || ext == ".yml" {
				names = append(names, e.Name())
			}
		}
	}
	if len(names) == 0 {
		return nil, "", errors.New("快照里没有模板 YAML")
	}
	sort.Strings(names)
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err == nil {
			return data, n, nil
		}
	}
	return nil, "", errors.New("读快照模板失败")
}

func shortPublishSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

// ---------------------------------------------------------------- git 执行（消毒 + 凭据）

// 错误脱敏用内核 intel.RedactAuth（4zrecon v0.2.0 起；自本文件同名函数下沉，
// 抹掉 basic 认证头，硬规则 6）——指纹发布的 git 外壳经它脱敏。

// gitExtraArgs 返回带凭据与传输策略的全局参数：
//   - 消毒 -c 复用 4zrecon intel 的 GitSafeConfigFlags（关掉 ext 协议/
//     hooks/fsmonitor）；
//   - http(s) 远端 + 有 token：Authorization 只进 http.extraheader（GitHub
//     的 git over HTTPS 接受 basic base64("x-access-token:<token>")），与
//     URL/环境变量/日志完全解耦；
//   - 本地路径远端（本地镜像/测试 bare 仓）：沙箱环境把 protocol.file 挡在
//     user 之外（GitSafeEnv 的 GIT_PROTOCOL_FROM_USER=0），这里按远端范围
//     显式放开 file 传输——生产远端是 https，此分支不会命中。
func (s *IntelPublishService) gitExtraArgs(remoteURL, token string) []string {
	args := intel.GitSafeConfigFlags()
	isHTTP := strings.HasPrefix(remoteURL, "https://") || strings.HasPrefix(remoteURL, "http://")
	switch {
	case isHTTP && token != "":
		header := "AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
		args = append(args, "-c", "http.extraheader="+header)
	case !isHTTP && remoteURL != "":
		args = append(args, "-c", "protocol.file.allow=always")
	}
	return args
}

// gitOut 执行一条 git 命令并返回 stdout。参数独立传入不经 shell；环境套
// 4zrecon intel.GitSafeEnv(false)（屏蔽系统/全局 git config、禁凭据提示）；
// 错误信息过 intel.RedactAuth，绝不回显 token（硬规则 6）。
func (s *IntelPublishService) gitOut(ctx context.Context, dir, remoteURL, token string, args ...string) (string, error) {
	full := append([]string{}, s.gitExtraArgs(remoteURL, token)...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), intel.GitSafeEnv(false)...)

	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		sub := "git"
		if len(args) > 0 {
			sub = "git " + args[0]
		}
		return "", errors.New(intel.RedactAuth(fmt.Sprintf("%s 失败: %s", sub, strings.TrimSpace(stderr.String()))))
	}
	return string(out), nil
}

// gitClean 删掉指定目录键下的未跟踪文件（失败清理用）。
func (s *IntelPublishService) gitClean(ctx context.Context, dir, remoteURL, token, dirKey string) error {
	if dirKey == "" {
		return nil
	}
	_, err := s.gitOut(ctx, dir, remoteURL, token, "clean", "-fd", filepath.ToSlash(filepath.Join("pocs", dirKey)))
	return err
}

// PublishStatus 回显上次发布结果与当前配置（契约 §C.6；token 只回「已配置」
// 布尔，不回值）。
func (s *IntelPublishService) PublishStatus(ctx context.Context) (map[string]any, error) {
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"enabled":          cfg.Enabled,
		"repo":             cfg.Repo,
		"ref":              cfg.Ref,
		"token_configured": PublishToken(ctx) != "",
		"clone_dir":        pocPublishCloneDir(),
	}
	if kv, err := s.settings(ctx); err == nil {
		if raw := kv[pocPublishLastKey]; raw != "" {
			var last IntelPublishResult
			if json.Unmarshal([]byte(raw), &last) == nil {
				out["last_result"] = last
			}
		}
	}
	return out, nil
}

// recordResult 把发布结论写入 poc_publish.last_result（读侧容忍缺键/坏 JSON）。
func (s *IntelPublishService) recordResult(ctx context.Context, res *IntelPublishResult) *IntelPublishResult {
	r := repo.Default()
	if r == nil {
		return res
	}
	b, err := json.Marshal(res)
	if err != nil {
		return res
	}
	dbCtx1, cancel := dbCtx()
	defer cancel()
	if err := r.Intels().SetSetting(dbCtx1, pocPublishLastKey, string(b)); err != nil {
		log.Printf("[IntelPublish] 记录发布结果失败: %v", err)
	}
	// 发布日志落 poc_publish_log 表（此前只有 poc_publish.last_result 一个 key，
	// 发布历史无处可查——E2E 实测发现发布日志页永远为空）
	if r.Pool() != nil {
		status := "published"
		if res.Skipped != "" {
			status = "skipped"
		} else if res.Commit == "" {
			status = "failed"
		}
		templateID := firstNonEmptyString(res.TemplateID, res.Path)
		title := firstNonEmptyString(res.Title, res.TemplateID, res.Path)
		_, _ = r.Pool().Exec(dbCtx1,
			`insert into poc_publish_log (template_id, title, status, commit, path, error)
			 values ($1,$2,$3,$4,$5,$6)`,
			templateID, title, status, res.Commit, res.Path,
			firstNonEmptyString(res.Skipped, ""))
	}
	return res
}

// ---------------------------------------------------------------- River 队列（poc_publish）

// PocPublishArgs 发布一个载体。VPID 由管道/调用方带上（目标目录键的 VP
// 兜底来源）；同一载体的活跃作业按参数去重。
type PocPublishArgs struct {
	PocID int64  `json:"poc_id" river:"unique"`
	VPID  string `json:"vp_id,omitempty"`
}

// Kind 实现 river.JobArgs。
func (PocPublishArgs) Kind() string { return PocPublishJobKind }

type pocPublishWorker struct {
	river.WorkerDefaults[PocPublishArgs]
	pub *IntelPublishService
}

func (w *pocPublishWorker) Work(ctx context.Context, job *river.Job[PocPublishArgs]) error {
	res, err := w.pub.PublishArtifactWithContext(ctx, job.Args.PocID, job.Args.VPID)
	if err != nil {
		return err // 网络校验/git 瞬时错误走 River 默认退避重试
	}
	if res.Skipped != "" {
		// 跳过是结论不是失败：闸门状态（未审计/证据不足/功能关闭）不会因
		// 重试改变，取消作业避免无意义的退避循环。
		return river.JobCancel(fmt.Errorf("发布跳过: %s", res.Skipped))
	}
	return nil
}

// IntelArchivePublishArgs 情报归档产物发布作业：把载体归档原文写到模板仓
// archive/<CVE|VP>/（不进扫描链）。与 PoC 载体发布同队列串行（共用工作克隆）。
type IntelArchivePublishArgs struct {
	ConvertID int64  `json:"convert_id" river:"unique"`
	PocID     int64  `json:"poc_id"`
	VPID      string `json:"vp_id,omitempty"`
}

// Kind 实现 river.JobArgs。
func (IntelArchivePublishArgs) Kind() string { return IntelArchivePublishJobKind }

type intelArchivePublishWorker struct {
	river.WorkerDefaults[IntelArchivePublishArgs]
	pub *IntelPublishService
}

func (w *intelArchivePublishWorker) Work(ctx context.Context, job *river.Job[IntelArchivePublishArgs]) error {
	n, err := w.pub.PublishArchiveFiles(ctx, job.Args.ConvertID, job.Args.PocID, job.Args.VPID)
	if err != nil {
		return err // 网络/git 瞬时错误走 River 默认退避
	}
	if n == 0 {
		return river.JobCancel(fmt.Errorf("归档发布跳过：闸门未过或无白名单文件"))
	}
	log.Printf("[IntelPublish] 归档 %d 个文件已发布（载体 %d）", n, job.Args.PocID)
	return nil
}

var (
	pocPublishQueueMu sync.RWMutex
	pocPublishQueue   *PocPublishQueue
)

// SetDefaultPocPublishQueue 设置进程级发布队列（装配层调用）。
func SetDefaultPocPublishQueue(q *PocPublishQueue) {
	pocPublishQueueMu.Lock()
	pocPublishQueue = q
	pocPublishQueueMu.Unlock()
}

// DefaultPocPublishQueue 返回进程级发布队列；未初始化（功能关闭/未装配）时为 nil。
func DefaultPocPublishQueue() *PocPublishQueue {
	pocPublishQueueMu.RLock()
	defer pocPublishQueueMu.RUnlock()
	return pocPublishQueue
}

// PocPublishQueue 是模板仓发布的 River 客户端（照 sentinel_worker.go 模式：
// 与 ScanQueue 共用 pgxpool 与 river_job 表，只轮询 poc_publish 队列）。
type PocPublishQueue struct {
	client     *river.Client[pgx.Tx]
	pool       *pgxpool.Pool
	workerMode bool
}

// NewPocPublishQueue 初始化 River 客户端。workerMode=false 时只能入队；
// workerMode=true 时注册 pocPublishWorker 并按 workers 消费（发布含 clone/
// fetch/push，默认单 worker 串行，worktree 竞争在服务层还有 cloneMu 兜底）。
func NewPocPublishQueue(ctx context.Context, pool *pgxpool.Pool, pub *IntelPublishService, workers int, workerMode bool) (*PocPublishQueue, error) {
	if pool == nil {
		return nil, errors.New("模板发布队列缺少 PostgreSQL 连接池")
	}
	if workerMode && pub == nil {
		return nil, errors.New("worker 模式需要 IntelPublishService")
	}
	if workers < 1 {
		workers = 1
	}

	driver := riverpgxv5.New(pool)
	migrator, err := rivermigrate.New(driver, nil)
	if err != nil {
		return nil, fmt.Errorf("初始化模板发布 River 迁移器失败: %w", err)
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return nil, fmt.Errorf("执行模板发布 River 迁移失败: %w", err)
	}

	cfg := &river.Config{
		MaxAttempts:          3,
		JobTimeout:           pocPublishJobTimeout,
		RescueStuckJobsAfter: pocPublishJobTimeout + 10*time.Minute,
		SoftStopTimeout:      30 * time.Second,
	}
	if workerMode {
		workers2 := river.NewWorkers()
		river.AddWorker(workers2, &pocPublishWorker{pub: pub})
		// 指纹反哺发布（learned → fingers/）与 PoC 载体发布同队列串行：
		// 共用一份工作克隆，pocPublishGitMu 之外再加一层队列级串行。
		river.AddWorker(workers2, &fingerprintPublishWorker{pub: pub})
		// 学得词表发布（learned 路径 → dicts/dirscan/）：同队列第三种作业。
		river.AddWorker(workers2, &dictPublishWorker{pub: pub})
		// 情报归档发布（载体原文 → archive/<CVE|VP>/）：同队列第四种作业
		//（2026-12-30 情报转换链：非高危好利用的载体走归档，不进扫描链）。
		river.AddWorker(workers2, &intelArchivePublishWorker{pub: pub})
		cfg.Workers = workers2
		cfg.Queues = map[string]river.QueueConfig{
			PocPublishQueueName: {MaxWorkers: workers},
		}
	}
	client, err := river.NewClient(driver, cfg)
	if err != nil {
		return nil, fmt.Errorf("创建模板发布 River 客户端失败: %w", err)
	}
	return &PocPublishQueue{client: client, pool: pool, workerMode: workerMode}, nil
}

// Start 启动 Work 循环（非 worker 模式为空操作）。优雅停机链由集成修复工
// 把本方法的 Stop 挂到 §4.1 顺序里（契约 §C.11）。
func (q *PocPublishQueue) Start(ctx context.Context) error {
	if q == nil || !q.workerMode {
		return nil
	}
	if err := q.client.Start(ctx); err != nil {
		return fmt.Errorf("启动模板发布 River 客户端失败: %w", err)
	}
	log.Printf("[IntelPublish] River 已启动（queue=%s）", PocPublishQueueName)
	return nil
}

// Stop 停止拉取并等待在跑发布收尾（SoftStopTimeout 到点升级为取消）。
func (q *PocPublishQueue) Stop(ctx context.Context) error {
	if q == nil || !q.workerMode {
		return nil
	}
	return q.client.Stop(ctx)
}

// Enqueue 把发布作业放进队列；手动触发走 TriggerPublish（同步）或本方法。
func (q *PocPublishQueue) Enqueue(ctx context.Context, pocID int64, vpID string) error {
	if q == nil || q.client == nil {
		return errors.New("模板发布队列未初始化")
	}
	_, err := q.client.Insert(ctx, PocPublishArgs{PocID: pocID, VPID: vpID}, &river.InsertOpts{
		Queue:       PocPublishQueueName,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
			ByState: []rivertype.JobState{
				rivertype.JobStateAvailable,
				rivertype.JobStatePending,
				rivertype.JobStateRetryable,
				rivertype.JobStateRunning,
				rivertype.JobStateScheduled,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("发布作业入队失败: %w", err)
	}
	return nil
}

// EnqueueArchive 排一个情报归档发布作业（archive/ 子树，同一队列串行）。
func (q *PocPublishQueue) EnqueueArchive(ctx context.Context, convertID, pocID int64, vpID string) error {
	if q == nil || q.client == nil {
		return errors.New("模板发布队列未初始化")
	}
	_, err := q.client.Insert(ctx, IntelArchivePublishArgs{ConvertID: convertID, PocID: pocID, VPID: vpID}, &river.InsertOpts{
		Queue:       PocPublishQueueName,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
			ByState: []rivertype.JobState{
				rivertype.JobStateAvailable,
				rivertype.JobStatePending,
				rivertype.JobStateRetryable,
				rivertype.JobStateRunning,
				rivertype.JobStateScheduled,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("归档发布作业入队失败: %w", err)
	}
	return nil
}

// TriggerPublish 同步手动触发一次发布（API handler 用；不走队列，结果直接
// 返回给调用方）。开关关闭时返回 Skipped 结果而非错误。
func TriggerPublish(ctx context.Context, pocID int64, vpID string) (*IntelPublishResult, error) {
	return NewIntelPublishService().PublishArtifactWithContext(ctx, pocID, vpID)
}

// ---------------------------------------------------------------------------
// 情报归档发布（intel_archive_publish）：载体归档原文 → 模板仓 archive/<CVE|VP>/
// 不进扫描链（neutron 只吃 pocs/ 下的 nuclei YAML）；发布走同一份工作克隆与
// 整仓 Validate，闸门＝poc_publish.enabled 总闸（T4 自动入队＋工坊手动按钮）。
// ---------------------------------------------------------------------------

// PublishArchiveFiles 把载体归档快照里的白名单文件逐个发布到模板仓
// archive/<CVE|VP>/ 下。返回发布文件数；0 表示闸门未过或无可发布文件。
func (s *IntelPublishService) PublishArchiveFiles(ctx context.Context, convertID, pocID int64, vpID string) (int, error) {
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return 0, err
	}
	if !cfg.Enabled {
		return 0, nil
	}
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	row, err := r.IntelConverts().Get(ctx, convertID)
	if err != nil {
		return 0, err
	}
	snaps, err := r.IntelPocs().ListSnapshots(ctx, pocID)
	if err != nil {
		return 0, err
	}
	if len(snaps) == 0 {
		return 0, nil
	}
	key := publishDirKey([]string{row.CVE}, vpID)
	if key == "" {
		return 0, nil
	}
	root, err := filepath.Abs(intelArchiveDir)
	if err != nil {
		return 0, err
	}
	dir, err := ResolveSnapshotPath(snaps[0].StoragePath, root)
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if archiveFileExts[strings.ToLower(filepath.Ext(e.Name()))] {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return 0, nil
	}
	sort.Strings(names)
	cleanDir := filepath.ToSlash(filepath.Join("archive", key))
	published := 0
	for _, name := range names {
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		_, err = s.publishToRepo(ctx, publishTarget{
			cfg:        cfg,
			dirKey:     key,
			filePath:   cleanDir + "/" + name,
			content:    string(content),
			message:    fmt.Sprintf("intel archive %s: %s", key, name),
			templateID: name,
			cleanDir:   cleanDir,
		})
		if err != nil {
			return published, err
		}
		published++
	}
	if published > 0 {
		if err := r.IntelConverts().SetArchivePath(ctx, convertID, cleanDir); err != nil {
			return published, err
		}
		_, _ = r.IntelConverts().SetStatus(ctx, []int64{convertID}, repo.ConvertStatusPublished, cleanDir, "")
		log.Printf("[IntelPublish] 归档发布完成：%s（%d 个文件，载体 %d）", cleanDir, published, pocID)
	}
	return published, nil
}

// EnqueueArchivePublish 排一个归档发布作业。返回是否真的排进了队列——
// 队列未装配时返回 false（不是错误）。是否真的推送由 worker 按总闸判定。
func EnqueueArchivePublish(ctx context.Context, pocID int64, vpID string) (bool, error) {
	q := DefaultPocPublishQueue()
	if q == nil {
		return false, nil
	}
	r := repo.Default()
	if r == nil {
		return false, fmt.Errorf("数据层未初始化")
	}
	// 找该载体的台账行（归档分支）拿 convert id 作幂等键。
	row, err := r.IntelConverts().LatestByPoc(ctx, pocID)
	if err != nil {
		return false, err
	}
	if err := q.EnqueueArchive(ctx, row.ID, pocID, vpID); err != nil {
		return false, err
	}
	return true, nil
}
