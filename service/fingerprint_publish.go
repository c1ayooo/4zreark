package service

// 指纹反哺发布（2026-12-25）：把人工确认过的 learned 指纹规则回灌到模板仓
// 4zrecon-template 的 fingers/http/<分类>.yaml，与 PoC 发布共用队列、工作克隆、
// 凭据与开关。与 fingerimport（模板仓 → 本库）互为镜像，构成指纹闭环：
//
//	平台 learned 规则 ──发布──► 模板仓 fingers/ ──30 分钟同步换入──► 全平台生效
//
// 铁律：只有 learned（人工在指纹库确认）来源的规则允许公开回传；发布动作
// 只能手动触发（指纹库页按钮），后端写 operation_logs；无任何自动发布。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/c1ayooo/4zreark/internal/kernel"
	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zrecon/intel"
	"github.com/riverqueue/river"
	"gopkg.in/yaml.v3"
)

// FingerprintPublishJobKind 发布队列作业类型（与 PoC 发布共用 poc_publish 队列）。
const FingerprintPublishJobKind = "fingerprint_publish_rule"

// FingerprintPublishArgs 发布一条指纹规则的队列载荷。
type FingerprintPublishArgs struct {
	RuleName string `json:"rule_name"`
}

// Kind 实现 river.Job 接口。
func (FingerprintPublishArgs) Kind() string { return FingerprintPublishJobKind }

// FingerprintPublishResult 一次指纹发布的结论（形态对齐 IntelPublishResult）。
type FingerprintPublishResult struct {
	Commit    string `json:"commit"`            // 远端新 commit（空=没推成）
	Path      string `json:"path"`              // 模板仓内路径 fingers/http/<分类>.yaml
	Validated bool   `json:"validated"`         // 双闸校验（template.Validate + fingers 解析）通过
	Skipped   string `json:"skipped,omitempty"` // 非空=跳过原因
}

// publishFingersCategoryRe 分类名的路径安全子集（learned 默认 icon）。
var publishFingersCategoryRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)

// PublishFingerprint 把一条 learned 规则发布到模板仓。任何闸门不过返回
// Skipped（不是错误）；翻译/git/校验失败返回错误。
func (s *IntelPublishService) PublishFingerprint(ctx context.Context, ruleName string) (*FingerprintPublishResult, error) {
	res, err := s.publishFingerprint(ctx, ruleName)
	if err != nil {
		// 硬失败也落一条日志，发布记录保持完整（队列 worker 同时会把 err 抛给 River 退避）。
		s.recordFingerprintPublish(ctx, ruleName, "failed", "", "", err.Error())
		return nil, err
	}
	return res, nil
}

func (s *IntelPublishService) publishFingerprint(ctx context.Context, ruleName string) (*FingerprintPublishResult, error) {
	res := &FingerprintPublishResult{}
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		res.Skipped = "功能关闭（poc_publish.enabled=false，硬规则 4：对外推送默认关闭）"
		s.recordFingerprintPublish(ctx, ruleName, "skipped", "", res.Path, res.Skipped)
		return res, nil
	}

	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据库未就绪")
	}
	rule, err := r.Fingerprints().GetRuleByName(ctx, ruleName)
	if err != nil {
		return nil, err
	}
	// 铁律：只有 learned（人工确认过）来源的规则允许公开回传。
	if rule.Source != reconfp.SourceLearned {
		res.Skipped = "仅 learned 来源的规则可发布，该规则来源是 " + rule.Source
		s.recordFingerprintPublish(ctx, ruleName, "skipped", "", res.Path, res.Skipped)
		return res, nil
	}

	expr, perr := reconfp.ParseExpression(rule.Expression)
	if perr != nil {
		res.Skipped = "表达式解析失败：" + perr.Error()
		s.recordFingerprintPublish(ctx, ruleName, "skipped", "", res.Path, res.Skipped)
		return res, nil
	}
	clauses, terr := reconfp.ExpressionToFingersClauses(expr)
	if terr != nil {
		res.Skipped = "无法翻译成模板仓 regexps：" + terr.Error()
		s.recordFingerprintPublish(ctx, ruleName, "skipped", "", res.Path, res.Skipped)
		return res, nil
	}

	category := strings.ToLower(strings.TrimSpace(rule.Category))
	if !publishFingersCategoryRe.MatchString(category) {
		category = "misc"
	}
	res.Path = "fingers/http/" + category + ".yaml"

	relPath := res.Path
	message := "fingers: " + ruleName + "（4zreark learned 人工确认）"
	commit, err := s.publishFingerprintToRepo(ctx, cfg, relPath, message, ruleName, clauses)
	if err != nil {
		return nil, err
	}
	res.Commit = commit
	res.Validated = true
	status := "published"
	if commit == "" {
		status = "skipped"
		res.Skipped = "模板仓已有同名规则，跳过"
	}
	s.recordFingerprintPublish(ctx, ruleName, status, commit, res.Path, res.Skipped)
	return res, nil
}

// publishFingerprintToRepo 指纹发布的 git 外壳：与 publishToRepo 同一套
// 纪律（串行锁 → 持久克隆刷新 → origHead → 编辑 → 双闸校验 → add/commit →
// push（一次非快进重试）→ 失败即恢复），但工作区改动由 YAML 追加完成。
func (s *IntelPublishService) publishFingerprintToRepo(
	ctx context.Context, cfg publishConfig, relPath, message, ruleName string,
	clauses []reconfp.FingersClause,
) (string, error) {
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
	remoteURL := remote(cfg.Repo)
	token := ""
	if s.tokenFn != nil {
		token = strings.TrimSpace(s.tokenFn(ctx))
	}
	if err := s.ensureClone(ctx, dir, remoteURL, cfg.Ref, token); err != nil {
		return "", err
	}
	if err := s.syncBranch(ctx, dir, remoteURL, cfg.Ref, token); err != nil {
		return "", err
	}
	origHead, _ := s.gitOut(ctx, dir, remoteURL, token, "rev-parse", "HEAD")

	skip, err := s.appendFingersRule(dir, relPath, ruleName, clauses)
	if err != nil {
		s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
		return "", err
	}
	if skip {
		return "", nil
	}

	// 双闸校验（硬规则 9 口径）：整仓 template.Validate + fingers 树 LoadDir 解析。
	if s.validateFn != nil {
		if err := s.validateFn(dir); err != nil {
			s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
			return "", fmt.Errorf("模板仓整仓校验未通过，已回滚: %w", err)
		}
	}
	if _, ferr := kernel.ValidateFingersRepo(dir); ferr != nil {
		s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
		return "", fmt.Errorf("fingers 树解析校验未通过，已回滚: %w", ferr)
	}

	if _, err := s.gitOut(ctx, dir, remoteURL, token, "add", filepath.ToSlash(filepath.Dir(relPath))); err != nil {
		s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
		return "", fmt.Errorf("git add 失败: %w", err)
	}
	if out, err := s.gitOut(ctx, dir, remoteURL, token, "status", "--porcelain", filepath.ToSlash(filepath.Dir(relPath))); err == nil && strings.TrimSpace(out) == "" {
		return "", nil
	}
	if _, err := s.gitOut(ctx, dir, remoteURL, token,
		"-c", "user.name=4zreark", "-c", "user.email=4zreark@localhost",
		"commit", "-m", message); err != nil {
		s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
		return "", fmt.Errorf("git commit 失败: %w", err)
	}
	if _, err := s.gitOut(ctx, dir, remoteURL, token, "push", "origin", "HEAD:refs/heads/"+cfg.Ref); err != nil {
		log.Printf("[FpPublish] push 非快进失败，尝试同步后重试: %v", intel.RedactAuth(err.Error()))
		if err2 := s.syncBranch(ctx, dir, remoteURL, cfg.Ref, token); err2 != nil {
			s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
			return "", fmt.Errorf("远端分叉且同步失败，已回滚: %w", err2)
		}
		if _, err := s.gitOut(ctx, dir, remoteURL, token, "push", "origin", "HEAD:refs/heads/"+cfg.Ref); err != nil {
			s.restoreWorktree(ctx, dir, remoteURL, token, origHead, relPath)
			return "", fmt.Errorf("git push 失败（已回滚）: %w", err)
		}
	}
	commit, err := s.gitOut(ctx, dir, remoteURL, token, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("读取新 commit 失败: %w", err)
	}
	return strings.TrimSpace(commit), nil
}

// appendFingersRule 把规则追加进 fingers/http/<分类>.yaml（yaml.Node 保序读写，
// 现有规则里本编辑视图不认识的字段原样保留）。同名规则已存在返回 skip=true。
func (s *IntelPublishService) appendFingersRule(dir, relPath, ruleName string, clauses []reconfp.FingersClause) (bool, error) {
	fullPath := filepath.Join(dir, filepath.FromSlash(relPath))
	var seq yaml.Node
	if raw, err := os.ReadFile(fullPath); err == nil && len(raw) > 0 {
		if err := yaml.Unmarshal(raw, &seq); err != nil {
			return false, fmt.Errorf("现有 fingers 规则文件解析失败（%s）: %w", relPath, err)
		}
	}
	// 空文件 / 不存在：从零构造一个序列文档。
	if seq.Kind == 0 {
		seq.Kind = yaml.DocumentNode
		seq.Content = []*yaml.Node{{Kind: yaml.SequenceNode, Tag: "!!seq"}}
	}
	if seq.Kind != yaml.DocumentNode || len(seq.Content) == 0 || seq.Content[0].Kind != yaml.SequenceNode {
		return false, fmt.Errorf("现有 fingers 规则文件不是规则列表（%s）", relPath)
	}
	items := seq.Content[0]
	// 同名检查：名字在模板仓里是去重主键（fingerimport 同名合并）。
	for _, item := range items.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(item.Content); i += 2 {
			if item.Content[i].Value == "name" && item.Content[i+1].Value == ruleName {
				return true, nil
			}
		}
	}

	rule := kernel.FingersRuleYAML{Name: ruleName, Level: 2, Info: "4zreark learned（人工确认）"}
	for _, cl := range clauses {
		var cy kernel.FingersClauseYAML
		for _, f := range cl.Fields {
			switch f.Field {
			case "favicon-mmh3":
				if cy.Regexps.Favicon == nil {
					cy.Regexps.Favicon = &kernel.FingersFaviconYAML{}
				}
				cy.Regexps.Favicon.MMH3 = f.Values
			case "favicon-md5":
				if cy.Regexps.Favicon == nil {
					cy.Regexps.Favicon = &kernel.FingersFaviconYAML{}
				}
				cy.Regexps.Favicon.MD5 = f.Values
			case "body":
				cy.Regexps.Body = f.Values
			case "title":
				cy.Regexps.Title = f.Values
			case "server":
				cy.Regexps.Server = f.Values
			case "header":
				cy.Regexps.Header = f.Values
			}
		}
		rule.Rule = append(rule.Rule, cy)
	}
	if len(rule.Rule) == 0 {
		return false, fmt.Errorf("规则 %s 没有产生任何 regexps 子句", ruleName)
	}

	itemBytes, err := yaml.Marshal(rule)
	if err != nil {
		return false, fmt.Errorf("序列化新规则失败: %w", err)
	}
	var itemDoc yaml.Node
	if err := yaml.Unmarshal(itemBytes, &itemDoc); err != nil {
		return false, fmt.Errorf("解析新规则节点失败: %w", err)
	}
	if itemDoc.Kind != yaml.DocumentNode || len(itemDoc.Content) == 0 {
		return false, fmt.Errorf("新规则节点形态异常")
	}
	items.Content = append(items.Content, itemDoc.Content[0])

	out, err := yaml.Marshal(&seq)
	if err != nil {
		return false, fmt.Errorf("序列化规则文件失败: %w", err)
	}
	if err := os.WriteFile(fullPath, out, 0o600); err != nil {
		return false, fmt.Errorf("写 fingers 规则文件失败: %w", err)
	}
	return false, nil
}

// fingerprintPublishWorker poc_publish 队列的指纹发布 worker（与 PoC 发布
// worker 同队列串行，共用一份工作克隆的 git 互斥锁）。
type fingerprintPublishWorker struct {
	river.WorkerDefaults[FingerprintPublishArgs]
	pub *IntelPublishService
}

// Work 实现 river.Worker：跳过是结论不是失败，取消作业避免退避循环。
func (w *fingerprintPublishWorker) Work(ctx context.Context, job *river.Job[FingerprintPublishArgs]) error {
	res, err := w.pub.PublishFingerprint(ctx, job.Args.RuleName)
	if err != nil {
		return err
	}
	if res.Skipped != "" {
		return river.JobCancel(fmt.Errorf("发布跳过: %s", res.Skipped))
	}
	return nil
}

// EnqueueFingerprintPublish 入队一条指纹发布（手动触发入口）。
func (q *PocPublishQueue) EnqueueFingerprintPublish(ctx context.Context, ruleName string) error {
	_, err := q.client.Insert(ctx, FingerprintPublishArgs{RuleName: ruleName}, &river.InsertOpts{
		Queue: PocPublishQueueName,
	})
	return err
}

// recordFingerprintPublish 发布结论落日志（失败不外抛：日志写不进去不该
// 掩盖发布本身的结论，只打告警）。
func (s *IntelPublishService) recordFingerprintPublish(
	ctx context.Context, ruleName, status, commit, path, errMsg string,
) {
	r := repo.Default()
	if r == nil {
		log.Printf("[FpPublish] 发布记录写入失败（数据层未就绪）: %s %s", ruleName, status)
		return
	}
	if _, err := r.FingerprintPublishLog().Add(ctx, ruleName, status, commit, path, errMsg); err != nil {
		log.Printf("[FpPublish] 发布记录写入失败: %v", err)
	}
}
