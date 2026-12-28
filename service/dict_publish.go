package service

// 路径发布链（2026-12-28）：目录扫描学得路径（dict_learning 晋升热词）→
// 聚合成候选（语义分类 ＋ 置信度）→ 人工审批 → poc_publish 队列推模板仓
// dicts/dirscan/<分类>.txt → 模板同步回灌 dictionaries 表。与 learned 指纹
// 回灌（fingerprint_publish.go）同一套开关、凭据、工作克隆与 git 链
// （publishToRepo），构成「学得词表」闭环：
//
//	spray 命中 → dict_learning 计频晋升 → 候选审批 → 模板仓 dicts/ → 同步回灌 → 全平台扫描可用
//
// 闸门对齐指纹链：poc_publish.enabled 默认关（硬规则 4：对外推送默认关闭）、
// 只能手动触发、动作写 operation_logs（handler 层）。发布只认 approved 候选；
// 驳回同时回写 dict_learning.denied——热词不再喂扫描，闭环不留尾巴。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/riverqueue/river"
)

// ---------------------------------------------------------------------------
// 分类与评分（纯函数，单测覆盖）
// ---------------------------------------------------------------------------

// dictPathCategoryRules 语义分类规则：按序匹配，先命中先得。顺序即优先级——
// actuator 要在 api 之前（/actuator/env 不是普通 api）、点文件配置在 admin 之前。
var dictPathCategoryRules = []struct {
	category string
	weight   int // 评分权重（30 分满档）
	match    func(seg0, full string) bool
}{
	{"backup", 27, func(_, full string) bool {
		for _, suffix := range []string{".bak", ".old", ".zip", ".tar", ".tgz", ".sql", ".7z", ".rar", ".save", ".swp", ".dump"} {
			if strings.HasSuffix(full, suffix) || strings.HasSuffix(full, suffix+".gz") {
				return true
			}
		}
		return strings.Contains(full, "backup") || strings.Contains(full, "webroot") || strings.HasSuffix(full, "~")
	}},
	{"actuator", 30, func(_, full string) bool {
		return strings.HasPrefix(full, "/actuator") || strings.Contains(full, "heapdump") ||
			strings.Contains(full, "jolokia") || full == "/env" || strings.HasPrefix(full, "/logfile")
	}},
	{"config", 30, func(_, full string) bool {
		for _, p := range []string{"/.env", "/.git", "/.svn", "/.hg", "/.DS_Store", "/web.xml", "/application.yml",
			"/application.properties", "/docker-compose", "/crossdomain.xml", "/robots.txt"} {
			if strings.HasPrefix(full, p) {
				return true
			}
		}
		return segIs("config", seg0Of(full)) || segIs("conf", seg0Of(full)) || segIs("settings", seg0Of(full))
	}},
	{"admin", 30, func(seg0, _ string) bool {
		for _, p := range []string{"admin", "manage", "manager", "management", "console", "dashboard",
			"login", "logout", "sso", "system", "backend", "control", "portal", "phpmyadmin", "adminer"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"api", 18, func(seg0, _ string) bool {
		for _, p := range []string{"api", "v1", "v2", "v3", "rest", "graphql", "gql", "rpc", "json", "service", "services"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"upload", 21, func(seg0, _ string) bool {
		for _, p := range []string{"upload", "uploads", "file", "files", "download", "downloads", "attachment", "attachments", "media"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return false
	}},
	{"dev", 18, func(seg0, full string) bool {
		for _, p := range []string{"debug", "test", "dev", "swagger", "docs", "phpinfo", "metrics", "profiler"} {
			if segIs(p, seg0) {
				return true
			}
		}
		return strings.HasPrefix(full, "/api-docs") || strings.HasPrefix(full, "/swagger")
	}},
}

// segIs 段相等比较（path 已随 dict_learning 小写化；防御性再 EqualFold）。
func segIs(want, seg string) bool {
	return strings.EqualFold(seg, want)
}

// seg0Of 取路径首段（空路径返回空串）。
func seg0Of(path string) string {
	segments := strings.Split(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(path)), "/"), "/")
	if len(segments) == 0 {
		return ""
	}
	return segments[0]
}

// DictPathCategory 语义分类：admin/api/actuator/config/backup/upload/dev/misc。
// path 已是 dict_learning 归一化形态（前导 /，最多 3 段，无特殊字符）。
func DictPathCategory(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" || path == "/" {
		return "misc"
	}
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	seg0 := segments[0]
	for _, rule := range dictPathCategoryRules {
		if rule.match(seg0, path) {
			return rule.category
		}
	}
	return "misc"
}

// DictPathScore 置信度 0-100：任务命中数（30）＋ 独立站点数（40）＋ 分类权重（30）。
// 任务数与站点数双口径——单站点重复扫描的虚高被站点数压住，孤站高频也不给高分。
func DictPathScore(hits, hostCount int, category string) int {
	hitsPart := 30 * minInt(hits, 10) / 10
	hostsPart := 40 * minInt(hostCount, 20) / 20
	weight := 10 // misc 兜底
	for _, rule := range dictPathCategoryRules {
		if rule.category == category {
			weight = rule.weight
			break
		}
	}
	return minInt(100, hitsPart+hostsPart+weight)
}

// buildDictWordlistFile 组词表文件内容：归一化 → 去重 → 排序 → 纯路径一行一个。
// 词表不写注释行（spray 词表不识别注释，# 会当路径爆破）。
func buildDictWordlistFile(cands []*repo.DictPathCandidate) string {
	seen := map[string]bool{}
	lines := make([]string, 0, len(cands))
	for _, c := range cands {
		p := strings.TrimSpace(c.Value)
		if p == "" || p == "/" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		lines = append(lines, p)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// ---------------------------------------------------------------------------
// 候选生成与审批
// ---------------------------------------------------------------------------

// DictPublishCandidateService 路径候选的生成与审批编排。
type DictPublishCandidateService struct{}

func NewDictPublishCandidateService() *DictPublishCandidateService {
	return &DictPublishCandidateService{}
}

// DictPublishGenerateSummary 一轮候选生成的回执。
type DictPublishGenerateSummary struct {
	Promoted int `json:"promoted"` // 参与本轮的晋升热词数
	Upserted int `json:"upserted"` // 写入/刷新的候选行数
}

// Generate 聚合晋升热词生成/刷新候选。纯增量幂等：重复跑只刷新统计，
// 不动任何已有审批状态。
func (s *DictPublishCandidateService) Generate(ctx context.Context) (*DictPublishGenerateSummary, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	entries, err := r.DictLearning().PromotedEntries(ctx, repo.DictKindPath, 2000)
	if err != nil {
		return nil, fmt.Errorf("读取晋升热词失败: %w", err)
	}
	summary := &DictPublishGenerateSummary{Promoted: len(entries)}
	if len(entries) == 0 {
		return summary, nil
	}
	paths := make([]string, len(entries))
	for i, e := range entries {
		paths[i] = e.Value
	}
	stats, err := r.DictPathCandidates().PathStats(ctx, paths)
	if err != nil {
		return nil, fmt.Errorf("聚合站点命中失败: %w", err)
	}
	cands := make([]*repo.DictPathCandidate, 0, len(entries))
	for _, e := range entries {
		st := stats[e.Value]
		if st == nil {
			st = &repo.DictPathStats{}
		}
		category := DictPathCategory(e.Value)
		cands = append(cands, &repo.DictPathCandidate{
			Value:       e.Value,
			Category:    category,
			Hits:        e.Hits,
			HostCount:   st.HostCount,
			Score:       DictPathScore(e.Hits, st.HostCount, category),
			SampleHosts: st.Samples,
		})
	}
	upserted, err := r.DictPathCandidates().UpsertBatch(ctx, cands)
	if err != nil {
		return nil, fmt.Errorf("写入候选失败: %w", err)
	}
	summary.Upserted = int(upserted)
	return summary, nil
}

// List 候选分页列表。
func (s *DictPublishCandidateService) List(ctx context.Context, status, category string, page, pageSize int) ([]*repo.DictPathCandidate, int64, error) {
	r := repo.Default()
	if r == nil {
		return nil, 0, fmt.Errorf("数据层未初始化")
	}
	return r.DictPathCandidates().List(ctx, status, category, pageSize, (page-1)*pageSize)
}

// Approve 批量批准。
func (s *DictPublishCandidateService) Approve(ctx context.Context, ids []int64) (int, error) {
	return s.setStatus(ctx, ids, "approved")
}

// Reject 批量驳回：候选置 rejected，同时回写 dict_learning.denied=true
// ——驳回的路径不再进扫描热词；管理员可在学习面板手动恢复。
func (s *DictPublishCandidateService) Reject(ctx context.Context, ids []int64) (int, error) {
	return s.setStatus(ctx, ids, "rejected")
}

func (s *DictPublishCandidateService) setStatus(ctx context.Context, ids []int64, status string) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, fmt.Errorf("数据层未初始化")
	}
	values, err := r.DictPathCandidates().SetStatus(ctx, ids, status)
	if err != nil {
		return 0, err
	}
	if status == "rejected" && len(values) > 0 {
		if _, err := r.DictLearning().SetDeniedByValue(ctx, repo.DictKindPath, values, true); err != nil {
			// 候选已驳回、热词拉黑失败：不掩盖审批结论，只记告警。
			log.Printf("[DictPublish] 驳回回写 dict_learning.denied 失败: %v", err)
		}
	}
	return len(values), nil
}

// CountsByStatus 按状态计数（UI 徽标）。
func (s *DictPublishCandidateService) CountsByStatus(ctx context.Context) (map[string]int64, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	return r.DictPathCandidates().CountsByStatus(ctx)
}

// Logs 最近发布记录。
func (s *DictPublishCandidateService) Logs(ctx context.Context, limit int) ([]*repo.DictPublishLog, error) {
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据层未初始化")
	}
	return r.DictPublishLog().Recent(ctx, limit)
}

// ---------------------------------------------------------------------------
// 发布（复用 poc_publish 队列与 publishToRepo git 链）
// ---------------------------------------------------------------------------

// DictPublishJobKind 发布队列作业类型（与 PoC / 指纹发布共用 poc_publish 队列）。
const DictPublishJobKind = "dict_publish_paths"

// DictPublishArgs 发布词表的队列载荷。Category 为空表示发布全部已批准分类。
type DictPublishArgs struct {
	Category string `json:"category"`
}

// Kind 实现 river.Job 接口。
func (DictPublishArgs) Kind() string { return DictPublishJobKind }

// DictPublishResult 一轮发布的结论。
type DictPublishResult struct {
	Published     int      `json:"published"` // 推送成功的分类数
	Skipped       int      `json:"skipped"`   // 内容与远端一致而跳过的分类数
	Paths         []string `json:"paths"`     // 涉及的模板仓路径
	SkippedReason string   `json:"skipped_reason,omitempty"`
}

// PublishDictPaths 把已批准候选写进模板仓 dicts/dirscan/<分类>.txt。
// Category 为空发布全部分类；每个分类一次独立 commit（publishToRepo 单文件
// 语义），失败中断后续分类（River 重试时已推送的分类因内容一致自动跳过）。
func (s *IntelPublishService) PublishDictPaths(ctx context.Context, category string) (*DictPublishResult, error) {
	res := &DictPublishResult{}
	cfg, err := s.publishConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		res.SkippedReason = "功能关闭（poc_publish.enabled=false，硬规则 4：对外推送默认关闭）"
		s.recordDictPublish(ctx, category, "", 0, "skipped", "", res.SkippedReason)
		return res, nil
	}
	r := repo.Default()
	if r == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	cands, err := r.DictPathCandidates().ApprovedByCategory(ctx, category)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		res.SkippedReason = "没有已批准的路径候选（先在字典页生成并审批）"
		s.recordDictPublish(ctx, category, "", 0, "skipped", "", res.SkippedReason)
		return res, nil
	}

	// 按分类分组（category 非空时只有一组）。
	groups := map[string][]*repo.DictPathCandidate{}
	for _, c := range cands {
		groups[c.Category] = append(groups[c.Category], c)
	}
	cats := make([]string, 0, len(groups))
	for cat := range groups {
		cats = append(cats, cat)
	}
	sort.Strings(cats)

	for _, cat := range cats {
		group := groups[cat]
		content := buildDictWordlistFile(group)
		relPath := "dicts/dirscan/" + cat + ".txt"
		message := "dicts: dirscan " + cat + "（4zreark learned 人工审批）"
		ids := make([]int64, len(group))
		for i, c := range group {
			ids[i] = c.ID
		}
		commit, err := s.publishToRepo(ctx, publishTarget{
			cfg:      cfg,
			dirKey:   "dicts",
			filePath: relPath,
			content:  content,
			message:  message,
		})
		if err != nil {
			s.recordDictPublish(ctx, cat, relPath, len(group), "failed", "", err.Error())
			return nil, fmt.Errorf("发布 %s 失败: %w", relPath, err)
		}
		logID, lerr := s.recordDictPublish(ctx, cat, relPath, len(group), dictPublishLogStatus(commit), commit, "")
		if lerr != nil {
			log.Printf("[DictPublish] 发布记录写入失败: %v", lerr)
		}
		// commit 为空 = 远端已有相同内容（此前发布过）：同样标记 published，
		// 让候选状态收敛，重跑不产生脏 pending。
		if merr := repo.Default().DictPathCandidates().MarkPublished(ctx, ids, logID); merr != nil {
			log.Printf("[DictPublish] 候选标记 published 失败（category=%s）: %v", cat, merr)
		}
		if commit == "" {
			res.Skipped++
		} else {
			res.Published++
		}
		res.Paths = append(res.Paths, relPath)
		log.Printf("[DictPublish] 分类 %s：%d 条 → %s commit=%s", cat, len(group), relPath, shortPublishSHA(commit))
	}
	return res, nil
}

// dictPublishLogStatus 依 commit 是否为空判发布日志状态（空 = 内容一致跳过）。
func dictPublishLogStatus(commit string) string {
	if commit == "" {
		return "skipped"
	}
	return "published"
}

// recordDictPublish 发布结论落日志（失败不外抛，对齐指纹链口径）。
func (s *IntelPublishService) recordDictPublish(
	ctx context.Context, category, path string, entryCount int, status, commit, errMsg string,
) (int64, error) {
	r := repo.Default()
	if r == nil {
		log.Printf("[DictPublish] 发布记录写入失败（数据层未就绪）: %s %s", category, status)
		return 0, fmt.Errorf("数据层未就绪")
	}
	id, err := r.DictPublishLog().Add(ctx, category, path, entryCount, status, commit, errMsg)
	if err != nil {
		log.Printf("[DictPublish] 发布记录写入失败: %v", err)
	}
	return id, err
}

// dictPublishWorker poc_publish 队列的词表发布 worker（与 PoC / 指纹发布
// worker 同队列串行，共用一份工作克隆的 git 互斥锁）。
type dictPublishWorker struct {
	river.WorkerDefaults[DictPublishArgs]
	pub *IntelPublishService
}

// Work 实现 river.Worker：跳过是结论不是失败，取消作业避免退避循环。
func (w *dictPublishWorker) Work(ctx context.Context, job *river.Job[DictPublishArgs]) error {
	res, err := w.pub.PublishDictPaths(ctx, job.Args.Category)
	if err != nil {
		return err
	}
	if res.Published == 0 && len(res.Paths) == 0 && res.SkippedReason != "" {
		return river.JobCancel(fmt.Errorf("发布跳过: %s", res.SkippedReason))
	}
	return nil
}

// EnqueueDictPublish 入队一次词表发布（手动触发入口）。
func (q *PocPublishQueue) EnqueueDictPublish(ctx context.Context, category string) error {
	_, err := q.client.Insert(ctx, DictPublishArgs{Category: category}, &river.InsertOpts{
		Queue: PocPublishQueueName,
	})
	return err
}

// sampleHostsPreview 解析候选的样例站点 jsonb（列表 DTO 用；坏数据返回空数组）。
func sampleHostsPreview(raw string) []map[string]any {
	if strings.TrimSpace(raw) == "" {
		return []map[string]any{}
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []map[string]any{}
	}
	return out
}
