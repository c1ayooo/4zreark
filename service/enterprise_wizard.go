package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/enterprise"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// 企业测绘向导：候选域名清单 → 一键建成「资产组 + domain 种子」，可选挂 P2 集团、
// 可选立即首扫。复用既有编排，不另起数据通道：
//
//	建资产组      走 AssetService.CreateProject（code/name/region/cycle 归一在此）
//	domain 种子   走 SeedRepo.CreateSeed（(project_id,kind,value) 唯一键幂等）
//	挂集团        走 ProjectGroupService（零工作区，集团只归集不授权）
//	首扫          走 TaskService.CreateTask（类型 collection 预设本身不含漏洞模块，
//	              见 pipeline/module_set.go CollectionModuleSet 与其排除性测试）
//
// 与既有「候选确认通道」（/enterprise-entities/candidates/confirm →
// PromoteDomainCandidates）的区别：那条通道把域名转进候选所在的源项目；
// 本向导是「选中候选 → 新资产组」，种子落在新项目里，候选置 imported 防重复消费。

// 哨兵错误：api 层用 errors.Is 映射状态码（同 ErrGroupInput 的用法）。
var (
	// ErrWizardInput 请求参数不合法（名称/候选清单/首扫类型），api 层映射 400。
	ErrWizardInput = errors.New("企业向导参数错误")
	// ErrWizardDuplicateName 同名资产组已存在。幂等口径：重名不是合并也不是
	// 返回旧项目，而是明确报错——授权边界（项目种子）不允许静默复用。
	ErrWizardDuplicateName = errors.New("同名资产组已存在")
)

// wizardCandidateLimit 单次向导的候选数上限。与 assignBatchLimit / onboardTargetCap
// 同一规模档：批量接口的防滥用闸，种子展开与首扫目标都从这一批出。
const wizardCandidateLimit = 200

// wizardAllowedTaskTypes 首扫任务类型白名单：只放行信息收集侧预设。
// 漏洞扫描（vuln_scan / full / custom / bruteforce）不在白名单——危险能力默认
// 关闭（AGENTS.md 硬规则 4），向导拒绝比「建出来再配置关掉」更不容易出错。
var wizardAllowedTaskTypes = map[string]bool{
	string(models.TaskTypeCollection):     true, // 默认：信息收集预设，VulnScan=false
	string(models.TaskTypeAssetDiscovery): true,
	string(models.TaskTypeSubdomain):      true,
	string(models.TaskTypePortScan):       true,
	string(models.TaskTypeFingerprint):    true,
	string(models.TaskTypeCrawler):        true,
	string(models.TaskTypeDirScan):        true,
	string(models.TaskTypeTakeover):       true,
	string(models.TaskTypeServiceID):      true,
	string(models.TaskTypeServiceDetect):  true, // 前端历史值，语义同 service_identify
	string(models.TaskTypeExposure):       true,
	string(models.TaskTypeClueHunt):       true,
}

// wizardResolveTaskType 解析首扫任务类型：空值回退 collection（信息收集预设，
// 漏洞模块关），白名单外的值拒绝并给出中文原因。独立成函数便于单测覆盖
// 「默认值 / 大小写归一 / 白名单拒绝」三个分支。
func wizardResolveTaskType(raw string) (models.TaskType, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return models.TaskTypeCollection, nil
	}
	if !wizardAllowedTaskTypes[v] {
		return "", fmt.Errorf("%w：首扫任务类型 %q 不在向导白名单内（漏洞扫描类任务默认关闭）", ErrWizardInput, raw)
	}
	return models.TaskType(v), nil
}

// wizardProjectCodePattern 与 AssetService.projectCodePattern 同口径，用于生成
// 编码前的清洗判断；正则一致性靠 CreateProject 的最终校验兜底。
var wizardProjectCodePattern = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// EnterpriseWizardFirstScan 首扫配置。
type EnterpriseWizardFirstScan struct {
	Enabled bool `json:"enabled"`
	// TaskType 首扫任务类型；空 = collection（信息收集预设，漏洞模块关）。
	// 只接受 wizardAllowedTaskTypes 白名单内的类型。
	TaskType string `json:"task_type,omitempty"`
}

// EnterpriseWizardInput 向导入参。
type EnterpriseWizardInput struct {
	// Name 资产组名称（projects.name）。同名项目存在时返回 ErrWizardDuplicateName。
	Name string `json:"name"`
	// Code 项目编码；空 = 自动生成（清洗自名称 + 随机后缀，编码唯一键兜底）。
	Code string `json:"code,omitempty"`
	// CandidateIDs 企业候选域名 ID 清单（enterprise_candidates.id）。
	CandidateIDs []int64 `json:"candidate_ids"`
	// GroupID P2 集团（project_groups.id）；0 = 不挂集团。
	GroupID int64 `json:"group_id,omitempty"`
	// FirstScan nil 或 Enabled=false 时不建首扫任务。
	FirstScan *EnterpriseWizardFirstScan `json:"first_scan,omitempty"`
}

// EnterpriseWizardResult 向导执行结果。部分失败不回滚已落地的部分：
// 资产组与种子是主要产物，首扫/挂集团的失败以 error 字段如实回报（证据先于结论）。
type EnterpriseWizardResult struct {
	Project *repo.Project `json:"project"`
	// SeedsCreated 实际写入的 domain 种子数。
	SeedsCreated int `json:"seeds_created"`
	// SeedsSkipped 未能转种子的候选数（状态非 candidate、域名非法、批内去重）。
	SeedsSkipped int `json:"seeds_skipped"`
	// CandidatesMarked 已置 imported 的候选数（消费完成，不再出现在候选池）。
	CandidatesMarked int64 `json:"candidates_marked"`
	// GroupID 挂接成功的集团 ID；0 = 未挂或挂接失败（见 GroupError）。
	GroupID int64 `json:"group_id"`
	// GroupError 挂集团失败原因（集团已提前校验，只可能是并发删除等罕见竞态）。
	GroupError string `json:"group_error,omitempty"`
	// TaskID 首扫任务 ID；空 = 未创建（见 TaskError）。
	TaskID string `json:"task_id,omitempty"`
	// TaskError 首扫创建失败原因：目标全被过滤 / 命中禁扫黑名单 / 入队失败等。
	TaskError string `json:"task_error,omitempty"`
}

// CreateGroupFromCandidates 企业测绘向导主入口。
//
// 命名说明：Group 指 ARL 基线界面术语的「资产组」（projects 行，契约 §4：
// 项目 → 资产组），不是 project_groups 集团；集团挂接走 group_id 参数。
//
// 执行顺序（先全部校验再写入，前置失败不产生半成品）：
//  1. 参数校验：名称非空、候选清单 1..wizardCandidateLimit、首扫类型在白名单；
//  2. 同名检查：projects.name 已存在同名 → ErrWizardDuplicateName；
//  3. 集团预检：group_id 不存在（跨工作区同形）→ ErrGroupNotFound；
//  4. 候选预读：勾选的候选 ID 一条都不存在 → 400（此时尚未写库）；
//  5. 写入：建资产组 → 逐条转种子 → 候选置 imported → 挂集团 → 建首扫任务；
//  6. 审计：enterprise_wizard 动作日志（含各步计数）。
func (s *EnterpriseService) CreateGroupFromCandidates(ctx context.Context, in EnterpriseWizardInput, actor, ip string) (*EnterpriseWizardResult, error) {
	// ---- 1. 参数校验 ----
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w：资产组名称必填", ErrWizardInput)
	}
	// 名称长度与 CreateProject 的归一口径一致（≤120 字），这里提前拦一次，
	// 让「同名检查」查的是干净值，避免先查后建之间因归一改写而错位。
	if len([]rune(name)) > 120 {
		return nil, fmt.Errorf("%w：资产组名称长度不超过 120", ErrWizardInput)
	}
	if len(in.CandidateIDs) == 0 {
		return nil, fmt.Errorf("%w：candidate_ids 必填（至少选择一个候选域名）", ErrWizardInput)
	}
	if len(in.CandidateIDs) > wizardCandidateLimit {
		return nil, fmt.Errorf("%w：单次最多转 %d 个候选域名（收到 %d 个）", ErrWizardInput, wizardCandidateLimit, len(in.CandidateIDs))
	}
	taskType := models.TaskTypeCollection
	if fs := in.FirstScan; fs != nil && fs.Enabled {
		resolved, terr := wizardResolveTaskType(fs.TaskType)
		if terr != nil {
			return nil, terr
		}
		taskType = resolved
	}

	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}

	// ---- 2. 同名检查（幂等口径：明确报错，不合并不复用） ----
	assets := NewAssetService()
	if existing, err := assets.GetProjectByName(ctx, name); err == nil && existing != nil {
		return nil, fmt.Errorf("%w：%s（id=%d，code=%s）。请改用其他名称，或直接向该资产组追加种子",
			ErrWizardDuplicateName, existing.Name, existing.ID, existing.Code)
	} else if err != nil && !errors.Is(err, repo.ErrNotFound) {
		return nil, fmt.Errorf("同名资产组检查失败: %w", err)
	}

	// ---- 3. 集团预检（fail fast：集团不存在时不建资产组） ----
	if in.GroupID > 0 {
		if _, err := NewProjectGroupService().Get(ctx, "", in.GroupID); err != nil {
			return nil, err // ErrGroupNotFound 已带中文语义，其余已包装
		}
	}

	// ---- 4. 候选预读（fail fast：候选全部不存在时不建资产组，避免响应里
	//      报错却留下一个调用方不知道的项目）----
	refs, err := r.GetDomainCandidatesByIDs(ctx, in.CandidateIDs)
	if err != nil {
		return nil, fmt.Errorf("读取候选域名失败: %w", err)
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("%w：选中的候选域名都不存在（可能已被清理或导入），请刷新候选列表后重选", ErrWizardInput)
	}

	// ---- 5a. 建资产组 ----
	code := strings.TrimSpace(in.Code)
	if code == "" {
		code = wizardProjectCode(name)
	}
	proj, err := assets.CreateProject(ctx, repo.ProjectInput{
		Code: code,
		Name: name,
	})
	if err != nil {
		return nil, fmt.Errorf("创建资产组失败: %w", err)
	}

	res := &EnterpriseWizardResult{Project: proj}

	// ---- 5b. 候选域名 → domain 种子 ----

	// 规范化 + 批内去重：domain → 首个候选（种子去重靠唯一键，域内多候选只建一条种子）
	bySeed := map[string]*EnterpriseWizardSeedPlan{}
	var order []*EnterpriseWizardSeedPlan
	for _, ref := range refs {
		if ref.Status != "candidate" {
			res.SeedsSkipped++
			continue
		}
		domain := enterprise.NormalizeDomain(ref.Domain)
		if domain == "" {
			res.SeedsSkipped++
			continue
		}
		plan, ok := bySeed[domain]
		if !ok {
			plan = &EnterpriseWizardSeedPlan{Domain: domain}
			bySeed[domain] = plan
			order = append(order, plan)
		}
		plan.CandidateIDs = append(plan.CandidateIDs, ref.ID)
	}

	seeds := r.Seeds()
	markIDs := make([]int64, 0, len(order))
	for _, plan := range order {
		seed := &repo.Seed{ProjectID: proj.ID, Kind: "domain", Value: plan.Domain, Enabled: true}
		if err := seeds.CreateSeed(ctx, seed); err != nil {
			// 同项目同值已存在（新项目理论上不会发生，防御并发重复调用）：
			// 种子已在 ≠ 失败，候选照样置 imported，只是不计入 created。
			if errors.Is(err, repo.ErrDuplicate) {
				res.SeedsSkipped++
			} else {
				log.Printf("[EnterpriseWizard] 项目 %d 种子 %s 写入失败: %v", proj.ID, plan.Domain, err)
				res.SeedsSkipped++
				continue
			}
		} else {
			res.SeedsCreated++
		}
		markIDs = append(markIDs, plan.CandidateIDs...)
	}
	marked, err := r.MarkDomainCandidatesImported(ctx, markIDs)
	if err != nil {
		log.Printf("[EnterpriseWizard] 项目 %d 候选置 imported 失败: %v", proj.ID, err)
	} else {
		res.CandidatesMarked = marked
	}

	// ---- 5c. 挂集团（已预检，这里失败只可能是并发删除/改派，如实回报不回滚） ----
	if in.GroupID > 0 {
		assigned, _, gerr := NewProjectGroupService().Assign(ctx, "", in.GroupID, []int64{proj.ID})
		if gerr != nil || assigned == 0 {
			res.GroupError = "挂接集团失败，请稍后在资产组列表手动改派"
			if gerr != nil {
				res.GroupError += "：" + gerr.Error()
			}
			log.Printf("[EnterpriseWizard] 项目 %d 挂集团 %d 失败: %v", proj.ID, in.GroupID, gerr)
		} else {
			res.GroupID = in.GroupID
		}
	}

	// ---- 5d. 首扫任务 ----
	if fs := in.FirstScan; fs != nil && fs.Enabled {
		taskID, terr := s.createWizardFirstScanTask(ctx, proj, taskType, order)
		if terr != nil {
			res.TaskError = terr.Error()
			log.Printf("[EnterpriseWizard] 项目 %d 首扫创建失败: %v", proj.ID, terr)
		} else {
			res.TaskID = taskID
		}
	}

	// ---- 6. 审计 ----
	s.logWizard(ctx, actor, ip, proj, res, taskType)
	return res, nil
}

// EnterpriseWizardSeedPlan 一条待写种子及其来源候选（同域名多候选只建一条种子，
// 但所有候选都随这条种子置 imported）。
type EnterpriseWizardSeedPlan struct {
	Domain       string
	CandidateIDs []int64
}

// createWizardFirstScanTask 用刚写好的种子建首扫任务。
// 目标过滤复用 onboarding 的口径（IsPlausibleDomainTarget + onboardTargetCap）：
// 一条坏目标会让 CreateTask 整单校验失败，宁可少扫不建空任务。
func (s *EnterpriseService) createWizardFirstScanTask(ctx context.Context, proj *repo.Project, taskType models.TaskType, plans []*EnterpriseWizardSeedPlan) (string, error) {
	targets := make([]string, 0, len(plans))
	seen := map[string]bool{}
	for _, p := range plans {
		if seen[p.Domain] || !pipeline.IsPlausibleDomainTarget(p.Domain) {
			continue
		}
		seen[p.Domain] = true
		targets = append(targets, p.Domain)
		if len(targets) >= onboardTargetCap {
			break
		}
	}
	if len(targets) == 0 {
		return "", errors.New("种子中没有可扫描的域名目标，已跳过首扫（可手动建任务排查）")
	}
	task := &models.Task{
		ProjectID:   proj.ID,
		Name:        proj.Name + "·首扫",
		Description: "企业测绘向导自动创建：候选域名转种子后立即首扫（信息收集预设，漏洞模块关闭）",
		Type:        taskType,
		Targets:     targets,
		TargetType:  "domain",
	}
	if err := NewTaskService().CreateTask(task); err != nil {
		return "", err
	}
	return task.ID.Hex(), nil
}

// logWizard 写向导动作日志。审计失败不影响主流程（与 ProjectOpsService 同策略）。
func (s *EnterpriseService) logWizard(ctx context.Context, actor, ip string, proj *repo.Project, res *EnterpriseWizardResult, taskType models.TaskType) {
	if actor == "" {
		actor = "system"
	}
	detail := fmt.Sprintf("企业向导：候选转种子 created=%d skipped=%d marked=%d task_type=%s",
		res.SeedsCreated, res.SeedsSkipped, res.CandidatesMarked, taskType)
	if res.GroupID > 0 {
		detail += fmt.Sprintf(" group=%d", res.GroupID)
	}
	if res.TaskID != "" {
		detail += " task=" + res.TaskID
	}
	if err := repo.Default().LogOperation(ctx, repo.OperationLogInput{
		Username:  actor,
		Action:    "enterprise_wizard",
		Module:    "asset_governance",
		Target:    proj.Code,
		Detail:    detail,
		IP:        ip,
		UserAgent: "enterprise/wizard",
	}); err != nil {
		log.Printf("[EnterpriseWizard] 项目 %s 审计日志写入失败: %v", proj.Code, err)
	}
}

// wizardProjectCode 由资产组名称生成项目编码：清洗出合法字符做前缀（保留可读性），
// 追加 4 字节随机 hex；名称里没有 ASCII 词时用 wiz 前缀。唯一性由 projects.code
// 唯一键兜底，撞键时 CreateProject 返回明确错误。
func wizardProjectCode(name string) string {
	prefix := wizardProjectCodePattern.ReplaceAllString(strings.ToLower(name), "-")
	prefix = strings.Trim(prefix, "-")
	if prefix == "" {
		prefix = "wiz"
	}
	if len(prefix) > 40 {
		prefix = strings.Trim(prefix[:40], "-")
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// 随机源不可用是极端环境问题：退化为纳秒时间戳的低 16 位，
		// 仍保留「前缀可读 + 后缀随机」的形状，撞键由唯一键报错兜底。
		return fmt.Sprintf("%s-%04x", prefix, time.Now().UnixNano()&0xffff)
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}
