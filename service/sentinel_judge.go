package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"
	"github.com/c1ayooo/4zreark/repo"
)

// CommitSentinel 判定层（v0.3 §7.4）。
//
// 编排交给 eino 的 compose.Graph（service/sentinel_judge_graph.go），模型交给
// eino-ext 的 openai ChatModel（internal/llm）。本文件只负责：
//   - 判定 prompt 与装箱输入；
//   - 输出解析与 vuln_class 枚举校验（decode 回调，图内会拿错误重试）；
//   - evidence/evidence_snippets 对 diff 的防幻觉校验与置信度打折；
//   - 落库幂等（judgment 表 UNIQUE(commit_id, model)）与 finding 生成；
//   - 按本次提交选技能并随判定记录落库（选择规则在 service/sentinel_judge_skills.go）。

// SentinelVulnClasses 是判定输出的漏洞类型枚举。
//
// INJECTION 拆分历史：SQL 注入 / 命令注入 / 远程代码执行原先全部挤在 INJECTION
// 一个桶里，前端没法按「SQL 注入」「RCE」筛选。拆出 SQLI / CMDI / RCE 三个
// 枚举后，INJECTION 保留给 SSTI / LDAP / 表达式注入等其余注入形态。
// 历史数据不回填：筛选 SQLI/CMDI 时后端自动把 INJECTION 一并算进（见 repo 层）。
var SentinelVulnClasses = []string{
	"OOB_READ", "OOB_WRITE", "UAF", "DOUBLE_FREE", "BUFFER_OVERFLOW", "INTEGER_OVERFLOW",
	"NULL_DEREF", "TYPE_CONFUSION", "RACE", "SQLI", "CMDI", "RCE", "INJECTION",
	"SSRF", "XXE", "PATH_TRAVERSAL", "DESERIALIZATION", "AUTH_BYPASS", "PRIV_ESC",
	"INFO_LEAK", "DOS", "OTHER",
}

var sentinelVulnClassSet = func() map[string]bool {
	m := make(map[string]bool, len(SentinelVulnClasses))
	for _, v := range SentinelVulnClasses {
		m[v] = true
	}
	return m
}()

var sentinelSeveritySet = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true,
}

const sentinelJudgeSystemPrompt = `你是资深安全研究员，任务是审计一个 Git 提交：判断它是否在修复安全漏洞，并给出可复核、可交付的结论。

只输出一个 JSON 对象，不要解释，不要 markdown 代码块。字段：
{
  "is_security_fix": true/false,
  "vuln_class": 枚举值,
  "severity": "info|low|medium|high|critical",
  "confidence": 0~1 的小数,
  "title": "描述性漏洞标题",
  "attack_path": "攻击路径：入口 → 传播 → 汇聚点",
  "impact": "影响与可利用条件",
  "fix_evidence": "修复 diff 消除了攻击链哪一环",
  "reasoning": "2~4 句结论与关键依据",
  "evidence": ["@@ -142,7 +142,9 @@ ..."],
  "evidence_snippets": ["+ \tif (attacker_len > sizeof(buf)) { ... }"]
}

规则：
1. vuln_class 只能取以下之一：OOB_READ OOB_WRITE UAF DOUBLE_FREE BUFFER_OVERFLOW
   INTEGER_OVERFLOW NULL_DEREF TYPE_CONFUSION RACE SQLI CMDI RCE INJECTION SSRF XXE
   PATH_TRAVERSAL DESERIALIZATION AUTH_BYPASS PRIV_ESC INFO_LEAK DOS OTHER。
   SQLI=SQL 注入；CMDI=命令注入；RCE=远程代码/命令执行（含反序列化、模板注入等
   直接落到代码执行的形态）；INJECTION=其余注入（SSTI、LDAP、表达式注入等）。
2. severity 按可利用性判定，不要凭感觉：
   critical=远程可达且直接 RCE 或完整认证绕过；high=远程可利用的注入/反序列化/
   越界写/SSRF 打内网；medium=需要特定前置条件或影响有限（越界读、信息泄露、DoS）；
   low/info=防御性问题或实际几乎不可利用。
3. is_security_fix=true 时必须完整给出：
   - title：一句可读的漏洞标题（组件 + 后果），不要只写「文件:函数」；
   - attack_path：分步攻击路径，从外部入口到危险 sink 逐段列出（用 → 连接），
     每步标注文件:函数与数据形态（参数/请求体/文件/IPC），并标注哪一步是
     可控输入进入点、哪一步是漏洞触发点——后续复现指南直接消费该字段；
   - impact：攻击者在什么条件下能造成什么后果，必须写明前置条件
     （所需权限/认证状态/编译选项/运行环境/版本范围），无前置条件则写「无需前置条件」；
   - fix_evidence：说明 diff 到底修掉了攻击链哪一环（校验/过滤/白名单/边界检查）；
   - evidence_snippets：从 diff 原样摘录 2~4 段关键 +/- 代码行，每段不超过 5 行，
     逐字复制，不许改写、缩写或编造。
   is_security_fix=false 时上述五个字段分别返回空字符串/空数组，reasoning 一句话即可。
4. evidence 必须逐字复制 diff 中真实的 hunk 头（以 @@ 开头的那一行）；
   抄不出真实 hunk 头、或摘录的代码行在 diff 里不存在，结论会被降权。
5. 普通重构、加日志、改注释、性能优化、无安全语义的常规依赖升级都不算安全修复。
   但**安全驱动的依赖升级算安全修复**：提交信息带安全语义（fix(security)/CVE/
   漏洞/安全升级等字样），或旧版本落在该组件已知漏洞版本范围内而新版本是官方
   修复版（如 fastjson ≤1.2.82 → 1.2.83、log4j 2.x < 2.15 → 2.15+）。此时
   vuln_class 取旧版本已知漏洞的类型，fix_evidence 写明「漏洞版本范围 →
   修复版本」与升级消除的攻击面，evidence 照常摘录版本变更行的真实 hunk 头。
6. 只依据给出的 diff 判断，不要臆测未展示的代码；证据不足时降低 confidence，
   不要编造细节来凑完整度。`

// SentinelJudge 负责单条提交的判定与落库。
// 判定编排本身在 SentinelEvaluator（filter → prep → eino graph），这里只管持久化。
type SentinelJudge struct {
	store   *repo.Sentinel
	usage   *repo.LLMUsageRepo
	eval    *SentinelEvaluator
	evalErr error
	llmCfg  config.LLMConfig
	sentCfg config.SentinelConfig

	// 模型配置可热更（设置 → 模型接入）：fingerprint 变了就重建 evaluator。
	mu          sync.Mutex
	fingerprint string
}

// NewSentinelJudge 构造判定服务：真实模型 → eino ChatModel；无密钥 → 桩模型。
// 启动配置只作为兜底，实际每次判定读「设置 → 模型接入」（DB 优先）。
func NewSentinelJudge(cfg config.SentinelConfig, llmCfg config.LLMConfig) *SentinelJudge {
	j := &SentinelJudge{
		store:   repo.Default().Sentinel(),
		usage:   repo.Default().LLMUsage(),
		llmCfg:  llmCfg,
		sentCfg: cfg,
	}
	// 判定属流水线用途：全局口径之上再压 pipeline 覆盖层（EffectiveLLMConfigFor）。
	live := effectivePipelineLLMConfig(context.Background(), llmCfg)
	j.fingerprint = llmFingerprint(live)
	eval, err := NewSentinelEvaluator(cfg, live)
	if err != nil {
		j.evalErr = err
		return j
	}
	j.eval = eval
	return j
}

// llmFingerprint 是模型配置的身份：「设置 → 模型接入」能改的每一项都算进去——终结点、
// 模型名、密钥、温度、最大输出、超时，任何一项变了就重建判定图。密钥只取哈希前缀，
// 指纹里不留明文。此前只看密钥长度：换一把等长的密钥（密钥轮换的常见情形）不会触发
// 重建，判定继续拿旧密钥请求，直到模型名、终结点变化或进程重启。
func llmFingerprint(cfg config.LLMConfig) string {
	sum := sha256.Sum256([]byte(cfg.APIKey))
	headerJSON, _ := json.Marshal(cfg.ExtraHeaders) // map 键由 encoding/json 稳定排序
	return fmt.Sprintf("%s|%s|%x|%g|%d|%d|%s",
		cfg.BaseURL, cfg.Model, sum[:8], cfg.Temperature, cfg.MaxTokens, cfg.TimeoutSeconds, headerJSON)
}

// currentEvaluator 返回当前配置对应的评测器；配置变了就地重建。
func (j *SentinelJudge) currentEvaluator(ctx context.Context) (*SentinelEvaluator, error) {
	live := effectivePipelineLLMConfig(ctx, j.llmCfg)
	fp := llmFingerprint(live)

	j.mu.Lock()
	defer j.mu.Unlock()
	if fp == j.fingerprint && j.eval != nil {
		return j.eval, j.evalErr
	}

	eval, err := NewSentinelEvaluator(j.sentCfg, live)
	j.fingerprint = fp
	if err != nil {
		log.Printf("[Sentinel] 判定模型切换失败，沿用当前模型: %v", err)
		if j.eval == nil {
			j.evalErr = err
			return nil, err
		}
		return j.eval, nil
	}
	j.eval, j.evalErr = eval, nil
	log.Printf("[Sentinel] 判定模型已切换为 %s（来源：设置 → 模型接入）", eval.ModelName())
	return j.eval, nil
}

// Judge 判定一条提交并落库；已判定过时直接返回已有记录（永不重判）。
// 每次判定建一个 run_type=judge 的批次并写 judge_start/done/skipped/failed 事件，
// 前端批次视图据此回放判定过程；命中安全修复时旁路发一条 IM 通知。
//
// skillIDs 是显式指定的审计技能 id（MCP judge_commit 的 skill_ids）：非空时以它为准、跳过自动匹配；
// 不传则按本次提交的变更文件做信号匹配。两种情况没有技能入选都不注入任何技能，按通用判定
// 进行——没有默认技能。实际注入的技能连同「为什么选它」记进判定记录的 skills_used，
// 每个注入的技能各落一行 skill_usage（source=judge）。
func (j *SentinelJudge) Judge(ctx context.Context, commitID int64, skillIDs ...string) (judgment *repo.CommitJudgment, err error) {
	commit, err := j.store.GetCommit(ctx, commitID)
	if err != nil {
		return nil, err
	}
	// 「永不重判」按模型维度判断：外部 agent 经 MCP 提交的判定（model=agent:*）
	// 与内部判定在 UNIQUE(commit_id, model) 下并列共存，谁也不能把谁顶掉或挡住。
	if eval, evalErr := j.currentEvaluator(ctx); evalErr == nil {
		if existing, err := j.store.GetJudgmentByModel(ctx, commit.ID, eval.ModelName()); err == nil && existing != nil {
			return existing, nil
		}
	}

	runID, runErr := j.store.CreateRun(ctx, &repo.SentinelRun{
		RunType: "judge", RepoID: &commit.RepoID, Status: "running", Total: 1,
	})
	if runErr != nil {
		log.Printf("[Sentinel] 创建判定批次失败 commit=%d: %v", commit.ID, runErr)
	} else {
		_ = j.store.UpdateRun(ctx, runID, map[string]interface{}{"started_at": time.Now()})
	}
	emit := func(level, kind, message string, payload map[string]interface{}) {
		if runErr != nil {
			return
		}
		// 分析结果页按提交回放「怎么得出这个结论」：所有判定事件都带
		// commit_id（判定时 finding 尚未写入，只能按提交关联）。
		p := make(map[string]interface{}, len(payload)+1)
		for k, v := range payload {
			p[k] = v
		}
		p["commit_id"] = commit.ID
		data, _ := json.Marshal(p)
		if _, err := j.store.AppendRunEvent(ctx, &repo.SentinelRunEvent{
			RunID: runID, Level: level, Kind: kind, Message: message, Payload: data,
		}); err != nil {
			log.Printf("[Sentinel] 写判定事件失败 run=%d: %v", runID, err)
		}
	}
	finishRun := func(status string, processed int, runErrMsg string) {
		if runErr != nil {
			return
		}
		fields := map[string]interface{}{"status": status, "processed": processed, "finished_at": time.Now()}
		if runErrMsg != "" {
			fields["error"] = runErrMsg
		}
		if err := j.store.UpdateRun(ctx, runID, fields); err != nil {
			log.Printf("[Sentinel] 收尾判定批次失败 run=%d: %v", runID, err)
		}
	}
	short := commit.SHA
	if len(short) > 10 {
		short = short[:10]
	}
	emit("info", "judge_start", fmt.Sprintf("%s %s", short, commit.Subject), map[string]interface{}{
		"repo": commit.RepoFullName, "sha": commit.SHA,
	})
	// 出错路径统一在这里收尾批次；成功路径显式 finishRun，不会走到这里。
	defer func() {
		if err == nil {
			return
		}
		emit("error", "judge_failed", err.Error(), nil)
		finishRun("failed", 0, err.Error())

		// 失败状态机：永久错误直接终态；限流/临时错误按退避重投，超上限转人工。
		// 这样既不会「失败不改 status → 每轮无限重投」，也不会让可重试错误沉底。
		classified := llm.Classify(err)
		switch {
		case errors.Is(classified, llm.ErrPermanent), errors.Is(classified, llm.ErrNoKey):
			if jerr := j.store.MarkCommitJudgeTerminal(ctx, commit.ID, err.Error()); jerr != nil {
				log.Printf("[Sentinel] 记录永久判定失败失败 commit=%d: %v", commit.ID, jerr)
			}
		case errors.Is(classified, llm.ErrRateLimited):
			if _, jerr := j.store.MarkCommitJudgeRetry(ctx, commit.ID, err.Error(), 5, 5*time.Minute); jerr != nil {
				log.Printf("[Sentinel] 记录限流失败失败 commit=%d: %v", commit.ID, jerr)
			}
		default:
			exhausted, jerr := j.store.MarkCommitJudgeRetry(ctx, commit.ID, err.Error(), 5, 30*time.Second)
			if jerr != nil {
				log.Printf("[Sentinel] 记录判定失败失败 commit=%d: %v", commit.ID, jerr)
			} else if exhausted {
				log.Printf("[Sentinel] 判定重试耗尽，转人工 commit=%d", commit.ID)
			}
		}
	}()

	eval, evalErr := j.currentEvaluator(ctx)
	if evalErr != nil {
		return nil, evalErr
	}
	emit("info", "judge_model", "判定模型: "+eval.ModelName(), nil)

	// 技能在跳过预判之后选：bot / 空提交 / 非代码 / 纯空白格式的提交不进模型，也用不到技能，
	// 不该为它们选技能，更不该给它们记技能调用。
	files := ParseDiff(commit.Diff)
	if skip, reason := ShouldSkip(commit, files); skip {
		if err := j.store.MarkCommitStatus(ctx, commit.ID, "skipped", reason); err != nil {
			return nil, err
		}
		emit("info", "judge_skipped", fmt.Sprintf("跳过判定: %s", reason), nil)
		finishRun("completed", 0, "")
		return nil, nil
	}

	// 技能按次选、按次传给评测器，不挂在评测器上：评测器在多次判定之间共享。
	// 没有技能入选就是空切片，系统提示与没有这个功能时逐字相同——没有默认技能。
	skills := SelectJudgeSkills(ctx, files, skillIDs)
	requested := normalizeSkillIDs(skillIDs)
	used := JudgeSkillRecords(skills)
	if len(used) > 0 {
		emit("info", "judge_skills", "注入审计技能: "+judgeSkillSummary(used),
			map[string]interface{}{"skills": used})
	}
	if missing := unresolvedSkillIDs(requested, used); len(missing) > 0 {
		// 显式指定的 id 在判定时已不存在或被停用（入队时校验过，中间被删/被停）：选择器按约定
		// 忽略它们，这里把「哪些没生效」写在事件里，不让它静默变成少一个技能甚至通用判定。
		msg := "显式指定的技能不存在或已停用，已忽略: " + strings.Join(missing, ", ")
		if len(used) == 0 {
			msg += "（本次按通用判定）"
		}
		emit("warn", "judge_skills", msg, map[string]interface{}{"requested": requested, "missing": missing})
	}

	// 技能调用记录：模型调用之前落「运行中」，调用结束回填 token / 耗时 / 状态。
	usage := startJudgeSkillUsage(ctx, skills, skillUsageSourceJudge, eval.ModelName())
	outcome, err := eval.Evaluate(ctx, commit, skills...)
	if err != nil {
		finishJudgeSkillUsage(usage, "error", 0, 0, err.Error(), eval.ModelName())
		return nil, err
	}
	tokensIn, tokensOut := 0, 0
	if outcome.Run != nil {
		tokensIn, tokensOut = outcome.Run.PromptTokens, outcome.Run.CompletionTokens
	}
	finishJudgeSkillUsage(usage, "finished", tokensIn, tokensOut, "", eval.ModelName())
	if outcome.Skipped {
		// Evaluate 内部仍会做一次跳过判断；与上面的预判是同一份输入，正常到不了这里，留作兜底。
		if err := j.store.MarkCommitStatus(ctx, commit.ID, "skipped", outcome.SkipReason); err != nil {
			return nil, err
		}
		emit("info", "judge_skipped", fmt.Sprintf("跳过判定: %s", outcome.SkipReason), nil)
		finishRun("completed", 0, "")
		return nil, nil
	}

	if outcome.Verdict == nil || outcome.Run == nil {
		return nil, errors.New("判定结果为空")
	}
	verdict := outcome.Verdict
	out := outcome.Run
	partial := outcome.Partial
	createdFindingID := int64(0)

	evidenceJSON, _ := json.Marshal(verdict.Evidence)
	snippetsJSON, _ := json.Marshal(verdict.Snippets)
	judgment = &repo.CommitJudgment{
		CommitID:         commit.ID,
		Model:            eval.ModelName(),
		IsSecurityFix:    verdict.IsSecurityFix,
		VulnClass:        verdict.VulnClass,
		Severity:         verdict.Severity,
		Confidence:       verdict.Confidence,
		Title:            verdict.Title,
		Reasoning:        verdict.Reasoning,
		Evidence:         evidenceJSON,
		AttackPath:       verdict.AttackPath,
		Impact:           verdict.Impact,
		FixEvidence:      verdict.FixEvidence,
		Snippets:         snippetsJSON,
		Partial:          partial,
		PromptTokens:     out.PromptTokens,
		CompletionTokens: out.CompletionTokens,
		// 本次注入的技能快照（没有技能是 []）：历史回看显示当时的技能，不随技能库漂移。
		SkillsUsed: used,
	}

	id, inserted, err := j.store.InsertJudgment(ctx, judgment)
	if err != nil {
		return nil, err
	}
	if !inserted {
		// 并发下另一个 worker 已经写入：以库里该模型那条为准。
		emit("info", "judge_skipped", "并发重复判定，以库里记录为准", nil)
		finishRun("completed", 0, "")
		return j.store.GetJudgmentByModel(ctx, commit.ID, eval.ModelName())
	}
	judgment.ID = id

	status := "judged"
	if partial {
		status = "failed"
	}
	if err := j.store.MarkCommitStatus(ctx, commit.ID, status, ""); err != nil {
		log.Printf("[Sentinel] 更新提交状态失败 commit=%d: %v", commit.ID, err)
	}

	if verdict.IsSecurityFix {
		findingID, ferr := finalizeSecurityFinding(ctx, j.store, commit, &judgment.ID, verdict,
			finalizeFindingOpts{Emit: emit})
		if ferr != nil {
			log.Printf("[Sentinel] 命中后处理失败 commit=%d: %v", commit.ID, ferr)
		} else {
			createdFindingID = findingID
		}
	}

	emit("info", "judge_done", fmt.Sprintf("判定完成: %s（%s/%s）",
		map[bool]string{true: "安全修复", false: "非安全修复"}[verdict.IsSecurityFix],
		verdict.VulnClass, verdict.Severity), map[string]interface{}{
		"is_security_fix":   verdict.IsSecurityFix,
		"vuln_class":        verdict.VulnClass,
		"severity":          verdict.Severity,
		"confidence":        verdict.Confidence,
		"title":             verdict.Title,
		"partial":           partial,
		"prompt_tokens":     out.PromptTokens,
		"completion_tokens": out.CompletionTokens,
		"finding_id":        createdFindingID,
		// 本次注入的技能快照，与判定记录的 skills_used 同一份；没有技能是 []。
		"skills_used": used,
	})
	finishRun("completed", 1, "")

	j.recordUsage(ctx, eval, out)
	return judgment, nil
}

// finalizeFindingOpts 控制「判定命中 → 发现」共享后处理的可选行为。
type finalizeFindingOpts struct {
	// Emit 命中事件回调（nil = 不发事件；MCP 外部回写维持安静路径）。
	Emit func(level, kind, message string, payload map[string]interface{})
}

// finalizeSecurityFinding 是「判定命中 → 发现」的共享后处理：建发现 → grade →
// 异步富化（POC 库命中 / repro-guide / 自动 nuclei 草拟）→ 高危产物流水线入队 →
// 通知。内部 Judge、MCP sentinel_submit_judgment、仓级审计链路（ai_confirmed）
// 三处共用，保证外部回写与内部判定的下游行为一致（契约 sentinel-audit §5）。
// 人工 verified 闸门与机器验证（verified_at）都不在这里触碰：产物仍落 draft，
// 铁律不自动越过。
func finalizeSecurityFinding(ctx context.Context, store *repo.Sentinel, commit *repo.GitCommit,
	judgmentID *int64, verdict *JudgeVerdict, opts finalizeFindingOpts) (int64, error) {
	grade := gradeForVerdict(true, verdict.VulnClass, verdict.Severity)
	findingID, err := store.CreateFinding(ctx, &repo.CommitFinding{
		CommitID:   commit.ID,
		JudgmentID: judgmentID,
		VulnClass:  verdict.VulnClass,
		Severity:   verdict.Severity,
		Status:     "open",
		Title:      verdict.Title,
		Detail:     verdict.Reasoning,
		Grade:      grade,
	})
	if err != nil {
		return 0, fmt.Errorf("写入发现失败: %w", err)
	}
	if opts.Emit != nil {
		opts.Emit("info", "judge_finding", fmt.Sprintf("已生成发现 #%d（%s 级），富化与产物流水线排队中", findingID, grade),
			map[string]interface{}{"finding_id": findingID, "grade": grade})
	}
	// 命中即富化（异步，不阻塞调用方）：
	//   - POC 库命中检索并挂载 draft 产物（复用既有模板）；
	//   - repro-guide 复现指南确定性拼装；
	//   - S 级自动草拟 nuclei 候选落 draft——人工 verified 才可发布/复现。
	autoNuclei := grade == "S" ||
		(autoArtifactOn(func(c *config.SentinelAutoArtifactsConfig) *bool { return c.NucleiWeb }) &&
			isWebVulnClass(verdict.VulnClass))
	enrichFindingAsync(findingID, autoNuclei)
	// Tier 2 高危产物流水线：深审 → python-poc → exploit-guide。
	if verdict.Severity == "high" || verdict.Severity == "critical" || grade == "S" {
		if err := EnqueueArtifactsOrDefault(ctx, findingID, commit.ID); err != nil {
			log.Printf("[Sentinel] 产物流水线入队失败 finding=%d: %v", findingID, err)
		}
	}
	// 命中即通知：级别随 severity，渠道侧可用 MinLevel 过滤降级噪音。
	judgmentIDForNotify := int64(0)
	if judgmentID != nil {
		judgmentIDForNotify = *judgmentID
	}
	notifyJudgeHit(commit, verdict, judgmentIDForNotify)
	return findingID, nil
}

// decodeJudgeVerdict 是判定图的 decode 回调：解析 + 枚举校验。
// 返回的错误会被图回灌给模型，触发一次重试。
func decodeJudgeVerdict(content string) (*JudgeVerdict, error) {
	var raw struct {
		IsSecurityFix    bool     `json:"is_security_fix"`
		VulnClass        string   `json:"vuln_class"`
		Confidence       float64  `json:"confidence"`
		Severity         string   `json:"severity"`
		Title            string   `json:"title"`
		Component        string   `json:"component"`
		AttackPath       string   `json:"attack_path"`
		Impact           string   `json:"impact"`
		FixEvidence      string   `json:"fix_evidence"`
		Reasoning        string   `json:"reasoning"`
		Evidence         []string `json:"evidence"`
		EvidenceSnippets []string `json:"evidence_snippets"`
	}
	if err := json.Unmarshal([]byte(stripJSONFence(content)), &raw); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %v", err)
	}

	vulnClass := strings.ToUpper(strings.TrimSpace(raw.VulnClass))
	if vulnClass == "" {
		vulnClass = "OTHER"
	}
	if !sentinelVulnClassSet[vulnClass] {
		return nil, fmt.Errorf("vuln_class %q 不在枚举内", raw.VulnClass)
	}

	severity := strings.ToLower(strings.TrimSpace(raw.Severity))
	if severity == "" {
		severity = "info"
	}
	if !sentinelSeveritySet[severity] {
		return nil, fmt.Errorf("severity %q 不合法", raw.Severity)
	}

	confidence := raw.Confidence
	if math.IsNaN(confidence) || confidence < 0 {
		confidence = 0
	}
	if confidence > 1 {
		confidence = 1
	}

	evidence := raw.Evidence
	if evidence == nil {
		evidence = []string{}
	}
	snippets := raw.EvidenceSnippets
	if snippets == nil {
		snippets = []string{}
	}

	// 旧 prompt 时代用 component 当标题；新 prompt 直接给 title，两者兼容。
	title := strings.TrimSpace(raw.Title)
	if title == "" {
		title = strings.TrimSpace(raw.Component)
	}
	if title == "" {
		title = vulnClass
	}

	v := &JudgeVerdict{
		IsSecurityFix: raw.IsSecurityFix,
		VulnClass:     vulnClass,
		Severity:      severity,
		Confidence:    confidence,
		Title:         title,
		Reasoning:     strings.TrimSpace(raw.Reasoning),
		Evidence:      evidence,
	}
	if raw.IsSecurityFix {
		// 三段式说明只在命中时保留；未命中时模型可能仍抄了 diff 细节，丢弃以免误导。
		v.AttackPath = strings.TrimSpace(raw.AttackPath)
		v.Impact = strings.TrimSpace(raw.Impact)
		v.FixEvidence = strings.TrimSpace(raw.FixEvidence)
		v.Snippets = snippets
	}
	return v, nil
}

// applyEvidenceCheck 校验证据是否真的对得上 diff：
//   - evidence 必须能对上真实 hunk 头；
//   - evidence_snippets 摘录的代码行必须在 diff 里逐字存在。
//
// 任一项全军覆没则置信度减半，防止模型编造"看起来很像"的证据。
func applyEvidenceCheck(v *JudgeVerdict, hunkHeaders []string, diffLines []string) *JudgeVerdict {
	if v == nil || !v.IsSecurityFix || len(hunkHeaders) == 0 {
		return v
	}
	diminish := func(reason string) {
		v.Confidence = math.Round(v.Confidence*0.5*1000) / 1000
		v.Reasoning = strings.TrimSpace(v.Reasoning + "（" + reason + "，置信度已减半）")
	}

	matched := 0
	for _, ev := range v.Evidence {
		if evidenceMatches(ev, hunkHeaders) {
			matched++
		}
	}
	if matched == 0 {
		diminish("evidence 无法对上真实 hunk")
	}

	// snippets 为空不算作弊（旧判定没有该字段）；给了但全部对不上才算编造。
	if len(v.Snippets) > 0 && !snippetsMatchDiff(v.Snippets, diffLines) {
		diminish("evidence_snippets 摘录的代码行不在 diff 中")
	}
	return v
}

// evidenceMatches 归一化空白后做包含/前缀匹配，容忍模型复制时的空格差异。
func evidenceMatches(evidence string, hunkHeaders []string) bool {
	ev := normalizeSpace(evidence)
	if ev == "" {
		return false
	}
	for _, h := range hunkHeaders {
		hh := normalizeSpace(h)
		if ev == hh || strings.Contains(hh, ev) || strings.HasPrefix(hh, ev) {
			return true
		}
	}
	return false
}

// snippetsMatchDiff 判断摘录片段是否至少有一条能在 diff 中逐字找到。
// 多行片段折叠成一行（空白归一）后做子串匹配：模型常把相邻行合并摘录。
func snippetsMatchDiff(snippets, diffLines []string) bool {
	hay := normalizeSpace(strings.Join(diffLines, " "))
	if hay == "" {
		return false
	}
	for _, snip := range snippets {
		needle := normalizeSpace(snip)
		if needle != "" && strings.Contains(hay, needle) {
			return true
		}
	}
	return false
}

// DiffLines 取出 diff 中全部 +/- 变更行（含前缀符号），供 evidence_snippets 防幻觉校验。
func DiffLines(files []FileChange) []string {
	lines := make([]string, 0, 64)
	for _, f := range files {
		for _, h := range f.Hunks {
			for _, l := range h.Lines {
				if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
					lines = append(lines, l)
				}
			}
		}
	}
	return lines
}

func normalizeSpace(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

// HunkHeaders 取出全部 hunk 头（@@ ... @@），供判定与评测复用。
func HunkHeaders(files []FileChange) []string {
	headers := make([]string, 0, 16)
	for _, f := range files {
		for _, h := range f.Hunks {
			if strings.HasPrefix(h.Header, "@@") {
				headers = append(headers, h.Header)
			}
		}
	}
	return headers
}

// stripJSONFence 去掉模型偶尔包裹的 ```json ... ```。
func stripJSONFence(content string) string {
	s := strings.TrimSpace(content)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimPrefix(s, "json")
	if idx := strings.Index(s, "```"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// timeSeconds 把秒数换成 time.Duration，0 交给下游默认值。
func timeSeconds(sec int) time.Duration {
	if sec <= 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

// recordUsage 记一次调用量；失败只打日志，绝不影响判定主流程。
// eval 用本次判定的局部引用而不是 j.eval：8 个判定 worker 并发跑，模型热切换
// 瞬间读 j.eval 既是无锁数据竞争，也可能把用量记到新模型名下。
func (j *SentinelJudge) recordUsage(ctx context.Context, eval *SentinelEvaluator, out *JudgeRunOutput) {
	if out == nil || (out.PromptTokens == 0 && out.CompletionTokens == 0) {
		return
	}
	cost := float64(out.PromptTokens)/1000*j.llmCfg.PromptCostPer1K +
		float64(out.CompletionTokens)/1000*j.llmCfg.CompletionCostPer1K
	modelName := eval.ModelName()
	if err := j.usage.Insert(ctx, &repo.LLMUsage{
		Model:            modelName,
		Purpose:          "sentinel_judge",
		PromptTokens:     out.PromptTokens,
		CompletionTokens: out.CompletionTokens,
		CostUSD:          cost,
	}); err != nil {
		log.Printf("[Sentinel] 记录 LLM 用量失败: %v", err)
	}
}
