package test

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 判定链接入技能选择器的落库验证（真实 PG；AGENTS.md §10.12「代码审计技能按需调用」）。
//
// 纯函数单测（service/sentinel_judge_skills_test.go）不碰库，覆盖不到四件事，这里打真实库验证：
//   - judgment.skills_used 的写入与读回：有技能 / 无技能（[] 而非 null）/ 显式指定 / 显式指定无效 id；
//   - 每个注入的技能各落一行 skill_usage（source=judge）并回填状态与 token，没有技能时没有记录；
//   - 判定事件流里能回放「注入了哪些技能」（judge_skills / judge_done）；
//   - skill_ids 经 River 作业参数透传，且不参与作业去重（同一提交带不带技能都是同一条作业）。
//
// 技能用测试专用的自定义技能（信号是独占的无意义词），不依赖内置技能的信号有没有被改过；
// 「无信号提交不注入」一条依赖内置技能没有哪条会命中一个普通的 Go 改动。
// 模型用桩（测试库没配模型密钥时自动降级）；测试库若配了真实密钥则跳过，不打真模型。
// 队列那一段会用 service.NewSentinelQueue 跑一遍 River 迁移——与应用启动时做的事相同、幂等。
// 缺 ZRE_PG_PASSWORD 时整体跳过（与 intel_test.go 同约定）。

func TestSentinelJudgeSkillsPersisted(t *testing.T) {
	r := openTestRepo(t)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	started := time.Now()

	// 运行期幂等 DDL 先于业务读写执行（同 main.go 的启动顺序）；迁移文件给出的列定义与它相同。
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	var dataType, nullable, colDefault string
	err := r.Pool().QueryRow(ctx, `
		select c.data_type, c.is_nullable, coalesce(c.column_default, '')
		  from information_schema.columns c
		 where c.table_schema = current_schema() and c.table_name = 'judgment' and c.column_name = 'skills_used'`,
	).Scan(&dataType, &nullable, &colDefault)
	if err != nil {
		t.Fatalf("judgment.skills_used 列读不到（跑 docs/sql/apply_all.sh，或由启动期 DDL 补列）: %v", err)
	}
	if dataType != "jsonb" || nullable != "NO" || !strings.Contains(colDefault, "'[]'::jsonb") {
		t.Errorf("skills_used 应为 jsonb NOT NULL DEFAULT '[]'::jsonb，得到 type=%s nullable=%s default=%s",
			dataType, nullable, colDefault)
	}

	service.InvalidateSentinelSkillCache()
	t.Cleanup(service.InvalidateSentinelSkillCache)
	if _, err := service.SeedSentinelSkills(ctx); err != nil {
		t.Fatalf("SeedSentinelSkills 失败: %v", err)
	}

	// 测试专用技能：一条靠信号自动选中，一条没有任何信号（只能显式指定）。
	stamp := time.Now().Format("150405.000000")
	autoID := "custom-p5judge-" + stamp + "-auto"
	explicitID := "custom-p5judge-" + stamp + "-explicit"
	for _, s := range []service.SentinelSkillInput{
		{ID: autoID, Name: "判定信号技能", Prompt: "1. 检查 zzqjudge 入口",
			Signals: []string{"zzqjudgealpha", "zzqjudgebeta"}, PathSignals: []string{"*.zzqj"}},
		{ID: explicitID, Name: "判定点名技能", Prompt: "1. 按点名检查"},
	} {
		on := true
		s.Enabled = &on
		if _, err := service.UpsertSentinelSkill(ctx, s); err != nil {
			t.Fatalf("建测试技能失败: %v", err)
		}
	}

	cfg := config.LoadConfig("../config/config.yaml")
	probe, err := service.NewSentinelEvaluator(cfg.Sentinel, cfg.LLM)
	if err != nil {
		t.Fatalf("构建评测器失败: %v", err)
	}
	if !probe.IsStub() {
		t.Skip("跳过：测试库配置了真实模型密钥，判定会真的调用模型")
	}

	// 仓库与提交。提交随仓库级联删除；run / run_event 只按 repo_id 关联，先于仓库删除。
	repoID := repo.NewChatID()
	if err := r.Sentinel().CreateRepo(ctx, &repo.GitRepo{
		ID: repoID, FullName: "p5-judge-skills/" + repoID, CloneURL: "https://github.com/p5-judge-skills/" + repoID,
		DefaultBranch: "main", IntervalMinutes: 60,
	}); err != nil {
		t.Fatalf("建测试仓库失败: %v", err)
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = r.Pool().Exec(bg, `delete from river_job where kind = 'sentinel_judge_commit'
			and args->>'commit_id' in (select id::text from commit where repo_id = $1)`, repoID)
		_, _ = r.Pool().Exec(bg, `delete from run where repo_id = $1`, repoID)
		_ = r.Sentinel().DeleteRepo(bg, repoID)
		for _, id := range []string{autoID, explicitID} {
			_, _ = r.Pool().Exec(bg, `delete from skill_usage where skill_id = $1`, id)
			_ = r.Chat().DeleteSkill(bg, id)
		}
		// 判定用量（llm_usage）记在桩模型名下，按时间窗清掉本次写入的。
		_, _ = r.Pool().Exec(bg, `delete from llm_usage where model = 'stub' and purpose = 'sentinel_judge' and created_at >= $1`, started)
	})

	const (
		signalDiff = `diff --git a/src/Thing.ZZQJ b/src/Thing.ZZQJ
--- a/src/Thing.ZZQJ
+++ b/src/Thing.ZZQJ
@@ -1,2 +1,3 @@
 load zzqjudgealpha
+handle zzqjudgebeta
`
		plainDiff = `diff --git a/internal/util/strings.go b/internal/util/strings.go
--- a/internal/util/strings.go
+++ b/internal/util/strings.go
@@ -1,4 +1,4 @@
-func Trim(s string) string {
+func TrimSpace(s string) string {
 	return strings.TrimSpace(s)
 }
`
		docsDiff = `diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 # demo
+## 用法
`
	)
	insert := func(sha, diff string) int64 {
		t.Helper()
		files := service.ParseDiff(diff)
		id, inserted, err := r.Sentinel().InsertCommit(ctx, &repo.GitCommit{
			RepoID: repoID, SHA: sha, AuthorName: "p5", AuthorEmail: "p5@example.com", CommittedAt: time.Now(),
			Subject: "p5 " + sha[:8], FilesChanged: len(files), Diff: diff,
		})
		if err != nil || !inserted {
			t.Fatalf("写入测试提交失败: inserted=%v err=%v", inserted, err)
		}
		return id
	}
	idSignal := insert(repoID+"01", signalDiff)
	idPlain := insert(repoID+"02", plainDiff)
	idExplicit := insert(repoID+"03", signalDiff)
	idGhost := insert(repoID+"04", signalDiff)
	idDocs := insert(repoID+"05", docsDiff)
	idPartial := insert(repoID+"07", signalDiff)

	judge := service.NewSentinelJudge(cfg.Sentinel, cfg.LLM)
	wantAuto := []repo.JudgmentSkill{{
		ID: autoID, Name: "判定信号技能", Version: "v1.0", Score: 30,
		Matched: []string{"zzqjudgealpha", "zzqjudgebeta", "*.zzqj"}, Source: service.SkillSourceSignal,
	}}
	wantExplicit := []repo.JudgmentSkill{{
		ID: explicitID, Name: "判定点名技能", Version: "v1.0", Score: 0, Matched: []string{}, Source: service.SkillSourceExplicit,
	}}

	// 1) 带信号的提交：技能注入，判定记录带技能快照，读回一致。
	ja, err := judge.Judge(ctx, idSignal)
	if err != nil || ja == nil {
		t.Fatalf("带信号提交判定失败: judgment=%v err=%v", ja, err)
	}
	if !reflect.DeepEqual(ja.SkillsUsed, wantAuto) {
		t.Fatalf("skills_used 应为信号选中的技能:\n 得到 %+v\n 期望 %+v", ja.SkillsUsed, wantAuto)
	}
	// 五条读取路径都要把 skills_used 原样带出来。
	byID, err := r.Sentinel().GetJudgmentByID(ctx, ja.ID)
	if err != nil {
		t.Fatalf("GetJudgmentByID 失败: %v", err)
	}
	byModel, err := r.Sentinel().GetJudgmentByModel(ctx, idSignal, ja.Model)
	if err != nil {
		t.Fatalf("GetJudgmentByModel 失败: %v", err)
	}
	latestForCommit, err := r.Sentinel().GetJudgment(ctx, idSignal)
	if err != nil {
		t.Fatalf("GetJudgment 失败: %v", err)
	}
	list, err := r.Sentinel().ListJudgmentsByCommit(ctx, idSignal)
	if err != nil {
		t.Fatalf("ListJudgmentsByCommit 失败: %v", err)
	}
	recent, err := r.Sentinel().LatestJudgments(ctx, 50)
	if err != nil {
		t.Fatalf("LatestJudgments 失败: %v", err)
	}
	for name, got := range map[string]*repo.CommitJudgment{
		"GetJudgmentByID":       byID,
		"GetJudgmentByModel":    byModel,
		"GetJudgment":           latestForCommit,
		"ListJudgmentsByCommit": onlyJudgment(t, list),
		// 「最近判定」只取最新 50 条：测试库同时还在跑别的判定时可能被挤出窗口，那就跳过这一条。
		"LatestJudgments": findJudgment(recent, ja.ID),
	} {
		if got == nil {
			continue
		}
		if !reflect.DeepEqual(got.SkillsUsed, wantAuto) {
			t.Errorf("%s 读回的 skills_used 不一致:\n 得到 %+v\n 期望 %+v", name, got.SkillsUsed, wantAuto)
		}
	}

	// 序列化成数组而不是 null，且不带 prompt。
	if raw, _ := json.Marshal(ja); !strings.Contains(string(raw), `"skills_used":[{"id":"`+autoID+`"`) ||
		strings.Contains(string(raw), "zzqjudge 入口") {
		t.Errorf("判定记录的 skills_used 应序列化成带 id 的数组且不含 prompt，得到 %s", raw)
	}
	// 桩模型的结论带 partial，按既有逻辑提交状态记 failed（真实模型才是 judged）；
	// 这里要确认的是它确实判过了（离开 pending、不是 skipped / 没有重试排队）。
	if got := commitStatus(t, r, idSignal); got != "failed" {
		t.Errorf("带技能判定后提交应已判过（桩模型下状态为 failed），得到 %q", got)
	}

	// 2) 无信号的提交：没有技能，判定照常产出，skills_used 是 []（非 nil）。
	jb, err := judge.Judge(ctx, idPlain)
	if err != nil || jb == nil {
		t.Fatalf("无信号提交判定失败: judgment=%v err=%v", jb, err)
	}
	if jb.SkillsUsed == nil || len(jb.SkillsUsed) != 0 {
		t.Errorf("无信号提交不应注入技能，得到 %#v", jb.SkillsUsed)
	}
	if raw, _ := json.Marshal(jb); !strings.Contains(string(raw), `"skills_used":[]`) {
		t.Errorf("无技能时 skills_used 应序列化成 []，得到 %s", raw)
	}
	if got := commitStatus(t, r, idPlain); got != "failed" {
		t.Errorf("无技能判定后提交应已判过（桩模型下状态为 failed），得到 %q", got)
	}

	// 3) 显式指定：以点名为准，diff 命中的信号技能不再入选。
	jc, err := judge.Judge(ctx, idExplicit, explicitID)
	if err != nil || jc == nil {
		t.Fatalf("显式指定判定失败: judgment=%v err=%v", jc, err)
	}
	if !reflect.DeepEqual(jc.SkillsUsed, wantExplicit) {
		t.Fatalf("显式指定时 skills_used 应只有点名的技能:\n 得到 %+v\n 期望 %+v", jc.SkillsUsed, wantExplicit)
	}

	// 4) 显式指定一个不存在的技能：按约定忽略，判定按通用进行，skills_used 为空且事件里有告警。
	jd, err := judge.Judge(ctx, idGhost, "custom-p5judge-"+stamp+"-ghost")
	if err != nil || jd == nil {
		t.Fatalf("显式指定无效技能的判定失败: judgment=%v err=%v", jd, err)
	}
	if jd.SkillsUsed == nil || len(jd.SkillsUsed) != 0 {
		t.Errorf("无效的显式技能不应注入，得到 %#v", jd.SkillsUsed)
	}

	// 判定事件流：judge_skills 记下注入的技能，judge_done 的 payload 带 skills_used；无技能的提交没有 judge_skills。
	type skillsPayload struct {
		Skills     []repo.JudgmentSkill `json:"skills"`
		SkillsUsed []repo.JudgmentSkill `json:"skills_used"`
		Requested  []string             `json:"requested"`
		Missing    []string             `json:"missing"`
	}
	eventsOf := func(commitID int64) map[string][]*repo.SentinelRunEvent {
		t.Helper()
		events, err := r.Sentinel().ListCommitAIEvents(ctx, commitID, 100)
		if err != nil {
			t.Fatalf("读取提交 %d 的判定事件失败: %v", commitID, err)
		}
		byKind := map[string][]*repo.SentinelRunEvent{}
		for _, e := range events {
			byKind[e.Kind] = append(byKind[e.Kind], e)
		}
		return byKind
	}
	// 4b) 显式指定一半有效一半无效：有效的注入，无效的在事件里点名；判定不会因此变成通用判定。
	jp, err := judge.Judge(ctx, idPartial, explicitID, "custom-p5judge-"+stamp+"-ghost")
	if err != nil || jp == nil {
		t.Fatalf("显式指定部分无效的判定失败: judgment=%v err=%v", jp, err)
	}
	if !reflect.DeepEqual(jp.SkillsUsed, wantExplicit) {
		t.Errorf("部分无效时 skills_used 应只有有效的那条:\n 得到 %+v\n 期望 %+v", jp.SkillsUsed, wantExplicit)
	}
	{
		sk := eventsOf(idPartial)["judge_skills"]
		if len(sk) != 2 || sk[0].Level != "info" || sk[1].Level != "warn" {
			t.Fatalf("应先有一条 info（注入）再有一条 warn（没生效），得到 %+v", sk)
		}
		var q struct {
			Missing []string `json:"missing"`
		}
		if err := json.Unmarshal(sk[1].Payload, &q); err != nil ||
			!reflect.DeepEqual(q.Missing, []string{"custom-p5judge-" + stamp + "-ghost"}) {
			t.Errorf("warn 事件应点名没生效的技能，得到 %s err=%v", sk[1].Payload, err)
		}
		if strings.Contains(sk[1].Message, "按通用判定") {
			t.Errorf("仍有技能注入时告警不应说按通用判定，得到 %q", sk[1].Message)
		}
	}

	// 5) 跳过的提交：不进模型，不选技能，也没有技能调用记录。
	if jx, err := judge.Judge(ctx, idDocs); err != nil || jx != nil {
		t.Errorf("文档提交应被跳过（返回 nil, nil），得到 judgment=%v err=%v", jx, err)
	}
	if got := commitStatus(t, r, idDocs); got != "skipped" {
		t.Errorf("文档提交状态应为 skipped，得到 %q", got)
	}

	// 6) 永不重判：同一条提交再判一次返回已有记录，不会多出技能调用记录。
	if again, err := judge.Judge(ctx, idSignal); err != nil || again == nil || again.ID != ja.ID {
		t.Errorf("重复判定应返回已有记录 #%d，得到 judgment=%+v err=%v", ja.ID, again, err)
	}

	// skill_usage：每个注入的技能各一行（source=judge），回填了状态、模型与 token；无技能的提交没有记录。
	autoRows := judgeUsageRows(t, r, autoID)
	if len(autoRows) != 1 {
		t.Fatalf("信号选中的技能应恰好落 1 行 judge 调用记录，得到 %d 行", len(autoRows))
	}
	if u := autoRows[0]; u.Status != "finished" || u.Model != ja.Model || u.SkillName != "判定信号技能" ||
		u.SkillVersion != "v1.0" || u.TokensIn <= 0 || u.TokensOut <= 0 || u.Error != "" ||
		u.ConversationID != "" || u.UserID != "" {
		t.Errorf("judge 调用记录应回填状态 / 模型 / token，且不挂会话与用户，得到 %+v", u)
	}
	// 显式指定的技能在上面两条判定里各注入一次（全部有效、一半有效），各落一行。
	if rows := judgeUsageRows(t, r, explicitID); len(rows) != 2 {
		t.Errorf("显式指定的技能应在每次注入它的判定里各落 1 行 judge 调用记录（共 2 行），得到 %d 行 %+v", len(rows), rows)
	} else {
		for _, u := range rows {
			if u.Status != "finished" || u.SkillID != explicitID || u.TokensIn <= 0 {
				t.Errorf("显式指定的 judge 调用记录应已回填，得到 %+v", u)
			}
		}
	}

	byKind := eventsOf(idSignal)
	skillEvents := byKind["judge_skills"]
	if len(skillEvents) != 1 || skillEvents[0].Level != "info" {
		t.Fatalf("带技能的判定应有一条 info 级 judge_skills 事件，得到 %+v", skillEvents)
	}
	var p skillsPayload
	if err := json.Unmarshal(skillEvents[0].Payload, &p); err != nil || !reflect.DeepEqual(p.Skills, wantAuto) {
		t.Errorf("judge_skills 的 payload 应带技能快照，得到 %s err=%v", skillEvents[0].Payload, err)
	}
	if !strings.Contains(skillEvents[0].Message, "判定信号技能 v1.0") || !strings.Contains(skillEvents[0].Message, "信号匹配") {
		t.Errorf("judge_skills 的说明应写明技能与选中方式，得到 %q", skillEvents[0].Message)
	}
	done := byKind["judge_done"]
	if len(done) != 1 {
		t.Fatalf("应有一条 judge_done 事件，得到 %+v", done)
	}
	p = skillsPayload{}
	if err := json.Unmarshal(done[0].Payload, &p); err != nil || !reflect.DeepEqual(p.SkillsUsed, wantAuto) {
		t.Errorf("judge_done 的 payload 应带 skills_used，得到 %s err=%v", done[0].Payload, err)
	}
	// 事件顺序：judge_skills 在 judge_done 之前（技能在调模型之前就定了）。
	events, err := r.Sentinel().ListCommitAIEvents(ctx, idSignal, 100)
	if err != nil {
		t.Fatal(err)
	}
	skillIdx, doneIdx := -1, -1
	for i, e := range events {
		switch e.Kind {
		case "judge_skills":
			skillIdx = i
		case "judge_done":
			doneIdx = i
		}
	}
	if skillIdx < 0 || doneIdx < 0 || skillIdx > doneIdx {
		t.Errorf("judge_skills 应先于 judge_done，得到 skills=%d done=%d", skillIdx, doneIdx)
	}

	if byKind = eventsOf(idPlain); len(byKind["judge_skills"]) != 0 {
		t.Errorf("无技能的判定不应有 judge_skills 事件，得到 %+v", byKind["judge_skills"])
	}
	byKind = eventsOf(idExplicit)
	if len(byKind["judge_skills"]) != 1 {
		t.Fatalf("显式指定应有 judge_skills 事件，得到 %+v", byKind["judge_skills"])
	}
	p = skillsPayload{}
	if err := json.Unmarshal(byKind["judge_skills"][0].Payload, &p); err != nil || !reflect.DeepEqual(p.Skills, wantExplicit) {
		t.Errorf("显式指定的 judge_skills 应带点名的技能，得到 %s err=%v", byKind["judge_skills"][0].Payload, err)
	}
	byKind = eventsOf(idGhost)
	if len(byKind["judge_skills"]) != 1 || byKind["judge_skills"][0].Level != "warn" {
		t.Errorf("显式指定无效技能应有一条 warn 级 judge_skills 事件，得到 %+v", byKind["judge_skills"])
	}
	p = skillsPayload{}
	if err := json.Unmarshal(byKind["judge_skills"][0].Payload, &p); err != nil ||
		!reflect.DeepEqual(p.Requested, []string{"custom-p5judge-" + stamp + "-ghost"}) ||
		!reflect.DeepEqual(p.Missing, []string{"custom-p5judge-" + stamp + "-ghost"}) {
		t.Errorf("告警事件应带上请求的与没生效的技能 id，得到 %s err=%v", byKind["judge_skills"][0].Payload, err)
	}
	if msg := byKind["judge_skills"][0].Message; !strings.Contains(msg, "已忽略") || !strings.Contains(msg, "按通用判定") {
		t.Errorf("全部无效时告警应说明本次按通用判定，得到 %q", msg)
	}
	if byKind = eventsOf(idDocs); len(byKind["judge_skills"]) != 0 || len(byKind["judge_skipped"]) != 1 {
		t.Errorf("跳过的提交不应选技能，应有 judge_skipped，得到 %+v", byKind)
	}

	// 7) 外部 agent 提交的判定不经过技能注入：skills_used 落 []，读回是空切片。
	agent := &repo.CommitJudgment{
		CommitID: idPlain, Model: "agent:p5-" + stamp, VulnClass: "OTHER", Severity: "info",
		Evidence: json.RawMessage("[]"), Snippets: json.RawMessage("[]"),
	}
	agentID, inserted, err := r.Sentinel().InsertJudgment(ctx, agent)
	if err != nil || !inserted {
		t.Fatalf("写入 agent 判定失败: inserted=%v err=%v", inserted, err)
	}
	if got, err := r.Sentinel().GetJudgmentByID(ctx, agentID); err != nil || got.SkillsUsed == nil || len(got.SkillsUsed) != 0 {
		t.Errorf("未带技能的判定读回 skills_used 应为空切片，得到 %+v err=%v", got, err)
	}
	if agent.SkillsUsed != nil {
		t.Errorf("落库不应改动调用方传入的结构体，得到 %#v", agent.SkillsUsed)
	}

	// 8) 队列透传：skill_ids 随作业参数落库；同一提交的判定作业按 commit_id 去重，带不带技能都只有一条。
	q, err := service.NewSentinelQueue(ctx, r.Pool(), cfg.Sentinel, nil, nil, false)
	if err != nil {
		t.Fatalf("初始化判定队列失败: %v", err)
	}
	idQueue := insert(repoID+"06", signalDiff)
	first, err := q.EnqueueJudgeWithSkills(ctx, idQueue, []string{explicitID})
	if err != nil || !first {
		t.Fatalf("首次入队应成功：enqueued=%v err=%v", first, err)
	}
	// 换一组技能再入队：被同提交的已有作业吸收，如实返回「没有入队」。
	if again, err := q.EnqueueJudgeWithSkills(ctx, idQueue, []string{autoID}); err != nil || again {
		t.Errorf("同一提交再次入队应被去重：enqueued=%v err=%v", again, err)
	}
	// 不带技能（REST 手动触发路径）同样被吸收，且不报错。
	if err := q.EnqueueJudge(ctx, idQueue); err != nil {
		t.Errorf("同一提交不带技能再入队不应报错: %v", err)
	}

	var jobCount int
	var args string
	if err := r.Pool().QueryRow(ctx, `
		select count(*), coalesce(min(args::text), '')
		  from river_job
		 where kind = 'sentinel_judge_commit' and args->>'commit_id' = $1`, strconv.FormatInt(idQueue, 10),
	).Scan(&jobCount, &args); err != nil {
		t.Fatalf("读取判定作业失败: %v", err)
	}
	if jobCount != 1 {
		t.Errorf("同一提交应只有一条判定作业（skill_ids 不参与去重），得到 %d 条", jobCount)
	}
	var decoded service.SentinelJudgeArgs
	if err := json.Unmarshal([]byte(args), &decoded); err != nil || decoded.CommitID != idQueue ||
		!reflect.DeepEqual(decoded.SkillIDs, []string{explicitID}) {
		t.Errorf("作业参数应带 commit_id 与首次入队时的 skill_ids，得到 %s err=%v", args, err)
	}
}

// ---- 断言用的小工具 ----

func onlyJudgment(t *testing.T, items []*repo.CommitJudgment) *repo.CommitJudgment {
	t.Helper()
	if len(items) != 1 {
		t.Fatalf("应只有一条判定，得到 %d 条", len(items))
	}
	return items[0]
}

// findJudgment 在「最近判定」里找指定 id；测试库同时还在跑别的判定时它可能已被挤出窗口，返回 nil 让调用方跳过。
func findJudgment(items []*repo.CommitJudgment, id int64) *repo.CommitJudgment {
	for _, j := range items {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// commitStatus 读提交状态；读不到直接失败。
func commitStatus(t *testing.T, r *repo.Repo, id int64) string {
	t.Helper()
	c, err := r.Sentinel().GetCommit(context.Background(), id)
	if err != nil || c == nil {
		t.Fatalf("读取提交 %d 失败: %v", id, err)
	}
	return c.Status
}

// judgeUsageRows 取某个技能在机器判定链路上落的调用记录（source=judge）。
func judgeUsageRows(t *testing.T, r *repo.Repo, skillID string) []repo.SkillUsageRecord {
	t.Helper()
	items, _, err := r.Chat().ListSkillUsage(context.Background(), repo.SkillUsageFilter{SkillID: skillID, Limit: 200})
	if err != nil {
		t.Fatalf("读取技能调用记录失败: %v", err)
	}
	out := make([]repo.SkillUsageRecord, 0, len(items))
	for _, u := range items {
		if u.Source == "judge" {
			out = append(out, u)
		}
	}
	return out
}

// MCP judge_commit 的 skill_ids 端到端（真实 PG ＋ 真实队列客户端）：显式指定经参数校验后入队，
// 返回里如实区分「本次入队」与「被同提交已有作业吸收」，作业参数带着首次入队时的 skill_ids。
// 模型密钥给一个假值只为过「模型已配置」的前置检查——这条用例只入队不判定，不发任何模型请求。
func TestMCPSentinelJudgeCommitSkillIDsEnqueue(t *testing.T) {
	t.Setenv("ZRE_LLM_API_KEY", "p5-dummy-key-for-readiness-check-only")
	r := openTestRepo(t)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	service.InvalidateSentinelSkillCache()
	t.Cleanup(service.InvalidateSentinelSkillCache)
	if _, err := service.SeedSentinelSkills(ctx); err != nil {
		t.Fatalf("SeedSentinelSkills 失败: %v", err)
	}

	cfg := config.LoadConfig("../config/config.yaml")
	q, err := service.NewSentinelQueue(ctx, r.Pool(), cfg.Sentinel, nil, nil, false)
	if err != nil {
		t.Fatalf("初始化判定队列失败: %v", err)
	}
	service.SetDefaultSentinelQueue(q)
	t.Cleanup(func() { service.SetDefaultSentinelQueue(nil) })

	stamp := time.Now().Format("150405.000000")
	firstID, secondID := "custom-p5judgemcp-"+stamp+"-a", "custom-p5judgemcp-"+stamp+"-b"
	for _, s := range []service.SentinelSkillInput{
		{ID: firstID, Name: "MCP 点名技能甲", Prompt: "1. 检查甲"},
		{ID: secondID, Name: "MCP 点名技能乙", Prompt: "1. 检查乙"},
	} {
		if _, err := service.UpsertSentinelSkill(ctx, s); err != nil {
			t.Fatalf("建测试技能失败: %v", err)
		}
	}
	repoID := repo.NewChatID()
	if err := r.Sentinel().CreateRepo(ctx, &repo.GitRepo{
		ID: repoID, FullName: "p5-judge-mcp/" + repoID, CloneURL: "https://github.com/p5-judge-mcp/" + repoID,
		DefaultBranch: "main", IntervalMinutes: 60,
	}); err != nil {
		t.Fatalf("建测试仓库失败: %v", err)
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		_, _ = r.Pool().Exec(bg, `delete from river_job where kind = 'sentinel_judge_commit'
			and args->>'commit_id' in (select id::text from commit where repo_id = $1)`, repoID)
		_ = r.Sentinel().DeleteRepo(bg, repoID)
		for _, id := range []string{firstID, secondID} {
			_, _ = r.Pool().Exec(bg, `delete from skill_usage where skill_id = $1`, id)
			_ = r.Chat().DeleteSkill(bg, id)
		}
	})

	const diff = `diff --git a/x.go b/x.go
--- a/x.go
+++ b/x.go
@@ -1 +1,2 @@
 package x
+func Y() {}
`
	files := service.ParseDiff(diff)
	idA, inserted, err := r.Sentinel().InsertCommit(ctx, &repo.GitCommit{
		RepoID: repoID, SHA: repoID + "aa", AuthorName: "p5", AuthorEmail: "p5@example.com", CommittedAt: time.Now(),
		Subject: "p5 mcp", FilesChanged: len(files), Diff: diff,
	})
	if err != nil || !inserted {
		t.Fatalf("写入测试提交失败: inserted=%v err=%v", inserted, err)
	}

	mcp := service.NewMCPService()
	key := &repo.APIKey{ID: 1, Name: "p5-mcp", Scopes: []string{service.ScopeSentinelWrite, service.ScopeLLMInvoke}}

	// a) 首次：带 skill_ids 入队成功，返回里带请求的技能与「将注入」的说明。
	out := mcpAggregateOK(t, mcp, key, "sentinel_judge_commit", map[string]any{
		"commit_id": idA, "skill_ids": []any{firstID},
	})
	if out["enqueued"] != true || out["already_queued"] != false {
		t.Errorf("首次入队应 enqueued=true already_queued=false，得到 %v", out)
	}
	if got := listOf(t, out, "skills_requested"); len(got) != 1 || got[0] != firstID {
		t.Errorf("skills_requested 应是请求的技能，得到 %v", got)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "将注入") || !strings.Contains(note, "skills_used") {
		t.Errorf("入队成功时应说明本次将注入技能、以 skills_used 为准，得到 %q", note)
	}
	if _, has := out["skills_applied"]; has {
		t.Errorf("入队成功时不应出现 skills_applied=false，得到 %v", out)
	}

	// b) 同一提交换一组技能再入队：被已有作业吸收，返回如实说明本次 skill_ids 不会生效。
	out = mcpAggregateOK(t, mcp, key, "sentinel_judge_commit", map[string]any{
		"commit_id": idA, "skill_ids": []any{" ", secondID, secondID},
	})
	if out["enqueued"] != false || out["already_queued"] != true || out["skills_applied"] != false {
		t.Errorf("同提交再次入队应被吸收并如实返回：enqueued=false already_queued=true skills_applied=false，得到 %v", out)
	}
	if got := listOf(t, out, "skills_requested"); len(got) != 1 || got[0] != secondID {
		t.Errorf("skills_requested 应是去空白去重后的技能，得到 %v", got)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "不会生效") {
		t.Errorf("被吸收时应说明 skill_ids 不会生效，得到 %q", note)
	}

	// c) 不带 skill_ids（自动匹配）：同样被吸收；返回里没有技能相关字段。
	out = mcpAggregateOK(t, mcp, key, "sentinel_judge_commit", map[string]any{"commit_id": idA})
	if out["enqueued"] != false || out["already_queued"] != true {
		t.Errorf("不带技能再次入队也应被吸收，得到 %v", out)
	}
	if _, has := out["skills_requested"]; has {
		t.Errorf("没传 skill_ids 时不应带 skills_requested，得到 %v", out)
	}

	// d) 不合法的 skill_ids：报错且不入队。
	mcpAggregateErr(t, mcp, key, "sentinel_judge_commit", map[string]any{
		"commit_id": idA, "skill_ids": []any{"custom-p5judgemcp-" + stamp + "-ghost"},
	}, "审计技能不存在或已停用")
	mcpAggregateErr(t, mcp, key, "sentinel_judge_commit", map[string]any{
		"commit_id": idA, "skill_ids": []any{firstID, secondID, "a", "b", "c"},
	}, "最多指定 3 个")

	// e) 本模型已判定过的提交：入队前预检命中，返回 enqueued=false、already_judged=true 与既有记录，
	// 不入队、不写「将注入」。上面那条队列没挂判定服务（模型名取不到 → 不拦），所以这里换一条挂了的。
	// 模型密钥仍是假值：预检与 Judge 的「永不重判」早退都不发模型请求。
	idB, insertedB, err := r.Sentinel().InsertCommit(ctx, &repo.GitCommit{
		RepoID: repoID, SHA: repoID + "bb", AuthorName: "p5", AuthorEmail: "p5@example.com", CommittedAt: time.Now(),
		Subject: "p5 judged", FilesChanged: len(files), Diff: diff,
	})
	if err != nil || !insertedB {
		t.Fatalf("写入已判定提交失败: inserted=%v err=%v", insertedB, err)
	}
	judge := service.NewSentinelJudge(cfg.Sentinel, cfg.LLM)
	qj, err := service.NewSentinelQueue(ctx, r.Pool(), cfg.Sentinel, nil, judge, false)
	if err != nil {
		t.Fatalf("初始化带判定服务的队列失败: %v", err)
	}
	model := qj.JudgeModelName(ctx)
	if model == "" {
		t.Fatal("挂了判定服务的队列应能给出当前模型名")
	}
	judgedID, _, err := r.Sentinel().InsertJudgment(ctx, &repo.CommitJudgment{
		CommitID: idB, Model: model, IsSecurityFix: false, VulnClass: "OTHER", Severity: "info", Confidence: 0.9,
		Title: "已判定", Reasoning: "既有记录",
	})
	if err != nil {
		t.Fatalf("写入既有判定失败: %v", err)
	}
	service.SetDefaultSentinelQueue(qj)
	out = mcpAggregateOK(t, mcp, key, "sentinel_judge_commit", map[string]any{
		"commit_id": idB, "skill_ids": []any{firstID},
	})
	if out["enqueued"] != false || out["already_queued"] != false || out["already_judged"] != true || out["skills_applied"] != false {
		t.Errorf("已判定应如实返回未入队：enqueued=false already_queued=false already_judged=true skills_applied=false，得到 %v", out)
	}
	if got := dig(t, out, "judgment", "id"); got != float64(judgedID) {
		t.Errorf("应带回既有判定记录 id=%d，得到 %v", judgedID, got)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "已判定过") || strings.Contains(note, "将注入") {
		t.Errorf("已判定时不应再写「将注入」，得到 %q", note)
	}
	var judgedJobs int
	if err := r.Pool().QueryRow(ctx, `
		select count(*) from river_job
		 where kind = 'sentinel_judge_commit' and args->>'commit_id' = $1`, strconv.FormatInt(idB, 10)).Scan(&judgedJobs); err != nil {
		t.Fatalf("读取判定作业失败: %v", err)
	}
	if judgedJobs != 0 {
		t.Errorf("已判定的提交不应再入队，实际 %d 条作业", judgedJobs)
	}
	// 预检用的模型名与 worker 判定用的同一个：Judge 对这条提交同样早退返回既有记录（没有发模型请求）。
	if again, err := judge.Judge(ctx, idB); err != nil || again == nil || again.ID != judgedID {
		t.Errorf("Judge 应按同一模型名命中既有判定，得到 %+v err=%v", again, err)
	}
	service.SetDefaultSentinelQueue(q)

	// 作业：只有一条，带首次入队时的 skill_ids。
	var jobCount int
	var args string
	err = r.Pool().QueryRow(ctx, `
		select count(*), coalesce(min(args::text), '')
		  from river_job
		 where kind = 'sentinel_judge_commit' and args->>'commit_id' = $1`, strconv.FormatInt(idA, 10),
	).Scan(&jobCount, &args)
	if err != nil {
		t.Fatalf("读取判定作业失败: %v", err)
	}
	var decoded service.SentinelJudgeArgs
	if err := json.Unmarshal([]byte(args), &decoded); err != nil {
		t.Fatalf("解析作业参数失败: %v args=%s", err, args)
	}
	if jobCount != 1 || decoded.CommitID != idA || !reflect.DeepEqual(decoded.SkillIDs, []string{firstID}) {
		t.Errorf("应只有一条作业且带首次入队的 skill_ids，得到 %d 条 args=%s", jobCount, args)
	}
}
