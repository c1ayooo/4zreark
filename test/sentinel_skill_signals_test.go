package test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

// 审计技能信号的落库往返（AGENTS.md §10.12「代码审计技能按需调用」）。
//
// signals / path_signals 两列是 text[] NOT NULL，仓储用 pgx 原生数组编解码。纯函数单测
// （service/sentinel_skill_select_test.go）不碰库，覆盖不到三件事，这里打真实 PG 验证：
//   - nil 切片不会撞 NOT NULL，读回来永远是 []string（空的是 [] 不是 nil）；
//   - 经 service 入库的信号是规范化后的形态；
//   - 库里的自定义技能能被选择器与对话解析按自带信号选中（别名不再写死在 Go 里）。
//
// 缺 ZRE_PG_PASSWORD 时整体跳过（与 intel_test.go 同约定）。

func TestSentinelSkillSignalsRoundTrip(t *testing.T) {
	r := openTestRepo(t)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 运行期幂等 DDL 与迁移双通道，先于业务读写执行（同 main.go 的启动顺序）。
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	service.InvalidateSentinelSkillCache()
	t.Cleanup(service.InvalidateSentinelSkillCache)

	stamp := time.Now().Format("150405.000000")
	id := "custom-p5signals-" + stamp
	cleanup := func(skillID string) {
		delCtx, delCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer delCancel()
		_ = r.Chat().DeleteSkill(delCtx, skillID)
	}
	t.Cleanup(func() { cleanup(id); cleanup(id + "-nil"); cleanup(id + "-bare") })

	// 1) 经 service 新建：带噪点的信号被规范化后入库，仓储按 []string 读回。
	created, err := service.UpsertSentinelSkill(ctx, service.SentinelSkillInput{
		ID:          id,
		Name:        "信号往返",
		Prompt:      "1. 检查",
		Signals:     []string{"  ZzqAlpha ", "ZZQBETA", "zzqbeta", "", "\t"},
		PathSignals: []string{"*.ZZQ", "Makefile"},
	})
	if err != nil {
		t.Fatalf("新建带信号的技能失败: %v", err)
	}
	wantSignals, wantPaths := []string{"zzqalpha", "zzqbeta"}, []string{"*.zzq", "makefile"}
	if !reflect.DeepEqual(created.Signals, wantSignals) || !reflect.DeepEqual(created.PathSignals, wantPaths) {
		t.Fatalf("返回值应为规范化后的信号，得到 %v / %v", created.Signals, created.PathSignals)
	}

	rec, err := r.Chat().GetSkill(ctx, id)
	if err != nil {
		t.Fatalf("读回技能失败: %v", err)
	}
	if !reflect.DeepEqual(rec.Signals, wantSignals) || !reflect.DeepEqual(rec.PathSignals, wantPaths) {
		t.Errorf("text[] 读回应与写入一致，得到 %v / %v", rec.Signals, rec.PathSignals)
	}
	if rec.Builtin {
		t.Errorf("自定义技能不应被标成内置")
	}
	all, err := r.Chat().ListSkills(ctx)
	if err != nil {
		t.Fatalf("ListSkills 失败: %v", err)
	}
	var listed *repo.SkillRecord
	for i := range all {
		if all[i].ID == id {
			listed = &all[i]
		}
	}
	if listed == nil || !reflect.DeepEqual(listed.Signals, wantSignals) || !reflect.DeepEqual(listed.PathSignals, wantPaths) {
		t.Errorf("ListSkills 应带出信号，得到 %+v", listed)
	}

	// 2) 库里的自定义技能能被选择器按自带信号选中：信号是这个技能独有的，内置技能不会被同时选中。
	sels := service.SelectSkillsForCode(ctx, []service.SkillCodeInput{
		{Path: "src/Thing.ZZQ", Text: "zzqAlpha"},
	}, nil, 3)
	if len(sels) != 1 || sels[0].Skill.ID != id {
		t.Fatalf("选择器应只选中库里的自定义技能 %s，得到 %+v", id, sels)
	}
	if sels[0].Score != 20 || sels[0].Source != service.SkillSourceSignal ||
		!reflect.DeepEqual(sels[0].Matched, []string{"zzqalpha", "*.zzq"}) {
		t.Errorf("选中结果应登记分数、来源与命中信号，得到 %+v", sels[0])
	}
	skill, ok, auto := service.ResolveSkillForMessage(ctx, "", "", "这段 zzqAlpha 和 zzqBeta 有问题吗")
	if !ok || !auto || skill.ID != id {
		t.Fatalf("对话消息命中两条词信号应自动选中自定义技能，得到 ok=%v auto=%v id=%q", ok, auto, skill.ID)
	}
	// 没有默认技能：与信号无关的消息不注入。
	if _, ok, _ := service.ResolveSkillForMessage(ctx, "", "", "今天天气怎么样"); ok {
		t.Error("与信号无关的消息不应注入任何技能")
	}

	// 3) 修改：把信号清空后落库的是空数组而不是 NULL，读回是非 nil 空切片。
	updated, err := service.UpsertSentinelSkill(ctx, service.SentinelSkillInput{
		ID: id, Name: "信号往返", Prompt: "1. 检查", Signals: []string{" ", ""}, PathSignals: nil,
	})
	if err != nil {
		t.Fatalf("清空信号失败: %v", err)
	}
	if updated.Signals == nil || updated.PathSignals == nil || len(updated.Signals) != 0 || len(updated.PathSignals) != 0 {
		t.Errorf("清空后应为空切片，得到 %#v / %#v", updated.Signals, updated.PathSignals)
	}
	if rec, err = r.Chat().GetSkill(ctx, id); err != nil {
		t.Fatalf("读回清空后的技能失败: %v", err)
	}
	if rec.Signals == nil || rec.PathSignals == nil || len(rec.Signals) != 0 || len(rec.PathSignals) != 0 {
		t.Errorf("库里的空信号读回应为非 nil 空切片，得到 %#v / %#v", rec.Signals, rec.PathSignals)
	}
	if sels = service.SelectSkillsForCode(ctx, []service.SkillCodeInput{{Text: "zzqAlpha zzqBeta"}}, nil, 3); len(sels) != 0 {
		t.Errorf("信号清空后不应再被自动选中，得到 %+v", sels)
	}
	// 没有信号的技能只能显式指定。
	if sels = service.SelectSkillsForCode(ctx, nil, []string{id}, 3); len(sels) != 1 || sels[0].Source != service.SkillSourceExplicit {
		t.Errorf("没有信号的技能应可被显式指定，得到 %+v", sels)
	}

	// 4) 仓储直写 nil 切片：text[] NOT NULL 不应被撞到。
	nilID := id + "-nil"
	if err := r.Chat().UpsertSkill(ctx, &repo.SkillRecord{ID: nilID, Name: "nil 信号", Prompt: "1."}); err != nil {
		t.Fatalf("nil 信号入库失败（应被换成空数组）: %v", err)
	}
	if rec, err = r.Chat().GetSkill(ctx, nilID); err != nil {
		t.Fatalf("读回 nil 信号技能失败: %v", err)
	}
	if rec.Signals == nil || rec.PathSignals == nil || len(rec.Signals) != 0 || len(rec.PathSignals) != 0 {
		t.Errorf("nil 信号入库后读回应为非 nil 空切片，得到 %#v / %#v", rec.Signals, rec.PathSignals)
	}

	// 5) 校验失败不落库：超长信号、超量信号都返回中文错误。
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("p%02d", i)
	}
	badID := id + "-bad"
	for name, in := range map[string]*service.SentinelSkillInput{
		"超长": {ID: badID, Name: "坏信号", Prompt: "1.", Signals: []string{strings.Repeat("长", 65)}},
		"超量": {ID: badID, Name: "坏信号", Prompt: "1.", PathSignals: tooMany},
	} {
		if _, err := service.UpsertSentinelSkill(ctx, *in); err == nil {
			t.Errorf("%s信号应返回错误", name)
		} else if !strings.Contains(err.Error(), "信号") {
			t.Errorf("%s信号的错误应说明是哪一组信号：%v", name, err)
		}
	}
	if _, err := r.Chat().GetSkill(ctx, badID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("校验失败的技能不应落库，读回 err=%v", err)
	}

	// 6) 目录（技能列表接口、MCP sentinel_list_skills 共用）带信号，且永远是数组而不是 null。
	for _, item := range service.SentinelSkillCatalogCtx(ctx) {
		if item.Signals == nil || item.PathSignals == nil {
			t.Errorf("目录项 %s 的信号应为数组，得到 %#v / %#v", item.ID, item.Signals, item.PathSignals)
		}
		if item.Prompt != "" {
			t.Errorf("目录项 %s 不应带 prompt", item.ID)
		}
	}

	// 7) 内置技能 seed 的契约：只补齐库里缺失的 id（连信号一起），不覆盖已存在的行。
	//    先记下哪些内置 id 已在库，seed 之后「原本缺失的」必须带着 Go 里定义的信号出现，
	//    「原本就在的」必须逐字节不变（用户清空过的信号不会被 seed 填回去）。
	chatRepo := r.Chat()
	type before struct {
		exists       bool
		signals      []string
		paths        []string
		name, prompt string
	}
	state := map[string]before{}
	builtins := service.BuiltinSentinelSkills()
	for _, b := range builtins {
		rec, err := chatRepo.GetSkill(ctx, b.ID)
		switch {
		case err == nil:
			state[b.ID] = before{exists: true, signals: rec.Signals, paths: rec.PathSignals, name: rec.Name, prompt: rec.Prompt}
		case errors.Is(err, repo.ErrNotFound):
			state[b.ID] = before{}
		default:
			t.Fatalf("读取内置技能 %s 失败: %v", b.ID, err)
		}
	}
	n, err := service.SeedSentinelSkills(ctx)
	if err != nil {
		t.Fatalf("SeedSentinelSkills 失败: %v", err)
	}
	missing := 0
	for _, b := range builtins {
		rec, err := chatRepo.GetSkill(ctx, b.ID)
		if err != nil {
			t.Fatalf("seed 后仍读不到内置技能 %s: %v", b.ID, err)
		}
		if !rec.Builtin || !rec.Enabled {
			t.Errorf("内置技能 %s 应 builtin=true、enabled=true，得到 %+v", b.ID, rec)
		}
		prev := state[b.ID]
		if prev.exists {
			if !reflect.DeepEqual(rec.Signals, prev.signals) || !reflect.DeepEqual(rec.PathSignals, prev.paths) ||
				rec.Name != prev.name || rec.Prompt != prev.prompt {
				t.Errorf("seed 不得覆盖已存在的内置技能 %s", b.ID)
			}
			continue
		}
		missing++
		if !reflect.DeepEqual(rec.Signals, b.Signals) || !reflect.DeepEqual(rec.PathSignals, b.PathSignals) {
			t.Errorf("新补齐的内置技能 %s 应带 Go 里定义的信号，得到 %v / %v", b.ID, rec.Signals, rec.PathSignals)
		}
	}
	if n != missing {
		t.Errorf("seed 应只插入缺失的 %d 条，实际插入 %d 条", missing, n)
	}
}

// 只换二进制、不跑 apply_all 的升级路径：信号两列由 EnsureChatSchema 补成空数组，seed 对已有 id
// 不覆盖，内置技能的信号一直为空、选择器静默失效。启动期的 BackfillBuiltinSkillSignals 与
// migration_sentinel_skill_signals.sql 同闸（账本首次写入才执行、并替迁移记账）、同回填（只在
// 对应列仍为空时写入）：回填一次之后，用户清空或改过的信号不会被重启或补跑 apply_all 冲掉。
func TestBackfillBuiltinSkillSignalsStartupFallback(t *testing.T) {
	r := openTestRepo(t)
	repo.SetDefaultForTest(r)
	t.Cleanup(func() { repo.SetDefaultForTest(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	service.InvalidateSentinelSkillCache()
	t.Cleanup(service.InvalidateSentinelSkillCache)

	chatRepo := r.Chat()
	builtins := service.BuiltinSentinelSkills()
	ids := make([]string, 0, len(builtins))
	// text[] NOT NULL：还原时 nil 切片换成空数组。
	nn := func(v []string) []string {
		if v == nil {
			return []string{}
		}
		return v
	}

	// 记下账本与每个内置技能的原始信号，测试结束逐项还原，不动别的用例对库的假设。
	var hadLedger bool
	if err := r.Pool().QueryRow(ctx, `select exists (select 1 from schema_migrations where name = $1)`,
		repo.BuiltinSkillSignalsMigration).Scan(&hadLedger); err != nil {
		t.Fatalf("读取迁移账本失败: %v", err)
	}
	type snapshot struct {
		exists         bool
		signals, paths []string
	}
	orig := map[string]snapshot{}
	for _, b := range builtins {
		ids = append(ids, b.ID)
		rec, err := chatRepo.GetSkill(ctx, b.ID)
		switch {
		case err == nil:
			orig[b.ID] = snapshot{exists: true, signals: rec.Signals, paths: rec.PathSignals}
		case errors.Is(err, repo.ErrNotFound):
			orig[b.ID] = snapshot{}
		default:
			t.Fatalf("读取内置技能 %s 失败: %v", b.ID, err)
		}
	}
	t.Cleanup(func() {
		bg, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		if hadLedger {
			_, _ = r.Pool().Exec(bg, `insert into schema_migrations (name) values ($1) on conflict (name) do nothing`,
				repo.BuiltinSkillSignalsMigration)
		} else {
			_, _ = r.Pool().Exec(bg, `delete from schema_migrations where name = $1`, repo.BuiltinSkillSignalsMigration)
		}
		for id, s := range orig {
			if !s.exists {
				_, _ = r.Pool().Exec(bg, `delete from sentinel_skill where id = $1`, id)
				continue
			}
			_, _ = r.Pool().Exec(bg, `update sentinel_skill set signals = $2, path_signals = $3 where id = $1`,
				id, nn(s.signals), nn(s.paths))
		}
	})

	// 模拟「只换二进制」：内置技能在库（先 seed 补齐缺失的 id），但账本没有本迁移的记录、两组信号都是空的。
	if _, err := service.SeedSentinelSkills(ctx); err != nil {
		t.Fatalf("SeedSentinelSkills 失败: %v", err)
	}
	if _, err := r.Pool().Exec(ctx, `delete from schema_migrations where name = $1`, repo.BuiltinSkillSignalsMigration); err != nil {
		t.Fatalf("清掉迁移账本记录失败: %v", err)
	}
	if _, err := r.Pool().Exec(ctx, `update sentinel_skill set signals = '{}', path_signals = '{}' where id = any($1::text[])`, ids); err != nil {
		t.Fatalf("清空内置技能信号失败: %v", err)
	}
	// seed 对已有 id 不覆盖：信号补不回来——这正是只换二进制时自动路由静默失效的原因。
	if _, err := service.SeedSentinelSkills(ctx); err != nil {
		t.Fatalf("再次 SeedSentinelSkills 失败: %v", err)
	}
	for _, b := range builtins {
		if rec, err := chatRepo.GetSkill(ctx, b.ID); err != nil || len(rec.Signals) != 0 || len(rec.PathSignals) != 0 {
			t.Fatalf("seed 不应把已有技能的空信号填回去，%s 得到 %+v err=%v", b.ID, rec, err)
		}
	}

	// 启动期兜底：与 Go 里的内置信号逐项一致，并替迁移记账。
	n, err := service.BackfillBuiltinSkillSignals(ctx)
	if err != nil || n != len(builtins) {
		t.Fatalf("启动期兜底应回填 %d 条内置技能，实际 %d err=%v", len(builtins), n, err)
	}
	for _, b := range builtins {
		rec, err := chatRepo.GetSkill(ctx, b.ID)
		if err != nil || !reflect.DeepEqual(rec.Signals, b.Signals) || !reflect.DeepEqual(rec.PathSignals, b.PathSignals) {
			t.Errorf("回填后 %s 的信号应与内置定义一致，得到 %v / %v err=%v", b.ID, rec.Signals, rec.PathSignals, err)
		}
	}
	var ledger bool
	if err := r.Pool().QueryRow(ctx, `select exists (select 1 from schema_migrations where name = $1)`,
		repo.BuiltinSkillSignalsMigration).Scan(&ledger); err != nil || !ledger {
		t.Fatalf("兜底应替迁移记账（之后补跑 apply_all 不再回填），exists=%v err=%v", ledger, err)
	}

	// 闸落下后不再碰信号：清空一条内置技能的词信号（「只手动指定」的表达方式），重启也不会填回去。
	if _, err := r.Pool().Exec(ctx, `update sentinel_skill set signals = '{}' where id = 'java-deser-audit'`); err != nil {
		t.Fatalf("清空词信号失败: %v", err)
	}
	if n, err = service.BackfillBuiltinSkillSignals(ctx); err != nil || n != 0 {
		t.Fatalf("账本已有记录时不应再回填，实际 %d err=%v", n, err)
	}
	if rec, err := chatRepo.GetSkill(ctx, "java-deser-audit"); err != nil || len(rec.Signals) != 0 {
		t.Fatalf("用户清空的信号不应被重启填回，得到 %v err=%v", rec.Signals, err)
	}

	// 回填只在对应列仍为空时写入：重新打开闸，给一条技能写一组自定义词信号、路径信号留空——
	// 词信号保持用户的，路径信号被补上；另一条只补空的词信号列；其余两条都非空的技能不动。
	if _, err := r.Pool().Exec(ctx, `delete from schema_migrations where name = $1`, repo.BuiltinSkillSignalsMigration); err != nil {
		t.Fatalf("重新打开闸失败: %v", err)
	}
	if _, err := r.Pool().Exec(ctx, `update sentinel_skill set signals = '{kubernetes,rbac}', path_signals = '{}' where id = 'supply-chain'`); err != nil {
		t.Fatalf("写入自定义词信号失败: %v", err)
	}
	if n, err = service.BackfillBuiltinSkillSignals(ctx); err != nil || n != 2 {
		t.Fatalf("只应回填两条技能的空列，实际 %d err=%v", n, err)
	}
	if rec, err := chatRepo.GetSkill(ctx, "supply-chain"); err != nil ||
		!reflect.DeepEqual(rec.Signals, []string{"kubernetes", "rbac"}) {
		t.Fatalf("已有的词信号不应被覆盖，得到 %v err=%v", rec.Signals, err)
	} else if want := builtinPaths(t, "supply-chain"); !reflect.DeepEqual(rec.PathSignals, want) {
		t.Fatalf("空着的路径信号应被补上，得到 %v，期望 %v", rec.PathSignals, want)
	}
	if rec, err := chatRepo.GetSkill(ctx, "java-deser-audit"); err != nil ||
		!reflect.DeepEqual(rec.Signals, builtinWords(t, "java-deser-audit")) {
		t.Fatalf("重新打开闸后空的词信号应被补上，得到 %v err=%v", rec.Signals, err)
	}
}

// builtinWords / builtinPaths 取某条内置技能在 Go 里定义的词信号 / 路径信号（找不到时让测试失败）。
func builtinWords(t *testing.T, id string) []string {
	t.Helper()
	for _, b := range service.BuiltinSentinelSkills() {
		if b.ID == id {
			return b.Signals
		}
	}
	t.Fatalf("内置技能里没有 %s", id)
	return nil
}

func builtinPaths(t *testing.T, id string) []string {
	t.Helper()
	for _, b := range service.BuiltinSentinelSkills() {
		if b.ID == id {
			return b.PathSignals
		}
	}
	t.Fatalf("内置技能里没有 %s", id)
	return nil
}
