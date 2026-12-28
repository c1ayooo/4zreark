package test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// 对话数据层（b2-chat-data）的验收测试：会话分页 / 置顶 / 检索、工具调用台账、
// llm_usage 归属列、EnsureChatSchema 列级兜底与启动自检的分工。
//
// 除静态一致性用例外都打真实 PG，缺 ZRE_PG_PASSWORD 时跳过（与 test/ 包其他
// 用例同一约定）。列级兜底用例打独立的临时 schema（里面只有「对话模块迁移之前」
// 形状的最小表集），不碰共享的 zre schema——go test 各包并行跑，drop 共享表的
// 列会误伤其他包正在写入的用例；chat_tool_calls 是本工作包独占的表，缺表自检
// 用例才允许在共享 schema 上短暂 drop 后即刻恢复。

func chatTestDataRepo(t *testing.T) *repo.Repo {
	return openTestRepo(t)
}

func chatTestCtx(t *testing.T) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

// chatTestID 生成用例内唯一用户/会话维度标识，清理按它删除，互不误伤。
// user_id 列是 char(24)：前缀 ≤10 字符 ＋ 36 进制纳秒（≈12 字符），全长不超列宽。
func chatTestID(prefix string) string {
	id := prefix + strconv.FormatInt(time.Now().UnixNano(), 36)
	if len(id) > 24 {
		id = id[len(id)-24:]
	}
	return id
}

// openIsolatedSchemaRepo 打开指向独立临时 schema 的仓储，并按「对话模块迁移之前」
// 的形状建最小表集（EnsureChatSchema 的 ALTER 目标表）。用例结束后整 schema 删除。
func openIsolatedSchemaRepo(t *testing.T) (*repo.Repo, string) {
	t.Helper()
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	base := config.LoadConfig("../config/config.yaml")
	schema := "zre_chat_b2_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	cfg := base.Postgres
	cfg.Schema = schema

	r, err := repo.Open(context.Background(), &cfg)
	if err != nil {
		t.Fatalf("连接临时 schema 失败: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// search_path 已指向该 schema 但它还不存在（repo.Open 不建 schema，生产上是
	// ci_db.sh / apply 建的），先建出来，后续语句即可不带前缀。
	if _, err := r.Pool().Exec(ctx, `create schema if not exists `+schema); err != nil {
		t.Fatalf("创建临时 schema 失败: %v", err)
	}
	stmts := []string{
		// conversation/message：schema_sentinel.sql 的原始形状（尚无 skill_id/model/
		// pinned_at/attachments 等列），外键省略——列级兜底只关心列，不关心约束。
		`create table conversation (
			id         char(24) primary key,
			commit_id  bigint,
			user_id    char(24) not null default '',
			title      text not null default '',
			created_at timestamptz not null default now(),
			updated_at timestamptz not null default now()
		)`,
		`create table message (
			id              bigserial primary key,
			conversation_id char(24) not null default '',
			role            text not null default 'user',
			content         text not null default '',
			created_at      timestamptz not null default now()
		)`,
		// EnsureChatSchema 会对其 ALTER 的其余三张表，最小形状即可。
		`create table repo (id char(24) primary key)`,
		`create table judgment (id bigserial primary key)`,
		`create table llm_usage (
			id                bigserial primary key,
			model             text not null default '',
			purpose           text not null default '',
			intel_id          bigint,
			prompt_tokens     integer not null default 0,
			completion_tokens integer not null default 0,
			cost_usd          numeric(10,6) not null default 0,
			created_at        timestamptz not null default now()
		)`,
	}
	for _, s := range stmts {
		if _, err := r.Pool().Exec(ctx, s); err != nil {
			t.Fatalf("临时 schema 建表失败: %v\nstmt: %s", err, s)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `drop schema if exists `+schema+` cascade`)
		r.Close()
	})
	return r, schema
}

// columnExists 查 information_schema 里某列是否存在（临时 schema 的列级断言用）。
func columnExists(t *testing.T, r *repo.Repo, schema, table, column string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	if err := r.Pool().QueryRow(ctx, `
select count(*) from information_schema.columns
 where table_schema = $1 and table_name = $2 and column_name = $3`,
		schema, table, column).Scan(&n); err != nil {
		t.Fatalf("查询列 %s.%s.%s 失败: %v", schema, table, column, err)
	}
	return n > 0
}

// TestChatListConversationPage：置顶排序（pinned 优先、组内 updated_at desc）、
// q 检索（含通配符转义）、分页与 total、列表天然按 user_id 隔离。
func TestChatListConversationPage(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	// conversation 表由 schema_sentinel.sql 建，置顶列等增量属运行期兜底（main.go
	// 启动时执行）；测试进程不跑 main，这里按 house 约定先兜底（与
	// sentinel_skill_signals_test.go 同一口径）。
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	chat := r.Chat()
	userA := chatTestID("b2userA")
	userB := chatTestID("b2userB")
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `delete from conversation where user_id in ($1,$2)`, userA, userB)
	})

	mk := func(userID, title string) *repo.ChatConversation {
		c, err := chat.CreateConversation(ctx, &repo.ChatConversation{UserID: userID, Title: title})
		if err != nil {
			t.Fatalf("创建会话失败: %v", err)
		}
		return c
	}
	c1 := mk(userA, "Alpha 运维手册 "+userA)
	c2 := mk(userA, "beta 扫描报告 "+userA)
	c3 := mk(userA, "Gamma 巡航 "+userA)
	// 另一用户的同名会话：任何一步都不允许混进 A 的结果
	mk(userB, "Alpha 运维手册 "+userA)

	// 控制组内顺序：c3 最活跃、c2 次之、c1 最旧
	base := time.Now().Add(-time.Hour)
	setUpdatedAt := func(id string, ts time.Time) {
		if _, err := r.Pool().Exec(ctx, `update conversation set updated_at = $2 where id = $1`, id, ts); err != nil {
			t.Fatalf("调整 updated_at 失败: %v", err)
		}
	}
	setUpdatedAt(c1.ID, base.Add(-2*time.Hour))
	setUpdatedAt(c2.ID, base.Add(-time.Hour))
	setUpdatedAt(c3.ID, base)

	// 未置顶：updated_at desc
	items, total, err := chat.ListConversationPage(ctx, userA, "", 1, 10)
	if err != nil {
		t.Fatalf("ListConversationPage 失败: %v", err)
	}
	if total != 3 {
		t.Fatalf("未置顶 total = %d，期望 3", total)
	}
	if len(items) != 3 || items[0].ID != c3.ID || items[1].ID != c2.ID || items[2].ID != c1.ID {
		t.Fatalf("未置顶排序不符: %+v", items)
	}

	// 置顶最旧的 c1：pinned 优先、组内仍按 updated_at desc
	if err := chat.SetConversationPinned(ctx, c1.ID, userA, true); err != nil {
		t.Fatalf("置顶失败: %v", err)
	}
	items, total, err = chat.ListConversationPage(ctx, userA, "", 1, 10)
	if err != nil || total != 3 {
		t.Fatalf("置顶后查询: total=%d err=%v", total, err)
	}
	if items[0].ID != c1.ID || items[1].ID != c3.ID || items[2].ID != c2.ID {
		t.Fatalf("置顶排序不符: %+v", items)
	}
	if items[0].PinnedAt == nil {
		t.Fatal("置顶会话的 pinned_at 未回读")
	}
	if items[1].PinnedAt != nil {
		t.Fatal("未置顶会话的 pinned_at 应为空")
	}

	// q 检索：大小写不敏感，且只命中当前用户
	items, total, err = chat.ListConversationPage(ctx, userA, "ALPHA", 1, 10)
	if err != nil {
		t.Fatalf("q 检索失败: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].ID != c1.ID {
		t.Fatalf("q 检索结果不符: total=%d items=%+v", total, items)
	}

	// q 通配符必须转义：单独的 % 不应匹配全部
	if _, total, err = chat.ListConversationPage(ctx, userA, "%", 1, 10); err != nil {
		t.Fatalf("q 通配符检索失败: %v", err)
	} else if total != 0 {
		t.Fatalf("通配符未转义，%% 命中了 %d 条", total)
	}

	// 分页：每页 2 条，第二页只剩 1 条，total 全程为 3
	items, total, err = chat.ListConversationPage(ctx, userA, "", 1, 2)
	if err != nil || total != 3 || len(items) != 2 || items[0].ID != c1.ID || items[1].ID != c3.ID {
		t.Fatalf("第 1 页不符: total=%d items=%+v err=%v", total, items, err)
	}
	items, total, err = chat.ListConversationPage(ctx, userA, "", 2, 2)
	if err != nil || total != 3 || len(items) != 1 || items[0].ID != c2.ID {
		t.Fatalf("第 2 页不符: total=%d items=%+v err=%v", total, items, err)
	}

	// 取消置顶：回到纯 updated_at desc
	if err := chat.SetConversationPinned(ctx, c1.ID, userA, false); err != nil {
		t.Fatalf("取消置顶失败: %v", err)
	}
	items, _, err = chat.ListConversationPage(ctx, userA, "", 1, 10)
	if err != nil {
		t.Fatalf("取消置顶后查询失败: %v", err)
	}
	if items[0].ID != c3.ID || items[0].PinnedAt != nil {
		t.Fatalf("取消置顶后排序/标记不符: %+v", items)
	}
}

// TestChatConversationCrossUserIsolation：会话与附件都是用户私有数据，
// 跨用户读写一律 404（repo.ErrNotFound）或空集，硬规则 7 的专门用例。
func TestChatConversationCrossUserIsolation(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	chat := r.Chat()
	owner := chatTestID("b2own")
	stranger := chatTestID("b2strg")
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `delete from conversation where user_id in ($1,$2)`, owner, stranger)
		_, _ = r.Pool().Exec(bg, `delete from chat_upload where user_id in ($1,$2)`, owner, stranger)
	})

	conv, err := chat.CreateConversation(ctx, &repo.ChatConversation{UserID: owner, Title: "私有会话"})
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	up := &repo.ChatUpload{UserID: owner, Name: "a.txt", Size: 3, Kind: "text", Summary: "s",
		Files: json.RawMessage(`[]`)}
	if err := chat.CreateUpload(ctx, up); err != nil {
		t.Fatalf("创建附件失败: %v", err)
	}

	// 他用户读：404
	if _, err := chat.GetConversation(ctx, conv.ID, stranger); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("他用户读会话应 404，得到 %v", err)
	}
	// 本人读：正常
	if got, err := chat.GetConversation(ctx, conv.ID, owner); err != nil || got.ID != conv.ID {
		t.Fatalf("本人读会话失败: %v", err)
	}

	// 他用户删：404，且数据仍在
	if err := chat.DeleteConversation(ctx, conv.ID, stranger); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("他用户删会话应 404，得到 %v", err)
	}
	if _, err := chat.GetConversation(ctx, conv.ID, owner); err != nil {
		t.Fatalf("越权删除后本人应仍可读: %v", err)
	}

	// 他用户置顶：404，且本人列表里仍无置顶标记
	if err := chat.SetConversationPinned(ctx, conv.ID, stranger, true); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("他用户置顶应 404，得到 %v", err)
	}
	items, _, err := chat.ListConversationPage(ctx, owner, "", 1, 10)
	if err != nil {
		t.Fatalf("本人列表查询失败: %v", err)
	}
	for _, it := range items {
		if it.ID == conv.ID && it.PinnedAt != nil {
			t.Fatal("越权置顶不应生效")
		}
	}

	// 附件按 userID 过滤：他用户拿不到，本人拿得到（repo/chat_repo.go GetUploads 的口径锁定）
	got, err := chat.GetUploads(ctx, []string{up.ID}, stranger)
	if err != nil {
		t.Fatalf("他用户查附件失败: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("他用户查附件应返回空，得到 %d 条", len(got))
	}
	got, err = chat.GetUploads(ctx, []string{up.ID}, owner)
	if err != nil {
		t.Fatalf("本人查附件失败: %v", err)
	}
	if len(got) != 1 || got[0].ID != up.ID {
		t.Fatalf("本人查附件不符: %+v", got)
	}
}

// TestChatToolCallLedger：台账写入（id 即 call_id）、按会话/按用户查询、
// 按 (行 id, 会话, 用户) 三键定位（confirm 依赖）、message_id 回填与
// running 行停留语义。
func TestChatToolCallLedger(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	// chat_tool_calls 本体由迁移建、启动自检拦缺表；EnsureChatSchema 不为它建表。
	// 这里兜底的是 conversation 的增量列（创建会话需要）。
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	chat := r.Chat()
	ledger := r.ChatToolCalls()
	userA := chatTestID("b2tca")
	userB := chatTestID("b2tcb")
	convA, err := chat.CreateConversation(ctx, &repo.ChatConversation{UserID: userA, Title: "台账会话A"})
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	convOther, err := chat.CreateConversation(ctx, &repo.ChatConversation{UserID: userA, Title: "台账会话B"})
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `delete from chat_tool_calls where user_id = $1`, userA)
		_, _ = r.Pool().Exec(bg, `delete from conversation where user_id in ($1,$2)`, userA, userB)
	})

	insert := func(convID, tool, module string) *repo.ChatToolCall {
		row := &repo.ChatToolCall{
			ConversationID: convID, UserID: userA, ToolName: tool, Module: module,
			Args: json.RawMessage(`{"q":"CVE-2026-1234"}`),
		}
		if err := ledger.InsertRunning(ctx, row); err != nil {
			t.Fatalf("写入台账失败: %v", err)
		}
		if row.ID <= 0 {
			t.Fatalf("台账行 id 应为正（它就是对外 call_id）: %d", row.ID)
		}
		if row.Status != repo.ChatToolCallRunning {
			t.Fatalf("新行 status 应为 running，得到 %q", row.Status)
		}
		return row
	}
	row1 := insert(convA.ID, "search_intel", "威胁情报")
	row2 := insert(convA.ID, "list_sites", "信息收集")

	// 三键定位：任何一键不符都是 404（confirm 端点依赖这个语义）
	if _, err := ledger.Get(ctx, row1.ID, convA.ID, userB); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("跨用户定位台账应 404，得到 %v", err)
	}
	if _, err := ledger.Get(ctx, row1.ID, convOther.ID, userA); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("跨会话定位台账应 404，得到 %v", err)
	}
	got, err := ledger.Get(ctx, row1.ID, convA.ID, userA)
	if err != nil {
		t.Fatalf("本人定位台账失败: %v", err)
	}
	if got.ToolName != "search_intel" || got.Module != "威胁情报" {
		t.Fatalf("台账行内容不符: %+v", got)
	}
	var args map[string]any
	if err := json.Unmarshal(got.Args, &args); err != nil || args["q"] != "CVE-2026-1234" {
		t.Fatalf("args 回读不符: %s err=%v", string(got.Args), err)
	}

	// 执行完成回填
	row1.Status = repo.ChatToolCallOK
	row1.ResultText = "命中 3 条情报"
	row1.DurationMS = 120
	if err := ledger.Finish(ctx, row1); err != nil {
		t.Fatalf("回填执行结果失败: %v", err)
	}

	// confirm（终审并发加固后的契约）：Confirm 只从 executing 收尾——必须先原子
	// 认领（pending_confirm → executing）；跨用户/跨会话在认领处即 404
	if err := ledger.Confirm(ctx, row2.ID, convA.ID, userA, repo.ChatToolCallOK, "未认领直接收尾"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("未认领的行不可直接 Confirm，得到 %v", err)
	}
	if _, err := ledger.ClaimForConfirm(ctx, row2.ID, convA.ID, userB); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("跨用户认领应 404，得到 %v", err)
	}
	if _, err := ledger.ClaimForConfirm(ctx, row2.ID, convOther.ID, userA); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("跨会话认领应 404，得到 %v", err)
	}
	// row2 还是 running（非 pending_confirm）：认领同样拒绝——认领只对待确认行开放
	if _, err := ledger.ClaimForConfirm(ctx, row2.ID, convA.ID, userA); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("running 行不可认领（只认 pending_confirm），得到 %v", err)
	}
	// 造一条待确认行走完整链：认领 → Confirm 收尾
	rowP := insert(convA.ID, "update_project", "信息收集")
	if err := ledger.Finish(ctx, &repo.ChatToolCall{ID: rowP.ID, Status: repo.ChatToolCallPendingConfirm}); err != nil {
		t.Fatalf("落待确认状态失败: %v", err)
	}
	claimed, err := ledger.ClaimForConfirm(ctx, rowP.ID, convA.ID, userA)
	if err != nil {
		t.Fatalf("认领失败: %v", err)
	}
	if claimed.Status != repo.ChatToolCallExecuting {
		t.Fatalf("认领后应 executing，得到 %q", claimed.Status)
	}
	if err := ledger.Confirm(ctx, rowP.ID, convA.ID, userA, repo.ChatToolCallOK, "已执行"); err != nil {
		t.Fatalf("confirm 失败: %v", err)
	}
	got2, err := ledger.Get(ctx, rowP.ID, convA.ID, userA)
	if err != nil {
		t.Fatalf("confirm 后回读失败: %v", err)
	}
	if got2.Status != repo.ChatToolCallOK || got2.ConfirmedAt == nil || got2.ResultText != "已执行" {
		t.Fatalf("confirm 回填不符: %+v", got2)
	}

	// 按会话查询 / 按用户查询：彼此隔离
	convRows, err := ledger.ListByConversation(ctx, convA.ID)
	if err != nil {
		t.Fatalf("按会话查询失败: %v", err)
	}
	if len(convRows) != 3 || convRows[0].ID != row1.ID || convRows[1].ID != row2.ID || convRows[2].ID != rowP.ID {
		t.Fatalf("按会话查询不符: %+v", convRows)
	}
	if rows, err := ledger.ListByConversation(ctx, convOther.ID); err != nil || len(rows) != 0 {
		t.Fatalf("其他会话应无台账行: %v %d", err, len(rows))
	}
	userRows, err := ledger.ListByUser(ctx, userA, 100)
	if err != nil {
		t.Fatalf("按用户查询失败: %v", err)
	}
	if len(userRows) != 3 {
		t.Fatalf("按用户查询不符: %d", len(userRows))
	}
	if rows, err := ledger.ListByUser(ctx, userB, 100); err != nil || len(rows) != 0 {
		t.Fatalf("他用户台账应返回空: %v %d", err, len(rows))
	}

	// persist 后 message_id 回填；只回填一次，重复调用不覆盖
	if err := ledger.AttachMessages(ctx, 777, []int64{row1.ID, row2.ID, rowP.ID}); err != nil {
		t.Fatalf("message_id 回填失败: %v", err)
	}
	if err := ledger.AttachMessages(ctx, 888, []int64{row1.ID, row2.ID, rowP.ID}); err != nil {
		t.Fatalf("重复回填失败: %v", err)
	}
	convRows, _ = ledger.ListByConversation(ctx, convA.ID)
	for _, c := range convRows {
		if c.MessageID != 777 {
			t.Fatalf("message_id 应为 777（重复回填不得覆盖）: %+v", c)
		}
	}

	// running 行停留语义：只插入未回填的行保持 running，即异常终止痕迹
	row3 := insert(convA.ID, "get_intel", "威胁情报")
	convRows, _ = ledger.ListByConversation(ctx, convA.ID)
	var foundRunning bool
	for _, c := range convRows {
		if c.ID == row3.ID && c.Status == repo.ChatToolCallRunning && c.ResultText == "" && c.DurationMS == 0 {
			foundRunning = true
		}
	}
	if !foundRunning {
		t.Fatal("running 行停留语义不符")
	}
}

// TestLLMUsageAttribution：llm_usage 带 user_id/conversation_id 写入与回读；
// UserTokensSince 按用户聚合（每日额度口径＝输入＋输出）；SummaryByPurpose
// 按用途分组且覆盖存量 poc_audit_l2 键（不存在 poc_audit 这个值）。
func TestLLMUsageAttribution(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	// 归属两列是运行期兜底补的（migration_chat_module.sql 的双通道另一半）。
	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}
	u := r.LLMUsage()
	uid1 := chatTestID("b2u1")
	uid2 := chatTestID("b2u2")
	const testModel = "b2-chat-data-test"
	t.Cleanup(func() {
		_, _ = r.Pool().Exec(context.Background(), `delete from llm_usage where model = $1`, testModel)
	})

	since := time.Now().Add(-time.Minute)
	insert := func(purpose, userID, convID string, in, out int) {
		if err := u.Insert(ctx, &repo.LLMUsage{
			Model: testModel, Purpose: purpose, UserID: userID, ConversationID: convID,
			PromptTokens: in, CompletionTokens: out,
		}); err != nil {
			t.Fatalf("写入 llm_usage 失败: %v", err)
		}
	}
	insert("chat", uid1, "convA", 100, 20)
	insert("chat", uid1, "convB", 10, 5)
	insert("chat", uid2, "", 7, 3)
	// 存量键 poc_audit_l2：非对话写点，两列空串
	insert("poc_audit_l2", "", "", 50, 50)

	// UserTokensSince：输入＋输出求和；purpose 过滤；非本用户为 0
	n, err := u.UserTokensSince(ctx, uid1, "chat", since)
	if err != nil || n != 135 { // uid1 = (100+20) + (10+5)
		t.Fatalf("uid1 chat 用量 = %d err=%v，期望 135", n, err)
	}
	if n, err = u.UserTokensSince(ctx, uid1, "", since); err != nil || n != 135 {
		t.Fatalf("uid1 全用途用量 = %d err=%v，期望 135", n, err)
	}
	if n, err = u.UserTokensSince(ctx, uid2, "chat", since); err != nil || n != 10 {
		t.Fatalf("uid2 chat 用量 = %d err=%v，期望 10", n, err)
	}
	if n, err = u.UserTokensSince(ctx, uid1, "intel_report", since); err != nil || n != 0 {
		t.Fatalf("uid1 intel_report 用量 = %d err=%v，期望 0", n, err)
	}

	// SummaryByPurpose：按用途分组，含存量 poc_audit_l2 键
	rows, err := u.SummaryByPurpose(ctx, since)
	if err != nil {
		t.Fatalf("SummaryByPurpose 失败: %v", err)
	}
	var chatRow, l2Row *repo.PurposeSummary
	for i := range rows {
		switch rows[i].Purpose {
		case "chat":
			chatRow = &rows[i]
		case "poc_audit_l2":
			l2Row = &rows[i]
		}
	}
	if chatRow == nil {
		t.Fatalf("SummaryByPurpose 缺 chat 键: %+v", rows)
	}
	// >= 断言：并行用例可能向同键写入，只锁本用例贡献的下限
	if chatRow.Calls < 3 || chatRow.PromptTokens < 117 || chatRow.CompletionTokens < 28 {
		t.Fatalf("chat 用途汇总不符: %+v", chatRow)
	}
	if l2Row == nil {
		t.Fatalf("SummaryByPurpose 缺存量 poc_audit_l2 键: %+v", rows)
	}
	if l2Row.Calls < 1 || l2Row.PromptTokens < 50 {
		t.Fatalf("poc_audit_l2 用途汇总不符: %+v", l2Row)
	}
	if uid1 != "" {
		// 归属列读写一致：非对话行 user_id 为空串而非 NULL
		var nEmpty int
		if err := r.Pool().QueryRow(ctx,
			`select count(*) from llm_usage where model = $1 and purpose = 'poc_audit_l2' and user_id = '' and conversation_id = ''`,
			testModel).Scan(&nEmpty); err != nil || nEmpty < 1 {
			t.Fatalf("非对话行的归属列应为空串: n=%d err=%v", nEmpty, err)
		}
	}
}

// TestChatEnsureSchemaColumnFallback：未跑迁移的库（临时 schema 里只有迁移前
// 形状的表）经 EnsureChatSchema 列级兜底后，置顶与用量归属即可用——
// 启动自检只查表存在，列缺失不拦启动，由 Ensure 补齐（repo/repo.go SelfCheck
// 与 main.go EnsureChatSchema 的分工）。
func TestChatEnsureSchemaColumnFallback(t *testing.T) {
	r, schema := openIsolatedSchemaRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	// 前置：三列都还不存在
	for _, c := range []struct{ table, column string }{
		{"conversation", "pinned_at"}, {"llm_usage", "user_id"}, {"llm_usage", "conversation_id"},
	} {
		if columnExists(t, r, schema, c.table, c.column) {
			t.Fatalf("前置不符：%s.%s 应不存在", c.table, c.column)
		}
	}

	if err := r.Chat().EnsureChatSchema(ctx); err != nil {
		t.Fatalf("EnsureChatSchema 失败: %v", err)
	}

	for _, c := range []struct{ table, column string }{
		{"conversation", "pinned_at"}, {"llm_usage", "user_id"}, {"llm_usage", "conversation_id"},
	} {
		if !columnExists(t, r, schema, c.table, c.column) {
			t.Fatalf("兜底失败：%s.%s 列缺失", c.table, c.column)
		}
	}

	// 兜底后功能可用：置顶
	userID := chatTestID("b2fb")
	chat := r.Chat()
	conv, err := chat.CreateConversation(ctx, &repo.ChatConversation{UserID: userID, Title: "兜底会话"})
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := chat.SetConversationPinned(ctx, conv.ID, userID, true); err != nil {
		t.Fatalf("置顶失败: %v", err)
	}
	items, _, err := chat.ListConversationPage(ctx, userID, "", 1, 10)
	if err != nil || len(items) != 1 || items[0].PinnedAt == nil {
		t.Fatalf("兜底后置顶不可用: %+v err=%v", items, err)
	}

	// 兜底后功能可用：用量归属
	usage := r.LLMUsage()
	if err := usage.Insert(ctx, &repo.LLMUsage{
		Model: "b2-fallback-test", Purpose: "chat", UserID: userID, ConversationID: conv.ID,
		PromptTokens: 11, CompletionTokens: 7,
	}); err != nil {
		t.Fatalf("写入 llm_usage 失败: %v", err)
	}
	n, err := usage.UserTokensSince(ctx, userID, "chat", time.Now().Add(-time.Minute))
	if err != nil || n != 18 {
		t.Fatalf("兜底后用量归属不可用: n=%d err=%v", n, err)
	}
}

// TestChatSelfCheckRejectsMissingChatToolCalls：缺 chat_tool_calls 时启动自检
// 失败且错误含表名。main.go 在 SelfCheck 失败时以退出码 2 退出（main.go:149-152），
// 退出码本身是进程行为，仓库内以 SelfCheck 的错误语义为测试面；
// EnsureChatSchema 不为它建表（自检已拦，避免假兜底），恢复走迁移文件本体。
func TestChatSelfCheckRejectsMissingChatToolCalls(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	if _, err := r.Pool().Exec(ctx, `drop table chat_tool_calls`); err != nil {
		t.Fatalf("drop chat_tool_calls 失败: %v", err)
	}
	err := r.SelfCheck(ctx)
	if err == nil {
		// 先恢复再报错，避免把半残库留给后续用例
		restoreChatToolCallsTable(t, r)
		t.Fatal("缺 chat_tool_calls 时 SelfCheck 应失败")
	}
	if !strings.Contains(err.Error(), "chat_tool_calls") {
		restoreChatToolCallsTable(t, r)
		t.Fatalf("自检错误应含表名，得到: %v", err)
	}

	// 用迁移文件本体恢复，顺便验证该文件可整篇重放（幂等 DDL）
	restoreChatToolCallsTable(t, r)
	if err := r.SelfCheck(ctx); err != nil {
		t.Fatalf("恢复后 SelfCheck 应通过: %v", err)
	}
}

// restoreChatToolCallsTable 逐条执行 migration_chat_module.sql（文件内没有函数体
// 与含分号的字符串字面量，按分号切分即得语句序列；纯注释片段跳过）。
func restoreChatToolCallsTable(t *testing.T, r *repo.Repo) {
	t.Helper()
	raw, err := os.ReadFile("../docs/sql/migration_chat_module.sql")
	if err != nil {
		t.Fatalf("读取迁移文件失败: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, frag := range strings.Split(string(raw), ";") {
		var lines []string
		for _, line := range strings.Split(frag, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "--") {
				continue
			}
			lines = append(lines, line)
		}
		stmt := strings.TrimSpace(strings.Join(lines, "\n"))
		if stmt == "" {
			continue
		}
		if _, err := r.Pool().Exec(ctx, stmt); err != nil {
			t.Fatalf("执行迁移语句失败: %v\nstmt: %s", err, stmt)
		}
	}
}

// TestChatToolCallsTableRegisteredEverywhere：chat_tool_calls 进启动自检必需表
// 清单与 apply_all.sh 收尾校验清单，两处同笔（章程 §6.3）；迁移文件必须存在。
// 纯静态用例，不连库。
func TestChatToolCallsTableRegisteredEverywhere(t *testing.T) {
	goSrc, err := os.ReadFile("../repo/repo.go")
	if err != nil {
		t.Fatalf("读取 repo/repo.go 失败: %v", err)
	}
	shSrc, err := os.ReadFile("../docs/sql/apply_all.sh")
	if err != nil {
		t.Fatalf("读取 docs/sql/apply_all.sh 失败: %v", err)
	}
	if _, err := os.Stat("../docs/sql/migration_chat_module.sql"); err != nil {
		t.Fatalf("迁移文件缺失: %v", err)
	}

	goBlock := regexp.MustCompile(`(?s)requiredTables = \[\]string\{(.*?)\}`).FindStringSubmatch(string(goSrc))
	if goBlock == nil {
		t.Fatal("repo/repo.go 里找不到 requiredTables 清单")
	}
	goTables := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z_0-9]+)"`).FindAllStringSubmatch(goBlock[1], -1) {
		goTables[m[1]] = true
	}
	shBlock := regexp.MustCompile(`(?s)REQUIRED_TABLES=\(\n(.*?)\n\)`).FindStringSubmatch(string(shSrc))
	if shBlock == nil {
		t.Fatal("apply_all.sh 里找不到 REQUIRED_TABLES 清单")
	}
	shTables := map[string]bool{}
	for _, f := range strings.Fields(shBlock[1]) {
		shTables[f] = true
	}

	if !goTables["chat_tool_calls"] {
		t.Error("repo/repo.go requiredTables 缺 chat_tool_calls")
	}
	if !shTables["chat_tool_calls"] {
		t.Error("apply_all.sh REQUIRED_TABLES 缺 chat_tool_calls")
	}
	// 两处清单必须同一口径：一边多的表另一边也要有
	for name := range goTables {
		if !shTables[name] {
			t.Errorf("requiredTables 有 %s 但 REQUIRED_TABLES 没有（两处同笔）", name)
		}
	}
	for name := range shTables {
		if !goTables[name] {
			t.Errorf("REQUIRED_TABLES 有 %s 但 requiredTables 没有（两处同笔）", name)
		}
	}
}

// TestChatToolCallClaimAtomicity（终审并发加固，repo 层带库验证）：confirm 路径的
// 原子认领——pending_confirm → executing 是带 status 条件的单条 UPDATE，并发确认 /
// 拒绝只有先到者改得到行；Confirm 只从 executing 收尾，终态行不可再改写。
func TestChatToolCallClaimAtomicity(t *testing.T) {
	r := chatTestDataRepo(t)
	ctx, cancel := chatTestCtx(t)
	defer cancel()

	ledger := r.ChatToolCalls()
	userID := chatTestID("rt8own")
	userOther := chatTestID("rt8atk")
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = r.Pool().Exec(bg, `delete from chat_tool_calls where user_id in ($1,$2)`, userID, userOther)
	})

	mkPending := func(convID string) *repo.ChatToolCall {
		row := &repo.ChatToolCall{
			ConversationID: convID, UserID: userID, ToolName: "update_project", Module: "信息收集",
			Args: json.RawMessage(`{"project_id":3,"name":"x"}`),
		}
		if err := ledger.InsertRunning(ctx, row); err != nil {
			t.Fatalf("写入台账失败: %v", err)
		}
		// 与循环内 runPendingConfirmCall 同路径：Finish 带 pending_confirm 状态落待确认行
		if err := ledger.Finish(ctx, &repo.ChatToolCall{ID: row.ID, Status: repo.ChatToolCallPendingConfirm}); err != nil {
			t.Fatalf("落待确认状态失败: %v", err)
		}
		return row
	}

	conv := chatTestID("rt8cnv")
	row := mkPending(conv)

	// 认领一次：返回整行、状态 executing、confirmed_at 已落
	claimed, err := ledger.ClaimForConfirm(ctx, row.ID, conv, userID)
	if err != nil {
		t.Fatalf("首次认领失败: %v", err)
	}
	if claimed.Status != repo.ChatToolCallExecuting || claimed.ConfirmedAt == nil {
		t.Fatalf("认领行应 executing 且带 confirmed_at: %+v", claimed)
	}
	// 并发输家：第二次认领 / executing 上的拒绝 / 跨用户认领，全是 ErrNotFound
	if _, err := ledger.ClaimForConfirm(ctx, row.ID, conv, userID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("第二次认领应 ErrNotFound（并发输家），got %v", err)
	}
	if err := ledger.Deny(ctx, row.ID, conv, userID, "迟到拒绝"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("executing 行的拒绝应 ErrNotFound（抢不过已认领的确认），got %v", err)
	}
	if _, err := ledger.ClaimForConfirm(ctx, row.ID, conv, userOther); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("跨用户认领应 ErrNotFound，got %v", err)
	}
	// 认领者收尾：executing → ok；终态行不可再被 Confirm / Deny 改写
	if err := ledger.Confirm(ctx, row.ID, conv, userID, repo.ChatToolCallOK, `{"ok":true}`); err != nil {
		t.Fatalf("认领后收尾失败: %v", err)
	}
	if err := ledger.Confirm(ctx, row.ID, conv, userID, repo.ChatToolCallDenied, "改写终态"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("终态行不可再改写，got %v", err)
	}
	if err := ledger.Deny(ctx, row.ID, conv, userID, "改写终态"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("终态行不可再拒绝，got %v", err)
	}

	// 拒绝路径同一互斥：pending → denied 成功一次后，重复拒绝与认领都拿 ErrNotFound
	row2 := mkPending(chatTestID("rt8cnv"))
	if err := ledger.Deny(ctx, row2.ID, row2.ConversationID, userID, "用户在确认卡选择拒绝执行"); err != nil {
		t.Fatalf("拒绝失败: %v", err)
	}
	if err := ledger.Deny(ctx, row2.ID, row2.ConversationID, userID, "重复拒绝"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("重复拒绝应 ErrNotFound，got %v", err)
	}
	if _, err := ledger.ClaimForConfirm(ctx, row2.ID, row2.ConversationID, userID); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("已拒绝行不可再认领，got %v", err)
	}
}
