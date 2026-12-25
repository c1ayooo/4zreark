package service

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/repo"
)

// 词库级引擎的内存假仓储：接缝全部闭包在 fakeMatchStore 上，不碰数据库。
type fakeMatchStore struct {
	index    []repo.WatchWordEntry
	settings map[string]string
	rows     []repo.IntelMatchText // 实体文本，按 id 升序

	wordHits map[string]map[int64][]repo.WatchHitInsert // user → intel → hits
	replaced []string                                   // 哪些用户做过全量换入
	touched  []int64                                    // 增量路径逐条换入过的情报
	urgency  []int64
	now      time.Time

	replaceErr error // 注入全量换入失败
	sinceCalls []time.Time
}

func newFakeMatchStore() *fakeMatchStore {
	return &fakeMatchStore{
		settings:   map[string]string{},
		wordHits:   map[string]map[int64][]repo.WatchHitInsert{},
		now:        time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
		sinceCalls: nil,
	}
}

func (f *fakeMatchStore) addRow(id int64, updated time.Time, title, description string, affected ...string) {
	f.rows = append(f.rows, repo.IntelMatchText{
		ID: id, UpdatedAt: updated, UniqueKey: fmt.Sprintf("k-%d", id), Title: title,
		Description: description, Affected: affected, CVE: fmt.Sprintf("CVE-2026-%d", id),
	})
	sort.Slice(f.rows, func(i, j int) bool { return f.rows[i].ID < f.rows[j].ID })
}

func (f *fakeMatchStore) hitIntelIDs(user string) []int64 {
	out := make([]int64, 0, len(f.wordHits[user]))
	for id := range f.wordHits[user] {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (f *fakeMatchStore) deps() watchMatchDeps {
	return watchMatchDeps{
		words: func(context.Context, string) ([]repo.WatchWordEntry, error) { return f.index, nil },
		settings: func(context.Context) (map[string]string, error) {
			out := make(map[string]string, len(f.settings))
			for k, v := range f.settings {
				out[k] = v
			}
			return out, nil
		},
		putSetting: func(_ context.Context, key, value string) error { f.settings[key] = value; return nil },
		oldHitIDs:  func(_ context.Context, userID string) ([]int64, error) { return f.hitIntelIDs(userID), nil },
		since: func(_ context.Context, since time.Time, sinceID int64, limit int) ([]repo.IntelMatchText, error) {
			f.sinceCalls = append(f.sinceCalls, since)
			out := []repo.IntelMatchText{}
			for _, r := range f.rows {
				if r.UpdatedAt.After(since) || (r.UpdatedAt.Equal(since) && r.ID > sinceID) {
					out = append(out, r)
				}
				if len(out) >= limit {
					break
				}
			}
			return out, nil
		},
		after: func(_ context.Context, afterID int64, limit int) ([]repo.IntelMatchText, error) {
			out := []repo.IntelMatchText{}
			for _, r := range f.rows {
				if r.ID > afterID {
					out = append(out, r)
				}
				if len(out) >= limit {
					break
				}
			}
			return out, nil
		},
		replace: func(_ context.Context, userID string, hits []repo.WatchHitInsert) error {
			if f.replaceErr != nil {
				return f.replaceErr
			}
			byIntel := map[int64][]repo.WatchHitInsert{}
			for _, h := range hits {
				byIntel[h.IntelID] = append(byIntel[h.IntelID], h)
			}
			f.wordHits[userID] = byIntel
			f.replaced = append(f.replaced, userID)
			return nil
		},
		replaceOne: func(_ context.Context, userID string, intelID int64, hits []repo.WatchHitInsert) (int, error) {
			if f.wordHits[userID] == nil {
				f.wordHits[userID] = map[int64][]repo.WatchHitInsert{}
			}
			if len(hits) == 0 {
				delete(f.wordHits[userID], intelID)
			} else {
				f.wordHits[userID][intelID] = hits
			}
			f.touched = append(f.touched, intelID)
			return len(hits), nil
		},
		rows:    func(context.Context, []int64) ([]*repo.IntelRow, error) { return nil, nil },
		urgency: func(_ context.Context, ids []int64) error { f.urgency = append(f.urgency, ids...); return nil },
		now:     func() time.Time { return f.now },
	}
}

func (f *fakeMatchStore) service() *WatchMatchService {
	svc := NewWatchMatchService()
	svc.deps = f.deps()
	return svc
}

var (
	fastjsonIndex = []repo.WatchWordEntry{{Slug: "javacommon", Name: "Java 常用组件", Words: []string{"fastjson", "shiro"}}}
	t0            = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
)

// 生效词库为空时命中必须清零（旧命中不能赖在「命中我方」里），水线照常推进。
func TestRunForUserEmptyIndexClearsStaleHits(t *testing.T) {
	f := newFakeMatchStore()
	f.addRow(1, t0, "fastjson RCE", "")
	f.settings[watchMatchFullPrefix+"u1"] = "1"
	f.wordHits["u1"] = map[int64][]repo.WatchHitInsert{1: {{IntelID: 1, MatchType: "word"}}}
	res, err := f.service().RunForUser(context.Background(), "u1")
	if err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if !res.Empty || res.Full || res.Scanned != 0 {
		t.Errorf("结果 = %+v，want Empty 且不扫描", res)
	}
	if got := f.hitIntelIDs("u1"); len(got) != 0 {
		t.Errorf("空词库后仍有命中: %v", got)
	}
	if f.settings[watchMatchFullPrefix+"u1"] == "1" {
		t.Error("全量标志应被清掉")
	}
	want := (repo.MergeCursor{SyncedAt: f.now.Add(-watchMatchClockSkew)}).String()
	if got := f.settings[watchMatchCursorPrefix+"u1"]; got != want {
		t.Errorf("水线 = %q, want %q", got, want)
	}
}

// 没有水线（首次运行）→ 全量：整表扫完、命中一次换入、水线落在开扫时刻。
func TestRunForUserFirstRunIsFull(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson 反序列化 RCE", "")
	f.addRow(2, t0, "Shiro 认证绕过", "")
	f.addRow(3, t0, "无关公告", "描述里没有关注产品")
	f.addRow(4, t0, "fofa 查询语法", "shirox 与 xshiro 都不是独立词") // 子串不算命中
	res, err := f.service().RunForUser(context.Background(), "u1")
	if err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if !res.Full || res.Scanned != 4 || res.WordIntel != 2 || res.WordHits != 2 || res.NewIntel != 2 {
		t.Errorf("结果 = %+v", res)
	}
	if got := f.hitIntelIDs("u1"); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("命中情报 = %v, want [1 2]", got)
	}
	if len(f.replaced) != 1 || len(f.touched) != 0 {
		t.Errorf("全量应一次换入且不走逐条路径: replaced=%v touched=%v", f.replaced, f.touched)
	}
	// 紧迫度重算覆盖命中的情报
	if len(f.urgency) != 2 {
		t.Errorf("紧迫度重算 = %v, want 2 条", f.urgency)
	}
	want := (repo.MergeCursor{SyncedAt: f.now.Add(-watchMatchClockSkew)}).String()
	if got := f.settings[watchMatchCursorPrefix+"u1"]; got != want {
		t.Errorf("水线 = %q, want %q", got, want)
	}
	// 按用户隔离：别的用户不受影响
	if got := f.hitIntelIDs("u2"); len(got) != 0 {
		t.Errorf("命中泄漏到了别的用户: %v", got)
	}
}

// 全量换入失败：旧命中原样保留，全量标志放回去下一轮重来。
func TestRunForUserFullFailureKeepsOldHitsAndFlag(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson RCE", "")
	f.settings[watchMatchFullPrefix+"u1"] = "1"
	f.wordHits["u1"] = map[int64][]repo.WatchHitInsert{9: {{IntelID: 9, MatchType: "word"}}}
	f.replaceErr = errors.New("库炸了")
	res, err := f.service().RunForUser(context.Background(), "u1")
	if err == nil {
		t.Fatal("全量换入失败应返回错误")
	}
	if got := f.hitIntelIDs("u1"); len(got) != 1 || got[0] != 9 {
		t.Errorf("失败后旧命中应保留: %v", got)
	}
	if f.settings[watchMatchFullPrefix+"u1"] != "1" {
		t.Error("失败后全量标志应放回去")
	}
	if _, ok := f.settings[watchMatchCursorPrefix+"u1"]; ok {
		t.Error("失败后不应推进水线")
	}
	_ = res
}

// 全量后不再命中的旧实体，紧迫度要重算（把「命中我方」加分去掉）。
func TestRunForUserFullRecomputesUrgencyForDroppedHits(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson RCE", "")
	f.addRow(2, t0, "标题已经换成别的产品", "")
	f.wordHits["u1"] = map[int64][]repo.WatchHitInsert{1: {{IntelID: 1}}, 2: {{IntelID: 2}}}
	if _, err := f.service().RunForUser(context.Background(), "u1"); err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	sort.Slice(f.urgency, func(i, j int) bool { return f.urgency[i] < f.urgency[j] })
	if len(f.urgency) != 2 || f.urgency[0] != 1 || f.urgency[1] != 2 {
		t.Errorf("紧迫度重算 = %v, want [1 2]（命中与不再命中都要）", f.urgency)
	}
	if got := f.hitIntelIDs("u1"); len(got) != 1 || got[0] != 1 {
		t.Errorf("命中情报 = %v, want [1]", got)
	}
}

// 增量：只扫水线之后的行；老命中不动；水线推进到最后一行（回退时钟余量）。
func TestRunForUserIncrementalScansOnlyChangedRows(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson RCE", "")
	f.addRow(2, t0.Add(time.Hour), "老公告", "")
	f.addRow(3, f.now.Add(-time.Minute), "新来的 fastjson 漏洞", "")
	f.addRow(4, f.now.Add(-30*time.Second), "新来的无关漏洞", "")
	cursor := repo.MergeCursor{SyncedAt: t0.Add(2 * time.Hour)}
	f.settings[watchMatchCursorPrefix+"u1"] = cursor.String()
	f.wordHits["u1"] = map[int64][]repo.WatchHitInsert{1: {{IntelID: 1, MatchType: "word"}}}

	res, err := f.service().RunForUser(context.Background(), "u1")
	if err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if res.Full || res.Scanned != 2 || res.WordIntel != 1 || res.WordHits != 1 || res.NewIntel != 1 {
		t.Errorf("结果 = %+v", res)
	}
	// 新来的无关情报（4）之前之后都没命中：不逐条开事务
	if len(f.touched) != 1 || f.touched[0] != 3 {
		t.Errorf("逐条换入的情报 = %v, want [3]", f.touched)
	}
	got := f.hitIntelIDs("u1")
	if len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Errorf("命中情报 = %v, want [1 3]（老命中保留）", got)
	}
	want := (repo.MergeCursor{SyncedAt: f.now.Add(-30 * time.Second).Add(-watchMatchClockSkew)}).String()
	if f.settings[watchMatchCursorPrefix+"u1"] != want {
		t.Errorf("水线 = %q, want %q", f.settings[watchMatchCursorPrefix+"u1"], want)
	}
	if len(f.replaced) != 0 {
		t.Error("增量不应触发全量换入")
	}
}

// 增量：内容变了、不再命中 → 这条情报的命中被换掉。
func TestRunForUserIncrementalDropsHitWhenTextChanges(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	changed := f.now.Add(-time.Minute)
	f.addRow(1, changed, "标题改成了别的内容", "")
	f.settings[watchMatchCursorPrefix+"u1"] = (repo.MergeCursor{SyncedAt: f.now.Add(-time.Hour)}).String()
	f.wordHits["u1"] = map[int64][]repo.WatchHitInsert{1: {{IntelID: 1, MatchType: "word"}}}
	if _, err := f.service().RunForUser(context.Background(), "u1"); err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if got := f.hitIntelIDs("u1"); len(got) != 0 {
		t.Errorf("内容变了后命中应被换掉: %v", got)
	}
}

// 积压超过单轮上限 → Again，由队列续排。
func TestRunForUserIncrementalSignalsAgainOnBacklog(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	for i := int64(1); i <= watchMatchIncrementMax+5; i++ {
		f.addRow(i, f.now.Add(-time.Minute), "公告", "")
	}
	f.settings[watchMatchCursorPrefix+"u1"] = (repo.MergeCursor{SyncedAt: f.now.Add(-time.Hour)}).String()
	res, err := f.service().RunForUser(context.Background(), "u1")
	if err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if !res.Again || res.Scanned != watchMatchIncrementMax {
		t.Errorf("结果 = %+v，want Again 且只扫 %d 条", res, watchMatchIncrementMax)
	}
}

// 配置变更置了全量标志 → 即使有水线也从头扫。
func TestRunForUserConfigChangeForcesFull(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson RCE", "")
	f.addRow(2, f.now.Add(-time.Minute), "老命中以外的一条", "")
	f.settings[watchMatchCursorPrefix+"u1"] = (repo.MergeCursor{SyncedAt: f.now.Add(-time.Hour)}).String()
	f.settings[watchMatchFullPrefix+"u1"] = "1"
	res, err := f.service().RunForUser(context.Background(), "u1")
	if err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if !res.Full || res.Scanned != 2 {
		t.Errorf("结果 = %+v，want 全量扫 2 条", res)
	}
	if f.settings[watchMatchFullPrefix+"u1"] == "1" {
		t.Error("全量标志应被消费")
	}
}

// 生效词库为空时，被清掉命中的实体要重算紧迫度——「命中我方」加分得跟着撤。
// 全量路径靠 matched ∪ dropped 重算，清空路径不走那条路，漏了就是加分永久残留。
func TestRunForUserEmptyIndexRecomputesUrgencyForDropped(t *testing.T) {
	f := newFakeMatchStore()
	f.index = fastjsonIndex
	f.addRow(1, t0, "fastjson 反序列化远程代码执行", "")
	f.addRow(2, t0, "无关公告", "")
	svc := f.service()
	ctx := context.Background()
	if _, err := svc.RunForUser(ctx, "u1"); err != nil {
		t.Fatalf("首轮 RunForUser: %v", err)
	}
	if ids := f.hitIntelIDs("u1"); len(ids) != 1 || ids[0] != 1 {
		t.Fatalf("首轮命中情报 = %v, want [1]", ids)
	}

	f.index = nil
	f.urgency = nil
	if _, err := svc.RunForUser(ctx, "u1"); err != nil {
		t.Fatalf("清空轮 RunForUser: %v", err)
	}
	if ids := f.hitIntelIDs("u1"); len(ids) != 0 {
		t.Fatalf("清空后仍有命中：%v", ids)
	}
	if len(f.urgency) != 1 || f.urgency[0] != 1 {
		t.Fatalf("清空后重算紧迫度的情报 = %v, want [1]（只算被清掉命中的那条）", f.urgency)
	}

	// 已经没有命中了，再跑一轮不该再去碰紧迫度。
	f.urgency = nil
	if _, err := svc.RunForUser(ctx, "u1"); err != nil {
		t.Fatalf("空转轮 RunForUser: %v", err)
	}
	if len(f.urgency) != 0 {
		t.Fatalf("没有旧命中时不该重算紧迫度，got %v", f.urgency)
	}
}

// Invalidate 登记全量标志；RequestRecompute 带节流。
func TestRequestRecomputeThrottle(t *testing.T) {
	f := newFakeMatchStore()
	svc := f.service()
	ctx := context.Background()
	if err := svc.Invalidate(ctx, "u1"); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if f.settings[watchMatchFullPrefix+"u1"] != "1" {
		t.Error("Invalidate 应登记全量标志")
	}
	queued, retryAfter, err := svc.RequestRecompute(ctx, "u1")
	if err != nil || !queued || retryAfter != 0 {
		t.Fatalf("首次 RequestRecompute = (%v, %d, %v)，want (true, 0, nil)", queued, retryAfter, err)
	}
	queued, retryAfter, err = svc.RequestRecompute(ctx, "u1")
	if err != nil || queued || retryAfter <= 0 || retryAfter > watchMatchThrottleDefault {
		t.Fatalf("节流内 RequestRecompute = (%v, %d, %v)，want (false, 1..60, nil)", queued, retryAfter, err)
	}
	// 过了节流窗口又能排
	f.now = f.now.Add(watchMatchThrottleDefault*time.Second + time.Second)
	if queued, _, err = svc.RequestRecompute(ctx, "u1"); err != nil || !queued {
		t.Fatalf("过窗口后 RequestRecompute = (%v, %v)，want queued", queued, err)
	}
	// 节流秒数可配
	f.settings[watchMatchThrottleSetting] = "5"
	if queued, _, _ = svc.RequestRecompute(ctx, "u1"); queued {
		t.Fatal("改了节流秒数后仍应被节流")
	}
	f.now = f.now.Add(6 * time.Second)
	if queued, _, _ = svc.RequestRecompute(ctx, "u1"); !queued {
		t.Fatal("5 秒节流窗口过后应放行")
	}
}

// 上次运行时间随每次成功的运行刷新（配置变更触发的重算也算），失败的运行不记。
func TestRunForUserRecordsLastRunOnSuccess(t *testing.T) {
	f := newFakeMatchStore()
	f.settings[watchMatchThrottleSetting] = "5"
	svc := f.service()
	ctx := context.Background()
	key := watchMatchThrottlePrefix + "u1"
	lastrun := func() string { return f.settings[key] }

	if _, err := svc.RunForUser(ctx, "u1"); err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if got := lastrun(); got != fmt.Sprintf("%d", f.now.Unix()) {
		t.Fatalf("跑完后上次运行时间 = %q，want %d", got, f.now.Unix())
	}
	// 失败的运行不刷新（生效词库为空走的是「清空命中」路径，同样经全量换入）
	f.now = f.now.Add(time.Minute)
	f.replaceErr = errors.New("库不可用")
	if _, err := svc.RunForUser(ctx, "u1"); err == nil {
		t.Fatal("换入命中失败时 RunForUser 应返回错误")
	}
	if got := lastrun(); got == fmt.Sprintf("%d", f.now.Unix()) {
		t.Fatal("失败的运行不应刷新上次运行时间")
	}
	// 刚算完再手点重算：节流
	f.replaceErr = nil
	f.now = f.now.Add(time.Minute)
	if _, err := svc.RunForUser(ctx, "u1"); err != nil {
		t.Fatalf("RunForUser: %v", err)
	}
	if queued, retryAfter, _ := svc.RequestRecompute(ctx, "u1"); queued || retryAfter <= 0 || retryAfter > 5 {
		t.Fatalf("刚跑完就手点重算 = (%v, %d)，want 节流 (false, 1..5)", queued, retryAfter)
	}
}

// 掩码预筛的匹配器必须与逐词匹配的参考实现完全一致。
func TestWatchNeedleMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	index := []repo.WatchWordEntry{
		{Slug: "a", Name: "Java 常用组件", Words: []string{"fastjson", "shiro", "nc", "oa", "用友", "泛微"}},
		{Slug: "b", Name: "云原生", Words: []string{"docker", "k8s", "harbor"}},
		{Slug: "c", Name: "空组", Words: []string{"a", "123"}},
	}
	pieces := []string{"fastjson", "FastJSON", "shiro", "shirox", "xshiro", "nc", "ync", "nccloud",
		"oa", "fofa", "u8cloud", "用友", "泛微oa", "docker", "k8s", "harbor", "kubernetes",
		"Apache Log4j2 RCE", "公告", " ", ",", "CVE-2026-1234", "nc-", "-nc", "oa.", ".oa", "nc oa",
		"用友nc", "泛微", "spring", "boot", "zz"}
	needle := newWatchNeedle(index)
	for i := 0; i < 4000; i++ {
		var b strings.Builder
		for n := rng.Intn(8); n >= 0; n-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
			b.WriteByte(' ')
		}
		hay := strings.ToLower(b.String())
		want := matchWatchIndex(hay, index)
		got := needle.match(hay)
		if len(want) != len(got) {
			t.Fatalf("haystack %q: 预筛命中 %+v，参考实现 %+v", hay, got, want)
		}
		for k := range want {
			if want[k] != got[k] {
				t.Fatalf("haystack %q: 第 %d 个命中 %+v ≠ %+v", hay, k, got[k], want[k])
			}
		}
	}
	if got := needle.match(""); got != nil {
		t.Errorf("空正文命中 = %+v", got)
	}
	if got := newWatchNeedle(nil).match("fastjson"); got != nil {
		t.Errorf("空词库命中 = %+v", got)
	}
}

// --- 资产级 ---

func assetRow(id int64, cve, title string, affected ...string) repo.IntelMatchText {
	return repo.IntelMatchText{ID: id, UniqueKey: "k", CVE: cve, Title: title, Affected: affected, Kev: true}
}

func product(name string, sites ...repo.IntelMatchSite) repo.IntelMatchSiteProduct {
	p := repo.IntelMatchSiteProduct{RuleID: "r-" + name, Name: name, SiteTotal: len(sites)}
	p.Sites = append(p.Sites, sites...)
	return p
}

func site(id int64, host string, project int64) repo.IntelMatchSite {
	return repo.IntelMatchSite{SiteID: id, Host: host, ProjectID: project}
}

// 三个桥各命中一次，互不相干的产品不命中。
func TestMatchAssetSetsThreeBridges(t *testing.T) {
	notable := []repo.IntelMatchText{
		assetRow(1, "CVE-2021-44228", "Log4j RCE", "apache log4j", "apache log4j2"),
		assetRow(2, "CVE-2020-1", "某模板产品漏洞", "some vendorx"),
		assetRow(3, "CVE-2025-9", "用友 NC Cloud 文件上传", "yonyou nccloud"),
		assetRow(4, "CVE-2024-2", "无关 KEV", "vendor unrelated_product"),
		assetRow(5, "CVE-2024-3", "Redis 未授权", "redis redis"),
	}
	products := []repo.IntelMatchSiteProduct{
		product("Apache Log4j", site(11, "a.example", 1)),
		product("VendorX Gateway", site(12, "b.example", 1), site(13, "c.example", 2)),
		product("用友-KSOA", site(14, "d.example", 3)),
		product("Nginx", site(15, "e.example", 3)),
	}
	pocIndex := map[string]map[string]bool{"CVE-2020-1": {"vendorx-gateway": true}}
	dict := []repo.WatchWordEntry{{Slug: "yonyou", Name: "用友", Words: []string{"用友", "yonyou", "nccloud"}}}

	hits, matches := MatchAssetSets(notable, products, pocIndex, dict)
	byIntel := map[int64][]repo.WatchHitInsert{}
	for _, h := range hits {
		byIntel[h.IntelID] = append(byIntel[h.IntelID], h)
	}
	if len(byIntel[1]) != 1 || byIntel[1][0].SiteID != 11 || !strings.Contains(byIntel[1][0].Evidence, "组件匹配") {
		t.Errorf("组件键桥命中 = %+v", byIntel[1])
	}
	if len(byIntel[2]) != 2 || byIntel[2][0].SiteID != 12 || byIntel[2][1].SiteID != 13 || !strings.Contains(byIntel[2][0].Evidence, "PoC 模板关联") {
		t.Errorf("PoC 边命中（应展开到该产品的全部站点）= %+v", byIntel[2])
	}
	if len(byIntel[3]) != 1 || !strings.Contains(byIntel[3][0].Evidence, "产品词命中") {
		t.Errorf("内置词库桥命中 = %+v", byIntel[3])
	}
	if _, ok := byIntel[4]; ok {
		t.Errorf("无关情报不应命中: %+v", byIntel[4])
	}
	if _, ok := byIntel[5]; ok {
		t.Errorf("没有站点跑 redis，不应命中: %+v", byIntel[5])
	}
	if len(hits) != 4 || len(matches) != 3 {
		t.Errorf("hits=%d matches=%d, want 4/3", len(hits), len(matches))
	}
	for _, m := range matches {
		if len(m.Sites) == 0 || m.Sites[0].Product == "" {
			t.Errorf("结果应带站点与产品名: %+v", m)
		}
	}
	// 站点为空时一条命中都没有（全量重算会据此清空）
	if hits, matches := MatchAssetSets(notable, nil, pocIndex, dict); len(hits) != 0 || len(matches) != 0 {
		t.Errorf("没有站点时 hits=%d matches=%d, want 0/0", len(hits), len(matches))
	}
}

// 资产级的用户隔离底线：命中行一律系统级（不带 user_id），证据可读。
func TestMatchAssetSetsHitsAreSystemLevel(t *testing.T) {
	notable := []repo.IntelMatchText{assetRow(1, "CVE-2021-44228", "Log4j", "apache log4j")}
	products := []repo.IntelMatchSiteProduct{product("Log4j", site(11, "a.example", 7))}
	hits, _ := MatchAssetSets(notable, products, nil, nil)
	if len(hits) != 1 {
		t.Fatalf("hits = %+v", hits)
	}
	h := hits[0]
	if h.UserID != "" || h.MatchType != "asset" || h.IntelID != 1 || h.SiteID != 11 || h.ProjectID != 7 {
		t.Errorf("命中行 = %+v", h)
	}
	if h.Word != "Log4j" || !strings.HasPrefix(h.Evidence, "组件匹配: ") {
		t.Errorf("命中行应带产品名与依据: %+v", h)
	}
}

// 描述里顺带提到产品词不算桥 ③（只认标题与受影响组件），避免描述噪音连到站点。
func TestMatchAssetSetsDictionaryIgnoresDescription(t *testing.T) {
	row := assetRow(1, "CVE-2026-1", "某后台管理系统 RCE", "vendor something")
	row.Description = "攻击者可借助 fastjson 组件利用"
	notable := []repo.IntelMatchText{row}
	products := []repo.IntelMatchSiteProduct{product("fastjson", site(11, "x.example", 1))}
	dict := []repo.WatchWordEntry{{Slug: "javacommon", Name: "Java 常用组件", Words: []string{"fastjson"}}}
	if hits, _ := MatchAssetSets(notable, products, nil, dict); len(hits) != 0 {
		t.Errorf("描述里的产品词不应命中站点: %+v", hits)
	}
	row.Title = "fastjson 反序列化 RCE"
	notable = []repo.IntelMatchText{row}
	if hits, _ := MatchAssetSets(notable, products, nil, dict); len(hits) != 1 {
		t.Errorf("标题里的产品词应命中站点: %+v", hits)
	}
}
